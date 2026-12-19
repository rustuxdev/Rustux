//! smp — application-processor bring-up (INIT-SIPI-SIPI).
//!
//! `-smp N` gives N MADT processor records; the BSP SIPIs each remaining
//! one into a real-mode trampoline page below 1 MiB. The trampoline is
//! a NOP sled (the SIPI start offset carries the AP's low APIC-id nibble
//! at bits [11:8], so all sixteen 256-byte slots must reach the code)
//! plus a position-independent 16 -> 32 -> 64-bit stub that runs on the
//! BSP's own PML4 — the identity map makes kernel text, the mailbox,
//! and the AP stacks reachable at their physical addresses — then calls
//! `ap_entry`, which restores the per-CPU MSRs/LAPIC and parks in `hlt`.
//!
//! This rung is bring-up only: APs get no scheduler slot, no LAPIC
//! timer (TICKS/vvar_tick stay BSP-only), and share the BSP's TSS/IDT —
//! safe while every IRQ is routed to the BSP's LAPIC id. Per-CPU TSS,
//! scheduler state, and TLB shootdown are later rungs.

use crate::{acpi, apic, cpu, kalloc, mm, Console};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Trampoline code page — SIPI vector is the page frame number.
const TRAMP_PHYS: u64 = 0x8000;
/// Data page: GDT @0x00, gdtr @0x20, mailbox params @0x40.
const DATA_PHYS: u64 = 0x9000;
const TRAMP_PAGE: u32 = (TRAMP_PHYS >> 12) as u32;
/// The blob lands at the tail of the code page so every 256-byte SIPI
/// slot NOP-slides into it.
const CODE_OFF: usize = 0xf00;
const MAX_APS: usize = 8;

// Mailbox offsets inside the data page (absolute addrs in the stub).
const P_CR3: usize = 0x9040;
const P_ENTRY: usize = 0x9048;
const P_STACK: usize = 0x9050;
const P_CPUID: usize = 0x9058;
const P_APICID: usize = 0x9060;
const P_ACK: usize = 0x9068;
const P_CR4: usize = 0x9070;
const P_APICBASE: usize = 0x9078;
/// Debug scratch — ap_entry writes stage/id snapshots the BSP prints
/// on ack timeout (bring-up diagnostics; rides the same reserved page).
const P_DEBUG: usize = 0x90a0;

/// Online-CPU count including the BSP — cpuinfo's processor lines.
static N_CPUS: AtomicU32 = AtomicU32::new(1);
static AP_ONLINE: [AtomicU64; MAX_APS] = [const { AtomicU64::new(0) }; MAX_APS];
static AP_APICID: [AtomicU32; MAX_APS] = [const { AtomicU32::new(0) }; MAX_APS];
/// Per-cpu-id IPI receive counters (index = cpu_id; 0 = BSP) — the
/// echo proof and later the shootdown/resched accounting surface.
static IPI_ECHO: [AtomicU64; MAX_APS + 1] = [const { AtomicU64::new(0) }; MAX_APS + 1];
/// Per-cpu-id LAPIC timer ticks on IRQ_APTIMER (index = cpu_id; slot
/// 0 stays 0 — the BSP ticks on IRQ_TIMER instead). The AP's own
/// periodic wake; accounting only until the scheduler learns
/// per-cpu state.
static AP_TICKS: [AtomicU64; MAX_APS + 1] = [const { AtomicU64::new(0) }; MAX_APS + 1];
/// Per-cpu reschedule-requested flags (index = cpu_id). Set by
/// resched_kick, consumed by the target's ipi_isr or ap_timer_tick —
/// the edge that tells an idle cpu "look for schedulable work".
/// cpu 0's flag is set but unpolled until the UP scheduler learns
/// per-cpu state; a stale set only costs one spurious check later.
static NEED_RESCHED: [AtomicBool; MAX_APS + 1] = [const { AtomicBool::new(false) }; MAX_APS + 1];
/// Per-cpu count of consumed resched kicks — the boot proof that the
/// flag->IPI->consume edge works end to end on every AP.
static RESCHED_HITS: [AtomicU64; MAX_APS + 1] = [const { AtomicU64::new(0) }; MAX_APS + 1];

// ---------------------------------------------------------------------------
// Big Kernel Lock (run-556): serializes ring-0 task-kernel execution
// across cpus while user mode runs fully parallel.
//
// The owner is a CPU, not a task — blocking/exiting is a transfer,
// never a leak. The lock is held ONLY while executing ring-0 task
// code: acquired at every ring-3->0 entry (syscall stubs, int80,
// user faults, the BSP tick's trylock), dropped at every ring-0 exit
// (sched_iret/sysret to a user ctx, idle park in block_switch). A
// kernel-frame resume KEEPS the cpu's hold — the suspended syscall's
// epilogue balances it; a user-ctx resume releases outright.
//
// IF is clear for the whole hold. Acquisition spins test-and-
// test-and-set with IF=1 between polls so a spinning cpu still
// services IPIs — a BKL holder waiting on an smp::call/shootdown
// ack can never wedge behind a spinner that can't take the IPI.
// The CAS completes under cli so the holder can't be interrupted
// mid-hold by its own tick.
//
// THE IRQ rule (the deadlock constraint): interrupt handlers NEVER
// spin on the BKL. The tick uses try_lock; on contention it skips
// scheduling and sets NEED_RESCHED — the defer+republish pattern
// (a deferral that published no request could wait indefinitely).
// This keeps every IRQ path bounded: no lock->irq->lock cycle can
// form because IRQ context is a trylock-only client.
// ---------------------------------------------------------------------------

/// BKL owner slot value when the lock is free.
const BKL_FREE: usize = usize::MAX;
/// Owning cpu's dense index, or BKL_FREE.
static BKL: AtomicUsize = AtomicUsize::new(BKL_FREE);
/// Per-cpu recursion depth — only the owning cpu ever writes its slot.
static mut BKL_DEPTH: [usize; WORK_SLOTS] = [0; WORK_SLOTS];

/// Restore IF only outside IRQ context — a release inside a handler
/// must leave IF clear or the next tick could nest mid-handler.
fn bkl_maybe_sti() {
    if !crate::surgeon::in_irq() {
        // SAFETY: enabling interrupts at a lock-release boundary.
        unsafe { core::arch::asm!("sti", options(nostack, nomem)) };
    }
}

/// Process-context acquire: recursive per-cpu depth; IF held clear
/// for the hold duration.
pub(crate) fn bkl_lock() {
    let c = cpu::cpu_slot();
    // SAFETY: only cpu c ever touches its own slot.
    let d = unsafe { &mut (*core::ptr::addr_of_mut!(BKL_DEPTH))[c] };
    if *d > 0 {
        *d += 1;
        return;
    }
    loop {
        // SAFETY: masking IF around the claim attempt.
        unsafe { core::arch::asm!("cli", options(nostack, nomem)) };
        if BKL
            .compare_exchange(BKL_FREE, c, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            *d = 1;
            return;
        }
        // Lost the race — spin interruptible so IPIs/ack-waits
        // elsewhere can complete through this cpu.
        bkl_maybe_sti();
        while BKL.load(Ordering::Acquire) != BKL_FREE {
            core::hint::spin_loop();
        }
    }
}

/// IRQ-context acquire: single CAS, never spins. False = contended;
/// the caller defers its scheduler work (see sched_tick_frame).
pub(crate) fn bkl_try_lock() -> bool {
    let c = cpu::cpu_slot();
    // SAFETY: only cpu c ever touches its own slot.
    let d = unsafe { &mut (*core::ptr::addr_of_mut!(BKL_DEPTH))[c] };
    if *d > 0 || BKL
        .compare_exchange(BKL_FREE, c, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        *d += 1;
        return true;
    }
    false
}

/// Drop one level; at depth 0 the cpu stops owning the lock.
pub(crate) fn bkl_unlock() {
    let c = cpu::cpu_slot();
    // SAFETY: only cpu c ever touches its own slot.
    let d = unsafe { &mut (*core::ptr::addr_of_mut!(BKL_DEPTH))[c] };
    if *d > 1 {
        *d -= 1;
        return;
    }
    if *d == 1 {
        *d = 0;
        BKL.store(BKL_FREE, Ordering::Release);
        bkl_maybe_sti();
        // Deferred-IRQ drain — the local_bh_enable/do_softirq analog:
        // items posted by contended IRQs run as soon as this cpu's
        // hold ends, not at the next idle-hlt (a busy BSP could
        // otherwise starve device_bh wakes past poll deadlines).
        // Never inside IRQ context: a work fn's own bkl_lock could
        // spin on a foreign holder and wedge an ack-wait chain.
        if !crate::surgeon::in_irq() {
            work_drain();
        }
    }
}

/// Drop the entire hold (block entry / resume-to-user boundary).
/// No-op when not held — the resume paths are shared between
/// lock-holding and non-holding callers. Returns the prior depth.
pub(crate) fn bkl_release_all() -> usize {
    let c = cpu::cpu_slot();
    // SAFETY: only cpu c ever touches its own slot.
    let d = unsafe { &mut (*core::ptr::addr_of_mut!(BKL_DEPTH))[c] };
    let saved = *d;
    if saved > 0 {
        *d = 0;
        BKL.store(BKL_FREE, Ordering::Release);
        bkl_maybe_sti();
        if !crate::surgeon::in_irq() {
            work_drain();
        }
    }
    saved
}

/// Mark this cpu's reschedule flag — the defer side of a failed
/// tick trylock. BSP's flag is advisory (the periodic tick retries
/// anyway); AP ticks consume it in the park loop.
pub(crate) fn defer_resched() {
    NEED_RESCHED[cpu::cpu_slot()].store(true, Ordering::Release);
}

/// IA32_TSC_AUX MSR — per-CPU, written once at ap_entry (BSP stays 0).
const MSR_TSC_AUX: u32 = 0xc000_0103;

/// Which cpu is executing this code: 0 = BSP, 1.. = AP slots. Read
/// from TSC_AUX — the same value rdtscp leaves in ecx, so the vdso
/// getcpu path can reuse it without a syscall.
pub fn current_cpu() -> u32 {
    // SAFETY: TSC_AUX exists only when CPUID.80000001H:ECX.RDTSCP
    // (bit 27) is advertised — the qemu64 model does NOT include it
    // by default, and under KVM rdmsr/wrmsr on it #GPs (observed on
    // CI hosts). The Makefile therefore pins +rdtscp on every -cpu
    // line; do not drop it.
    (unsafe { cpu::rdmsr(MSR_TSC_AUX) } & 0xffff_ffff) as u32
}

/// IRQ_IPI gate handler — runs on whichever cpu took the IPI, on that
/// cpu's own kernel stack through the shared IDT. Keep it tiny: later
/// rungs hang shootdown/resched work here.
pub fn ipi_isr() {
    let c = current_cpu() as usize;
    if c <= MAX_APS {
        IPI_ECHO[c].fetch_add(1, Ordering::Relaxed);
        // Claim a pending remote call, if any. swap(0) is the claim —
        // the sender only posts fn after arg is stored (release), and
        // waits for DONE before reusing the slot, so there is never a
        // second outstanding request on this cpu.
        let f = CALL_FN[c].swap(0, Ordering::AcqRel);
        if f != 0 {
            let arg = CALL_ARG[c].load(Ordering::Acquire);
            // SAFETY: f was posted by smp::call from a kernel fn
            // pointer; u64<->fn-ptr transmute is size-preserving.
            let fun: extern "C" fn(u64) -> u64 = unsafe { core::mem::transmute(f) };
            let ret = fun(arg);
            CALL_RET[c].store(ret, Ordering::Relaxed);
            CALL_DONE[c].fetch_add(1, Ordering::AcqRel);
        }
        consume_resched(c);
    }
}

/// CPL3-frame AP tick prelude (run-558): bumps the same counters
/// the kernel-frame path (ap_timer_tick) does — AP_TICKS is the
/// per-cpu tick proof, consume_resched drains kicked requests.
pub(crate) fn ap_user_tick_prelude() {
    let c = current_cpu() as usize;
    if c <= MAX_APS {
        AP_TICKS[c].fetch_add(1, Ordering::Relaxed);
        consume_resched(c);
    }
}

/// Shared NEED_RESCHED consume path for ipi_isr and ap_timer_tick —
/// swap(false) makes exactly one consumer see each kick; the hit
/// counter is the proof and the future hook point for real
/// scheduler work.
fn consume_resched(c: usize) {
    if NEED_RESCHED[c].swap(false, Ordering::AcqRel) {
        RESCHED_HITS[c].fetch_add(1, Ordering::Relaxed);
    }
}

/// Ask cpu `cpu` (0 = BSP, 1..=MAX_APS = AP slots) to look for
/// schedulable work — the resched_curr primitive. Edge-triggered:
/// the IPI is sent only on a false->true flag transition, so a cpu
/// already kicked isn't re-interrupted for the same pending request.
/// Remote APs get IRQ_IPI so the flag is consumed immediately; the
/// AP's own IRQ_APTIMER tick re-checks as a backstop for an IPI
/// that landed while the target had IF=0. cpu 0 sets the flag only —
/// nothing polls it until the UP scheduler goes per-cpu.
pub fn resched_kick(cpu: u32) {
    let c = cpu as usize;
    if c > MAX_APS {
        return;
    }
    if NEED_RESCHED[c].swap(true, Ordering::AcqRel) {
        return; // a kick is already pending — don't re-interrupt
    }
    if cpu != 0 {
        let id = ap_apic_id(c);
        if id != 0 {
            apic::ipi_vec(id, apic::IRQ_IPI as u8);
        }
    }
}

/// Per-cpu remote-call slots: smp::call() posts (arg, fn) and kicks
/// the target with IRQ_IPI; the target's ipi_isr claims and runs it
/// inline — interrupt context, IF=0, on the TARGET's own kernel
/// stack. This is the shootdown/resched primitive: a later rung
/// enqueues "flush this range" or "reschedule" the same way.
/// One outstanding call per cpu — call() spins on DONE before
/// returning, so fn is never overwritten mid-flight. f must be
/// leaf-ish kernel code: no sleeping, no locks the target might
/// already hold. Single sender (the BSP) for now.
static CALL_FN: [AtomicU64; MAX_APS + 1] = [const { AtomicU64::new(0) }; MAX_APS + 1];
static CALL_ARG: [AtomicU64; MAX_APS + 1] = [const { AtomicU64::new(0) }; MAX_APS + 1];
static CALL_RET: [AtomicU64; MAX_APS + 1] = [const { AtomicU64::new(0) }; MAX_APS + 1];
static CALL_DONE: [AtomicU64; MAX_APS + 1] = [const { AtomicU64::new(0) }; MAX_APS + 1];
/// Workqueue proof surface: arg < WORK_PROBE_CAP slots; WORK_DONE
/// counts runs, WORK_CPU records the cpu that ran each item.
const WORK_PROBE_CAP: usize = 32;
static WORK_DONE: [AtomicU64; WORK_PROBE_CAP] = [const { AtomicU64::new(0) }; WORK_PROBE_CAP];
static WORK_CPU: [AtomicU64; WORK_PROBE_CAP] = [const { AtomicU64::new(0) }; WORK_PROBE_CAP];

/// Tick-driven kthread preemption, called from ap_timer_tick on every
/// AP tick. If the interrupted context is a RUNNABLE kthread and a
/// sibling slot is eligible, suspend the current kthread's irq frame
/// into isr_sp and switch to the sibling — true preemption, not a
/// yield point.
///
/// Target selection: lowest-index RUNNABLE sibling preferred (fresh
/// spawn or woken work); else lowest-index PREEMPTED (round-robin
/// resume of an earlier slice, so N spinning kthreads share the cpu
/// evenly instead of the first one starving the rest forever).
///
/// Returns true when this invocation ended by being preempted and
/// later resumed — the caller must then skip its EOI (sent below
/// before the switch) and just unwind.
///
/// IRQ_DEPTH discipline — every suspended irq frame must net 0 so
/// the RUNNING context's faults classify correctly (run-547 lesson):
///   - irq_exit() unconditionally: suspends THIS frame's +1; the
///     matching +1 is armed at resume (poll's irq_enter for a
///     PREEMPTED slot, or irq_enter below for a preempt-to-PREEMPTED).
///   - irq_enter() only when the TARGET is PREEMPTED: arms the +1
///     its suspended irq_exit will consume. A RUNNABLE target runs
///     outside irq context and correctly sees depth 0.
fn kthr_preempt() -> bool {
    let c = current_cpu() as usize;
    if c == 0 || c >= WORK_SLOTS {
        return false;
    }
    // Am I inside a kthread? The irq frame and handler frames sit
    // below the interrupted rsp but inside the kthread's stack, so
    // the range test still identifies the slot. The park loop and
    // work items run on the AP stack -> None -> never preempted.
    let Some(s) = kthr_own_slot(c, kthr_rsp()) else {
        return false;
    };
    let cur = &KTHR[c][s];
    // Only the actually-running slot is preemptible: BLOCKED/DEAD
    // can't be on-cpu, and PREEMPTED means this context is already
    // suspended (its own resume path set RUNNABLE before switching
    // in, so a live kthread always reads RUNNABLE here).
    if cur.state.load(Ordering::Acquire) != KTHR_RUNNABLE {
        return false;
    }
    let mut target = usize::MAX;
    let mut target_preempted = false;
    for (t, slot) in KTHR[c].iter().enumerate() {
        if t == s {
            continue;
        }
        match slot.state.load(Ordering::Acquire) {
            KTHR_RUNNABLE => {
                if slot.sp.load(Ordering::Acquire) != 0 {
                    target = t;
                    target_preempted = false;
                    break;
                }
            }
            KTHR_PREEMPTED
                if target == usize::MAX && slot.isr_sp.load(Ordering::Acquire) != 0 =>
            {
                target = t;
                target_preempted = true;
            }
            _ => {}
        }
    }
    if target == usize::MAX {
        return false;
    }
    let tgt = &KTHR[c][target];
    // EOI BEFORE suspending: the in-service bit for this vector
    // masks same-vector interrupts until EOI, so the next context's
    // tick could never fire — and thus never preempt back — leaving
    // the round-robin deadlocked on the first switch.
    apic::eoi();
    crate::surgeon::irq_exit();
    if target_preempted {
        crate::surgeon::irq_enter();
        tgt.state.store(KTHR_RUNNABLE, Ordering::Release);
    }
    cur.state.store(KTHR_PREEMPTED, Ordering::Release);
    let inp = if target_preempted {
        tgt.isr_sp.load(Ordering::Acquire)
    } else {
        tgt.sp.load(Ordering::Acquire)
    };
    kctx_switch(cur.isr_sp.as_ptr(), inp);
    // Resumed here when this kthread's slice continues: the EOI was
    // already sent and IRQ_DEPTH was re-armed by the resumer, so the
    // caller just unwinds without touching either.
    true
}

/// Per-cpu table probe results — written by tbl_probe running on the
/// target cpu via call(), read back by the BSP boot proof.
static mut TBL_GDTR: [u64; WORK_SLOTS] = [0; WORK_SLOTS];
static mut TBL_TR: [u16; WORK_SLOTS] = [0; WORK_SLOTS];
static mut TBL_LSTAR: [u64; WORK_SLOTS] = [0; WORK_SLOTS];

/// Read this cpu's live GDTR base and TR selector. Runs on the target
/// cpu through call(), so cpu_slot()-equivalent indexing uses
/// current_cpu() — the values prove the AP installed ITS OWN GDT/TSS
/// in load_ap_tables, not the BSP's.
extern "C" fn tbl_probe(_arg: u64) -> u64 {
    #[repr(C, packed)]
    struct Gdtr {
        lim: u16,
        base: u64,
    }
    let c = current_cpu() as usize;
    let mut g = Gdtr { lim: 0, base: 0 };
    let mut sel: u16 = 0;
    // SAFETY: sgdt/str are unprivileged reads of this cpu's own state.
    unsafe {
        core::arch::asm!("sgdt [{}]", in(reg) &mut g, options(nostack));
        core::arch::asm!("str {0:x}", out(reg) sel, options(nostack));
        TBL_GDTR[c] = g.base;
        TBL_TR[c] = sel;
        TBL_LSTAR[c] = cpu::rdmsr(0xc000_0082); // MSR_LSTAR
    }
    0
}

/// IRQ_APTIMER gate handler — the AP's own LAPIC tick. Deliberately
/// does NOT call user::tick/vvar_tick: those are UP-assumptive and
/// the AP has no schedulable ctx yet. Counts, consumes resched kicks,
/// then offers the tick to kthread preemption; owns its own EOI on
/// every path (the preempt path sends it before suspending).
pub fn ap_timer_tick() {
    let c = current_cpu() as usize;
    if c <= MAX_APS {
        AP_TICKS[c].fetch_add(1, Ordering::Relaxed);
        // Backstop consume: an IRQ_IPI kick that arrived while this
        // cpu had IF=0 pends until some later interrupt gate — the
        // tick guarantees the flag is seen within one period even if
        // that IPI was the only one in flight.
        consume_resched(c);
    }
    if kthr_preempt() {
        return;
    }
    apic::eoi();
}

// ---------------------------------------------------------------------------
// Kernel workqueue — per-cpu rings, the first real cross-cpu work
// distribution.
//
// queue_work() picks a target cpu round-robin; queue_work_to(cpu)
// pins one. Items land in that cpu's own WORK_Q ring under WORK_LOCK;
// a wake IPI (IRQ_IPI — it does no work itself, just interrupts the
// target's hlt) makes the drain run now, with the target's periodic
// tick as the latency backstop. Every cpu drains ONLY its own ring:
// APs in the park loop, the BSP at both idle-hlt sites in user.rs —
// cpu 0 participates like any other. Work runs on the draining cpu's
// own kernel stack in thread-ish context — NOT irq context — with
// the same leaf-ish contract as smp::call callees: IRQ-safe (an
// IRQ_APTIMER/IPI can preempt it), no sleeping, no locks the target
// might already hold. This is the degenerate scheduler the real run
// queues will replace.
// ---------------------------------------------------------------------------

const WORK_CAP: usize = 32;
/// One ring per cpu slot (cpu_id space 0..=MAX_APS; ids are dense —
/// BSP is 0, APs are 1..=nap — so cpu < N_CPUS is the online check).
/// cpu slots = BSP + APs — pub(crate) so cpu.rs can size its
/// per-cpu descriptor tables (GDT/TSS/stacks) to match.
pub(crate) const WORK_SLOTS: usize = MAX_APS + 1;

#[derive(Clone, Copy)]
struct WorkSlot {
    f: u64,
    arg: u64,
}

static WORK_LOCK: AtomicBool = AtomicBool::new(false);
static mut WORK_Q: [[WorkSlot; WORK_CAP]; WORK_SLOTS] =
    [[const { WorkSlot { f: 0, arg: 0 } }; WORK_CAP]; WORK_SLOTS];
static WORK_HEAD: [AtomicUsize; WORK_SLOTS] = [const { AtomicUsize::new(0) }; WORK_SLOTS];
static WORK_TAIL: [AtomicUsize; WORK_SLOTS] = [const { AtomicUsize::new(0) }; WORK_SLOTS];
/// Items dropped because the ring was full, the cpu is offline, or
/// the lock would not come free within the spin budget — proof
/// surface, not silent loss.
static WORK_DROPPED: AtomicU64 = AtomicU64::new(0);
/// Round-robin target for unbound queue_work — spreads posts and
/// wake IPIs across every online cpu, BSP included.
static WORK_NEXT: AtomicUsize = AtomicUsize::new(0);

/// Spin-lock acquire with a bounded budget: a wedged holder must not
/// hang the boot path or an idle loop forever. Returns false on
/// timeout — callers degrade to drop/skip, never block.
fn work_lock() -> bool {
    let mut spins = 0u32;
    while WORK_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        spins += 1;
        if spins > 4_000_000 {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

fn work_unlock() {
    WORK_LOCK.store(false, Ordering::Release);
}

/// Wake `cpu`'s idle loop with IRQ_IPI. The IPI does no work — it
/// just interrupts the target's hlt so its next drain runs now.
/// cpu 0 kicks through the BSP apic id recorded at start(); a cpu
/// whose id was never recorded (cpu_id >= MAX_APS edge, or offline)
/// gets no kick and relies on its own tick.
fn work_kick(cpu: usize) {
    let id = ap_apic_id(cpu);
    if id != 0 {
        apic::ipi_vec(id, apic::IRQ_IPI as u8);
    }
}

/// Post `f(arg)` to cpu `cpu`'s ring and kick it. Returns false when
/// the cpu is offline, the ring is full, or the lock timed out — the
/// item is dropped (counted), never queued halfway.
pub fn queue_work_to(cpu: u32, f: extern "C" fn(u64) -> u64, arg: u64) -> bool {
    let c = cpu as usize;
    if c >= WORK_SLOTS || (c != 0 && c >= N_CPUS.load(Ordering::Acquire) as usize) {
        WORK_DROPPED.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if !work_lock() {
        WORK_DROPPED.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    // SAFETY: WORK_Q[c]/WORK_HEAD[c]/WORK_TAIL[c] are only touched
    // under WORK_LOCK; c < WORK_SLOTS is checked above; indices are
    // masked to the ring.
    let (ring, head, tail) = unsafe {
        (
            &mut (*core::ptr::addr_of_mut!(WORK_Q))[c],
            WORK_HEAD[c].load(Ordering::Relaxed),
            WORK_TAIL[c].load(Ordering::Relaxed),
        )
    };
    if (tail + 1) % WORK_CAP == head {
        work_unlock();
        WORK_DROPPED.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    ring[tail].f = f as usize as u64;
    ring[tail].arg = arg;
    WORK_TAIL[c].store((tail + 1) % WORK_CAP, Ordering::Relaxed);
    work_unlock();
    work_kick(c);
    true
}

/// Post `f(arg)` to a round-robin online cpu's ring — the unbound
/// form for work any cpu may run.
pub fn queue_work(f: extern "C" fn(u64) -> u64, arg: u64) -> bool {
    let n = N_CPUS.load(Ordering::Acquire) as usize;
    if n == 0 {
        WORK_DROPPED.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let c = WORK_NEXT.fetch_add(1, Ordering::Relaxed) % n;
    queue_work_to(c as u32, f, arg)
}

/// Drain up to 8 items from the CALLING cpu's ring and run them —
/// called from the AP park loop and both BSP idle-hlt sites after
/// every wake. Items are popped under the lock into a local batch,
/// then run unlocked so a slow fn can't stall pushers, and the fn
/// may itself queue_work (the lock is free by then). current_cpu()
/// picks the ring: APs drain their own, the BSP drains ring 0.
pub fn work_drain() {
    let c = current_cpu() as usize;
    if c >= WORK_SLOTS {
        return;
    }
    if !work_lock() {
        return;
    }
    let mut batch = [(0u64, 0u64); 8];
    let mut n = 0usize;
    // SAFETY: same WORK_LOCK discipline as queue_work_to; c bounds
    // checked above.
    let q = unsafe { &(*core::ptr::addr_of!(WORK_Q))[c] };
    let mut h = WORK_HEAD[c].load(Ordering::Relaxed);
    let tail = WORK_TAIL[c].load(Ordering::Relaxed);
    while h != tail && n < batch.len() {
        batch[n] = (q[h].f, q[h].arg);
        n += 1;
        h = (h + 1) % WORK_CAP;
    }
    WORK_HEAD[c].store(h, Ordering::Relaxed);
    work_unlock();
    for &(f, arg) in &batch[..n] {
        if f == 0 {
            continue;
        }
        // SAFETY: f was posted by queue_work* from a kernel fn
        // pointer; u64<->fn-ptr transmute is size-preserving.
        let fun: extern "C" fn(u64) -> u64 = unsafe { core::mem::transmute(f) };
        fun(arg);
    }
}

// ---------------------------------------------------------------------------
// AP kernel threads — a small resident run set per cpu.
//
// Each AP has two context KINDS: the park/idle loop and up to
// KTHR_MAX kthreads. kctx_switch is a naked coroutine primitive —
// it saves rflags + callee-saved regs, stores the outgoing rsp
// through `out`, loads `inp` as the incoming sp, restores, and
// `ret`s. The `ret` lands each context at its own post-call site,
// so kthread_block() on the kthread literally RETURNS when the cpu
// next runs it — wake/block is just a state flag plus this switch.
//
// IRQ safety is structural, not locked out: the asm keeps every
// saved qword at-or-above rsp while irq frames always land below
// rsp, so an IRQ_APTIMER/IRQ_IPI/NMI can fire mid-switch without
// touching saved state (verified: frame occupies [rsp-40, rsp), the
// live saved block occupies [rsp, rsp+64)).
//
// State per slot: EMPTY -> (spawn) RUNNABLE -> (switch-in, runs)
// -> kthread_block() BLOCKED -> (kthread_wake) RUNNABLE ... ->
// fn return DEAD -> (spawn again) RUNNABLE. The cpu itself owns the
// RUNNABLE->BLOCKED/RUNNABLE->DEAD exits; only other cpus write
// BLOCKED->RUNNABLE via CAS, so a wake racing the block transition
// is absorbed as an immediate resume — never lost, never doubled.
//
// Scheduling is cooperative FCFS-by-slot-index: kthr_poll enters
// the lowest-index RUNNABLE slot; a running kthread holds its cpu
// until it blocks or exits (no preemption — NEED_RESCHED consumption
// inside kthreads is a later rung). Because only the idle context
// calls kthr_poll, exactly one kthread per cpu is ever live, so a
// RUNNABLE slot's saved sp is always stable when poll reads it.
//
// A kthread identifies its own slot by stack range: sbase..+16KiB
// contains its rsp and no other context's. That is what lets
// kthread_block/kthr_main work with N slots per cpu without a
// per-cpu "current" register — and it doubles as the guard that
// makes kthread_block a no-op on the park loop.
//
// v1 scope: APs only (cpu 0's slots exist but nothing polls them —
// the BSP's idle sites drain work, they don't context-switch).
// Stacks are kernel-lifetime (16 KiB, never freed — same accounting
// class as the AP park stacks); every spawn allocates a FRESH stack
// so repeated spawn/death cycles on one slot leak the old stack —
// a per-slot stack cache is a later rung, fine while spawns are
// boot-time only.
// ---------------------------------------------------------------------------

const KTHR_EMPTY: u8 = 0;
const KTHR_RUNNABLE: u8 = 1;
/// Suspended inside a tick-ISR preemption: the kthread's context is
/// frozen mid-interrupt-handler on its own stack; isr_sp holds the
/// resume point. Not runnable via sp (that is the stale block-point)
/// and not wakeable (wake needs BLOCKED) — it self-resumes through
/// the normal poll/preempt paths.
const KTHR_PREEMPTED: u8 = 2;
const KTHR_BLOCKED: u8 = 3;
const KTHR_DEAD: u8 = 4;
/// Exiting but not yet quiesced: kthr_main stores EXITING before
/// its exit switch; only the park loop, after that switch returns
/// to it, promotes EXITING -> DEAD. Spawn never reuses EXITING, so
/// a slot's f/arg/sbase/sp are never overwritten while the old
/// context is still running on the cpu.
const KTHR_EXITING: u8 = 5;
/// Kthreads per cpu — the run set is tiny by design; this is a
/// correctness substrate, not a capacity plan.
const KTHR_MAX: usize = 4;
/// Stack size per kthread — must match kthr_stack_init and the
/// range checks below.
const KTHR_STK: u64 = 16 * 1024;

struct KSlot {
    /// Saved rsp of the kthread context (points at its r15 slot).
    /// Written by kctx_switch through a raw pointer — the store is a
    /// plain aligned u64 store (atomic on x86); cross-cpu ordering
    /// is carried by the state flag's AcqRel transitions, and the
    /// only readers (kthr_poll on the owning cpu, the kthread
    /// itself) run after the store in same-cpu program order.
    sp: AtomicU64,
    /// Base of this slot's current kthread stack (KTHR_STK bytes).
    /// The rsp-range test is how a kthread finds its own slot —
    /// and how kthread_block proves it is NOT on the park stack.
    sbase: AtomicU64,
    /// Saved rsp of a PREEMPTED context — points at the r15 slot of
    /// the kctx_switch suspended inside the tick ISR. Only meaningful
    /// while state == KTHR_PREEMPTED; written by the preempt path
    /// before the state store, read by the resume paths after it.
    isr_sp: AtomicU64,
    state: AtomicU8,
    f: AtomicU64,
    arg: AtomicU64,
}

static KTHR: [[KSlot; KTHR_MAX]; WORK_SLOTS] = [const {
    [const {
        KSlot {
            sp: AtomicU64::new(0),
            sbase: AtomicU64::new(0),
            isr_sp: AtomicU64::new(0),
            state: AtomicU8::new(KTHR_EMPTY),
            f: AtomicU64::new(0),
            arg: AtomicU64::new(0),
        }
    }; KTHR_MAX]
}; WORK_SLOTS];
/// Saved rsp of each cpu's park/idle context — the "other side" of
/// every kctx_switch on that cpu. Only written/read by the cpu itself.
static IDLE_SP: [AtomicU64; WORK_SLOTS] = [const { AtomicU64::new(0) }; WORK_SLOTS];
/// Discard slot for the dying kthread's final switch. The exit
/// switch must NOT write KTHR.sp: a respawn can land between the
/// DEAD store and the switch completing, and a clobbered sp would
/// resume the dead context on the next poll.
static EXIT_SP: [AtomicU64; WORK_SLOTS] = [const { AtomicU64::new(0) }; WORK_SLOTS];

/// Coroutine switch — naked so there is no prologue/epilogue between
/// the `call` and the pushes: the trailing `ret` must find the
/// caller's return address exactly where the `call` left it.
/// `out` receives the outgoing rsp (r15 slot of the saved block);
/// `inp` becomes the incoming rsp. Args arrive rcx/rdx — the UEFI
/// target's "C" ABI is the Windows x64 one (see cpu.rs dispatch),
/// whose callee-saved set is EIGHT registers: rbx rbp rsi rdi
/// r12-r15. Saving only the SysV six would leak rsi/rdi between
/// contexts — the first gate run showed exactly that corruption
/// (impossible probe counts). rflags rides along so each context
/// keeps its own IF.
#[unsafe(naked)]
extern "C" fn kctx_switch(out: *mut u64, inp: u64) {
    core::arch::naked_asm!(
        // Saved-block layout, low -> high: r15 r14 r13 r12 rdi rsi
        // rbp rbx rflags retaddr (10 qwords, 80 bytes).
        "pushfq",
        "push rbx",
        "push rbp",
        "push rsi",
        "push rdi",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rcx], rsp",
        "mov rsp, rdx",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rdi",
        "pop rsi",
        "pop rbp",
        "pop rbx",
        "popfq",
        "ret",
    );
}

/// Suspend the caller (the AP park loop) into IDLE_SP and resume the
/// seeded dispatch context `sp` — the same switch kthr_poll makes
/// into a kthread. The park context resumes when the dispatched user
/// task exits and detaches (user::task_exit_inner -> park_resume):
/// the exit path jumps straight back here, never re-entering the
/// dead task's stack.
pub(crate) fn park_switch_to(sp: u64) {
    let c = current_cpu() as usize;
    kctx_switch(IDLE_SP[c].as_ptr(), sp);
}

/// Abandon the current (dead user-task) context and resume this
/// cpu's suspended park loop — the user-task analog of a dead
/// kthread's exit switch: the outgoing rsp lands in EXIT_SP so the
/// abandoned kstack frame can never be re-entered, and the incoming
/// context runs on the AP's own boot stack. The caller must already
/// have detached CUR_I, reloaded kernel_pml4 and dropped the BKL —
/// the park context it lands in holds none of the dead task's state.
pub(crate) fn park_resume() -> ! {
    let c = current_cpu() as usize;
    kctx_switch(EXIT_SP[c].as_ptr(), IDLE_SP[c].load(Ordering::Acquire));
    unreachable!("park context resumed");
}

/// Initial kthread stack image: 8 callee-saved slots (zeroed — a
/// fresh thread's callee-saved regs are don't-care), an rflags slot
/// (0x202 = reserved bit | IF), and the entry address on top. sp must
/// be ≡8 mod 16 so the post-`ret` rsp matches the fn-entry ABI.
fn kthr_stack_init(stack: u64) -> u64 {
    let top = stack + KTHR_STK;
    // retaddr slot must be 16-aligned so post-ret rsp == 8 mod 16.
    let ret_slot = (top - 8) & !0xf;
    let sp = ret_slot - 72; // r15 slot; +64 rflags, +72 retaddr
    // SAFETY: identity-mapped kernel memory, freshly allocated frames.
    unsafe {
        let p = sp as *mut u64;
        for i in 0..8 {
            p.add(i).write_volatile(0);
        }
        p.add(8).write_volatile(0x202);
        p.add(9).write_volatile(kthr_main as *const () as u64);
    }
    sp
}

/// Which of cpu `c`'s kthread slots owns the stack containing `sp`?
/// The rsp-range test is unique per slot (each kthread has its own
/// KTHR_STK allocation) and matches no other context — the park
/// loop runs on the AP stack, IRQ frames land below the current
/// rsp inside the same range only while that kthread is running,
/// which is exactly when self-identification is wanted.
fn kthr_own_slot(c: usize, sp: u64) -> Option<usize> {
    KTHR[c]
        .iter()
        .enumerate()
        .find(|(_, slot)| {
            let base = slot.sbase.load(Ordering::Acquire);
            base != 0 && (base..base + KTHR_STK).contains(&sp)
        })
        .map(|(s, _)| s)
}

/// Read the caller's rsp. Used for slot self-identification.
fn kthr_rsp() -> u64 {
    let mut sp: u64;
    // SAFETY: pure register read, no memory access.
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack)) };
    sp
}

/// kthread entry — reached via the initial stack's retaddr. Runs the
/// posted fn; on return marks the slot DEAD and switches back to the
/// park loop for the last time (this activation never resumes).
extern "C" fn kthr_main() -> ! {
    let c = current_cpu() as usize;
    // Identify our slot by stack range before touching anything —
    // f/arg/state all live in KTHR[c][slot].
    let slot = kthr_own_slot(c, kthr_rsp()).unwrap_or(0);
    let f = KTHR[c][slot].f.load(Ordering::Acquire);
    let arg = KTHR[c][slot].arg.load(Ordering::Acquire);
    // SAFETY: f was posted by kthread_spawn from a kernel fn ptr.
    let fun: extern "C" fn(u64) -> u64 = unsafe { core::mem::transmute(f) };
    fun(arg);
    KTHR[c][slot].state.store(KTHR_EXITING, Ordering::Release);
    // Exit switch writes EXIT_SP, never the slot's sp — see
    // EXIT_SP's comment for the respawn-clobber race this avoids.
    kctx_switch(EXIT_SP[c].as_ptr(), IDLE_SP[c].load(Ordering::Acquire));
    unreachable!("dead kthread context resumed");
}

/// Called from the AP park loop after each wake: enter the lowest-
/// index eligible kthread on this cpu — cooperative FCFS over both
/// RUNNABLE slots (via their block-point sp) and PREEMPTED slots
/// (via isr_sp, resuming the suspended tick-ISR frame). Returns
/// when that kthread blocks, exits, or is itself preempted — the
/// park loop re-checks work and re-polls.
fn kthr_poll() {
    let c = current_cpu() as usize;
    if c == 0 || c >= WORK_SLOTS {
        return;
    }
    for slot in &KTHR[c] {
        let st = slot.state.load(Ordering::Acquire);
        if st == KTHR_RUNNABLE {
            let sp = slot.sp.load(Ordering::Acquire);
            if sp == 0 {
                continue;
            }
            // cli across the switch: a tick mid-switch (after the
            // rsp swap, before the pops) would preempt a half-
            // restored context. Saved rflags carry IF=0; sti on
            // resume restores this context's discipline.
            unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
            kctx_switch(IDLE_SP[c].as_ptr(), sp);
            unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
        } else if st == KTHR_PREEMPTED {
            let sp = slot.isr_sp.load(Ordering::Acquire);
            if sp == 0 {
                continue;
            }
            // Resuming a suspended irq frame: arm IRQ_DEPTH for the
            // +1 its irq_exit will consume when the ISR completes.
            // The idle context carries no frame of its own.
            crate::surgeon::irq_enter();
            slot.state.store(KTHR_RUNNABLE, Ordering::Release);
            unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
            kctx_switch(IDLE_SP[c].as_ptr(), sp);
            unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
        }
        // Quiesce ack: an EXITING slot whose exit switch landed
        // back here is fully off-cpu; only now may spawn reuse it.
        if slot.state.load(Ordering::Acquire) == KTHR_EXITING {
            slot.sbase.store(0, Ordering::Release);
            slot.sp.store(0, Ordering::Release);
            slot.isr_sp.store(0, Ordering::Release);
            slot.state.store(KTHR_DEAD, Ordering::Release);
        }
        // Resumed here when the kthread blocked, exited, or was
        // preempted again — keep scanning: another slot may already
        // be eligible.
    }
}

/// Spawn `f(arg)` as a kthread on cpu `cpu`. Takes the first
/// EMPTY/DEAD slot on that cpu; the stack is a fresh 16 KiB
/// kernel-lifetime allocation. Returns the slot index, or -1 on
/// rejection (bad cpu, all slots busy, lock/alloc failure — counted
/// in WORK_DROPPED). Kicks the cpu so the first switch happens now.
pub fn kthread_spawn(cpu: u32, f: extern "C" fn(u64) -> u64, arg: u64) -> i32 {
    let c = cpu as usize;
    if c == 0 || c >= WORK_SLOTS || c >= N_CPUS.load(Ordering::Acquire) as usize {
        WORK_DROPPED.fetch_add(1, Ordering::Relaxed);
        return -1;
    }
    if !work_lock() {
        WORK_DROPPED.fetch_add(1, Ordering::Relaxed);
        return -1;
    }
    let picked = KTHR[c]
        .iter()
        .position(|slot| {
            let st = slot.state.load(Ordering::Relaxed);
            st == KTHR_EMPTY || st == KTHR_DEAD
        })
        .unwrap_or(usize::MAX);
    if picked == usize::MAX {
        work_unlock();
        return -1;
    }
    let Some(stack) = kalloc::alloc_frames(2) else {
        work_unlock();
        WORK_DROPPED.fetch_add(1, Ordering::Relaxed);
        return -1;
    };
    let slot = &KTHR[c][picked];
    slot.f.store(f as usize as u64, Ordering::Relaxed);
    slot.arg.store(arg, Ordering::Relaxed);
    slot.sbase.store(stack, Ordering::Relaxed);
    slot.sp.store(kthr_stack_init(stack), Ordering::Relaxed);
    slot.state.store(KTHR_RUNNABLE, Ordering::Release);
    work_unlock();
    work_kick(c);
    picked as i32
}

/// Block the CALLING kthread until kthread_wake. Only callable from
/// inside a kthread — the rsp-range check makes any other context
/// (park loop, work item, IRQ-adjacent kernel code) a no-op instead
/// of a sp/IDLE_SP corruption.
pub fn kthread_block() {
    let c = current_cpu() as usize;
    if c == 0 || c >= WORK_SLOTS {
        return;
    }
    let Some(s) = kthr_own_slot(c, kthr_rsp()) else {
        return;
    };
    let slot = &KTHR[c][s];
    // State first: the resumed park loop must see BLOCKED before it
    // can re-poll. The sp store happens inside kctx_switch below —
    // same-cpu program order covers the reader (kthr_poll).
    slot.state.store(KTHR_BLOCKED, Ordering::Release);
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    kctx_switch(slot.sp.as_ptr(), IDLE_SP[c].load(Ordering::Acquire));
    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
}

/// Wake kthread `slot` on cpu `cpu`. CAS BLOCKED->RUNNABLE so a wake
/// racing the block transition is absorbed (the kthread resumes
/// immediately inside kthread_block) and double-wakes collapse —
/// a wake landing while the slot is RUNNABLE or DEAD fails.
/// Returns false when no kthread is blocked there.
pub fn kthread_wake(cpu: u32, slot: u32) -> bool {
    let c = cpu as usize;
    let s = slot as usize;
    if c == 0
        || c >= WORK_SLOTS
        || s >= KTHR_MAX
        || c >= N_CPUS.load(Ordering::Acquire) as usize
    {
        return false;
    }
    if KTHR[c][s]
        .state
        .compare_exchange(KTHR_BLOCKED, KTHR_RUNNABLE, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    work_kick(c);
    true
}

/// Proof surface for the boot log: per-(cpu,slot) kthread hit counts.
static KT_HITS: [[AtomicU64; KTHR_MAX]; WORK_SLOTS] =
    [const { [const { AtomicU64::new(0) }; KTHR_MAX] }; WORK_SLOTS];
/// Last kthread slot to run on each cpu — proof that different
/// slots actually shared the cpu (multiplexing, not one thread
/// monopolizing while siblings starve).
static KT_LAST: [AtomicU64; WORK_SLOTS] = [const { AtomicU64::new(u64::MAX) }; WORK_SLOTS];

/// kthread proof target: arg is ignored; loops 3 times recording a
/// hit on THIS (cpu,slot) then blocking, plus a final hit before
/// returning DEAD. Hits only advance on wakes, so a broken switch
/// or a starved sibling reads as a stall.
extern "C" fn kthr_probe(_arg: u64) -> u64 {
    let c = current_cpu() as usize;
    let s = kthr_own_slot(c, kthr_rsp()).unwrap_or(0);
    KT_LAST[c].store(s as u64, Ordering::Release);
    for _ in 0..3 {
        KT_HITS[c][s].fetch_add(1, Ordering::AcqRel);
        kthread_block();
    }
    KT_HITS[c][s].fetch_add(1, Ordering::AcqRel);
    0
}

/// Preemption proof surface: per-(cpu,slot) spin-iteration counts.
static KT_SPIN: [[AtomicU64; KTHR_MAX]; WORK_SLOTS] =
    [const { [const { AtomicU64::new(0) }; KTHR_MAX] }; WORK_SLOTS];

/// Preemption proof target: never blocks — spins a fixed iteration
/// count recording a hit per iter on its own (cpu,slot). Without
/// tick preemption the cpu's lowest-index slot would run to
/// completion first and siblings would record zero hits; with it,
/// all spawned slots accumulate hits concurrently.
extern "C" fn kthr_spin(_arg: u64) -> u64 {
    let c = current_cpu() as usize;
    let s = kthr_own_slot(c, kthr_rsp()).unwrap_or(0);
    for _ in 0..30_000_000u64 {
        KT_SPIN[c][s].fetch_add(1, Ordering::Relaxed);
    }
    0
}

/// Run `f(arg)` on remote cpu `cpu` (1..=MAX_APS, or 0 for a
/// self-IPI round-trip) and return its result. Requires the sender's
/// interrupts enabled so a self-IPI can be taken; remote APs take it
/// regardless of sender IF. Blocks until the target completes —
/// bounded by the same TSC budget style as the ack wait (~50 ms).
pub fn call(cpu: u32, f: extern "C" fn(u64) -> u64, arg: u64) -> Option<u64> {
    if cpu as usize > MAX_APS {
        return None;
    }
    let c = cpu as usize;
    // Wait for the slot to drain — a previous call() that timed out
    // may have left fn posted with its IPI still in flight; overwriting
    // arg/fn under it would run the stale request with new operands.
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    let hz = crate::rtc::tsc_hz();
    let budget = if hz != 0 { hz / 20 } else { 400_000_000 };
    while CALL_FN[c].load(Ordering::Acquire) != 0 {
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0) >= budget {
            return None;
        }
        core::hint::spin_loop();
    }
    let prev = CALL_DONE[c].load(Ordering::Acquire);
    CALL_ARG[c].store(arg, Ordering::Relaxed);
    CALL_FN[c].store(f as usize as u64, Ordering::Release);
    // c==0 is the BSP: lapic_id() is its own APIC ID — legitimately
    // 0 on QEMU, and ipi_vec to it self-delivers (the echo test
    // proved it). Only remote slots treat 0 as "not online".
    let apic_id = if c == 0 {
        apic::lapic_id()
    } else {
        // AP_APICID is indexed by cpu_id (ap_entry stores at
        // slot = cpu_id), matching ap_apic_id's contract.
        let id = ap_apic_id(c);
        if id == 0 {
            return None;
        }
        id
    };
    apic::ipi_vec(apic_id, apic::IRQ_IPI as u8);
    while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0) < budget {
        if CALL_DONE[c].load(Ordering::Acquire) != prev {
            return Some(CALL_RET[c].load(Ordering::Acquire));
        }
        core::hint::spin_loop();
    }
    crate::log::printk(format_args!(
        "rustux: smp: call({}) timed out (cpu did not ack IPI)",
        cpu
    ));
    None
}

/// TLB-shootdown callees — posted through call() like any remote work.
/// Each runs on the TARGET cpu, so the invalidation hits that cpu's
/// own TLB (the whole point: the sender cannot flush a remote TLB).
extern "C" fn shoot_invlpg(arg: u64) -> u64 {
    // arg = linear address; invalidates whatever TLB entry covers it —
    // including a stale 2 MiB large-page entry after a PDE split.
    // SAFETY: invlpg on any canonical VA is architecturally legal,
    // present or not; ring-0 IPI context.
    unsafe {
        core::arch::asm!(
            "invlpg [{}]",
            in(reg) arg,
            options(nostack, preserves_flags),
        );
    }
    1
}

extern "C" fn shoot_flush_tlb(_arg: u64) -> u64 {
    // Full non-global TLB flush on THIS cpu: read CR3 and write the
    // same value back — flushes whatever mm is CURRENTLY loaded
    // without assuming kernel_pml4. Today APs only ever run
    // kernel_pml4, but hardcoding it would force the wrong mm onto an
    // AP once the scheduler lets APs run user tasks (the Alpha
    // shootdown CVEs are exactly this class: flush the loaded
    // context, never an assumed one). Kernel mappings aren't global,
    // so nothing survives the reload.
    let cr3: u64;
    // SAFETY: ring-0 CR3 read/write on the AP's own cpu; the write
    // value is the just-read root, architecturally a no-op switch
    // that still flushes the TLB.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nostack, preserves_flags));
        core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags));
    }
    1
}

/// Run `f(arg)` on every online AP (cpu 0 excluded — the caller
/// invalidates its own TLB at the mutation site) and count acks.
/// No-op before APs exist; a timed-out cpu just isn't counted, so
/// callers should treat acked < online as "a cpu may be stale".
fn shootdown_with(f: extern "C" fn(u64) -> u64, arg: u64) -> usize {
    let mut acked = 0usize;
    for c in 1..cpu_count() {
        if ap_online(c as usize) && call(c, f, arg).is_some() {
            acked += 1;
        }
    }
    acked
}

/// Single-page shootdown: every online AP invlpg's `va`. Use after
/// mutating a shared (kernel-half) translation covering `va`.
pub fn shootdown_invlpg(va: u64) -> usize {
    shootdown_with(shoot_invlpg, va)
}

/// Full-flush shootdown: every online AP reloads CR3. Use after
/// range-sized shared-table mutations (e.g. mark_physmap_uc splits).
pub fn shootdown_all() -> usize {
    shootdown_with(shoot_flush_tlb, 0)
}

/// Remote-call proof target: arg is the expected cpu_id; returns
/// magic | (actual_cpu << 32) on match, 0 on mismatch — a wrong-CPU
/// delivery or stale TSC_AUX reads as a clean failure, not a crash.
extern "C" fn call_probe(arg: u64) -> u64 {
    let c = current_cpu() as u64;
    if c == arg {
        0xC0FF_EE00_0000_0000 | c
    } else {
        0
    }
}

/// Workqueue proof target: arg indexes WORK_DONE/WORK_CPU; records
/// the running cpu so the boot log proves items actually executed on
/// APs, not just got dequeued.
extern "C" fn work_probe(arg: u64) -> u64 {
    let i = arg as usize;
    if i < WORK_PROBE_CAP {
        WORK_CPU[i].store(current_cpu() as u64, Ordering::Relaxed);
        WORK_DONE[i].fetch_add(1, Ordering::AcqRel);
    }
    arg
}

pub fn cpu_count() -> u32 {
    N_CPUS.load(Ordering::Acquire)
}

/// Affinity mask of the online cpus — one bit per slot, the default
/// a task's cpu_mask is minted with (run-558). Cpu slots are
/// contiguous 0..N_CPUS.
pub fn online_mask() -> u64 {
    (1u64 << cpu_count().min(64)) - 1
}

#[allow(dead_code)] // consumed by the scheduler rung
pub fn ap_online(slot: usize) -> bool {
    slot < MAX_APS && AP_ONLINE[slot].load(Ordering::Acquire) != 0
}

#[allow(dead_code)] // consumed by the scheduler rung
pub fn ap_apic_id(slot: usize) -> u32 {
    if slot < MAX_APS {
        AP_APICID[slot].load(Ordering::Acquire)
    } else {
        0
    }
}

core::arch::global_asm!(
    r#"
.intel_syntax noprefix

/* Position-independent AP trampoline. Every memory reference is an
 * absolute physical address — the blob is copied to 0x8f00 and the CPU
 * arrives with an arbitrary CS base (the SIPI slot), so nothing may be
 * RIP- or CS-relative. All targets live in the first MiB, reachable in
 * real mode (ds=0) and under the identity half of kernel_pml4. */
/* The blob is copied to the low trampoline page and executed THERE —
 * the image copy is pure data. Keeping it out of any executable
 * section matters twice over: enforce_wx would mark it R-X for no
 * reason, and surgeon's TEXT_LO/TEXT_HI (last exec section wins)
 * would shrink to this 153-byte stub and refuse every real .text
 * fuzz site. */
.section .smptramp,"a"
.code16
.global smp_tramp_start
smp_tramp_start:
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    lgdt [0x9020]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    /* ljmp 0x08:pm32 — ptr16:32 form (66h) so the offset is 32 bits. */
    .byte 0x66, 0xea
    .long (0x8f00 + pm32 - smp_tramp_start)
    .word 0x08

.code32
    .balign 8
pm32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    /* CR4 straight from the BSP's value (PAE|PGE|OSFXSR|OSXMMEXCPT|
     * SMEP|UMIP|... whatever cpu::init armed). */
    mov eax, [0x9070]
    mov cr4, eax
    /* CR3 = the BSP kernel PML4 (carved below 4 GiB, so a 32-bit load
     * suffices); it identity-maps this page, the data page, kernel
     * text, and every AP stack. */
    mov eax, [0x9040]
    mov cr3, eax
    /* EFER: LME | NXE | SCE — rdmsr/wrmsr keep the high dword. */
    mov ecx, 0xc0000080
    rdmsr
    or eax, (1<<8) | (1<<11) | (1<<0)
    wrmsr
    /* CR0: PG|WP|NE|MP|PE, clear EM|TS. */
    mov eax, cr0
    and eax, ~((1<<2) | (1<<3))
    or eax, (1<<31) | (1<<16) | (1<<5) | (1<<1) | 1
    mov cr0, eax
    .byte 0xea
    .long (0x8f00 + lm64 - smp_tramp_start)
    .word 0x18

.code64
    .balign 8
lm64:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax
    mov ebx, 0x9040
    mov rsp, [rbx + 0x10]
    /* uefi-msvc ABI: integer args arrive in rcx, rdx — NOT the SysV
     * rdi/rsi. (Loading rdi/rsi left the callee reading rcx, which
     * still held pm32's EFER-MSR constant 0xc0000080.) */
    mov rcx, [rbx + 0x18]
    mov rdx, [rbx + 0x20]
    mov rax, [rbx + 0x08]
    call rax
1:  cli
    hlt
    jmp 1b
.global smp_tramp_end
smp_tramp_end:
"#
);

unsafe extern "C" {
    static smp_tramp_start: u8;
    static smp_tramp_end: u8;
}

/// Delay in microseconds from the calibrated TSC (rtc::tsc_hz). Falls
/// back to a raw spin count when the PIT calibration is unavailable —
/// INIT/SIPI timing must never collapse to zero.
fn delay_us(us: u64) {
    let hz = crate::rtc::tsc_hz();
    if hz == 0 {
        for _ in 0..us.saturating_mul(2_000) {
            core::hint::spin_loop();
        }
        return;
    }
    let ticks = us.saturating_mul(hz) / 1_000_000;
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0) < ticks {
        core::hint::spin_loop();
    }
}

fn write_phys64(phys: u64, v: u64) {
    // SAFETY: phys is inside the reserved low-memory trampoline pages,
    // reachable through the physmap.
    unsafe { (mm::pmap(phys) as *mut u64).write_volatile(v) };
}

/// Copy the NOP sled + code blob + GDT into the low pages once.
fn install_trampoline(con: &mut Console) -> bool {
    let start = core::ptr::addr_of!(smp_tramp_start) as usize;
    let end = core::ptr::addr_of!(smp_tramp_end) as usize;
    let len = end - start;
    // The blob must fit the page tail [0xf00, 0x1000).
    if len == 0 || len > 0x100 {
        crate::kprintln!(
            *con,
            "rustux: smp: trampoline blob {} bytes exceeds 256",
            len
        );
        return false;
    }
    // NOP sled across every SIPI slot, then the blob at the tail.
    let sled = mm::pmap(TRAMP_PHYS) as *mut u8;
    // SAFETY: TRAMP_PHYS..+0xf00 is the reserved trampoline page.
    unsafe { core::ptr::write_bytes(sled, 0x90, CODE_OFF) };
    // SAFETY: sled+CODE_OFF .. +len stays inside the same 4 KiB page.
    unsafe { core::ptr::copy_nonoverlapping(start as *const u8, sled.add(CODE_OFF), len) };

    // GDT at DATA_PHYS+0: null, 32-bit code, flat data, 64-bit code.
    let gdt: [u64; 4] = [
        0,
        0x00cf_9a00_0000_ffff, // code32: base 0, 4 GiB, D/B=1
        0x00cf_9200_0000_ffff, // data:   base 0, 4 GiB, RW
        0x00af_9a00_0000_ffff, // code64: L=1, D=0
    ];
    for (i, &d) in gdt.iter().enumerate() {
        write_phys64(DATA_PHYS + i as u64 * 8, d);
    }
    // GDTR at +0x20: 16-bit limit, 32-bit base (m16&32 form).
    // SAFETY: data page reserved; base < 4 GiB.
    unsafe {
        let p = mm::pmap(DATA_PHYS + 0x20) as *mut u8;
        p.write_volatile(0x1f); // limit = 4*8-1
        p.add(1).write_volatile(0);
        p.add(2).write_volatile(DATA_PHYS as u8);
        p.add(3).write_volatile((DATA_PHYS >> 8) as u8);
        p.add(4).write_volatile((DATA_PHYS >> 16) as u8);
        p.add(5).write_volatile((DATA_PHYS >> 24) as u8);
    }
    true
}

/// Rust entry for each AP — the trampoline `call`s here with
/// rcx=cpu_id, rdx=apic_id (uefi-msvc ABI) on the AP's private stack,
/// interrupts still off. Diverges: the AP parks in `hlt` for the rest
/// of the boot.
#[no_mangle]
pub extern "C" fn ap_entry(cpu_id: u64, apic_id: u64) -> ! {
    // Stage markers + the ids the AP actually decoded, for the BSP's
    // ack-timeout diagnostics.
    unsafe {
        (mm::pmap(P_DEBUG as u64) as *mut u64).write_volatile(0xdead_0000_0000_0001);
        (mm::pmap((P_DEBUG + 8) as u64) as *mut u64).write_volatile((cpu_id << 32) | apic_id);
    }
    // Per-CPU identity FIRST: load_ap_tables resolves this cpu's
    // private GDT/TSS slot through current_cpu()/TSC_AUX, so the pin
    // must precede it or every AP would install slot 0's tables.
    // SAFETY: TSC_AUX is per-CPU and always writable in ring 0.
    unsafe { cpu::wrmsr(MSR_TSC_AUX, cpu_id) };
    // The trampoline's mini-GDT has no valid kernel-code slot at 0x08 —
    // swap in the real GDT/IDT BEFORE any interrupt can be taken, or an
    // IRQ would vector into compat mode and die.
    cpu::load_ap_tables();
    // Per-CPU MSRs the BSP set once but every core owns privately:
    // syscall STAR/LSTAR/SFMASK + zeroed FS/GS bases.
    cpu::init_syscall(crate::syscall::entry_addr());
    // IA32_APIC_BASE: INIT can clear the enable bit — restore the BSP's
    // exact value (xAPIC MMIO base or x2APIC mode) from the mailbox.
    // SAFETY: mailbox page is physmap-reachable and was written by the BSP.
    let ab = unsafe { (mm::pmap(P_APICBASE as u64) as *const u64).read_volatile() };
    if ab != 0 {
        // SAFETY: APIC_BASE is a per-CPU MSR; the value came from the BSP.
        unsafe { cpu::wrmsr(0x1b, ab) };
    }
    unsafe {
        (mm::pmap(P_DEBUG as u64) as *mut u64).write_volatile(0xdead_0000_0000_0002);
    }
    apic::ap_init();
    unsafe {
        (mm::pmap(P_DEBUG as u64) as *mut u64).write_volatile(0xdead_0000_0000_0003);
    }
    let slot = cpu_id as usize;
    if slot < MAX_APS {
        AP_ONLINE[slot].store(0xffff_0000_0000_0000 | apic_id, Ordering::Release);
        AP_APICID[slot].store(apic_id as u32, Ordering::Release);
    }
    N_CPUS.fetch_add(1, Ordering::AcqRel);
    unsafe {
        (mm::pmap(P_DEBUG as u64) as *mut u64).write_volatile(0xdead_0000_0000_0004);
    }
    // The mailbox ack doubles as the online flag the BSP polls.
    // SAFETY: mailbox is a shared low page; the write is release-ordered
    // after the slot stores above.
    unsafe {
        (mm::pmap(P_ACK as u64) as *mut u64).write_volatile(0xffff_0000_0000_0000 | cpu_id);
    }
    unsafe {
        (mm::pmap(P_DEBUG as u64) as *mut u64).write_volatile(0xdead_0000_0000_0005);
    }
    // Arm this cpu's own LAPIC timer on IRQ_APTIMER — the per-cpu
    // periodic wake. Must happen AFTER load_ap_tables (a tick before
    // the real IDT would vector into the trampoline's tables) and
    // while IF is still clear, so the first tick lands cleanly on
    // the park loop below.
    apic::ap_timer_arm();
    // Park: LAPIC is up with all LVTs masked except the timer, so
    // `sti` delivers IRQ_APTIMER ticks plus NMI/spurious — all
    // handled by the shared IDT. Drain work and poll the kthread
    // BEFORE each hlt so a wake landing between them can't strand
    // an item until the next tick; each hlt wake repeats both.
    // kthr_poll context-switches into the kthread when one is
    // RUNNABLE and returns when it blocks or exits.
    loop {
        work_drain();
        kthr_poll();
        // User-task dispatch (run-557): if a task pinned to this cpu
        // is Runnable, claim the BKL, pick it and switch to ring-3 —
        // the same path block_switch runs on the BSP. Returns fast
        // when nothing is affine so UP-only workloads stay cheap.
        crate::user::ap_dispatch();
        // sti must be INSIDE the loop: a resumed ap_dispatch (task
        // exit -> park_resume) inherits IF=0 from the dying syscall
        // context — an hlt there would sleep through every LAPIC
        // tick and never dispatch again (run-558).
        unsafe { core::arch::asm!("sti", "hlt", options(nomem, nostack)) };
    }
}

/// Bring up every enabled non-BSP processor in the MADT. Called once
/// after the interrupt layer is live; no-op on single-CPU firmware.
pub fn start(con: &mut Console) {
    // Pin the BSP's identity too — firmware may leave TSC_AUX
    // nonzero, and current_cpu() must read 0 here regardless.
    // SAFETY: TSC_AUX is per-CPU and always writable in ring 0.
    unsafe { cpu::wrmsr(MSR_TSC_AUX, 0) };
    let Some(m) = acpi::madt() else {
        return;
    };
    let bsp = apic::lapic_id();
    // Slot 0 is the BSP's cpu_id — APs never write it (their ids
    // start at 1), so it is free to hold the BSP's apic id. This is
    // what lets work_kick(0)/call(0)-style IPIs find the BSP from
    // any cpu without a lapic_id() self-read.
    AP_APICID[0].store(bsp, Ordering::Release);
    let mut aps = [0u32; MAX_APS];
    let mut nap = 0usize;
    for &id in &m.procs[..m.n_procs] {
        let id = id as u32;
        if id == bsp || aps[..nap].contains(&id) {
            continue;
        }
        if nap >= MAX_APS {
            break;
        }
        aps[nap] = id;
        nap += 1;
    }
    if nap == 0 {
        crate::kprintln!(*con, "rustux: smp: single processor (BSP apic {})", bsp);
        return;
    }
    if !install_trampoline(con) {
        crate::kprintln!(
            *con,
            "rustux: smp: trampoline install failed -- APs stay off"
        );
        return;
    }

    // INIT every AP first so firmware-left state can't leak into the
    // trampoline, then the SDM's reset window.
    for &id in &aps[..nap] {
        apic::init_ipi(id);
    }
    delay_us(10_000);

    let entry = ap_entry as *const () as u64;
    let cr3 = mm::kernel_pml4();
    let cr4 = cpu::read_cr4();
    // SAFETY: IA32_APIC_BASE is a valid MSR on every x86_64 with an APIC.
    let apic_base = unsafe { cpu::rdmsr(0x1b) };

    let mut online = 0usize;
    // (cpu_id, apic_id) pairs of APs that acked — the echo test below
    // IPIs exactly these.
    let mut live = [(0u32, 0u32); MAX_APS];
    let mut n_live = 0usize;
    for (i, &apic_id) in aps[..nap].iter().enumerate() {
        // Per-AP resources: a private 16 KiB stack (order-2 block).
        let Some(stack) = kalloc::alloc_frames(2) else {
            crate::kprintln!(*con, "rustux: smp: cpu{} stack alloc failed", i + 1);
            continue;
        };
        // 64 B below the block top: the uefi-msvc ABI gives the callee a
        // 32 B shadow space ABOVE rsp at the call — it must land inside
        // the allocation, not past its end.
        let stack_top = stack + 4 * mm::PAGE - 64;

        // Patch the mailbox for this AP, clear its ack, fence, SIPI.
        write_phys64(P_CR3 as u64, cr3);
        write_phys64(P_ENTRY as u64, entry);
        write_phys64(P_STACK as u64, stack_top);
        write_phys64(P_CPUID as u64, (i + 1) as u64);
        write_phys64(P_APICID as u64, apic_id as u64);
        write_phys64(P_ACK as u64, 0);
        write_phys64(P_CR4 as u64, cr4);
        write_phys64(P_APICBASE as u64, apic_base);
        write_phys64(P_DEBUG as u64, 0);
        write_phys64((P_DEBUG + 8) as u64, 0);
        core::sync::atomic::fence(Ordering::SeqCst);

        apic::sipi(apic_id, TRAMP_PAGE);
        delay_us(200);
        if unsafe { (mm::pmap(P_ACK as u64) as *const u64).read_volatile() } == 0 {
            apic::sipi(apic_id, TRAMP_PAGE);
        }
        // Wait for the ack — ~50 ms ceiling keeps a dead AP from
        // hanging the boot proof. Falls back to a fixed TSC budget
        // when the PIT calibration is unavailable.
        let t0 = unsafe { core::arch::x86_64::_rdtsc() };
        let hz = crate::rtc::tsc_hz();
        let wait = if hz != 0 { hz / 20 } else { 400_000_000 };
        let mut ack = 0u64;
        while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0) < wait {
            ack = unsafe { (mm::pmap(P_ACK as u64) as *const u64).read_volatile() };
            if ack != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        if ack == (0xffff_0000_0000_0000 | (i + 1) as u64) {
            online += 1;
            if n_live < MAX_APS {
                live[n_live] = ((i + 1) as u32, apic_id);
                n_live += 1;
            }
            crate::kprintln!(
                *con,
                "rustux: smp: cpu{} online (apic {}, slot {})",
                i + 1,
                apic_id,
                i + 1
            );
        } else {
            // SAFETY: mailbox pages are physmap-reachable.
            let dbg = unsafe { (mm::pmap(P_DEBUG as u64) as *const u64).read_volatile() };
            let ids = unsafe { (mm::pmap((P_DEBUG + 8) as u64) as *const u64).read_volatile() };
            crate::kprintln!(
                *con,
                "rustux: smp: cpu{} (apic {}) did NOT ack -- ack={:#x} stage={:#x} ids={:#x} hz={} tsc={}",
                i + 1,
                apic_id,
                ack,
                dbg,
                ids,
                hz,
                unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0)
            );
        }
    }
    crate::kprintln!(
        *con,
        "rustux: smp: {}/{} application processors online",
        online,
        nap
    );

    // Fixed-vector IPI echo: send IRQ_IPI to every online cpu (BSP
    // included) and wait for that cpu's IPI_ECHO counter to move. This
    // is the primitive the scheduler/shootdown rungs hang work on, and
    // it proves each AP runs with the real kernel IDT/GDT — a bad
    // table would #GP on entry and hang the cpu silently.
    let hz = crate::rtc::tsc_hz();
    let budget = if hz != 0 { hz / 20 } else { 400_000_000 };
    let mut ok = 0usize;
    let mut sent = 0usize;
    // BSP self-IPI first — the receive path is identical on every cpu.
    {
        let c = current_cpu() as usize;
        let base = IPI_ECHO[c].load(Ordering::Relaxed);
        apic::ipi_vec(bsp, apic::IRQ_IPI as u8);
        sent += 1;
        let w0 = unsafe { core::arch::x86_64::_rdtsc() };
        while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(w0) < budget {
            if IPI_ECHO[c].load(Ordering::Relaxed) != base {
                ok += 1;
                break;
            }
            core::hint::spin_loop();
        }
    }
    for &(cpu_id, apic_id) in &live[..n_live] {
        let c = cpu_id as usize;
        let base = IPI_ECHO[c].load(Ordering::Relaxed);
        apic::ipi_vec(apic_id, apic::IRQ_IPI as u8);
        sent += 1;
        let w0 = unsafe { core::arch::x86_64::_rdtsc() };
        while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(w0) < budget {
            if IPI_ECHO[c].load(Ordering::Relaxed) != base {
                ok += 1;
                break;
            }
            core::hint::spin_loop();
        }
    }
    crate::kprintln!(
        *con,
        "rustux: smp: fixed-vector IPI echo {}/{} (BSP + {} APs)",
        ok,
        sent,
        n_live
    );

    // Remote-call proof: smp::call posts (fn, arg) into the target's
    // IPI slot and the target's own ipi_isr runs it on ITS kernel
    // stack — the shootdown/resched primitive, exercised end to end.
    // call_probe returns magic only when current_cpu() == arg, so a
    // misdelivered or misidentified cpu fails cleanly.
    let mut cok = 0usize;
    for &(cpu_id, _) in &live[..n_live] {
        if call(cpu_id, call_probe, cpu_id as u64) == Some(0xC0FF_EE00_0000_0000 | cpu_id as u64) {
            cok += 1;
        }
    }
    // BSP self-round-trip through the same slot machinery. A self-IPI
    // is only taken with IF=1, so bracket it in sti/popfq — popfq
    // restores the prior IF either way.
    unsafe { core::arch::asm!("pushfq", options(nomem, nostack)) };
    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
    let self_res = call(0, call_probe, 0);
    unsafe { core::arch::asm!("popfq", options(nomem, nostack)) };
    crate::kprintln!(
        *con,
        "rustux: smp: self-call result {:#x}",
        self_res.unwrap_or(0)
    );
    if self_res == Some(0xC0FF_EE00_0000_0000) {
        cok += 1;
    }
    crate::kprintln!(
        *con,
        "rustux: smp: remote IPI call {}/{} ({} APs + BSP)",
        cok,
        n_live + 1,
        n_live
    );

    // TLB-shootdown proof: the same call() machinery drives real
    // invlpg/CR3-flush work on every AP — the mechanism mm.rs's
    // shared-table mutations rely on once APs share the tables.
    let sd_all = shootdown_all();
    let sd_pg = shootdown_invlpg(mm::kernel_pml4());
    crate::kprintln!(
        *con,
        "rustux: smp: tlb shootdown flush {}/{} invlpg {}/{}",
        sd_all,
        n_live,
        sd_pg,
        n_live
    );

    // Per-cpu LAPIC tick proof: every AP armed IRQ_APTIMER before
    // parking; ~250 ms at HZ=100 must move each online cpu's counter.
    // cpu0's count is the BSP's IRQ_TIMER TICKS for the same window.
    delay_us(250_000);
    let mut tok = 0usize;
    for &(cpu_id, _) in &live[..n_live] {
        if AP_TICKS[cpu_id as usize].load(Ordering::Relaxed) != 0 {
            tok += 1;
        }
    }
    crate::kprintln!(
        *con,
        "rustux: smp: per-cpu timer ticks {}/{} APs (BSP ticks {})",
        tok,
        n_live,
        crate::apic::TICKS.load(Ordering::Relaxed)
    );

    // Resched-kick proof: resched_kick sets NEED_RESCHED and IPIs the
    // target; its ipi_isr consumes the flag (ap_timer_tick is the
    // backstop). One kick per live AP, polled like the echo test —
    // proves the edge-triggered flag->IPI->consume path end to end.
    let mut kok = 0usize;
    for &(cpu_id, _) in &live[..n_live] {
        let c = cpu_id as usize;
        let base = RESCHED_HITS[c].load(Ordering::Relaxed);
        resched_kick(cpu_id);
        let w0 = unsafe { core::arch::x86_64::_rdtsc() };
        while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(w0) < budget {
            if RESCHED_HITS[c].load(Ordering::Relaxed) != base {
                kok += 1;
                break;
            }
            core::hint::spin_loop();
        }
    }
    crate::kprintln!(
        *con,
        "rustux: smp: resched kicks {}/{} APs consumed",
        kok,
        n_live
    );

    // Per-cpu GDT/TSS proof: each AP's load_ap_tables installed its
    // OWN descriptor tables. tbl_probe reads the live GDTR base and
    // TR on the target cpu; the BSP checks the base against that
    // slot's GDT and decodes the TSS descriptor to TSSB[slot].
    let mut tok2 = 0usize;
    for &(cpu_id, _) in &live[..n_live] {
        let c = cpu_id as usize;
        if call(cpu_id, tbl_probe, 0).is_none() {
            continue;
        }
        // SAFETY: tbl_probe completed on cpu c before call() returned;
        // the BSP is the only other reader and c indexes its own slot.
        let (gdtr, tr) = unsafe { (TBL_GDTR[c], TBL_TR[c]) };
        // SAFETY: same completion ordering as gdtr/tr above.
        let lstar = unsafe { TBL_LSTAR[c] };
        if gdtr == cpu::gdt_addr(c)
            && tr == 0x18
            && cpu::tss_addr(c) == cpu::tss_slot_addr(c)
            && lstar == crate::syscall::stub_addr(c)
        {
            tok2 += 1;
        }
    }
    crate::kprintln!(
        *con,
        "rustux: smp: per-cpu GDT/TSS/LSTAR {}/{} APs (own tables+stubs)",
        tok2,
        n_live
    );

    // Workqueue proof: per-cpu rings + pinned posts. 4 items pinned
    // to cpu 0 (the BSP — its ring only drains when the BSP itself
    // pumps work_drain(), which the proof does in the wait loop below
    // standing in for the idle-hlt sites), 4 pinned to cpu 1, 4
    // unbound round-robin. work_probe records the running cpu, so a
    // pinned item that ran elsewhere — or not at all — reads as a
    // clean failure.
    const WORK_PROBES: usize = 12;
    let want = [
        0u64,
        0,
        0,
        0,
        1,
        1,
        1,
        1,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    ];
    for (i, &w) in want.iter().enumerate() {
        if w == u64::MAX {
            queue_work(work_probe, i as u64);
        } else {
            queue_work_to(w as u32, work_probe, i as u64);
        }
    }
    // Pump cpu 0's ring while the APs drain theirs — the BSP is busy
    // in start() and never reaches an idle-hlt site during this
    // window, so without the pump ring-0 items would wait for the
    // first post-boot idle. Bounded wait: all-done early-out or the
    // 300 ms ceiling.
    let mut waited = 0u64;
    while waited < 300_000 {
        work_drain();
        let pending = WORK_DONE[..WORK_PROBES]
            .iter()
            .any(|d| d.load(Ordering::Relaxed) == 0);
        if !pending {
            break;
        }
        delay_us(1_000);
        waited += 1_000;
    }
    let mut wok = 0usize;
    let mut routed = 0usize;
    for i in 0..WORK_PROBES {
        if WORK_DONE[i].load(Ordering::Relaxed) != 0 {
            wok += 1;
            let ran = WORK_CPU[i].load(Ordering::Relaxed);
            if want[i] == u64::MAX || ran == want[i] {
                routed += 1;
            }
        }
    }
    crate::kprintln!(
        *con,
        "rustux: smp: kernel workqueue {}/{} ran, {}/{} routed (dropped {})",
        wok,
        WORK_PROBES,
        routed,
        WORK_PROBES,
        WORK_DROPPED.load(Ordering::Relaxed)
    );

    // Kthread proof — the multi-slot run set. Spawn 3 probes on cpu1
    // and 2 on cpu2 (guarded by N_CPUS). Each probe does hit->block
    // x3 then a final hit and exits DEAD, so it needs exactly 3
    // consumed wakes. Phase 1: the FCFS cascade must leave every
    // slot at hits==1/BLOCKED — proof each got a timeslice and the
    // switch really suspended (a no-op block would spin to 4 hits
    // and die inside the window). Phase 2: per-slot wakes with a
    // settle-wait for re-block between them, so no wake is lost to
    // a still-RUNNABLE slot.
    let ncpu = N_CPUS.load(Ordering::Acquire);
    let ncpu_us = ncpu as usize;
    // (cpu, slot) pairs actually spawned, cpu1 first then cpu2.
    let mut kids: [(u32, u32); 5] = [(0, 0); 5];
    let want1 = if ncpu_us >= 2 { 3usize.min(KTHR_MAX) } else { 0 };
    let want2 = if ncpu_us > 2 { 2usize.min(KTHR_MAX) } else { 0 };
    let mut nkids = 0usize;
    for s in 0..want1 {
        if kthread_spawn(1, kthr_probe, 0) >= 0 {
            kids[nkids] = (1, s as u32);
            nkids += 1;
        }
    }
    for s in 0..want2 {
        if kthread_spawn(2, kthr_probe, 0) >= 0 {
            kids[nkids] = (2, s as u32);
            nkids += 1;
        }
    }
    delay_us(50_000);
    let mut parked = 0usize;
    for &(c, s) in &kids[..nkids] {
        let st = KTHR[c as usize][s as usize].state.load(Ordering::Acquire);
        if KT_HITS[c as usize][s as usize].load(Ordering::Acquire) == 1
            && (st == KTHR_BLOCKED || st == KTHR_RUNNABLE)
        {
            parked += 1;
        }
    }
    // Wake each slot 3 times, waiting for it to re-block (or die)
    // between wakes so the next CAS always lands on BLOCKED.
    let mut woke = 0usize;
    for _ in 0..3 {
        for &(c, s) in &kids[..nkids] {
            if kthread_wake(c, s) {
                woke += 1;
                // Settle: spin until the slot blocks again or dies,
                // bounded ~20 ms so a wedged kthread fails the
                // phase instead of hanging the gate.
                let (cu, su) = (c as usize, s as usize);
                for _ in 0..100 {
                    let st = KTHR[cu][su].state.load(Ordering::Acquire);
                    if st == KTHR_BLOCKED || st == KTHR_DEAD {
                        break;
                    }
                    delay_us(200);
                }
            }
        }
    }
    delay_us(30_000);
    let mut done = 0usize;
    for &(c, s) in &kids[..nkids] {
        let cu = c as usize;
        let su = s as usize;
        if KT_HITS[cu][su].load(Ordering::Acquire) == 4
            && KTHR[cu][su].state.load(Ordering::Acquire) == KTHR_DEAD
        {
            done += 1;
        }
    }
    crate::kprintln!(
        *con,
        "rustux: smp: kthreads {}/{} spawned, {}/{} parked, {}/{} woke, {}/{} exited (cpu1 last-slot {}, cpu2 last-slot {})",
        nkids,
        want1 + want2,
        parked,
        nkids,
        woke,
        nkids * 3,
        done,
        nkids,
        KT_LAST[1].load(Ordering::Acquire),
        KT_LAST[2].load(Ordering::Acquire)
    );

    // Preemption proof: KTHR_MAX spin probes on cpu1 — they never
    // block, so without tick preemption only the lowest slot would
    // ever run. After a 200 ms window every spawned slot must show
    // hits > 0; then settle until all are DEAD.
    if ncpu_us >= 2 {
        let mut spin_slots = [usize::MAX; KTHR_MAX];
        let mut nspin = 0usize;
        for _ in 0..KTHR_MAX {
            let s = kthread_spawn(1, kthr_spin, 0);
            if s >= 0 {
                spin_slots[nspin] = s as usize;
                nspin += 1;
            }
        }
        delay_us(200_000);
        let mut progressed = 0usize;
        for &s in &spin_slots[..nspin] {
            if KT_SPIN[1][s].load(Ordering::Acquire) > 0 {
                progressed += 1;
            }
        }
        // Settle until every spin slot is DEAD (bounded ~4 s so a
        // wedged preemption fails the phase instead of hanging).
        for _ in 0..80 {
            let mut alive = false;
            for &s in &spin_slots[..nspin] {
                if KTHR[1][s].state.load(Ordering::Acquire) != KTHR_DEAD {
                    alive = true;
                }
            }
            if !alive {
                break;
            }
            delay_us(50_000);
        }
        crate::kprintln!(
            *con,
            "rustux: smp: kthread preemption {}/{} slots progressed (cpu1)",
            progressed, nspin
        );
    }

    // Dispatch stacks: kernel-lifetime per-cpu allocations like the
    // AP park stacks — seed them now so they land before the frame
    // leak baseline instead of counting as a leak on first dispatch.
    crate::user::seed_dispatch_stacks();
}
