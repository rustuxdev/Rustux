//! Ring 0 Surgeon — Phase A: kernel fault capture + kill-task recovery.
//!
//! Concept: `docs/ring0-surgeon.md`. A CPL0 fault while servicing a task
//! is a kernel bug, but on a single-CPU cooperative kernel the honest
//! recovery is the one Linux's oops-in-process-context makes: kill the
//! task whose syscall hit the bug, keep the kernel alive for everyone
//! else. Faults in IRQ context, in boot/idle context, inside the surgeon
//! itself, or against an already-dying task cannot be survived — those
//! halt for a dump exactly like before.
//!
//! The faulting instruction is decoded with klib::x86dec purely for
//! diagnostics in Phase A: the report names the class/length/bytes so a
//! crash log carries what the surgeon would have had to work with.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Per-cpu IRQ nesting depth (index = smp::current_cpu(), clamped):
/// nonzero means the faulting context ON THIS CPU is an interrupt
/// handler, where killing "the current task" would shoot a bystander —
/// the interrupted task did nothing wrong. Was a single global counter,
/// correct while only the BSP took IRQs; with APs live, a remote cpu's
/// irq window made a LOCAL fault misclassify as in-IRQ and halt an
/// innocent task (gate-caught: UNSURVIVABLE (Irq) during surgeontest).
/// Incremented on every IRQ handler entry, decremented on exit (both
/// the LAPIC-timer scheduler path and the apic device-IRQ path).
static IRQ_DEPTH: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];

/// Slot for the running cpu's depth counter. current_cpu() reads
/// TSC_AUX — constant per cpu from ap_entry onward, and any pre-pin
/// firmware residue maps consistently for enter/exit/in_irq alike.
fn depth_slot() -> usize {
    let c = crate::smp::current_cpu() as usize;
    if c < IRQ_DEPTH.len() {
        c
    } else {
        0
    }
}

/// Surgeon recursion guard, PER-CPU like IRQ_DEPTH above: nonzero
/// while THIS cpu's surgeon is decoding, classifying or logging. A
/// fault inside that window means the crash data itself is hostile
/// or the decoder hit a bug — halt rather than spiral. Was a single
/// global counter: with APs live, a surgeon window on one cpu made
/// a concurrent fault on another cpu misclassify as Recursion and
/// halt that cpu, stranding its pinned tasks forever (gate-caught:
/// ldttest iret #GP killed on one cpu while spinA/spinB never exited
/// on the halted one). Cleared immediately before the diverging kill.
static IN_SURGEON: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];

pub fn in_surgeon() -> bool {
    IN_SURGEON[depth_slot()].load(Ordering::Relaxed) != 0
}

pub fn irq_enter() {
    IRQ_DEPTH[depth_slot()].fetch_add(1, Ordering::Relaxed);
}

pub fn irq_exit() {
    IRQ_DEPTH[depth_slot()].fetch_sub(1, Ordering::Relaxed);
}

pub fn in_irq() -> bool {
    IRQ_DEPTH[depth_slot()].load(Ordering::Relaxed) != 0
}

/// Recovery action chosen for a survivable CPL0 fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Kill the faulting task (default — preserves every invariant).
    KillTask,
    /// Advance rip past the faulting instruction (zero text writes).
    Skip,
    /// Overwrite the faulting instruction with an exact-length NOP
    /// sled and resume into it — permanent, self-healing.
    Patch,
}

/// Surgeon self-surgery mode: 0 = KILL_TASK only (production default),
/// 1 = SKIP whitelisted stores, 2 = PATCH whitelisted stores.
/// One-shot: consuming the mode for a decision resets it to 0, so a
/// test-armed kernel falls back to safe defaults after one fault.
static MODE: AtomicUsize = AtomicUsize::new(0);

pub fn arm_mode(mode: usize) {
    MODE.store(mode, Ordering::Relaxed);
}

fn take_mode() -> usize {
    MODE.swap(0, Ordering::Relaxed)
}

/// Conservative memory-store detection from the decoded opcode and the
/// instruction bytes. True only for plain stores whose skip drops
/// nothing but the write itself: no register writeback, no flags
/// dependency chain, no rsp involvement (class/LOCK checks happen
/// before this is consulted).
pub fn is_store(bytes: &[u8; 15], len: usize) -> bool {
    // Locate the opcode byte: skip prefixes (legacy + REX).
    let mut i = 0usize;
    while i < len.min(15) {
        match bytes[i] {
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3
            | 0x40..=0x4F => i += 1,
            _ => break,
        }
    }
    let Some(&op) = bytes.get(i) else { return false };
    let modrm = bytes.get(i + 1).copied().unwrap_or(0xC0);
    let mod_bits = modrm >> 6;
    match op {
        // mov r8/r32/64 -> r/m (mod != 3 means memory destination).
        0x88 | 0x89 => mod_bits != 3,
        // mov imm -> r/m (Grp11 /0 only; mod != 3 memory destination).
        0xC6 | 0xC7 => mod_bits != 3 && ((modrm >> 3) & 7) == 0,
        // mov rax/eax -> moffs.
        0xA2 | 0xA3 => true,
        _ => false,
    }
}

/// Skip-safety refinement proven by the run-97 fuzz campaign: a store
/// whose base register is rsp or rbp is frame-local spill/reload
/// traffic. NOP-ing it (or skipping it after a fault) leaves the
/// reload reading garbage that downstream code propagates — as
/// pointers, which is exactly how the campaign's site 106 died
/// (`mov [rsp+0x40], rcx` elided -> reloaded garbage -> non-canonical
/// #GP in interrupt context, UNSURVIVABLE). Frame-relative stores
/// essentially never fault in production anyway (the frame is
/// mapped), so excluding them costs nothing and closes the class.
/// Returns true when the modrm makes the store frame-relative.
fn frame_relative(modrm: u8, bytes: &[u8; 15], modrm_pos: usize) -> bool {
    let mod_bits = modrm >> 6;
    if mod_bits == 3 {
        return false; // register direct — not memory at all
    }
    let rm = modrm & 7;
    if rm == 5 {
        // mod=0 is rip-relative (globals — the production-relevant
        // class, keep); mod!=0 is [rbp+disp] — frame traffic.
        return mod_bits != 0;
    }
    if rm == 4 {
        // SIB: base 4 is rsp (any mod); base 5 with mod=0 is bare
        // disp32 (no frame), with mod!=0 is rbp.
        let sib = bytes.get(modrm_pos + 1).copied().unwrap_or(0);
        let base = sib & 7;
        if base == 4 {
            return true; // rsp-based (incl. r12 via REX.B — rare, conservative)
        }
        if base == 5 {
            return mod_bits != 0; // rbp-based
        }
    }
    false
}

/// Full skip-whitelist predicate: a memory store of an accepted
/// opcode form whose target is not frame-relative.
pub fn is_store_skip_safe(bytes: &[u8; 15], len: usize) -> bool {
    if !is_store(bytes, len) {
        return false;
    }
    // Re-locate the modrm position: skip prefixes the same way.
    let mut i = 0usize;
    while i < len.min(15) {
        match bytes[i] {
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3
            | 0x40..=0x4F => i += 1,
            _ => break,
        }
    }
    // moffs forms have no modrm — absolute/segment targets, keep.
    match bytes.get(i) {
        Some(0xA2) | Some(0xA3) => return true,
        _ => {}
    }
    let Some(&modrm) = bytes.get(i + 1) else { return false };
    !frame_relative(modrm, bytes, i + 1)
}

/// Decide the recovery action for a triage-passed fault. `rep` is the
/// decode report; the one-shot mode gates self-surgery: without an
/// armed mode every fault is KILL_TASK, the documented safe default.
pub fn decide(rep: Option<&InsnReport>, rip: u64) -> Action {
    let mode = take_mode();
    // Verdict source: an armed one-shot test mode wins; otherwise the
    // daemon-installed policy rule for this exact rip. Either way the
    // whitelist below applies unchanged — a verdict can never unlock
    // an action the instruction class forbids.
    let Some(r) = rep else {
        return Action::KillTask;
    };
    let verdict = if mode != 0 {
        Some(mode as u8)
    } else {
        policy_action(rip, r)
    };
    let Some(v) = verdict else {
        return Action::KillTask;
    };
    // Whitelist: plain memory stores only, never locked — skipping or
    // nop-ing anything else propagates corruption. Class must be
    // General (no control flow, no stack, no privileged op).
    if r.class != klib::x86dec::InsnClass::General || r.has_lock {
        return Action::KillTask;
    }
    if !is_store_skip_safe(&r.bytes, r.len as usize) {
        return Action::KillTask;
    }
    match v {
        1 => Action::Skip,
        2 => Action::Patch,
        _ => Action::KillTask,
    }
}

/// Intel SDM Vol. 3A 9.1.3 same-core self-modifying-code barrier:
/// `cpuid` serializes the instruction fetch/decode pipeline so an
/// immediately-following kernel path cannot execute stale prefetched
/// bytes before the next `iretq`.
#[inline(always)]
fn serialize_icache() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "push rbx",
            "xor eax, eax",
            "cpuid",
            "pop rbx",
            out("eax") _,
            out("ecx") _,
            out("edx") _,
            options(nomem),
        );
    }
}

/// Write `len` instruction bytes to kernel `.text` at `rip` through the
/// supervisor-only `RW | NX` physmap alias (`mm::pmap`), bypassing the
/// read-only `.text` identity PTE without ever clearing `CR0.WP`.
/// Refuses writes outside `[TEXT_LO, TEXT_HI)` once `enforce_wx` has
/// locked the `.text` bounds.
fn poke_text(rip: u64, src: *const u8, len: usize) -> bool {
    if len == 0 || len > 15 {
        return false;
    }
    let tlo = TEXT_LO.load(Ordering::Acquire);
    let thi = TEXT_HI.load(Ordering::Acquire);
    if tlo != 0 {
        let Some(end) = rip.checked_add(len as u64) else {
            return false;
        };
        if rip < tlo || end > thi {
            return false;
        }
    }
    let dst = crate::mm::pmap(rip) as *mut u8;
    // SAFETY: [rip, rip+len) is verified inside loaded kernel .text;
    // `mm::pmap(rip)` maps the same physical bytes RW|NX in supervisor
    // physmap space. Single-CPU cooperative: no concurrent thread executes
    // mid-instruction during the copy.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
    serialize_icache();
    true
}

/// PATCH: overwrite `len` bytes at `rip` with canonical NOPs after
/// re-verifying the target and replacement sled through
/// `klib::x86dec::verify_patch`. Returns false without writing if
/// verification or `.text` bounds fail — the caller falls back to KILL_TASK.
pub fn patch_nops(rip: u64, len: usize) -> bool {
    if len == 0 || len > 15 {
        return false;
    }
    let tlo = TEXT_LO.load(Ordering::Acquire);
    let thi = TEXT_HI.load(Ordering::Acquire);
    if tlo != 0 {
        let Some(end) = rip.checked_add(len as u64) else {
            return false;
        };
        if rip < tlo || end > thi {
            return false;
        }
    }
    let mut orig_bytes = [0u8; 15];
    unsafe {
        core::ptr::copy_nonoverlapping(rip as *const u8, orig_bytes.as_mut_ptr(), len);
    }
    let Ok(orig_dec) = klib::x86dec::decode(&orig_bytes[..len]) else {
        return false;
    };
    let mut sled = [0x90u8; 15];
    klib::x86dec::fill_nops(&mut sled[..len]);
    if klib::x86dec::verify_patch(&orig_dec, &sled[..len]).is_err() {
        return false;
    }
    poke_text(rip, sled.as_ptr(), len)
}

/// Why a kernel fault cannot be survived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deny {
    /// Fault inside the surgeon's own decode/report path.
    Recursion,
    /// Fault inside an interrupt handler.
    Irq,
    /// No live task context (boot, idle, or already-dying task).
    NoTask,
    /// Kernel integrity exception — never survivable regardless of
    /// context: double fault, machine check, control-protection, NMI.
    Integrity,
}

/// Decide whether a CPL0 fault at (`vec`, `err`, `rip`) may kill the
/// current task instead of halting. `Some(deny)` explains the refusal.
pub fn triage(vec: u64, err: u64) -> Result<(), Deny> {
    // #DF(8)/#MC(18)/#CP(21)/NMI(2): machine state is untrustworthy —
    // a task teardown is not a meaningful answer to a double fault.
    if matches!(vec, 2 | 8 | 18 | 21) {
        return Err(Deny::Integrity);
    }
    if in_irq() {
        return Err(Deny::Irq);
    }
    if !crate::user::surgeon_cur_task_alive() {
        return Err(Deny::NoTask);
    }
    let _ = err;
    Ok(())
}

/// Borrowed view of the faulting instruction for logging.
pub struct InsnReport {
    pub len: u8,
    pub class: klib::x86dec::InsnClass,
    pub rip_relative: bool,
    pub has_lock: bool,
    pub bytes: [u8; 15],
}

/// Decode the instruction at `rip` for the crash report. Returns None
/// when decoding is unsafe or impossible: instruction-fetch page faults
/// (#PF err bit 4) mean the rip page itself may not be present, so even
/// reading the bytes could re-fault; truncated/invalid encodings also
/// yield None (the report then carries raw bytes only).
pub fn decode_at(rip: u64, vec: u64, err: u64) -> Option<InsnReport> {
    if vec == 14 && err & 0x10 != 0 {
        return None;
    }
    // Canonicality is load-bearing, not hygiene: a control-flow fault
    // (#GP on a jump/call/ret to a non-canonical target) reports rip =
    // the wild TARGET — bytes the CPU never executed — and probing
    // there re-faults inside the surgeon itself (observed: type-3
    // fuzz test, recursive #GP in decode_at's copy, recursion halt).
    // The full safety argument: any fault whose rip page is absent is
    // either an instruction-fetch #PF (excluded above) or a
    // non-canonical-target #GP (excluded here); everything else means
    // the CPU genuinely executed the instruction at rip, so its page
    // is present by construction.
    if rip != (((rip << 16) as i64) >> 16) as u64 {
        return None;
    }
    if rip < 0x1000 {
        return None;
    }
    let mut bytes = [0u8; 15];
    // Never let the probe cross a page boundary: the instruction itself
    // is present, but the NEXT page may not be, and a probe fault is a
    // recursion halt. Truncated input just yields a shorter decode.
    let to_end = 0x1000 - (rip as usize & 0xfff);
    let probe = to_end.min(15);
    // SAFETY: per the argument above, the CPU has already
    // fetched/decoded these bytes, so the pages up to the end of the
    // instruction are present; the read stays within the page
    // containing rip and cannot fault.
    unsafe {
        core::ptr::copy_nonoverlapping(rip as *const u8, bytes.as_mut_ptr(), probe);
    }
    let dec = klib::x86dec::decode(&bytes).ok()?;
    Some(InsnReport {
        len: dec.len,
        class: dec.class,
        rip_relative: dec.rip_relative,
        has_lock: dec.has_lock,
        bytes,
    })
}

/// Hex-dump helper for the report: formats the first `len` bytes.
pub fn fmt_bytes<'a>(buf: &'a mut [u8; 64], bytes: &[u8; 15], len: usize) -> &'a str {
    let mut pos = 0usize;
    for b in bytes.iter().take(len.min(15)) {
        let hi = b >> 4;
        let lo = b & 0xf;
        let h = |n: u8| if n < 10 { b'0' + n } else { b'a' + n - 10 };
        if pos + 3 >= buf.len() {
            break;
        }
        if pos != 0 {
            buf[pos] = b' ';
            pos += 1;
        }
        buf[pos] = h(hi);
        buf[pos + 1] = h(lo);
        pos += 2;
    }
    core::str::from_utf8(&buf[..pos]).unwrap_or("")
}

/// Enter the surgeon's critical section (recursion guard).
pub fn enter() {
    IN_SURGEON[depth_slot()].fetch_add(1, Ordering::Relaxed);
}

/// Leave the surgeon's critical section — called immediately before the
/// diverging task kill so a subsequent unrelated fault is not mistaken
/// for recursion.
pub fn leave() {
    IN_SURGEON[depth_slot()].fetch_sub(1, Ordering::Relaxed);
}

// ------------------------------------------------------------------
// Phase C — verdict channel (/dev/surgeon)
//
// Architecture: policy-driven, never interactive. A privileged
// userspace daemon reads CrashRecords (every surgeon fault publishes
// one) and writes policy rules (rip -> action); decide() consults the
// policy table synchronously in the fault path. The kernel NEVER
// blocks a faulting task on userspace — the fail-safe default stays
// KILL_TASK and policy can only ever select actions that pass the
// same store/class/LOCK whitelist as the test-armed modes. Reactive
// recovery still works: first fault at a site kills the guilty task,
// the daemon reads the report, installs a rule, and the NEXT fault at
// the same site is skipped or patched — with zero kernel-side
// blocking and zero new failure modes inside the exception path.
// ------------------------------------------------------------------

/// Fixed-size crash record, binary protocol version 1 (128 bytes).
/// Layout (little-endian):
///   0  u32 magic 0x53555247 ("SURG")
///   4  u16 version = 1
///   6  u16 len = 128
///   8  u64 seq
///  16  u64 vec
///  24  u64 err
///  32  u64 rip
///  40  u64 cr2
///  48  u64 pid
///  56  u8  action (0 kill, 1 skip, 2 patch)
///  57  u8  insn_len
///  58  u8  class (x86dec InsnClass as u8)
///  59  u8  flags (bit0 lock, bit1 rip-relative)
///  60  [u8; 15] insn bytes
///  75  [u8; 16] comm (NUL-truncated task name)
///  91..128 reserved zero
pub const RECORD_LEN: usize = 128;
pub const RECORD_MAGIC: u32 = 0x5355_5247;
const RING: usize = 8;

static mut RECORDS: [[u8; RECORD_LEN]; RING] = [[0u8; RECORD_LEN]; RING];
static mut REC_HEAD: usize = 0; // next write slot
static mut REC_TAIL: usize = 0; // next read slot
static mut REC_SEQ: u64 = 0;
static mut REC_DROPPED: u64 = 0;

/// Publish one crash record. Called in the exception path, so this is
/// fixed-size memory movement only — no allocation, no locking, no
/// blocking. Overwrites the oldest record when the ring is full and
/// counts the drop.
#[allow(clippy::too_many_arguments)]
pub fn publish(
    vec: u64,
    err: u64,
    rip: u64,
    cr2: u64,
    pid: u64,
    action: u8,
    rep: Option<&InsnReport>,
    comm: &str,
) {
    let f = crate::pio::irq_save();
    unsafe {
        let rs = &mut *core::ptr::addr_of_mut!(RECORDS);
        let head = *core::ptr::addr_of!(REC_HEAD);
        let tail = *core::ptr::addr_of!(REC_TAIL);
        // `REC_HEAD` and `REC_TAIL` are monotonic unreduced counters
        // indexed via `% RING` (`CVE-2023-53709` ring tail/head class):
        // reducing the counters themselves `% RING` previously collapsed
        // a full 8-record ring (`head == tail`) to empty (`EAGAIN`) and
        // mis-triggered drops whenever `head < tail` after wrap!
        if head.wrapping_sub(tail) >= RING {
            *core::ptr::addr_of_mut!(REC_TAIL) = tail.wrapping_add(1);
            *core::ptr::addr_of_mut!(REC_DROPPED) += 1;
        }
        let r = &mut rs[head % RING];
        r.fill(0);
        let seq = *core::ptr::addr_of!(REC_SEQ) + 1;
        *core::ptr::addr_of_mut!(REC_SEQ) = seq;
        r[0..4].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
        r[4..6].copy_from_slice(&1u16.to_le_bytes());
        r[6..8].copy_from_slice(&(RECORD_LEN as u16).to_le_bytes());
        r[8..16].copy_from_slice(&seq.to_le_bytes());
        r[16..24].copy_from_slice(&vec.to_le_bytes());
        r[24..32].copy_from_slice(&err.to_le_bytes());
        r[32..40].copy_from_slice(&rip.to_le_bytes());
        r[40..48].copy_from_slice(&cr2.to_le_bytes());
        r[48..56].copy_from_slice(&pid.to_le_bytes());
        r[56] = action;
        if let Some(rep) = rep {
            r[57] = rep.len;
            r[58] = rep.class as u8;
            r[59] = (rep.has_lock as u8) | ((rep.rip_relative as u8) << 1);
            let n = (rep.len as usize).min(15);
            r[60..60 + n].copy_from_slice(&rep.bytes[..n]);
        }
        let cb = comm.as_bytes();
        let cn = cb.len().min(15);
        r[75..75 + cn].copy_from_slice(&cb[..cn]);
        *core::ptr::addr_of_mut!(REC_HEAD) = head.wrapping_add(1);
        crate::pio::irq_restore(f);
    }
}

/// Copy the oldest unread record into `dst` (already-validated user
/// window). Returns the record length, 0 when the ring is empty, or a
/// negated errno-ish small value when dst is too small — the user.rs
/// dispatch arm translates.
pub fn channel_read(dst: *mut u8, len: usize) -> u64 {
    if crate::user::sys_geteuid() != 0 {
        return (-1i64) as u64; // EPERM — root-only across inherited fds
    }
    if len < RECORD_LEN {
        return (-22i64) as u64; // EINVAL — fixed-size protocol
    }
    let mut local = [0u8; RECORD_LEN];
    let f = crate::pio::irq_save();
    unsafe {
        let head = *core::ptr::addr_of!(REC_HEAD);
        let tail = *core::ptr::addr_of!(REC_TAIL);
        if head == tail {
            crate::pio::irq_restore(f);
            return (-11i64) as u64; // EAGAIN — nonblocking empty
        }
        let rs = &*core::ptr::addr_of!(RECORDS);
        local.copy_from_slice(&rs[tail % RING]);
        *core::ptr::addr_of_mut!(REC_TAIL) = tail.wrapping_add(1);
        crate::pio::irq_restore(f);
        // SAFETY: dst validated user-writable by the caller; copy from
        // stack snapshot after releasing irq_save.
        core::ptr::copy_nonoverlapping(local.as_ptr(), dst, RECORD_LEN);
    }
    RECORD_LEN as u64
}

// Policy table: exact-rip rules installed by the daemon. 16 slots —
// small on purpose, the whitelist does the heavy lifting.
const POLICY_SLOTS: usize = 16;

#[derive(Clone, Copy)]
struct Policy {
    rip: u64,
    action: u8, // 1 skip, 2 patch
    hits: u64,
    /// Expected instruction bytes at rip — a rule fires only when the
    /// faulting instruction decodes to exactly these bytes. Without
    /// this, a kernel rebuild shifting .text layout would silently
    /// re-target the rule at whatever instruction now lives at rip.
    insn_len: u8,
    insn: [u8; 15],
}

static mut POLICIES: [Option<Policy>; POLICY_SLOTS] = [None; POLICY_SLOTS];

fn policy_lookup(rip: u64) -> Option<&'static mut Policy> {
    unsafe {
        let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
        ps.iter_mut().flatten().find(|p| p.rip == rip)
    }
}

/// Verdict-channel write protocol: fixed 32-byte commands (v2).
///   [0]  op: 1 = add/replace rule, 2 = clear all, 3 = remove one
///   [1]  action (for add: 1 skip, 2 patch)
///   [2]  insn_len (for add: decoded length of the expected
///        instruction at rip, 1..=15 — the rule fires only when the
///        faulting instruction decodes to exactly these bytes)
///   [8..16]  rip u64 LE
///   [16..31] expected insn bytes
/// Returns bytes consumed or a negated errno.
pub fn channel_write(src: *const u8, len: usize) -> u64 {
    if crate::user::sys_geteuid() != 0 {
        return (-1i64) as u64; // EPERM — root-only across inherited fds
    }
    if len == 0 || !len.is_multiple_of(32) || len > 32 * 64 {
        return (-22i64) as u64; // EINVAL — whole commands only
    }
    let mut off = 0usize;
    while off < len {
        let mut cmd = [0u8; 32];
        // SAFETY: src validated user-readable by the caller.
        unsafe {
            core::ptr::copy_nonoverlapping(src.add(off), cmd.as_mut_ptr(), 32);
        }
        let op = cmd[0];
        let action = cmd[1];
        let insn_len = cmd[2];
        let rip = u64::from_le_bytes(cmd[8..16].try_into().unwrap());
        match op {
            1 => {
                if action != 1 && action != 2 {
                    return (-22i64) as u64;
                }
                if insn_len == 0 || insn_len > 15 {
                    return (-22i64) as u64; // exact bytes are mandatory
                }
                let mut insn = [0u8; 15];
                insn[..insn_len as usize].copy_from_slice(&cmd[16..16 + insn_len as usize]);
                unsafe {
                    let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
                    if let Some(p) = ps.iter_mut().flatten().find(|p| p.rip == rip) {
                        p.action = action;
                        p.insn_len = insn_len;
                        p.insn = insn;
                    } else if let Some(slot) = ps.iter_mut().find(|s| s.is_none()) {
                        *slot = Some(Policy { rip, action, hits: 0, insn_len, insn });
                    } else {
                        return (-28i64) as u64; // ENOSPC — table full
                    }
                }
            }
            2 => unsafe {
                let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
                for s in ps.iter_mut() {
                    *s = None;
                }
            },
            3 => unsafe {
                let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
                for s in ps.iter_mut() {
                    if s.is_some_and(|p| p.rip == rip) {
                        *s = None;
                    }
                }
            },
            // Fuzz harness: op 4 scan .text, op 5 patch site, op 6
            // restore site. The site index rides the rip field.
            4 => {
                let r = fuzz_scan();
                if (r as i64) < 0 {
                    return r;
                }
            }
            5 => {
                let r = fuzz_patch(rip as usize);
                if r != 0 {
                    return r as u64;
                }
            }
            6 => {
                let r = fuzz_restore(rip as usize);
                if r != 0 {
                    return r as u64;
                }
            }
            _ => return (-22i64) as u64,
        }
        off += 32;
    }
    len as u64
}

/// Policy-driven verdict: consulted by decide() when no one-shot test
/// mode is armed. Returns the rule's action only when the faulting
/// instruction decodes to EXACTLY the bytes the rule names — a rule
/// installed against a different kernel build (shifted .text layout)
/// silently fails to fire, which is the fail-safe direction. Every
/// other gate (whitelist, class, LOCK) applies exactly as for
/// test-armed modes.
pub fn policy_action(rip: u64, rep: &InsnReport) -> Option<u8> {
    let p = policy_lookup(rip)?;
    if p.insn_len != rep.len {
        return None;
    }
    let n = (rep.len as usize).min(15);
    if p.insn[..n] != rep.bytes[..n] {
        return None;
    }
    p.hits += 1;
    Some(p.action)
}

// ------------------------------------------------------------------
// Cross-site fuzzing harness (test-only, channel-gated)
//
// The production-arming question: does eliding a memory store at a
// REAL syscall site leave the kernel coherent? Fault injection is
// unnecessary for the answer — PATCH already replaces stores with
// exact-length NOP sleds, so the harness NOPs real .text stores,
// exercises syscalls, and restores them. Survival evidence plus the
// final frame-accounting equality is the coherence measurement.
//
// Sites are kernel-discovered, never user-supplied: the scan parses
// the loaded PE image's own section table, walks only the .text
// section with x86dec, and collects instructions passing the same
// store/class/LOCK whitelist as surgery verdicts. Userspace refers
// to sites by index — no arbitrary kernel-write primitive exists.
// ------------------------------------------------------------------

/// Runtime span of the loaded kernel image, captured at boot from the
/// UEFI LoadedImage protocol (same source as reserve_kernel_span).
static mut IMAGE_BASE: u64 = 0;
static mut IMAGE_SIZE: u64 = 0;
static TEXT_LO: AtomicU64 = AtomicU64::new(0);
static TEXT_HI: AtomicU64 = AtomicU64::new(0);

pub fn set_image_span(base: u64, size: u64) {
    unsafe {
        *core::ptr::addr_of_mut!(IMAGE_BASE) = base;
        *core::ptr::addr_of_mut!(IMAGE_SIZE) = size;
    }
}

/// Enforce strict W^X across the loaded UEFI kernel PE image:
/// - PE headers + read-only sections (`.rdata`, `.eh_fram`, `.reloc`): `R--` (`NX`)
/// - Code sections (`IMAGE_SCN_MEM_EXECUTE`): `R-X` (read-only, executable)
/// - Writable data sections (`IMAGE_SCN_MEM_WRITE` without execute): `RW-` (`NX`)
///
/// Writable sections are applied last so any shared boundary page stays
/// writable while strictly non-executable (`!(W && X)`). Returns
/// `(rx_pages, ro_pages, rw_nx_pages)`.
pub fn enforce_wx(pml4: u64) -> (usize, usize, usize) {
    unsafe {
        let base = *core::ptr::addr_of!(IMAGE_BASE);
        let size = *core::ptr::addr_of!(IMAGE_SIZE);
        if base == 0 || !(4096..=(64 << 20)).contains(&size) || base & 0xfff != 0 {
            return (0, 0, 0);
        }
        let img_end = (base + size + 0xfff) & !0xfff;
        let hdr = core::slice::from_raw_parts(base as *const u8, 4096);
        let rd16 = |off: usize| -> u64 {
            u16::from_le_bytes([hdr[off], hdr[off + 1]]) as u64
        };
        let rd32 = |off: usize| -> u64 {
            u32::from_le_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]) as u64
        };
        if rd16(0) != 0x5a4d {
            return (0, 0, 0);
        }
        let peoff = rd32(0x3c) as usize;
        let Some(coff) = peoff.checked_add(4) else {
            return (0, 0, 0);
        };
        if coff + 20 > 4096 {
            return (0, 0, 0);
        }
        let nsec = rd16(coff + 2) as usize;
        let opt_size = rd16(coff + 16) as usize;
        let Some(stab) = coff.checked_add(20).and_then(|x| x.checked_add(opt_size)) else {
            return (0, 0, 0);
        };
        let Some(stab_end) = nsec.checked_mul(40).and_then(|n| stab.checked_add(n)) else {
            return (0, 0, 0);
        };
        if nsec == 0 || stab_end > 4096 {
            return (0, 0, 0);
        }

        let mut first_va = size;
        let mut rx_pages = 0usize;
        let mut ro_pages = 0usize;
        let mut rw_pages = 0usize;

        // Pass 1: R-X (.text) and R-- (.rdata/.eh_fram/.reloc).
        for i in 0..nsec {
            let o = stab + i * 40;
            let vsize = rd32(o + 8);
            let va = rd32(o + 12);
            let raw_len = rd32(o + 16);
            let chars = rd32(o + 36);
            if va < first_va {
                first_va = va;
            }
            let span = raw_len.max(vsize);
            if span == 0 {
                continue;
            }
            let lo = (base.saturating_add(va)) & !0xfff;
            let hi = (base.saturating_add(va).saturating_add(span).saturating_add(0xfff) & !0xfff)
                .min(img_end);
            if lo >= hi {
                continue;
            }
            let exec = chars & 0x2000_0000 != 0;
            let writ = chars & 0x8000_0000 != 0;
            if exec {
                let _ = TEXT_LO.swap(base + va, Ordering::SeqCst);
                let _ = TEXT_HI.swap((base + va + span).min(img_end), Ordering::SeqCst);
                rx_pages += crate::mm::set_kernel_range_prot(pml4, lo, hi, false, true);
            } else if !writ {
                ro_pages += crate::mm::set_kernel_range_prot(pml4, lo, hi, false, false);
            }
        }

        // PE headers before the first section: R-- (NX).
        let hdr_hi = (base.saturating_add(first_va) & !0xfff).min(img_end);
        if hdr_hi > base {
            ro_pages += crate::mm::set_kernel_range_prot(pml4, base, hdr_hi, false, false);
        }

        // Pass 2: RW- (.data/.bss) — never executable; wins any shared boundary page.
        for i in 0..nsec {
            let o = stab + i * 40;
            let vsize = rd32(o + 8);
            let va = rd32(o + 12);
            let raw_len = rd32(o + 16);
            let chars = rd32(o + 36);
            let span = raw_len.max(vsize);
            let exec = chars & 0x2000_0000 != 0;
            let writ = chars & 0x8000_0000 != 0;
            if writ && !exec && span > 0 {
                let lo = (base.saturating_add(va)) & !0xfff;
                let hi =
                    (base.saturating_add(va).saturating_add(span).saturating_add(0xfff) & !0xfff)
                        .min(img_end);
                if hi > lo {
                    rw_pages += crate::mm::set_kernel_range_prot(pml4, lo, hi, true, false);
                }
            }
        }

        crate::mm::load_cr3(pml4);
        (rx_pages, ro_pages, rw_pages)
    }
}

const FUZZ_SITES: usize = 256;

#[derive(Clone, Copy)]
struct FuzzSite {
    rip: u64,
    len: u8,
    orig: [u8; 15],
}

static mut SITES: [Option<FuzzSite>; FUZZ_SITES] = [None; FUZZ_SITES];
static mut SITE_COUNT: usize = 0;
/// Active patched site index (`usize::MAX` = none) and owning thread-group
/// id (`0` = none). Mutated via `.swap(..., SeqCst)` (`xchg` opcode 0x87),
/// which `is_store` excludes — `fuzz_scan` can never select the harness's
/// own state-tracking stores as fuzz targets regardless of `.text` layout.
static FUZZ_PATCHED_IDX: AtomicUsize = AtomicUsize::new(usize::MAX);
static FUZZ_OWNER_TGID: AtomicU64 = AtomicU64::new(0);

/// Scan kernel .text for whitelisted store instructions. Returns the
/// number of sites discovered. Idempotent: re-scanning rebuilds the
/// table (and refuses while any site is still patched — restore
/// first, or the original bytes would be lost).
pub fn fuzz_scan() -> u64 {
    unsafe {
        if FUZZ_PATCHED_IDX.load(Ordering::Acquire) != usize::MAX {
            return (-16i64) as u64; // EBUSY — restore first
        }
        if !crate::user::surgeon_sole_tenant() {
            return (-11i64) as u64; // EAGAIN — concurrent tasks still active
        }
        let base = *core::ptr::addr_of!(IMAGE_BASE);
        let size = *core::ptr::addr_of!(IMAGE_SIZE);
        *core::ptr::addr_of_mut!(SITE_COUNT) = 0;
        let ss = &mut *core::ptr::addr_of_mut!(SITES);
        for s in ss.iter_mut() {
            *s = None;
        }
        if base == 0 || size == 0 || size > (64 << 20) {
            return (-22i64) as u64;
        }
        // Locate .text in our own loaded image. pe::parse is for
        // UNTRUSTED userspace binaries and rejects the kernel image
        // on a userspace-centric size cap — so this is a minimal
        // trusted walk of the section table instead. The headers are
        // part of the loaded image (boot map present).
        let hdr = core::slice::from_raw_parts(base as *const u8, 4096);
        let rd16 = |off: usize| -> u64 {
            u16::from_le_bytes([hdr[off], hdr[off + 1]]) as u64
        };
        let rd32 = |off: usize| -> u64 {
            u32::from_le_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]) as u64
        };
        if rd16(0) != 0x5a4d {
            return (-5i64) as u64; // not our image
        }
        let peoff = rd32(0x3c) as usize;
        let coff = peoff + 4;
        let nsec = rd16(coff + 2) as usize;
        let opt_size = rd16(coff + 16) as usize;
        let stab = coff + 20 + opt_size;
        if stab + nsec * 40 > 4096 {
            return (-5i64) as u64; // section table past the window
        }
        let mut text_lo = 0u64;
        let mut text_hi = 0u64;
        for i in 0..nsec {
            let o = stab + i * 40;
            let vsize = rd32(o + 8);
            let va = rd32(o + 12);
            let raw_len = rd32(o + 16);
            let chars = rd32(o + 36);
            // IMAGE_SCN_MEM_EXECUTE — the code section.
            if chars & 0x2000_0000 != 0 {
                text_lo = base + va;
                text_hi = text_lo + raw_len.max(vsize);
                break;
            }
        }
        if text_lo == 0 {
            return (-6i64) as u64;
        }
        let mut count = 0usize;
        let mut rip = text_lo;
        while rip < text_hi && count < FUZZ_SITES {
            let mut bytes = [0u8; 15];
            let page_left = 0x1000 - (rip as usize & 0xfff);
            let probe = page_left.min(15).min((text_hi - rip) as usize);
            if probe == 0 {
                break;
            }
            // SAFETY: rip inside the loaded image's .text — present.
            core::ptr::copy_nonoverlapping(rip as *const u8, bytes.as_mut_ptr(), probe);
            match klib::x86dec::decode(&bytes) {
                Ok(dec) => {
                    if dec.class == klib::x86dec::InsnClass::General
                        && !dec.has_lock
                        && is_store_skip_safe(&bytes, dec.len as usize)
                    {
                        ss[count] = Some(FuzzSite {
                            rip,
                            len: dec.len,
                            orig: bytes,
                        });
                        count += 1;
                    }
                    rip += dec.len.max(1) as u64;
                }
                Err(_) => {
                    // Undecodable — alignment padding or data inside
                    // the section; step one byte and resync.
                    rip += 1;
                }
            }
        }
        *core::ptr::addr_of_mut!(SITE_COUNT) = count;
        count as u64
    }
}

/// NOP out site `idx` (exact-length sled, original bytes already
/// saved by the scan). Returns 0 or a negated errno.
pub fn fuzz_patch(idx: usize) -> i64 {
    let caller = crate::user::surgeon_cur_tgid();
    if caller == 0 {
        return -1; // EPERM — require live task context
    }
    unsafe {
        let ss = &*core::ptr::addr_of!(SITES);
        let Some(Some(s)) = ss.get(idx) else {
            return -22; // EINVAL — past the scanned count
        };
        if FUZZ_PATCHED_IDX.load(Ordering::Acquire) != usize::MAX {
            return -16; // EBUSY — at most one site patched at a time
        }
        if !crate::user::surgeon_sole_tenant() {
            return -11; // EAGAIN — concurrent tasks would run elided stores
        }
        if !patch_nops(s.rip, s.len as usize) {
            return -22;
        }
        let _ = FUZZ_OWNER_TGID.swap(caller, Ordering::SeqCst);
        let _ = FUZZ_PATCHED_IDX.swap(idx, Ordering::SeqCst);
        0
    }
}

/// Restore site `idx`'s original bytes. Returns 0 or a negated errno.
pub fn fuzz_restore(idx: usize) -> i64 {
    let caller = crate::user::surgeon_cur_tgid();
    let owner = FUZZ_OWNER_TGID.load(Ordering::Acquire);
    if owner != 0 && owner != caller {
        return -1; // EPERM — only the patching thread group may restore
    }
    unsafe {
        let ss = &*core::ptr::addr_of!(SITES);
        let Some(Some(s)) = ss.get(idx) else {
            return -22;
        };
        let active = FUZZ_PATCHED_IDX.load(Ordering::Acquire);
        if active == usize::MAX {
            return 0; // already clean — idempotent
        }
        if active != idx {
            return -22; // EINVAL — different site currently active
        }
        if !poke_text(s.rip, s.orig.as_ptr(), s.len as usize) {
            return -22;
        }
        let _ = FUZZ_PATCHED_IDX.swap(usize::MAX, Ordering::SeqCst);
        let _ = FUZZ_OWNER_TGID.swap(0, Ordering::SeqCst);
        0
    }
}

/// Automatically restore any live .text NOP sled if the owning thread
/// group exits (crash, SIGKILL, or surgeon KILL_TASK mid-storm).
pub fn fuzz_cleanup_tgid(tgid: u64) {
    if tgid == 0 || FUZZ_OWNER_TGID.load(Ordering::Acquire) != tgid {
        return;
    }
    let active = FUZZ_PATCHED_IDX.swap(usize::MAX, Ordering::SeqCst);
    let _ = FUZZ_OWNER_TGID.swap(0, Ordering::SeqCst);
    if active >= FUZZ_SITES {
        return;
    }
    unsafe {
        let ss = &*core::ptr::addr_of!(SITES);
        if let Some(Some(s)) = ss.get(active) {
            let _ = poke_text(s.rip, s.orig.as_ptr(), s.len as usize);
        }
    }
}
