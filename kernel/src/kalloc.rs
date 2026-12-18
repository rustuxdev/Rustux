//! kalloc — kmalloc-style heap over the buddy page allocator.
//!
//! Same layering as Linux mm (page tables -> buddy -> slab -> kmalloc):
//! size-class caches from 32 to 4096 bytes are carved out of buddy blocks,
//! and anything larger goes straight to the buddy as a direct block. Every
//! allocation carries a 16-byte header recording its size class — or
//! DIRECT plus the order for big blocks — so kfree needs no size hint;
//! that header is the role struct page + kmem_cache play upstream. Free
//! objects link through their own storage. IRQs are masked for the
//! duration of every operation (irqsave/irqrestore) so an interrupt
//! arriving mid-operation cannot corrupt the freelists.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::mm::{pmap, unpmap, Buddy, MapEnt, MAX_ORDER, PAGE, PHYSMAP};

const HDR: u64 = 16;
/// Classes 2^5 .. 2^12; the smallest object stride (32) already covers
/// the 16-byte header, so usable payload tops out at 4096 - 16.
const N_CLASSES: usize = 8;
/// Header kind value marking a direct buddy block (header meta = order).
const KIND_DIRECT: u64 = u64::MAX;

const TAG_LIVE_SLAB: u64 = 0x51ab_117e_5afe_0000;
const TAG_LIVE_DIR: u64 = 0xd14c_117e_5afe_0000;
const TAG_FREE: u64 = 0xf4ee_dead_c0de_0000;

/// Per-boot ChaCha20 CSPRNG secret (`CONFIG_SLAB_FREELIST_HARDENED` `s->random`).
static SLAB_SECRET: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
static KFREE_REJECTS: AtomicU64 = AtomicU64::new(0);

#[inline]
fn secret() -> u64 {
    SLAB_SECRET.load(Ordering::Relaxed)
}

#[inline]
fn enc_link(slot_addr: u64, next_slot: u64, sec: u64) -> u64 {
    next_slot ^ sec ^ slot_addr.swap_bytes()
}

#[inline]
fn dec_link(slot_addr: u64, encoded: u64, sec: u64) -> u64 {
    encoded ^ sec ^ slot_addr.swap_bytes()
}

#[inline]
fn valid_slot_addr(addr: u64) -> bool {
    addr >= PHYSMAP && addr & 0x1f == 0
}

pub fn kfree_rejects() -> u64 {
    KFREE_REJECTS.load(Ordering::Relaxed)
}

struct Kalloc {
    buddy: Buddy,
    /// Intrusive freelist head per class; first u64 of each free slot
    /// links to the next.
    cache: [u64; N_CLASSES],
    /// /proc/slabinfo accounting per class: slots currently handed
    /// out (live), total slots ever carved, buddy pages carved.
    /// Live is tracked at the kmalloc/kfree boundary so freelist
    /// corruption quarantines can't drift it.
    cache_live: [u64; N_CLASSES],
    cache_objs: [u64; N_CLASSES],
    cache_pages: [u64; N_CLASSES],
}

static mut ALLOC: Kalloc = Kalloc {
    buddy: Buddy::new(),
    cache: [0; N_CLASSES],
    cache_live: [0; N_CLASSES],
    cache_objs: [0; N_CLASSES],
    cache_pages: [0; N_CLASSES],
};

/// Conventional frames the memory map reported at init — the
/// /proc/meminfo MemTotal figure (kernel-resident frames included,
/// like Linux counting them in MemTotal).
static mut TOTAL_FRAMES: u64 = 0;

use crate::pio::{irq_restore, irq_save};

/// Size class for `size` payload bytes, or None when it needs a direct
/// buddy block (size + header > 4096).
fn class_of(size: usize) -> Option<usize> {
    // checked_add: a size near usize::MAX must fail cleanly, not wrap
    // into a bogus small class.
    let need = size.checked_add(HDR as usize)?;
    if need > 4096 {
        return None;
    }
    let mut c = 0usize;
    while (32usize << c) < need {
        c += 1;
    }
    Some(c)
}

/// Carve a fresh buddy block into same-size objects for class `c` and
/// link them into the cache freelist. Classes never exceed 4 KiB, so an
/// order-0 block always holds at least one object.
fn refill(alloc: &mut Kalloc, c: usize) {
    let obj = 32u64 << c;
    let mut order = 0usize;
    while (PAGE << order) < obj {
        order += 1;
    }
    let Some(b) = alloc.buddy.alloc(order) else { return };
    unsafe { *core::ptr::addr_of_mut!(SLAB_PAGES) += 1u64 << order };
    let sec = secret();
    let n = (PAGE << order) / obj;
    for i in 0..n {
        let slot = pmap(b + i * obj);
        // SAFETY: slot is inside the owned block just allocated.
        unsafe {
            (slot as *mut u64).write_volatile(enc_link(slot, alloc.cache[c], sec));
            ((slot + 8) as *mut u64).write_volatile(TAG_FREE ^ sec ^ slot);
        }
        alloc.cache[c] = slot;
    }
    alloc.cache_objs[c] += n;
    alloc.cache_pages[c] += 1u64 << order;
}

/// Seed the heap's buddy with every conventional frame minus `reserved`
/// spans (the page-table carve). Called once, post-EBS, from main.
pub fn init(mmap: &[MapEnt], reserved: &[(u64, u64)]) {
    SLAB_SECRET.store(crate::rand::next_u64() | 1, Ordering::Relaxed);
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(ALLOC) };
    let mut total = 0u64;
    for d in mmap {
        if d.usable {
            total += d.page_count;
            alloc.buddy.add_range(
                d.phys_start,
                d.phys_start + d.page_count * PAGE,
                reserved,
            );
        }
    }
    unsafe { *core::ptr::addr_of_mut!(TOTAL_FRAMES) = total };
}

/// Allocate `size` bytes (uninitialized; null on size==0 or OOM).
/// Result is 16-byte aligned.
pub fn kmalloc(size: usize) -> *mut u8 {
    if size == 0 {
        return core::ptr::null_mut();
    }
    let f = irq_save();
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(ALLOC) };
    let sec = secret();
    let obj = if let Some(c) = class_of(size) {
        if alloc.cache[c] == 0 {
            refill(alloc, c);
        }
        let mut slot = alloc.cache[c];
        if slot != 0 {
            let ftag = unsafe { ((slot + 8) as *const u64).read_volatile() };
            if !valid_slot_addr(slot) || ftag != (TAG_FREE ^ sec ^ slot) {
                // Corrupted freelist head: quarantine and refill fresh page.
                KFREE_REJECTS.fetch_add(1, Ordering::Relaxed);
                crate::log::printk(format_args!(
                    "rustux: kmalloc: corrupted freelist head slot={slot:#x} class={c}"
                ));
                alloc.cache[c] = 0;
                refill(alloc, c);
                slot = alloc.cache[c];
            }
        }
        if slot != 0 {
            let enc = unsafe { (slot as *const u64).read_volatile() };
            let nxt = dec_link(slot, enc, sec);
            if nxt != 0 && !valid_slot_addr(nxt) {
                KFREE_REJECTS.fetch_add(1, Ordering::Relaxed);
                crate::log::printk(format_args!(
                    "rustux: kmalloc: corrupted freelist link nxt={nxt:#x} at {slot:#x}"
                ));
                alloc.cache[c] = 0;
            } else {
                alloc.cache[c] = nxt;
            }
            unsafe {
                (slot as *mut u64).write_volatile(c as u64);
                ((slot + 8) as *mut u64)
                    .write_volatile(TAG_LIVE_SLAB ^ sec ^ slot ^ (c as u64));
            }
            alloc.cache_live[c] += 1;
            slot + HDR
        } else {
            0
        }
    } else {
        let Some(total) = (size as u64).checked_add(HDR) else {
            unsafe { irq_restore(f) };
            return core::ptr::null_mut();
        };
        let pages = total.div_ceil(PAGE);
        if pages > (1u64 << (MAX_ORDER - 1)) {
            unsafe { irq_restore(f) };
            return core::ptr::null_mut();
        }
        let order = (pages as usize).next_power_of_two().trailing_zeros() as usize;
        alloc.buddy.alloc(order).map_or(0, |b| {
            let lb = pmap(b);
            // SAFETY: lb is an owned block inside the physmap.
            unsafe {
                (lb as *mut u64).write_volatile(KIND_DIRECT);
                ((lb + 8) as *mut u64)
                    .write_volatile(((TAG_LIVE_DIR ^ sec ^ lb) & !0xff) | (order as u64));
            }
            lb + HDR
        })
    };
    unsafe { irq_restore(f) };
    obj as *mut u8
}

/// One zeroed 4KiB frame as a physical address — page-table and
/// user-page allocator. Deref it through mm::pmap().
// --- crash-hunt allocator shadow (forensic, temporary) -------------
// bit per frame: set = allocated. Catches double-free (free with bit
// clear) and alloc-of-live (alloc returns a frame whose bit is still
// set). 4096 u64s cover 262144 frames = 1 GiB of physical memory.
static mut ALLOC_SHADOW: [u64; 4096] = [0; 4096];

#[inline(never)]
fn shadow_caller() -> (u64, u64) {
    // One and two frames up: the wrapper and its caller.
    let mut rbp: u64;
    // SAFETY: reading rbp is always valid; the chain walk is bounded
    // and validated for alignment before each dereference.
    unsafe { core::arch::asm!("mov {}, rbp", out(reg) rbp) };
    let mut a = 0u64;
    let mut b = 0u64;
    if rbp >= 0x1000 && rbp & 7 == 0 {
        a = unsafe { ((rbp + 8) as *const u64).read() };
        let up = unsafe { (rbp as *const u64).read() };
        if up >= 0x1000 && up & 7 == 0 && up > rbp {
            b = unsafe { ((up + 8) as *const u64).read() };
        }
    }
    (a, b)
}

static mut EVER_SHADOW: [u64; 4096] = [0; 4096];

#[inline(never)]
pub fn shadow_set(p: u64, allocated: bool, what: &str) {
    let idx = (p >> 12) as usize;
    if idx >= 4096 * 64 {
        return;
    }
    let w = idx / 64;
    let bit = idx % 64;
    let cur = unsafe { (*core::ptr::addr_of_mut!(ALLOC_SHADOW))[w] };
    let is_set = cur & (1u64 << bit) != 0;
    let ev = unsafe { (*core::ptr::addr_of_mut!(EVER_SHADOW))[w] };
    let was_ever = ev & (1u64 << bit) != 0;
    // Report alloc-of-live always; report double-free only when the
    // frame was once allocated (boot-time initial feeds are silent).
    let report = if allocated {
        is_set
    } else {
        !is_set && was_ever
    };
    if report {
        let (c1, c2) = shadow_caller();
        use core::fmt::Write;
        let mut u = unsafe { crate::uart::Uart16550::new(crate::uart::COM1) };
        u.init();
        let kind = if allocated { "ALLOC-OF-LIVE" } else { "DOUBLE-FREE" };
        let _ = writeln!(
            u,
            "rustux: kalloc-shadow: {} frame {:#x} {} caller={:#x}/{:#x}",
            kind, p, what, c1, c2
        );
    }
    let nm = if allocated { cur | (1u64 << bit) } else { cur & !(1u64 << bit) };
    unsafe { (*core::ptr::addr_of_mut!(ALLOC_SHADOW))[w] = nm };
    if allocated {
        unsafe { (*core::ptr::addr_of_mut!(EVER_SHADOW))[w] = ev | (1u64 << bit) };
    }
}

pub fn shadow_alloc_block(p: u64, order: usize) {
    for i in 0..(1usize << order) {
        shadow_set(p + (i as u64) * PAGE, true, "alloc");
    }
}

pub fn shadow_free_block(p: u64, order: usize) {
    for i in 0..(1usize << order) {
        shadow_set(p + (i as u64) * PAGE, false, "free");
    }
}

pub fn shadow_alloc_block_loc(p: u64, order: usize, loc: &'static core::panic::Location) {
    for i in 0..(1usize << order) {
        shadow_set_loc(p + (i as u64) * PAGE, true, "alloc", loc);
    }
}

pub fn shadow_free_block_loc(p: u64, order: usize, loc: &'static core::panic::Location) {
    for i in 0..(1usize << order) {
        shadow_set_loc(p + (i as u64) * PAGE, false, "free", loc);
    }
}

/// Location-aware variant: reports the true caller's file:line.
#[inline(never)]
pub fn shadow_set_loc(p: u64, allocated: bool, what: &str, loc: &'static core::panic::Location) {
    let idx = (p >> 12) as usize;
    if idx >= 4096 * 64 {
        return;
    }
    let w = idx / 64;
    let bit = idx % 64;
    let cur = unsafe { (*core::ptr::addr_of_mut!(ALLOC_SHADOW))[w] };
    let is_set = cur & (1u64 << bit) != 0;
    let ev = unsafe { (*core::ptr::addr_of_mut!(EVER_SHADOW))[w] };
    let was_ever = ev & (1u64 << bit) != 0;
    let report = if allocated {
        is_set
    } else {
        !is_set && was_ever
    };
    if report {
        use core::fmt::Write;
        let mut u = unsafe { crate::uart::Uart16550::new(crate::uart::COM1) };
        u.init();
        let kind = if allocated { "ALLOC-OF-LIVE" } else { "DOUBLE-FREE" };
        let _ = writeln!(
            u,
            "rustux: kalloc-shadow: {} frame {:#x} {} at {}:{}",
            kind, p, what, loc.file(), loc.line()
        );
    }
    let nm = if allocated { cur | (1u64 << bit) } else { cur & !(1u64 << bit) };
    unsafe { (*core::ptr::addr_of_mut!(ALLOC_SHADOW))[w] = nm };
    if allocated {
        unsafe { (*core::ptr::addr_of_mut!(EVER_SHADOW))[w] = ev | (1u64 << bit) };
    }
}

pub fn shadow_note_dfrefused_loc(addr: u64, order: usize, loc: &'static core::panic::Location) {
    use core::fmt::Write;
    let mut u = unsafe { crate::uart::Uart16550::new(crate::uart::COM1) };
    u.init();
    let _ = writeln!(
        u,
        "rustux: kalloc-shadow: DOUBLE-FREE-REFUSED frame {:#x} order{} at {}:{}",
        addr, order, loc.file(), loc.line()
    );
}

/// The buddy's content-canary double-free refusal fired — a REAL
/// double-free attempt, silently swallowed until now. Log it.
pub fn shadow_note_dfrefused(addr: u64, order: usize) {
    let (c1, c2) = shadow_caller();
    use core::fmt::Write;
    let mut u = unsafe { crate::uart::Uart16550::new(crate::uart::COM1) };
    u.init();
    let _ = writeln!(
        u,
        "rustux: kalloc-shadow: DOUBLE-FREE-REFUSED frame {:#x} order{} caller={:#x}/{:#x}",
        addr, order, c1, c2
    );
}
// --- end crash-hunt allocator shadow --------------------------------

pub fn alloc_frame() -> Option<u64> {
    let f = irq_save();
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(ALLOC) };
    let b = alloc.buddy.alloc(0);
    // SAFETY: f was produced by the matching irq_save above.
    unsafe { irq_restore(f) };
    if let Some(p) = b {
        // SAFETY: p is an owned frame, physmap-reachable.
        unsafe { core::ptr::write_bytes(pmap(p) as *mut u8, 0, 4096) };
    }
    b
}

/// `2^order` zeroed contiguous frames as a physical address — DMA
/// rings and device structures that must not straddle a page
/// boundary (virtqueue, AHCI tables). Pair with free_frame.
pub fn alloc_frames(order: usize) -> Option<u64> {
    let f = irq_save();
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(ALLOC) };
    let b = alloc.buddy.alloc(order);
    // SAFETY: f was produced by the matching irq_save above.
    unsafe { irq_restore(f) };
    if let Some(p) = b {
        // SAFETY: p is an owned block, physmap-reachable.
        unsafe { core::ptr::write_bytes(pmap(p) as *mut u8, 0, (PAGE << order) as usize) };
    }
    b
}


/// Free a multi-page block from alloc_frames(order).
pub fn free_frames_order(p: u64, order: usize) {
    if p == 0 || p & (PAGE - 1) != 0 {
        return;
    }
    // Crash-hunt drwatch hygiene: same disarm as free_frame, but the
    // watched frame may sit anywhere inside this multi-page block.
    {
        let mut dr0: u64 = 0;
        // SAFETY: reading dr0 is always valid at CPL0.
        unsafe { core::arch::asm!("mov {}, dr0", out(reg) dr0) };
        let wf = crate::mm::unpmap(dr0) & !(PAGE - 1);
        if dr0 != 0 && wf >= p && wf < p + (PAGE << order) {
            use core::fmt::Write;
            let mut u = unsafe { crate::uart::Uart16550::new(crate::uart::COM1) };
            u.init();
            let _ = writeln!(u, "rustux: drwatch: watched frame {:#x} freed(order{}) — disarming", wf, order);
            // SAFETY: dr7 write is always valid at CPL0.
            unsafe { core::arch::asm!("mov dr7, {}", in(reg) 0u64) };
        }
    }
    let f = irq_save();
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(ALLOC) };
    alloc.buddy.free_pages(p, order);
    unsafe { irq_restore(f) };
}

/// Free a frame previously returned by alloc_frame. Same contract as
/// kfree: exactly once per allocation.
pub fn free_frame(p: u64) {
    if p == 0 || p & (PAGE - 1) != 0 {
        return;
    }
    // Crash-hunt drwatch hygiene (forensic, temporary): if the frame
    // backing the armed watchpoint is freed, any later hit is reuse
    // noise — disarm so surviving hits are writes to LIVE text only.
    {
        let mut dr0: u64 = 0;
        // SAFETY: reading dr0 is always valid at CPL0.
        unsafe { core::arch::asm!("mov {}, dr0", out(reg) dr0) };
        if dr0 != 0 && crate::mm::unpmap(dr0) & !(PAGE - 1) == p {
            use core::fmt::Write;
            let mut u = unsafe { crate::uart::Uart16550::new(crate::uart::COM1) };
            u.init();
            let _ = writeln!(u, "rustux: drwatch: watched frame {:#x} freed — disarming", p);
            // SAFETY: dr7 write is always valid at CPL0.
            unsafe { core::arch::asm!("mov dr7, {}", in(reg) 0u64) };
        }
    }
    let f = irq_save();
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(ALLOC) };
    alloc.buddy.free_pages(p, 0);
    unsafe { irq_restore(f) };
}

/// `__GFP_ZERO` (upstream `gfp_types.h` value; the C harness shim in
/// `ports/lib-bitmap/linux/slab.h` uses the same constant).
pub const __GFP_ZERO: u32 = 0x8000;

/// `kmalloc_array(n, size, flags)` — `kmalloc(n * size)` with the
/// upstream overflow check: a wrapping product returns NULL instead of
/// allocating too little (`__kmalloc_array`). `__GFP_ZERO` selects the
/// zeroing path.
pub fn kmalloc_array(n: usize, size: usize, flags: u32) -> *mut u8 {
    let Some(bytes) = n.checked_mul(size) else {
        return core::ptr::null_mut();
    };
    if flags & __GFP_ZERO != 0 {
        kmalloc_zalloc(bytes)
    } else {
        kmalloc(bytes)
    }
}

/// `kmalloc_array_node(n, size, flags, node)` — Rustux is UMA: the node
/// is ignored, exactly like the non-NUMA `kmalloc_array_node` fallback.
pub fn kmalloc_array_node(n: usize, size: usize, flags: u32, _node: i32) -> *mut u8 {
    kmalloc_array(n, size, flags)
}

/// kmalloc + zero-fill (Linux kzalloc).
pub fn kmalloc_zalloc(size: usize) -> *mut u8 {
    let p = kmalloc(size);
    if !p.is_null() {
        // SAFETY: p names `size` owned bytes just allocated.
        unsafe { core::ptr::write_bytes(p, 0, size) };
    }
    p
}

/// Free a pointer previously returned by kmalloc/kmalloc_zalloc. Must be
/// called exactly once per allocation — same contract as Linux kfree.
pub unsafe fn kfree(p: *mut u8) {
    if p.is_null() {
        return;
    }
    let pa = p as u64;
    if pa < PHYSMAP + HDR || (pa - HDR) & 0x1f != 0 {
        KFREE_REJECTS.fetch_add(1, Ordering::Relaxed);
        crate::log::printk(format_args!(
            "rustux: kfree: invalid/unaligned pointer p={pa:#x}"
        ));
        return;
    }
    let f = irq_save();
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(ALLOC) };
    let sec = secret();
    let hdr = pa - HDR;
    let kind = unsafe { (hdr as *const u64).read_volatile() };
    let tag = unsafe { ((hdr + 8) as *const u64).read_volatile() };
    if tag == (TAG_FREE ^ sec ^ hdr) {
        KFREE_REJECTS.fetch_add(1, Ordering::Relaxed);
        crate::log::printk(format_args!(
            "rustux: kfree: double-free caught p={pa:#x}"
        ));
        unsafe { irq_restore(f) };
        return;
    }
    if kind == KIND_DIRECT {
        let order = (tag & 0xff) as usize;
        let expect_hi = (TAG_LIVE_DIR ^ sec ^ hdr) & !0xff;
        let phys = unpmap(hdr);
        if (tag & !0xff) == expect_hi
            && order < MAX_ORDER
            && phys & ((PAGE << order) - 1) == 0
        {
            unsafe {
                ((hdr + 8) as *mut u64).write_volatile(TAG_FREE ^ sec ^ hdr);
            }
            alloc.buddy.free_pages(phys, order);
        } else {
            KFREE_REJECTS.fetch_add(1, Ordering::Relaxed);
            crate::log::printk(format_args!(
                "rustux: kfree: corrupt direct header tag={tag:#x} p={pa:#x}"
            ));
        }
    } else if (kind as usize) < N_CLASSES {
        let c = kind as usize;
        if tag == (TAG_LIVE_SLAB ^ sec ^ hdr ^ kind) {
            unsafe {
                (hdr as *mut u64).write_volatile(enc_link(hdr, alloc.cache[c], sec));
                ((hdr + 8) as *mut u64).write_volatile(TAG_FREE ^ sec ^ hdr);
            }
            alloc.cache[c] = hdr;
            alloc.cache_live[c] = alloc.cache_live[c].saturating_sub(1);
        } else {
            KFREE_REJECTS.fetch_add(1, Ordering::Relaxed);
            crate::log::printk(format_args!(
                "rustux: kfree: corrupt slab canary kind={kind:#x} p={pa:#x}"
            ));
        }
    } else {
        KFREE_REJECTS.fetch_add(1, Ordering::Relaxed);
        crate::log::printk(format_args!(
            "rustux: kfree: corrupt header kind={kind:#x} p={pa:#x}"
        ));
    }
    unsafe { irq_restore(f) };
}

/// Boot-time adversarial heap-hardening self-test (`SLAB_FREELIST_HARDENED`
/// + double-free + overflow/alignment bounds), restoring exact freelist and
/// buddy state so zero frames or slab slots are leaked.
pub fn hardened_selftest() -> bool {
    let f0 = free_frames();
    let r0 = kfree_rejects();
    // 1. Extreme size requests must return null cleanly without wrapping/panicking.
    if !kmalloc(usize::MAX).is_null() || !kmalloc(usize::MAX - 8).is_null() {
        return false;
    }
    // 2. Slab double-free caught; subsequent allocations stay distinct (no self-loop).
    let s1 = kmalloc(100);
    if s1.is_null() {
        return false;
    }
    unsafe {
        kfree(s1);
        kfree(s1);
    }
    if kfree_rejects() != r0 + 1 {
        return false;
    }
    let a = kmalloc(100);
    let b = kmalloc(100);
    if a.is_null() || b.is_null() || a == b {
        return false;
    }
    // 3. Simulated neighbor overrun corrupting a free slot's encoded next pointer
    //    is caught and detached without handing out the forged pointer.
    unsafe {
        kfree(a);
        let hdr_a = (a as u64) - HDR;
        let sec = secret();
        let saved_enc = (hdr_a as *const u64).read_volatile();
        let saved_nxt = dec_link(hdr_a, saved_enc, sec);
        (hdr_a as *mut u64).write_volatile(enc_link(hdr_a, 0xdead_beef_cafe_0000, sec));
        let r_before = kfree_rejects();
        let popped = kmalloc(100);
        let detached = (*core::ptr::addr_of!(ALLOC)).cache[2] == 0;
        // Restore clean tail before freeing popped + b so zero slab slots are lost.
        (*core::ptr::addr_of_mut!(ALLOC)).cache[2] = saved_nxt;
        if popped != a || !detached || kfree_rejects() != r_before + 1 {
            return false;
        }
        kfree(popped);
        kfree(b);
    }
    // 4. Direct multi-page buddy block double-free caught; frame count preserved.
    let d = kmalloc(3 * 4096);
    if d.is_null() {
        return false;
    }
    let r_dir = kfree_rejects();
    unsafe {
        kfree(d);
        kfree(d);
    }
    if kfree_rejects() != r_dir + 1 {
        return false;
    }
    // 5. Unaligned / non-physmap pointer rejected cleanly.
    let r_un = kfree_rejects();
    unsafe {
        kfree(0x1234usize as *mut u8);
        kfree((PHYSMAP + 24) as *mut u8);
    }
    kfree_rejects() == r_un + 2 && free_frames() == f0
}

static mut SLAB_PAGES: u64 = 0;
/// Debug accounting: buddy pages carved into slab caches since boot.
/// Slab pages never return to the buddy, so cumulative == live —
/// /proc/vmstat nr_slab_unreclaimable (all caches are unreclaimable).
pub fn slab_pages() -> u64 {
    unsafe { *core::ptr::addr_of!(SLAB_PAGES) }
}

/// Frames currently free in the buddy underneath (slab-resident pages
/// are cache-owned and not counted, matching slab semantics).
pub fn free_frames() -> u64 {
    unsafe { (*core::ptr::addr_of!(ALLOC)).buddy.free_count() }
}

/// Buddy free-block count across all orders (/proc/vmstat
/// nr_free_pages_blocks).
pub fn free_blocks() -> u64 {
    unsafe { (*core::ptr::addr_of!(ALLOC)).buddy.free_blocks() }
}

/// Lifetime buddy alloc/free page traffic (/proc/vmstat
/// pgalloc_normal/pgfree).
pub fn pg_counts() -> (u64, u64) {
    let buddy = &unsafe { &*core::ptr::addr_of!(ALLOC) }.buddy;
    (buddy.pgalloc, buddy.pgfree)
}

/// Per-order free block counts for /proc/buddyinfo.
pub fn buddy_order_counts() -> [u64; crate::mm::MAX_ORDER] {
    unsafe { (*core::ptr::addr_of!(ALLOC)).buddy.order_counts() }
}

/// Per-class slab accounting for /proc/slabinfo: (live objects,
/// total carved objects, buddy pages carved) indexed by class —
/// class c serves requests rounding into `32 << c` bytes.
pub fn slab_rows() -> [(u64, u64, u64); N_CLASSES] {
    let alloc = unsafe { &*core::ptr::addr_of!(ALLOC) };
    let mut out = [(0u64, 0u64, 0u64); N_CLASSES];
    for c in 0..N_CLASSES {
        out[c] = (alloc.cache_live[c], alloc.cache_objs[c], alloc.cache_pages[c]);
    }
    out
}

/// Total conventional frames the firmware map reported (MemTotal).
pub fn total_frames() -> u64 {
    unsafe { *core::ptr::addr_of!(TOTAL_FRAMES) }
}
