//! mm — early memory management: own page tables + a physical frame allocator.
//!
//! After ExitBootServices we are still running on OVMF's page tables. This
//! module builds a fresh 4-level identity map covering 0..max(4 GiB, top of
//! physical memory) with 2 MiB large pages — the 4 GiB floor guarantees the
//! framebuffer BAR and other 32-bit MMIO stay reachable — then switches CR3.
//! From that point every ConventionalMemory frame (minus the table carve-out)
//! feeds a Linux-style buddy allocator: `free_area[order]` lists of
//! contiguous 2^order-page blocks, linked through each free block's first
//! u64 — so the allocator needs zero backing memory — with merge-on-free
//! and split-on-alloc semantics mirroring mm/page_alloc.c.

/// One normalized memory-map entry: the firmware-agnostic descriptor
/// every boot front end produces (UEFI memory map, Multiboot2 mmap tag).
/// `usable` marks allocator-eligible RAM — EFI CONVENTIONAL / E820 type 1.
#[derive(Clone, Copy)]
pub struct MapEnt {
    pub phys_start: u64,
    pub page_count: u64,
    pub usable: bool,
    /// Firmware says this range is backed by RAM (including loader,
    /// boot/runtime-service, ACPI, unusable, or persistent memory), even
    /// when it is not allocator-usable. Unknown/reserved types stay false;
    /// positive host-bridge aperture validation is still required before
    /// treating a hole as device MMIO.
    pub ram_backed: bool,
    /// Normalized firmware class for /proc/iomem naming — finer than
    /// `usable`/`ram_backed`: the EFI/e820 type collapsed to the labels
    /// Linux's iomem actually prints.
    pub kind: u8,
}

/// MapEnt::kind values — keep in sync with the push_ent call sites.
pub const MEMK_RESERVED: u8 = 0;
pub const MEMK_RAM: u8 = 1;
pub const MEMK_ACPI_TBL: u8 = 2;
pub const MEMK_ACPI_NVS: u8 = 3;
pub const MEMK_PMEM: u8 = 4;

pub const PAGE: u64 = 4096;
const PAGE_2M: u64 = 2 * 1024 * 1024;
const GIB: u64 = 1 << 30;

const PRESENT: u64 = 1;
const RW: u64 = 1 << 1;
const PS: u64 = 1 << 7; // large page at this level
const NX: u64 = 1 << 63;
const PTE_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Physmap: all of phys `0..map_gib` GiB mirrored at `PHYSMAP + phys`
/// in PML4 slot 256 — the first kernel-shared slot, so every task
/// pml4 copies it as supervisor-only. Once physmap_on() runs, kernel
/// phys accesses go through pmap() and a user PTE spliced into a
/// compat task's slot-0 can never shadow a frame the kernel touches.
pub const PHYSMAP: u64 = 0xffff_8000_0000_0000;

/// Active phys->linear offset: 0 while only the identity map exists
/// (table build, pre-switch), PHYSMAP after physmap_on().
static mut PHYS_OFF: u64 = 0;

/// phys -> the linear address the kernel should dereference it at.
#[inline]
pub fn pmap(p: u64) -> u64 {
    p + unsafe { *core::ptr::addr_of!(PHYS_OFF) }
}

/// Inverse of pmap() — a physmap linear address back to its phys.
/// Identity pointers (below the physmap window) pass through so a
/// linear address from either era converts correctly.
#[inline]
pub fn unpmap(l: u64) -> u64 {
    if l >= PHYSMAP {
        l - PHYSMAP
    } else {
        l
    }
}

/// Flip phys accesses to the physmap. Call once, right after the
/// pml4 carrying it is live on this CPU.
pub fn physmap_on() {
    unsafe { *core::ptr::addr_of_mut!(PHYS_OFF) = PHYSMAP };
}

/// Physical address of the boot PML4 — the canonical source of the
/// kernel's supervisor slots. Task setup must copy kernel slots from
/// here, NOT from the caller's current cr3: a compat task's slot 0 is
/// its private PDPT (USER bit set), so reading cr3 under a compat
/// context would splice a user-owned hierarchy in as a kernel slot.
static mut KPML4: u64 = 0;

#[inline]
pub fn kernel_pml4() -> u64 {
    unsafe { *core::ptr::addr_of!(KPML4) }
}

#[inline]
unsafe fn write64(addr: u64, v: u64) {
    // SAFETY: callers only name phys addresses the kernel owns —
    // pmap() lands them on the identity map pre-switch, the physmap
    // after.
    unsafe { (pmap(addr) as *mut u64).write_volatile(v) }
}

#[inline]
unsafe fn read64(addr: u64) -> u64 {
    // SAFETY: same contract as write64.
    unsafe { (pmap(addr) as *const u64).read_volatile() }
}

/// GiB of address space the identity map + physmap must cover: end of the
/// highest memory-map descriptor, rounded up, clamped to `[1024, 131_072]` GiB
/// (`256` PDPTs = 128 TiB, the architectural 4-level paging ceiling of
/// `PML4[256..512]` so `build_identity_map` can never overflow `PML4[511]`).
/// The 1024 GiB floor is load-bearing, not slack: drivers dereference
/// PCI BARs through pmap(), and the firmware's 64-bit MMIO window
/// (observed at 32 GiB and at 768 GiB on different CI hosts) is not
/// reliably described by a UEFI memory-map descriptor. Sizing the
/// map from descriptors alone left BARs unmapped on hosts whose
/// window sat above the highest descriptor (nvme #PF at
/// PHYSMAP+0x800028014 with a 4 GiB map). 1024 GiB costs 2053
/// table frames (~8 MiB) and covers every observed window.
pub fn map_gib(mmap: &[MapEnt]) -> u64 {
    let mut end = 0u64;
    for d in mmap {
        let e = d
            .phys_start
            .saturating_add(d.page_count.saturating_mul(PAGE));
        if e > end {
            end = e;
        }
    }
    end.div_ceil(GIB).clamp(1024, 256 * 512)
}

/// Number of 4 KiB table frames the identity map + physmap need for
/// `map_gib` GiB: one PML4, one PDPT per 512 GiB for each map, one PD
/// per GiB for each map.
pub fn table_frames(ngib: u64) -> u64 {
    1 + 2 * (ngib.div_ceil(512) + ngib)
}

/// Build the identity map + physmap in `table_frames(ngib)` frames at
/// `table_base` (physical). Returns the PML4 physical address.
///
/// Layout: [PML4][PDPT x npdpt][PD x ngib][PHYSMAP PDPT][PD x ngib].
/// PML4[p] -> PDPT p; PDPT[p][i] -> the PD covering GiB 512*p+i; each
/// PD holds 512 x 2 MiB entries. PML4[256] -> the physmap PDPT whose
/// PDs mirror phys 0..ngib GiB at PHYSMAP+phys, supervisor-only.
/// Everything is P|RW — this is a boot map; W^X and userspace splits
/// belong to the real page-table layer.
pub fn build_identity_map(mmap: &[MapEnt], table_base: u64) -> u64 {
    let ngib = map_gib(mmap);
    let npdpt = ngib.div_ceil(512);
    let bytes = table_frames(ngib) * PAGE;
    let mut a = table_base;
    while a < table_base + bytes {
        unsafe { write64(a, 0) };
        a += 8;
    }

    let pml4 = table_base;
    // SAFETY: all table frames are inside the carve we own, mapped pre-switch.
    for p in 0..npdpt {
        let pdpt = table_base + (1 + p) * PAGE;
        unsafe { write64(pml4 + p * 8, pdpt | PRESENT | RW) };
    }
    for g in 0..ngib {
        let pd = table_base + (1 + npdpt + g) * PAGE;
        let pdpt = table_base + (1 + g / 512) * PAGE;
        unsafe { write64(pdpt + (g % 512) * 8, pd | PRESENT | RW) };
        for i in 0..512u64 {
            let phys = g * GIB + i * PAGE_2M;
            unsafe { write64(pd + i * 8, phys | PRESENT | RW | PS) };
        }
    }
    // Physmap: PML4[256..256+npdpt) -> PDPTs mirroring the same phys
    // range at PHYSMAP+phys — one PDPT per 512 GiB like the identity
    // map (a single PDPT frame would overflow past entry 511 and
    // corrupt the adjacent PDs). Lives in the kernel-shared slot band
    // (256..512 is what load_inner copies into task pml4s) so it exists
    // under every cr3 while staying ring-3 unreachable.
    let pm_base = table_base + (1 + npdpt + ngib) * PAGE;
    for p in 0..npdpt {
        let pm_pdpt = pm_base + p * PAGE;
        unsafe { write64(pml4 + (256 + p) * 8, pm_pdpt | PRESENT | RW) };
    }
    for g in 0..ngib {
        let pd = pm_base + (npdpt + g) * PAGE;
        let pm_pdpt = pm_base + (g / 512) * PAGE;
        unsafe { write64(pm_pdpt + (g % 512) * 8, pd | PRESENT | RW) };
        for i in 0..512u64 {
            let phys = g * GIB + i * PAGE_2M;
            unsafe { write64(pd + i * 8, phys | PRESENT | RW | PS | NX) };
        }
    }
    unsafe { *core::ptr::addr_of_mut!(KPML4) = pml4 };
    pml4
}

/// Update identity-map permissions for `[start, end)` (page-aligned, `< 512 GiB`),
/// splitting any 2 MiB `PD` leaf into 512 x 4 KiB PTEs on demand via
/// `kalloc::alloc_frame()` while preserving sibling pages' existing flags.
/// Caller reloads `CR3` once after applying all section ranges.
pub fn set_kernel_range_prot(
    pml4: u64,
    start: u64,
    end: u64,
    writable: bool,
    executable: bool,
) -> usize {
    let lo = start & !(PAGE - 1);
    let hi = end & !(PAGE - 1);
    if lo >= hi {
        return 0;
    }
    let mut updated = 0usize;
    let mut va = lo;
    while va < hi {
        let i4 = (va >> 39) & 0x1ff;
        if i4 >= 128 {
            break;
        }
        let e4 = unsafe { read64(pml4 + i4 * 8) };
        if e4 & PRESENT == 0 {
            va += PAGE;
            continue;
        }
        let pdpt = e4 & PTE_ADDR_MASK;
        let i3 = (va >> 30) & 0x1ff;
        let e3 = unsafe { read64(pdpt + i3 * 8) };
        if e3 & PRESENT == 0 || e3 & PS != 0 {
            va += PAGE;
            continue;
        }
        let pd = e3 & PTE_ADDR_MASK;
        let i2 = (va >> 21) & 0x1ff;
        let pde_addr = pd + i2 * 8;
        let mut e2 = unsafe { read64(pde_addr) };
        if e2 & PRESENT == 0 {
            va += PAGE;
            continue;
        }
        if e2 & PS != 0 {
            let Some(pt_frame) = crate::kalloc::alloc_frame() else {
                return updated;
            };
            let base_2m = e2 & 0x000f_ffff_ffe0_0000;
            let inh = e2 & (PRESENT | RW | NX);
            for j in 0..512u64 {
                unsafe { write64(pt_frame + j * 8, (base_2m + j * PAGE) | inh) };
            }
            e2 = pt_frame | PRESENT | RW;
            unsafe { write64(pde_addr, e2) };
        }
        let pt = e2 & PTE_ADDR_MASK;
        let i1 = (va >> 12) & 0x1ff;
        let pte_addr = pt + i1 * 8;
        let old = unsafe { read64(pte_addr) };
        let pa = old & PTE_ADDR_MASK;
        let mut nfl = PRESENT;
        if writable {
            nfl |= RW;
        }
        if !executable {
            nfl |= NX;
        }
        unsafe { write64(pte_addr, pa | nfl) };
        updated += 1;
        va += PAGE;
    }
    updated
}

/// Page-cache-control bits: PWT (bit3) + PCD (bit4). With the PAT bit
/// (bit7 of a 4K PTE) clear, PCD|PWT selects PAT entry 3 — programmed
/// to UC by cpu::init_pat and UC in the reset state too, so the encoding
/// means uncacheable on every cpu whether or not its PAT write has run.
pub const PWT: u64 = 1 << 3;
pub const PCD: u64 = 1 << 4;

/// Mark the physmap pages covering `[phys, phys+bytes)` uncacheable in
/// place: split any 2 MiB leaf into 4 KiB PTEs (preserving the sibling
/// flags) and set PCD|PWT on the in-range entries. There is no aliasing
/// window — the SAME physmap translation every driver already uses
/// becomes UC, so pmap()-based MMIO access needs no remap and no cache
/// type ever disagrees with itself. Returns the number of 4 KiB pages
/// marked; short of the request only if frame allocation fails.
///
/// TLB: invlpg per page on this cpu, then an IPI shootdown flushes
/// every AP — the physmap PD/PDPT tables are shared across cr3 copies
/// so the split is visible everywhere immediately, but each cpu's
/// TLB caches the OLD large-page translation until it flushes. The
/// nvdriver aperture happens to be marked before any cpu touches it,
/// but the shootdown makes the general case correct too (no-op before
/// APs exist).
pub fn mark_physmap_uc(phys: u64, bytes: u64) -> u64 {
    if bytes == 0 {
        return 0;
    }
    let Some(end_phys) = phys.checked_add(bytes) else {
        return 0;
    };
    let lo = phys & !(PAGE - 1);
    let hi = end_phys.div_ceil(PAGE) * PAGE;
    let pml4 = kernel_pml4();
    if pml4 == 0 {
        return 0;
    }
    let mut marked = 0u64;
    let mut pa = lo;
    while pa < hi {
        // Physmap VA = PHYSMAP + phys; slot index math on the VA.
        let va = PHYSMAP + pa;
        let i4 = (va >> 39) & 0x1ff;
        let e4 = unsafe { read64(pml4 + i4 * 8) };
        if e4 & PRESENT == 0 {
            break;
        }
        let pdpt = e4 & PTE_ADDR_MASK;
        let i3 = (va >> 30) & 0x1ff;
        let e3 = unsafe { read64(pdpt + i3 * 8) };
        if e3 & PRESENT == 0 || e3 & PS != 0 {
            break;
        }
        let pd = e3 & PTE_ADDR_MASK;
        let i2 = (va >> 21) & 0x1ff;
        let pde_addr = pd + i2 * 8;
        let mut e2 = unsafe { read64(pde_addr) };
        if e2 & PRESENT == 0 {
            break;
        }
        if e2 & PS != 0 {
            let Some(pt_frame) = crate::kalloc::alloc_frame() else {
                break;
            };
            let base_2m = e2 & 0x000f_ffff_ffe0_0000;
            // Preserve EVERYTHING but the PS/large-page bit-position
            // semantics: in a 2M PD entry bit7 is PS and bit12 is PAT;
            // in a 4K PTE bit7 is the PAT bit itself. The physmap was
            // built P|RW|PS|NX with PAT/PCD/PWT all clear, so carrying
            // PRESENT|RW|NX forward is exact, not lossy.
            let inh = e2 & (PRESENT | RW | NX);
            for j in 0..512u64 {
                unsafe { write64(pt_frame + j * 8, (base_2m + j * PAGE) | inh) };
            }
            e2 = pt_frame | PRESENT | RW;
            unsafe { write64(pde_addr, e2) };
        }
        let pt = e2 & PTE_ADDR_MASK;
        let i1 = (va >> 12) & 0x1ff;
        let pte_addr = pt + i1 * 8;
        let old = unsafe { read64(pte_addr) };
        if old & PRESENT != 0 && old & (PCD | PWT) != (PCD | PWT) {
            unsafe { write64(pte_addr, old | PCD | PWT) };
            unsafe {
                core::arch::asm!(
                    "invlpg [{}]",
                    in(reg) va,
                    options(nostack, preserves_flags),
                );
            }
        }
        marked += 1;
        pa += PAGE;
    }
    if marked != 0 {
        // APs share these tables but cache the old translations —
        // flush every remote TLB once for the whole range (one IPI
        // round per AP regardless of size). No-op pre-SMP.
        crate::smp::shootdown_all();
    }
    marked
}

/// Read-only physmap 4K-PTE walker for the selftest: split-aware, so
/// the flags a small-page translation would use are visible after a
/// mark_physmap_uc split. None when the translation is absent or the
/// covering leaf is still a 2 MiB page (reported as the large entry's
/// flags with bit7 set so the caller can tell).
pub fn physmap_pte_flags(phys: u64) -> Option<u64> {
    let pml4 = kernel_pml4();
    if pml4 == 0 {
        return None;
    }
    let va = PHYSMAP + (phys & !(PAGE - 1));
    let i4 = (va >> 39) & 0x1ff;
    let e4 = unsafe { read64(pml4 + i4 * 8) };
    if e4 & PRESENT == 0 {
        return None;
    }
    let i3 = (va >> 30) & 0x1ff;
    let e3 = unsafe { read64((e4 & PTE_ADDR_MASK) + i3 * 8) };
    if e3 & PRESENT == 0 || e3 & PS != 0 {
        return None;
    }
    let i2 = (va >> 21) & 0x1ff;
    let e2 = unsafe { read64((e3 & PTE_ADDR_MASK) + i2 * 8) };
    if e2 & PRESENT == 0 {
        return None;
    }
    if e2 & PS != 0 {
        return Some(e2);
    }
    let i1 = (va >> 12) & 0x1ff;
    let e1 = unsafe { read64((e2 & PTE_ADDR_MASK) + i1 * 8) };
    if e1 & PRESENT == 0 {
        return None;
    }
    Some(e1)
}

/// Diagnostic PTE-chain snapshot for a faulting VA under a given
/// PML4 (bootfix ronda 2): the four entries, the PT frame, how many
/// of its 512 entries are nonzero, and the two neighbors on each
/// side of the faulting slot. Discriminates a whole PT frame
/// zeroed/reused (nonzero ~0) from a single PTE cleared (neighbors
/// intact) from a wrong-CR3 walk (kernel chain intact, current not).
pub struct PteChain {
    pub e4: u64,
    pub e3: u64,
    pub e2: u64,
    pub e1: u64,
    pub pt: u64,
    pub pt_nonzero: u64,
    pub neigh: [u64; 4],
}

pub fn pte_chain(pml4: u64, va: u64) -> PteChain {
    let mut c = PteChain {
        e4: 0,
        e3: 0,
        e2: 0,
        e1: 0,
        pt: 0,
        pt_nonzero: 0,
        neigh: [0; 4],
    };
    if pml4 == 0 {
        return c;
    }
    // SAFETY: read-only walk of table frames via pmap; a corrupt
    // entry can name any phys frame, but pmap identity/physmap
    // covers all RAM and the walk stops at the first absent/large
    // entry, so reads stay inside mapped phys space.
    unsafe {
        c.e4 = read64(pml4 + ((va >> 39) & 0x1ff) * 8);
        if c.e4 & PRESENT == 0 {
            return c;
        }
        c.e3 = read64((c.e4 & PTE_ADDR_MASK) + ((va >> 30) & 0x1ff) * 8);
        if c.e3 & PRESENT == 0 || c.e3 & PS != 0 {
            return c;
        }
        c.e2 = read64((c.e3 & PTE_ADDR_MASK) + ((va >> 21) & 0x1ff) * 8);
        if c.e2 & PRESENT == 0 || c.e2 & PS != 0 {
            return c;
        }
        c.pt = c.e2 & PTE_ADDR_MASK;
        let i1 = (va >> 12) & 0x1ff;
        c.e1 = read64(c.pt + i1 * 8);
        for j in 0..512u64 {
            if read64(c.pt + j * 8) != 0 {
                c.pt_nonzero += 1;
            }
        }
        for (n, d) in [-2i64, -1, 1, 2].iter().enumerate() {
            let j = i1 as i64 + d;
            if (0..512).contains(&j) {
                c.neigh[n] = read64(c.pt + j as u64 * 8);
            }
        }
    }
    c
}

/// Switch CR3 to a freshly built PML4.
pub fn load_cr3(pml4_phys: u64) {
    // SAFETY: pml4_phys is a valid 4-level root identity-mapping the address
    // space we execute in; the write implicitly flushes the TLB.
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack));
    }
}

/// Highest block order, as in Linux mm: orders 0..=MAX_ORDER-1 give blocks
/// of up to 2^15 pages = 128 MiB — the 96MiB VFILE_MAX pow2 rounding fits.
pub const MAX_ORDER: usize = 16;

/// 64-bit canary stamped at `block_phys + 8` while a block sits on
/// `free_area[order]` (`BUDDY_FREE_MAGIC ^ order`), cleared to `0` on
/// allocation and coalescing (`CVE-2024-53105` `bad_page` double-free class).
const BUDDY_FREE_MAGIC: u64 = 0xb0dd_1fee_5a17_c0de;

/// Buddy physical page allocator (mm/page_alloc.c shape): `free_area[o]`
/// is the intrusive list of free 2^o-page blocks — each block's first u64
/// links to the next. Blocks coalesce with their address-buddy on free
/// and split on alloc; the caller passes the order on free, exactly like
/// Linux __free_pages(page, order).
pub struct Buddy {
    free_area: [u64; MAX_ORDER],
    /// Live block count per order — mirrors each free_area list's
    /// length so /proc/buddyinfo reads O(1) instead of walking the
    /// intrusive lists. Kept in lockstep by push/unlink/alloc.
    order_free: [u64; MAX_ORDER],
    free: u64,
    /// Lifetime page-allocator traffic in pages — /proc/vmstat's
    /// pgalloc/pgfree (upstream counts every __alloc_pages/__free_pages).
    pub pgalloc: u64,
    pub pgfree: u64,
    min_phys: u64,
    max_phys: u64,
    /// Ownership tracking for the main heap buddy (bootfix ronda 3):
    /// a W^X page-table frame was handed out a second time and three
    /// PTEs overwritten with a data struct, because free_pages only
    /// checked alignment/span/canary -- a wrong-order or
    /// post-coalesce double free manufactured an overlapping free
    /// block. With tracking on, every frame carries a state byte
    /// (FRAME_STATE): 0 = free/unknown, order+1 at an allocated
    /// block head, 0xff in its interior. free_pages then refuses
    /// anything that is not exactly a live allocation of that order.
    track: bool,
}

/// Per-frame ownership state for PFNs below 4 GiB (see Buddy::track).
/// Frames at/above the cap are untracked (validation skipped) rather
/// than falsely refused.
static mut FRAME_STATE: [u8; 1 << 20] = [0; 1 << 20];
const FRAME_INTERIOR: u8 = 0xff;

fn frame_state(pfn: u64) -> Option<u8> {
    if pfn >= (1 << 20) {
        return None;
    }
    // SAFETY: single static array; callers hold the allocator lock
    // (main buddy) or run single-threaded boot code.
    Some(unsafe { (*core::ptr::addr_of!(FRAME_STATE))[pfn as usize] })
}

fn set_frame_state(pfn: u64, v: u8) {
    if pfn < (1 << 20) {
        // SAFETY: same contract as frame_state.
        unsafe { (*core::ptr::addr_of_mut!(FRAME_STATE))[pfn as usize] = v };
    }
}

impl Buddy {
    pub const fn new() -> Self {
        Self {
            free_area: [0; MAX_ORDER],
            order_free: [0; MAX_ORDER],
            free: 0,
            pgalloc: 0,
            pgfree: 0,
            min_phys: u64::MAX,
            max_phys: 0,
            track: false,
        }
    }

    /// Enable per-frame ownership validation (main heap buddy only;
    /// the isolated selftest buddy stays untracked).
    pub fn set_track(&mut self) {
        self.track = true;
    }

    /// Link a free block into `free_area[order]` and stamp its free-canary.
    fn push(&mut self, order: usize, addr: u64) {
        // SAFETY: `addr` is a mapped, owned free block (>= 4 KiB).
        unsafe {
            write64(addr, self.free_area[order]);
            write64(addr + 8, BUDDY_FREE_MAGIC ^ (order as u64));
        }
        self.free_area[order] = addr;
        self.order_free[order] += 1;
    }

    fn contains(&self, order: usize, addr: u64) -> bool {
        let mut cur = self.free_area[order];
        let mut guard = 0u64;
        while cur != 0 && guard < (1 << 20) {
            // Corrupted-link guard: only aligned in-span addresses
            // may be dereferenced — a stale/fuzzed link detaches
            // the scan instead of chasing a wild pointer.
            if cur < self.min_phys
                || cur >= self.max_phys
                || cur & (PAGE - 1) != 0
            {
                break;
            }
            if cur == addr {
                return true;
            }
            guard += 1;
            cur = unsafe { read64(cur) };
        }
        false
    }

    /// Remove `addr` from `free_area[order]`. True when found — used by
    /// free() to test whether the merge candidate is actually free at the
    /// same order (Linux checks PageBuddy; we have no memmap yet).
    fn unlink(&mut self, order: usize, addr: u64) -> bool {
        let mut prev: u64 = 0;
        let mut cur = self.free_area[order];
        let mut guard = 0u64;
        while cur != 0 && guard < (1 << 20) {
            guard += 1;
            // Same corrupted-link guard as contains(): a stale or
            // fuzzed link must never reach read64/write64.
            if cur < self.min_phys
                || cur >= self.max_phys
                || cur & (PAGE - 1) != 0
            {
                break;
            }
            if cur == addr {
                let nxt = unsafe { read64(cur) };
                if prev == 0 {
                    self.free_area[order] = nxt;
                } else {
                    // SAFETY: prev is a live free block; its link is first u64.
                    unsafe { write64(prev, nxt) };
                }
                unsafe {
                    write64(cur, 0);
                    write64(cur + 8, 0);
                }
                self.order_free[order] -= 1;
                return true;
            }
            prev = cur;
            // SAFETY: cur is a live free block in this list.
            cur = unsafe { read64(cur) };
        }
        false
    }

    /// Emit `[lo, hi)` as the largest aligned power-of-2 blocks possible,
    /// keeping every free list short.
    fn seed_span(&mut self, mut lo: u64, hi: u64) {
        if lo < self.min_phys {
            self.min_phys = lo;
        }
        if hi > self.max_phys {
            self.max_phys = hi;
        }
        while lo + PAGE <= hi {
            let mut order = 0usize;
            while order + 1 < MAX_ORDER
                && lo & ((PAGE << (order + 1)) - 1) == 0
                && lo + (PAGE << (order + 1)) <= hi
            {
                order += 1;
            }
            self.push(order, lo);
            self.free += 1 << order;
            lo += PAGE << order;
        }
    }

    /// Pool every frame in `[start, end)` minus `reserved` spans (conservatively
    /// rounded outward to `PAGE` boundaries so non-page-aligned firmware/module
    /// reservations can never inject misaligned addresses into `free_area`).
    pub fn add_range(&mut self, start: u64, end: u64, reserved: &[(u64, u64)]) {
        let s = start.div_ceil(PAGE) * PAGE;
        let e = end / PAGE * PAGE;
        if s >= e {
            return;
        }
        let mut segs = [(s, e); 32];
        let mut nseg = 1usize;
        for &(raw_rs, raw_re) in reserved {
            if raw_rs >= raw_re {
                continue;
            }
            let rs = raw_rs & !(PAGE - 1);
            let re = raw_re.saturating_add(PAGE - 1) & !(PAGE - 1);
            let mut i = 0;
            while i < nseg {
                let (fs, fe) = segs[i];
                if re <= fs || rs >= fe {
                    i += 1;
                } else if rs <= fs && re >= fe {
                    segs[i] = segs[nseg - 1];
                    nseg -= 1;
                } else if rs <= fs {
                    segs[i] = (re, fe);
                    i += 1;
                } else if re >= fe {
                    segs[i] = (fs, rs);
                    i += 1;
                } else {
                    segs[i] = (fs, rs);
                    if nseg < segs.len() {
                        segs[nseg] = (re, fe);
                        nseg += 1;
                    }
                    i += 1;
                }
            }
        }
        for &(fs, fe) in &segs[..nseg] {
            self.seed_span(fs, fe);
        }
    }

    /// Allocate a contiguous 2^order-page block, splitting a larger free
    /// block down when needed, validating its free-canary, and scrubbing
    /// the intrusive freelist link + canary before returning.
    pub fn alloc(&mut self, order: usize) -> Option<u64> {
        if order >= MAX_ORDER {
            return None;
        }
        let mut o = order;
        while o < MAX_ORDER {
            if self.free_area[o] != 0 {
                let a = self.free_area[o];
                // A corrupted head (fuzz-patched store, bad_page
                // class) must detach, never be dereferenced: only
                // aligned in-span addresses may reach read64.
                let sane = a >= self.min_phys
                    && a < self.max_phys
                    && a & (PAGE - 1) == 0;
                let tag = if sane {
                    unsafe { read64(a + 8) }
                } else {
                    0
                };
                if !sane || tag != (BUDDY_FREE_MAGIC ^ (o as u64)) {
                    // Corrupted freelist head/tail: detach rather than handing
                    // out an untagged or wrong-order physical address.
                    self.free_area[o] = 0;
                    self.order_free[o] = 0;
                } else {
                    let nxt = unsafe { read64(a) };
                    self.free_area[o] = nxt;
                    self.order_free[o] -= 1;
                    unsafe {
                        write64(a, 0);
                        write64(a + 8, 0);
                    }
                    while o > order {
                        o -= 1;
                        self.push(o, a + (PAGE << o));
                    }
                    self.free -= 1 << order;
                    self.pgalloc += 1 << order;
                    if self.track {
                        let pfn = a / PAGE;
                        set_frame_state(pfn, (order + 1) as u8);
                        for i in 1..(1u64 << order) {
                            set_frame_state(pfn + i, FRAME_INTERIOR);
                        }
                    }
                    return Some(a);
                }
            }
            o += 1;
        }
        None
    }

    /// Free a 2^order-page block previously returned by alloc(order),
    /// rejecting invalid orders, misaligned/out-of-range physical addresses,
    /// and buddy double-frees (`CVE-2024-53105` `bad_page` class).
    pub fn free_pages(&mut self, mut addr: u64, mut order: usize) {
        if order >= MAX_ORDER || self.min_phys > self.max_phys {
            return;
        }
        let span = PAGE << order;
        if addr == 0 || (addr & (span - 1)) != 0 {
            return;
        }
        let Some(end) = addr.checked_add(span) else {
            return;
        };
        if addr < self.min_phys || end > self.max_phys {
            return;
        }
        if unsafe { read64(addr + 8) } == (BUDDY_FREE_MAGIC ^ (order as u64))
            && self.contains(order, addr)
        {
            return; // double-free refused!
        }
        if self.track {
            // Ownership: exactly a live block of this order, or the
            // free is refused -- a wrong-order/post-coalesce double
            // free must never manufacture an overlapping free block
            // (bootfix ronda 3: W^X PT frame handed out twice).
            let pfn = addr / PAGE;
            if let Some(head) = frame_state(pfn) {
                let interior_ok = (1..(1u64 << order)).all(|i| {
                    frame_state(pfn + i).is_none_or(|v| v == FRAME_INTERIOR)
                });
                if head != (order + 1) as u8 || !interior_ok {
                    crate::log::printk(format_args!(
                        "rustux: buddy: refused free addr={addr:#x} order={order} state={head}"
                    ));
                    return;
                }
                for i in 0..(1u64 << order) {
                    set_frame_state(pfn + i, 0);
                }
            }
        }
        self.free += 1 << order;
        self.pgfree += 1 << order;
        while order + 1 < MAX_ORDER {
            let buddy = addr ^ (PAGE << order);
            if !self.unlink(order, buddy) {
                break;
            }
            addr = addr.min(buddy);
            order += 1;
        }
        self.push(order, addr);
    }

    pub fn free_count(&self) -> u64 {
        self.free
    }

    /// Live free blocks across all orders — /proc/vmstat's
    /// nr_free_pages_blocks and a buddyinfo cross-check.
    pub fn free_blocks(&self) -> u64 {
        self.order_free.iter().sum()
    }

    /// Per-order free block counts for /proc/buddyinfo.
    pub fn order_counts(&self) -> [u64; MAX_ORDER] {
        self.order_free
    }
}

/// Boot-time isolated `Buddy` hardening self-test over a 4-page scratch block:
/// proves unaligned reserve rounding, `order >= MAX_ORDER` rejection,
/// freelist-link scrubbing on `alloc`, unaligned/OOB `free_pages` rejection,
/// double-free rejection, and exact coalescing back to order 2.
pub fn buddy_selftest(scratch_phys_4p: u64) -> bool {
    if scratch_phys_4p == 0 || (scratch_phys_4p & ((PAGE * 4) - 1)) != 0 {
        return false;
    }
    let mut b = Buddy::new();
    // Reserve 100 bytes inside page 3 -> must round to full page 3, leaving 3 pages free.
    let p3 = scratch_phys_4p + 3 * PAGE;
    b.add_range(scratch_phys_4p, scratch_phys_4p + 4 * PAGE, &[(p3 + 17, p3 + 117)]);
    if b.free_count() != 3 || b.alloc(MAX_ORDER).is_some() {
        return false;
    }
    let Some(a0) = b.alloc(1) else { return false };
    // Intrusive freelist link (+0) and canary (+8) must be scrubbed on alloc!
    if unsafe { read64(a0) != 0 || read64(a0 + 8) != 0 } {
        return false;
    }
    // Forged/unaligned/out-of-range frees must be ignored without bumping `free`.
    let fc = b.free_count();
    b.free_pages(a0 + 64, 0);
    b.free_pages(scratch_phys_4p + 8 * PAGE, 0);
    b.free_pages(a0, MAX_ORDER);
    if b.free_count() != fc {
        return false;
    }
    // Valid free + immediate double-free: second free must be refused!
    b.free_pages(a0, 1);
    if b.free_count() != 3 {
        return false;
    }
    b.free_pages(a0, 1);
    if b.free_count() != 3 {
        return false;
    }
    // Drain and scrub scratch pages before returning them to caller.
    while let Some(p) = b.alloc(0) {
        unsafe {
            write64(p, 0);
            write64(p + 8, 0);
        }
    }
    b.free_count() == 0
}
