# Rustux CVE ledger

Every CVE checked against Rustux so far, with the unit/rung
that covers it and the verdict. GENERATED from
`docs/cve-matrix.md` by `tools/cve-ledger.py` — do not edit
by hand; append to the matrix and regenerate.

**1018 unique CVEs recorded.**

## klib ports

| CVE | Unit | Class | Verdict |
|---|---|---|---|
| CVE-2014-3631 | `assoc_array` | `assoc_array_gc` NULL deref, public exploit | **fixed-in-base** (merged 3.16.3) |
| CVE-2017-12193 | `assoc_array` | `assoc_array_insert_into_terminal_node` node-split NULL deref (keyctl) | **fixed-in-base** (merged 4.13.11; base is 7.4-rc3) |
| CVE-2022-49152 | `xarray` | `xas_create_range()` with multi-order entry | **fixed-in-base** — port carries sib-adjusted index/offset before `xas_create` (`klib/src/xarray.rs:1134-1137`) |
| CVE-2023-28772 | `seqbuf` | `seq_buf_putmem_hex` buffer overflow | **fixed-in-base** — port has bounded 8-byte chunks + `min()` + overflow check (`klib/src/seqbuf.rs:280`) |
| CVE-2023-54135 | `maple_tree` | `mas_wr_end_piv()` pivot-array OOB | **fixed-in-base** — verified `<` bound check present at `ports/lib-maple-tree/maple_tree.c:3333` and in `klib/src/maple_tree.rs` |
| CVE-2024-36891 | `maple_tree` | `mas_empty_area_rev()` NULL deref | **fixed-in-base** (merged v6.10) |
| CVE-2024-50200 | `maple_tree` | Spanning-store tree corruption, "since inception" | **fixed-in-base** — port mirrors post-rewrite `cp_leaf_init`/`spanning_data`/`multi_src_setup`/`mas_wmb_replace` structure, which supersedes the vulnerable `ma… |
| CVE-2024-56763 | `bitmap` | `bitmap_parselist` NULL deref / `bitmap_parse_user` bad count | **n/a** — parse helpers not ported; flag for review if ever added |
| CVE-2024-58042 | `rhashtable` | Growth-check deadlock under rht lock | **fixed-in-base** (design note: our sequential model has no workqueue; revisit if concurrency added) |
| CVE-2025-38364 | `maple_tree` | `mas_preallocate()` MA_STATE_PREALLOC flag | **fixed-in-base** (merged ~v6.16) |
| CVE-2025-39887 | `bitmap` | `bitmap_parselist` NULL deref / `bitmap_parse_user` bad count | **n/a** — parse helpers not ported; flag for review if ever added |
| CVE-2026-64563 | `rhashtable` | Stale `iter->p` on walk restart → UAF in `rhashtable_walk_next` | **fixed in port** — `walk_start_check` clears `iters[k].p = 0` on the `wtbl == 0` restart path (`klib/src/rhashtable.rs:1575`) |

## kernel features / rungs

| CVE | Feature / rung | Verdict |
|---|---|---|
| CVE-2001-0317 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2001-0328 | demo gating + tcp isn | demos stripped from non-demo builds (verified via binary string scan) — closes NV-40-1/41-1/43-2; ISN now siphash(4-tuple,time,boot-key) per secure_tcp_seq — closes NV-43-1; resid… |
| CVE-2001-1384 | run-418 | fixed in-tree — every ptrace request re-validates the uid pair after the tracer-ownership check and before INTERRUPT/KILL/peek/poke/resume (`me.uid != 0 && me.uid != target.uid` E… |
| CVE-2001-1384 | run-422 | proof-completed in-tree — the SEIZE+file-flag choreography now validates end-to-end: victim drops to uid 1000 via `setresuid(1000,1000,0)`, the same-uid tracer `PTRACE_SEIZE`s suc… |
| CVE-2001-1384 | run-422 | proof-completed in-tree — the SEIZE+file-flag choreography now validates end-to-end: victim drops to uid 1000 via `setresuid(1000,1000,0)`, the same-uid tracer `PTRACE_SEIZE`s suc… |
| CVE-2001-1384 | run-422 | proof-completed in-tree — the SEIZE+file-flag choreography now validates end-to-end: victim drops to uid 1000 via `setresuid(1000,1000,0)`, the same-uid tracer `PTRACE_SEIZE`s suc… |
| CVE-2002-1571 | run-524 | fixed in-tree — ProcEnt::NetDir/NetFile + PROC_NFILES{arp,dev,route}; DEV_STATS per-ifindex counters at driver choke points (rx drains, tx_once/net_tx, LO_Q+lo_drain); route mirro… |
| CVE-2004-0001 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2004-0997 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2004-1070 | PT_INTERP dynamic ELF: Elf::interp() (first-PT_INTERP-only, absolute NUL path bounded 4Ki… | RUN-TIME BUG CAUGHT BY REAL ld.so: glibc ld.so dedupes shared objects by (st_dev,st_ino) — sys_fstat reported ino=0 for every cpio member, so libc.so.6 aliased ld.so's own object,… |
| CVE-2004-1070 | real-binary ABI: fs_base+arch_prctl, exec initial stack (argc/argv/envp/auxv), writev/rea… | argv==NULL discipline applied (49264): argc==0 gets the binary name as argv0 (stronger than upstream's empty string -- same "never argc<1" contract glibc relies on); exec argv/env… |
| CVE-2004-1070 | ring-3 userspace (elf/user/syscall) | every phdr field validated before use (2004-1070/71/72 class: checked mul/add on all extents, filesz<=memsz, file+VA ranges bounded, entry confined to user PML4 slots 128-255); ke… |
| CVE-2004-1071 | ring-3 userspace (elf/user/syscall) | every phdr field validated before use (2004-1070/71/72 class: checked mul/add on all extents, filesz<=memsz, file+VA ranges bounded, entry confined to user PML4 slots 128-255); ke… |
| CVE-2004-1072 | PT_INTERP dynamic ELF: Elf::interp() (first-PT_INTERP-only, absolute NUL path bounded 4Ki… | RUN-TIME BUG CAUGHT BY REAL ld.so: glibc ld.so dedupes shared objects by (st_dev,st_ino) — sys_fstat reported ino=0 for every cpio member, so libc.so.6 aliased ld.so's own object,… |
| CVE-2004-1072 | ring-3 userspace (elf/user/syscall) | every phdr field validated before use (2004-1070/71/72 class: checked mul/add on all extents, filesz<=memsz, file+VA ranges bounded, entry confined to user PML4 slots 128-255); ke… |
| CVE-2005-0756 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2005-1763 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2005-1765 | run-514 | fixed in-tree — 11 dispatch arms reuse native impls (numbers coincide per syscall_32.tbl); 453 map_shadow_stack stays ENOSYS (no CET); older gaps surveyed = deliberate (obsolete A… |
| CVE-2005-2098 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2005-2098 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2005-2194 | TCP sockets: socket/bind/listen/connect/accept + stream send/recv over loopback | ISN = siphash(4-tuple,rdtsc,boot-key) per isn_key; accept mints a DISTINCT conn slot (no listener-clone UAF, 99116 class); listener keeps no stale conn errors (90138); data-offset… |
| CVE-2005-2800 | run-523 | fixed in-tree — PROC_GFILES 8->13 with partitions/diskstats/buddyinfo/interrupts/softirqs backed by real counters: Buddy.order_free per-order tracking, apic IRQ_COUNT per-vector,… |
| CVE-2005-2800 | run-528 | fixed in-tree — PROC_NFILES{tcp,udp} with upstream-verified seq_show formats (tcp_ipv4.c get_tcp4_sock 22-field, udp.c udp4_format_sock 16-field); src is 0.0.0.0 while wildcard-bo… |
| CVE-2005-3271 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2005-3783 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2005-3805 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2006-0454 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2006-0454 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2006-0744 | execve image replacement | user rip round-trips SAVED_UIP so sysret can be redirected; canonicality holds — only stub (CPU-saved rip) and exec_return (elf-bounded entry) write it; ZERO_CTX gives exec'd imag… |
| CVE-2006-0744 | fork/wait4/getpid + full-ctx syscall stub | eager deep copy of user space — no COW, so the 5195 COW-breakage race class is structurally absent; child ctx = parent syscall UCtx with rax=0, parent gets pid (user-only regs, no… |
| CVE-2006-0744 | run-391 | fixed in-tree — unified `fix_user_rflags` (`IF \ |
| CVE-2006-0744 | syscall reg preservation + boundary selftest | stub now saves/restores the full Windows-volatile set (rdx/rsi/r8-r10) so syscall clobbers only rax/rcx/r11 per Linux ABI; sysret rcx is CPU-saved rip, canonical by construction (… |
| CVE-2006-1056 | per-task FPU/SSE (eager fxsave/fxrstor in the context switch) | eager save+restore at every switch -- LazyFP's lazy-restore speculation class n/a by design; INIT_FX is a post-fninit capture so every task starts from a clean FPU image, exec res… |
| CVE-2006-1056 | per-task FPU/SSE (eager fxsave/fxrstor in the context switch) | eager save+restore at every switch -- LazyFP's lazy-restore speculation class n/a by design; INIT_FX is a post-fninit capture so every task starts from a clean FPU image, exec res… |
| CVE-2006-1522 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2006-1522 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2006-2629 | run-542 | fixed in-tree — smp.rs INIT-SIPI-SIPI bring-up: MADT proc ids -> acpi::madt().procs (bounded 8), xAPIC/x2APIC ICR senders in apic.rs, 16->32->64 trampoline blob in .smptram DATA s… |
| CVE-2006-6921 | interactive tty/bash rung: UART RX -> tty ldisc serial input path, /dev/tty ctty open (si… | run-64 scoped audit: 0 confirmed. nfds capped at FD_SETSIZE 1024 (safer than the unbounded bitmap read on Linux; divergence only for non-glibc oversized sets); every fd_set/sigset… |
| CVE-2006-6921 | process groups + sessions + job control: Task.pgid/sid/did_exec, TaskState::Stopped, Wait… | run-63 scoped audit: 4 confirmed all fixed — (c1) no-runnable teardown/hang: Stopped made "no runnable != run over" false, and hlt-idle kernel frames skipped poll_expire/rx_drain/… |
| CVE-2006-6921 | process groups + sessions + job control: Task.pgid/sid/did_exec, TaskState::Stopped, Wait… | run-63 scoped audit: 4 confirmed all fixed — (c1) no-runnable teardown/hang: Stopped made "no runnable != run over" false, and hlt-idle kernel frames skipped poll_expire/rx_drain/… |
| CVE-2006-7051 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2007-3848 | PR_SET_PDEATHSIG / PR_GET_PDEATHSIG — parent-death signal posted when the real parent THR… |  |
| CVE-2007-4573 | ia32 compat foundation: ELFCLASS32/EM_386 static ELF32 loading + IA-32e compat-mode execu… |  |
| CVE-2007-4573 | physmap rung: supervisor mirror of all phys RAM at PML4 slot 256 (0xFFFF_8000_0000_0000)… | PRESENT\ |
| CVE-2007-4774 | run-516 | fixed in-tree — signal() BSD install on SigTab (SA_RESETHAND\ |
| CVE-2007-5497 | installed-apt rung: glibc DNS/NSS chain shipped (libnss_dns/libnss_files/libresolv + etc/… |  |
| CVE-2008-1294 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2008-1294 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2008-1367 | run-390 | fixed in-tree — `cld` before Rust calls in `dispatch`, `sched_dispatch`, `syscall_entry`, and `int80_entry` (preserving user `DF` in `TrapFrame`/`UCtx`); `MSR_SFMASK` widened to `… |
| CVE-2008-2365 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2008-3527 | run-540 | fixed in-tree — prebuilt prelinked vdso.so (RX+RW LOADs, phdr-patched so headers sit inside first LOAD for glibc l_addr=0) mapped via map_loads at 0x7f80_0000_0000, per-task RO vv… |
| CVE-2008-3534 | writable file layer: VFile/Ram OFDs (O_CREAT/O_EXCL/O_TRUNC/O_APPEND), write/read/pread/l… | self-review catches FIXED pre-commit: write(fd,buf,0) at pos>len allocated+extended the file (now early-0 like Linux); fd_pread on an empty VFile took null.add(0) (now n==0 early… |
| CVE-2008-3890 | run-390 | fixed in-tree — `cld` before Rust calls in `dispatch`, `sched_dispatch`, `syscall_entry`, and `int80_entry` (preserving user `DF` in `TrapFrame`/`UCtx`); `MSR_SFMASK` widened to `… |
| CVE-2009-0031 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2009-0031 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2009-0835 | run-404 | CVE-2009-0835 (Linux x86_64 `seccomp` 32/64-bit syscall architecture bypass), CVE-2022-50661 & CVE-2025-21834 (`seccomp` filter lifecycle), CVE-2024-56695 (kernel stack overflow) |
| CVE-2009-1385 | UDP sockets: socket/bind/sendto/recvfrom + live RX path | sockaddr_in is fully zeroed before fields (47597 uninit-struct class structurally absent); synchronous endpoint teardown at last-fd-close — no deferred-cleanup UAF (56642 n/a); rx… |
| CVE-2009-1385 | `e1000` RX | **mitigated** — device-written `sta`/`len` now validated (EOP required, `14 <= len <= RX_BUF`) before any buffer read; repost-and-drop on violation |
| CVE-2009-1385 | run-385 | fixed in-tree — forced `PSDT = 0` and zeroed `MPTR` + `PRP2` in `nvme::passthrough`, gated `BAR1` on `bar & 6 == 4` in `nvme` & `e1000`, added checked/saturating NVMe sector math,… |
| CVE-2009-1385 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2009-1385 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2009-1385 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2009-1388 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2009-1527 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2009-1527 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2009-2649 | install prompt/eject + read-cap split + ATA recovery: demomenu verifies, ATAPI-ejects /de… |  |
| CVE-2009-2767 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2009-2847 | run-540 | fixed in-tree — prebuilt prelinked vdso.so (RX+RW LOADs, phdr-patched so headers sit inside first LOAD for glibc l_addr=0) mapped via map_loads at 0x7f80_0000_0000, per-task RO vv… |
| CVE-2009-2848 | process lifecycle: clone(56) fork-subset + SETTID writes, rt_sigprocmask(14) real sigmask… | RUN-TIME BUG CAUGHT BY REVIEW: translate/translate_r walked ANY va through the task pml4 -- which shares kernel upper-half slots by reference -- so a user-controlled VA reached ke… |
| CVE-2009-3624 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2009-3624 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2009-4536 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2009-4536 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2009-4538 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2009-4538 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2010-0741 | virtio-net datapath rung: virtio.rs refactored to a shared Vq split-ring (blk+net); net_i… |  |
| CVE-2010-0741 | virtio-net datapath rung: virtio.rs refactored to a shared Vq split-ring (blk+net); net_i… |  |
| CVE-2010-1437 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2010-1437 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2010-2071 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2010-2071 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2010-2960 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2010-2960 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2010-2962 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2010-2962 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2010-3066 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2010-3067 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2010-3081 | ia32 compat foundation: ELFCLASS32/EM_386 static ELF32 loading + IA-32e compat-mode execu… |  |
| CVE-2010-3081 | physmap rung: supervisor mirror of all phys RAM at PML4 slot 256 (0xFFFF_8000_0000_0000)… | PRESENT\ |
| CVE-2010-3301 | ia32 compat foundation: ELFCLASS32/EM_386 static ELF32 loading + IA-32e compat-mode execu… |  |
| CVE-2010-3301 | physmap rung: supervisor mirror of all phys RAM at PML4 slot 256 (0xFFFF_8000_0000_0000)… | PRESENT\ |
| CVE-2010-3698 | modify_ldt(154): real per-task LDT — GDT grows to 14 slots (12-13 = 16-byte LDT system de… |  |
| CVE-2010-3698 | modify_ldt(154): real per-task LDT — GDT grows to 14 slots (12-13 = 16-byte LDT system de… |  |
| CVE-2010-3698 | run-341 stall-flake fix — per-task ds/es save/restore on every switch path (PRE-EXISTING… |  |
| CVE-2010-3698 | run-341 stall-flake fix — per-task ds/es save/restore on every switch path (PRE-EXISTING… |  |
| CVE-2010-3698 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2010-3698 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2010-4083 | run-402 | fixed in-tree — `sem_id_resolve_ns(a.semid, ns)` + `sem_undo_all(cpid, cipci)` in `exit_bookkeeping_body` before `release_ipc` & `wait4` wake; `ipcns_purge(i)` reclaiming `SHMSEGS… |
| CVE-2010-5328 | process groups + sessions + job control: Task.pgid/sid/did_exec, TaskState::Stopped, Wait… | run-63 scoped audit: 4 confirmed all fixed — (c1) no-runnable teardown/hang: Stopped made "no runnable != run over" false, and hlt-idle kernel frames skipped poll_expire/rx_drain/… |
| CVE-2011-1020 | procfs breadth 2: fd/fdinfo dirs + fd-link share-open, exe/cwd/root links, statm/environ/… | 1020 n/a by construction: Rustux has no uids/setuid/credentials — no privilege boundary exists for the missing check to cross; single-tenant, all tasks already see all files. Shar… |
| CVE-2011-1020 | run-416 | fixed in-tree — `proc_task_access` (the run-408 ptrace_may_access simplification: uid 0 or same effective uid) gates sensitive rendered-leaf opens (`environ`/`io`/`wchan`/`exe`) i… |
| CVE-2011-1020 | run-417 | fixed in-tree — `proc_fd_dir_slot` recognizes exactly the `proc/<pid>/fd` and `proc/<pid>/fdinfo` directory shapes through the same strictly-decimal/self/vpid-aware `proc_pid_slot… |
| CVE-2011-1082 | epoll EPOLLET+EPOLLONESHOT (depth rung — syscall surface already wired): the documented "… |  |
| CVE-2011-1082 | epoll EPOLLET+EPOLLONESHOT (depth rung — syscall surface already wired): the documented "… |  |
| CVE-2011-1083 | epoll EPOLLET+EPOLLONESHOT (depth rung — syscall surface already wired): the documented "… |  |
| CVE-2011-1479 | inotify: init/init1/add_watch/rm_watch + path-keyed watch table, dir vs self event routin… |  |
| CVE-2011-1577 | GPT-partition rung: protective-MBR 0xEE detect -> gpt_scan parses the LBA-1 header (EFI P… |  |
| CVE-2011-1577 | GPT-partition rung: protective-MBR 0xEE detect -> gpt_scan parses the LBA-1 header (EFI P… |  |
| CVE-2011-1577 | run-400 | fixed in-tree — enforced `MyLBA == 1`, power-of-2 `esz` `128..=1024` over a 1024B buffer, `first_usable >= 2`, `elba` disjoint from usable LBAs, MBR `start >= 1` + checked math, p… |
| CVE-2011-1776 | GPT-partition rung: protective-MBR 0xEE detect -> gpt_scan parses the LBA-1 header (EFI P… |  |
| CVE-2011-1776 | GPT-partition rung: protective-MBR 0xEE detect -> gpt_scan parses the LBA-1 header (EFI P… |  |
| CVE-2011-1776 | run-400 | fixed in-tree — enforced `MyLBA == 1`, power-of-2 `esz` `128..=1024` over a 1024B buffer, `first_usable >= 2`, `elba` disjoint from usable LBAs, MBR `start >= 1` + checked math, p… |
| CVE-2011-2184 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2011-2184 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2011-2689 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2011-2689 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2011-2707 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2011-4127 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2011-4127 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2012-0056 | run-428 |  |
| CVE-2012-0058 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2012-0217 | ia32 compat foundation: ELFCLASS32/EM_386 static ELF32 loading + IA-32e compat-mode execu… |  |
| CVE-2012-0217 | physmap rung: supervisor mirror of all phys RAM at PML4 slot 256 (0xFFFF_8000_0000_0000)… | PRESENT\ |
| CVE-2012-0217 | run-390 | fixed in-tree — `cld` before Rust calls in `dispatch`, `sched_dispatch`, `syscall_entry`, and `int80_entry` (preserving user `DF` in `TrapFrame`/`UCtx`); `MSR_SFMASK` widened to `… |
| CVE-2012-0217 | run-555 | fixed in-tree — all entry statics per-cpu arrays, 9 hardcoded LSTAR stubs join shared body, int80/sched_launch/user_terminate/kframe_yield rdmsr-index inline, pick_next reap guard… |
| CVE-2012-1172 | File handles (name_to_handle_at 303 / open_by_handle_at 304): struct file_handle ABI {byt… |  |
| CVE-2012-2127 | run-523 | fixed in-tree — PROC_GFILES 8->13 with partitions/diskstats/buddyinfo/interrupts/softirqs backed by real counters: Buddy.order_free per-order tracking, apic IRQ_COUNT per-vector,… |
| CVE-2012-2127 | run-526 | fixed in-tree — ProcEnt::ThreadSelf + proc_parse thread-self/{leaf} arms resolving to Task(CUR_I); dir_exists/is_file/lstat-S_IFLNK/stat-dir/open-Dir/proc_link_target "/proc/<tgid… |
| CVE-2012-2127 | run-528 | fixed in-tree — PROC_NFILES{tcp,udp} with upstream-verified seq_show formats (tcp_ipv4.c get_tcp4_sock 22-field, udp.c udp4_format_sock 16-field); src is 0.0.0.0 while wildcard-bo… |
| CVE-2012-3375 | epoll EPOLLET+EPOLLONESHOT (depth rung — syscall surface already wired): the documented "… |  |
| CVE-2012-4542 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2012-4542 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2012-6701 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2013-0871 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2013-1427 | run-392 | fixed in-tree — per-run `0700` `mktemp -d` directories (`EXIT`-cleaned) for QMP/HVC sockets, logs, and `cdroot`, `600`-cycle feeder windows in `hvcfeed.py` & `kbdfeed.py`, and `&… |
| CVE-2013-1792 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2013-1792 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2013-1959 | run-370 |  |
| CVE-2013-1959 | run-409 | fixed in-tree — `uid == 0` `EPERM` gates on `clock_settime`/`settimeofday` (`CAP_SYS_TIME`) + `sethostname`/`setdomainname`/`fsconfig`/`fsmount` (`CAP_SYS_ADMIN`, at use time acro… |
| CVE-2013-1959 | run-410 | fixed in-tree — `Task` gains `ruid`/`suid` with fork/clone inheritance and exec `suid = euid` snapshot, root `setuid` rewrites r/e/s while non-root may only reach its own r/e/s va… |
| CVE-2013-2094 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2013-2094 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2013-2094 | run-493 | fixed in-tree — statfs_path/sys_fstatfs compat:bool -> fmt:u8 (0=native 120B, 1=i386 statfs 64B, 2=statfs64 packed 84B); all mount-API nrs unified across ABIs reuse the same path-… |
| CVE-2013-2094 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2013-2094 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2013-2164 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2013-2164 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2013-4259 | run-392 | fixed in-tree — per-run `0700` `mktemp -d` directories (`EXIT`-cleaned) for QMP/HVC sockets, logs, and `cdroot`, `600`-cycle feeder windows in `hvcfeed.py` & `kbdfeed.py`, and `&… |
| CVE-2013-7026 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2013-7026 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2013-7348 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2013-7446 | epoll EPOLLET+EPOLLONESHOT (depth rung — syscall surface already wired): the documented "… |  |
| CVE-2013-7446 | epoll: create(213)/create1(291)/ctl(233)/wait(232)/pwait(281) — interest pins OFD index (… | all n/a by construction: single-threaded kernel so no refcount-under-lock; interests pin OFD indices validated per scan and purged at OFD teardown (no dangling epitem); fixed-slot… |
| CVE-2014-0102 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2014-0102 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2014-0196 | TOSTOP + SIGTTOU tty write gate: tty_tostop_gate() in sys_write's console arm — backgroun… | run-65 scoped audit: 0 confirmed — irq_save single-threaded critical section kills the TOCTOU class; SIGTTOU-storm DoS bounded (one TASKS sweep + one kill_pgrp sweep per gated wri… |
| CVE-2014-0196 | pty open-count accounting hardening — the documented run-138 flake family root-caused and… | fd-table/vfile identity-confusion class (an index into the wrong table row reaching a lifecycle op — the flatten().position() class; CLOSED: both remaining sites converted, commen… |
| CVE-2014-0196 | run-435 | fixed in-tree — sigio_scan on inotify event-queue pushes (queued + overflow) and fanotify group pushes, pty Dev ends via sigio_pty_ring inside pipe_wake_dir (settled both-directio… |
| CVE-2014-0196 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2014-0196 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2014-0196 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2014-0196 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2014-0196 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2014-0196 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2014-0206 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2014-1895 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2014-2383 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2014-2851 | run-687 | not-applicable by architecture + protected in-tree — CVE-2019-11478 class (TCP retransmit-queue memory exhaustion): no SACK/reassembly fragmentation exists; send memory is a fixed… |
| CVE-2014-2851 | run-687 | not-applicable by architecture + protected in-tree — CVE-2019-11478 class (TCP retransmit-queue memory exhaustion): no SACK/reassembly fragmentation exists; send memory is a fixed… |
| CVE-2014-2851 | run-687 | not-applicable by architecture + protected in-tree — CVE-2019-11478 class (TCP retransmit-queue memory exhaustion): no SACK/reassembly fragmentation exists; send memory is a fixed… |
| CVE-2014-3000 | run-698 | structurally immune — CVE-2018-6922 FreeBSD SegmentSmack analog (linear-growth reassembly CPU DoS): fixed 4-cell bounded O(4) queue, no unbounded growth exists; CVE-2014-3000 queu… |
| CVE-2014-3000 | run-698 | structurally immune — CVE-2018-6922 FreeBSD SegmentSmack analog (linear-growth reassembly CPU DoS): fixed 4-cell bounded O(4) queue, no unbounded growth exists; CVE-2014-3000 queu… |
| CVE-2014-3153 | CLOCK_REALTIME absolute-deadline semantics — four ABI sites accepted CLOCK_REALTIME then… |  |
| CVE-2014-3153 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2014-3153 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2014-3153 | real dpkg -i end-to-end: fcntl/flock POSIX+OFD byte-range locks (FLockReq table MAX_FLOCK… |  |
| CVE-2014-3631 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2014-4699 | run-390 | fixed in-tree — `cld` before Rust calls in `dispatch`, `sched_dispatch`, `syscall_entry`, and `int80_entry` (preserving user `DF` in `TrapFrame`/`UCtx`); `MSR_SFMASK` widened to `… |
| CVE-2014-4699 | run-391 | fixed in-tree — unified `fix_user_rflags` (`IF \ |
| CVE-2014-4699 | run-555 | fixed in-tree — all entry statics per-cpu arrays, 9 hardcoded LSTAR stubs join shared body, int80/sched_launch/user_terminate/kframe_yield rdmsr-index inline, pick_next reap guard… |
| CVE-2014-8989 | run-433 |  |
| CVE-2014-8989 | run-433 |  |
| CVE-2014-8989 | run-608 | fixed in-tree — the rung + gate fixes in 64b47742: ProcMap struct + PROC_MAP_NONE moved out of enum FdKind; sys_unshare dup owner args (t.userni, the fork paths' convention); fd_w… |
| CVE-2014-8989 | run-608 | fixed in-tree — the rung + gate fixes in 64b47742: ProcMap struct + PROC_MAP_NONE moved out of enum FdKind; sys_unshare dup owner args (t.userni, the fork paths' convention); fd_w… |
| CVE-2014-9090 | run-341 stall-flake fix — per-task ds/es save/restore on every switch path (PRE-EXISTING… |  |
| CVE-2014-9090 | run-341 stall-flake fix — per-task ds/es save/restore on every switch path (PRE-EXISTING… |  |
| CVE-2014-9090 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2014-9090 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2014-9322 | busybox real-binary rootfs rung: signal-restorer sigframe (SIGTRAMP user-RX page + [resto… | RUN-TIME BUG CAUGHT BY REAL BINARY: the old [signo][UCtx] frame made a normal-returning C handler ret into signo=17 (SIGCHLD) -> rip=0x11 crash in every busybox pipeline child — g… |
| CVE-2014-9322 | fault-driven signals (catchable SIGSEGV/SIGILL/SIGFPE/SIGBUS/SIGTRAP) | interrupted UCtx is CPU/stub-captured, never user-shaped; the sigframe is the same [signo][UCtx] format sigreturn already treats as hostile (cs/ss pinned, TF/NT/IOPL cleared, rip/… |
| CVE-2014-9322 | i386 TLS rung: set_thread_area (ia32 nr 243) + per-task GDT TLS slots — GDT grown to 12 s… |  |
| CVE-2014-9322 | ia32 signal frames rung: compat signal delivery — i386_sigframe_write builds [pretcode][s… | 0x200, and the frame range-checked before any read); restorer-injection class (a user-supplied restorer becoming an arbitrary resume address — sigaction32 never stores it; deliver… |
| CVE-2014-9322 | run-391 | fixed in-tree — unified `fix_user_rflags` (`IF \ |
| CVE-2014-9322 | signals: rt_sigaction/rt_sigreturn/kill + EINTR | frame = [signo][UCtx] pushed onto the task's own stack through its own tables; sigreturn treats it as hostile: cs=0x33/ss=0x2b pinned not restored, TF/NT/IOPL cleared, rip canonic… |
| CVE-2014-9585 | run-540 | fixed in-tree — prebuilt prelinked vdso.so (RX+RW LOADs, phdr-patched so headers sit inside first LOAD for glibc l_addr=0) mapped via map_loads at 0x7f80_0000_0000, per-task RO vv… |
| CVE-2014-9718 | AHCI command-header/PRDTL hardening — Command Header DW0 OR'd 1<<31 (a PRDT-DW3 bit) inst… |  |
| CVE-2015-0247 | installed-apt rung: glibc DNS/NSS chain shipped (libnss_dns/libnss_files/libresolv + etc/… |  |
| CVE-2015-1572 | installed-apt rung: glibc DNS/NSS chain shipped (libnss_dns/libnss_files/libresolv + etc/… |  |
| CVE-2015-1862 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2015-3290 | modify_ldt(154): real per-task LDT — GDT grows to 14 slots (12-13 = 16-byte LDT system de… |  |
| CVE-2015-3290 | modify_ldt(154): real per-task LDT — GDT grows to 14 slots (12-13 = 16-byte LDT system de… |  |
| CVE-2015-5157 | run-406 | fixed in-tree — routed `uffd_fill` writes through `mm::pmap(phys)`, enforced `checked_add` + non-zero page alignment + `<= USER_VA_HI` across all `UFFDIO_*` ioctls, rejected `flag… |
| CVE-2015-5364 | udp/dhcp (ipv4) | csum field zeroed before csum4 (CVE-2025-38432 fix shape); no MSG_PEEK/socket layer — 2016-10229 n/a; malformed csums dropped-and-reposted not error-looped (2015-5364/66 class abs… |
| CVE-2015-5366 | udp/dhcp (ipv4) | csum field zeroed before csum4 (CVE-2025-38432 fix shape); no MSG_PEEK/socket layer — 2016-10229 n/a; malformed csums dropped-and-reposted not error-looped (2015-5364/66 class abs… |
| CVE-2015-5706 | file-I/O ABI: openat(257)+dirfd int32 semantics, pread64(17), fcntl(72) FD flags, dup(32)… | RUN-TIME BUG CAUGHT BY THE REAL BINARY: glibc passes dirfd as a 32-bit int (mov edi,-100 zero-extends to 0xffffff9c) so a u64 compare vs sign-extended AT_FDCWD never matched -- ev… |
| CVE-2015-5706 | open(2)/openat(2) O_TMPFILE: unnamed-inode creates in the naming dir — O_TMPFILE_BIT=0o20… | tmpfile link-back / name-leak classes (CVE-2015-5706 path_openat UAF — absent: no dentry/inode split, unlinked vfiles are invisible to every lookup/getdents/link op and reclaimed… |
| CVE-2015-5706 | open(2)/openat(2) O_TMPFILE: unnamed-inode creates in the naming dir — O_TMPFILE_BIT=0o20… | tmpfile link-back / name-leak classes (CVE-2015-5706 path_openat UAF — absent: no dentry/inode split, unlinked vfiles are invisible to every lookup/getdents/link op and reclaimed… |
| CVE-2015-8830 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2015-8962 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2015-8962 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2015-9004 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2015-9004 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2015-9004 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2016-0728 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2016-0728 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2016-0728 | run-407 | fixed in-tree — `ring_writable` + full `POS\ |
| CVE-2016-10044 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2016-10044 | acct(163) + personality(135) + adjtimex(159) + clock_adjtime(305): BSD process accounting… |  |
| CVE-2016-10044 | acct(163) + personality(135) + adjtimex(159) + clock_adjtime(305): BSD process accounting… |  |
| CVE-2016-10229 | udp/dhcp (ipv4) | csum field zeroed before csum4 (CVE-2025-38432 fix shape); no MSG_PEEK/socket layer — 2016-10229 n/a; malformed csums dropped-and-reposted not error-looped (2015-5364/66 class abs… |
| CVE-2016-1981 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2016-1981 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2016-2053 | ports-asn1 | verbatim VM (op-length table, CONS-bit tag matching, short/long/indefinite lengths, cons/jump stacks, END_* repetition, action callbacks via C-ABI fn pointers); machines are REAL… |
| CVE-2016-5195 | fork/wait4/getpid + full-ctx syscall stub | eager deep copy of user space — no COW, so the 5195 COW-breakage race class is structurally absent; child ctx = parent syscall UCtx with rax=0, parent gets pid (user-only regs, no… |
| CVE-2016-5195 | run-665 | fixed in-tree — mm_each_sharer replicates every ledger mutation across all live sharers of the pml4 inside the five primitives (range_add/clip/compact/protect/seal) plus the inlin… |
| CVE-2016-5195 | run-665 | fixed in-tree — mm_each_sharer replicates every ledger mutation across all live sharers of the pml4 inside the five primitives (range_add/clip/compact/protect/seal) plus the inlin… |
| CVE-2016-5195 | run-665 | fixed in-tree — mm_each_sharer replicates every ledger mutation across all live sharers of the pml4 inside the five primitives (range_add/clip/compact/protect/seal) plus the inlin… |
| CVE-2016-5195 | run-665 | fixed in-tree — mm_each_sharer replicates every ledger mutation across all live sharers of the pml4 inside the five primitives (range_add/clip/compact/protect/seal) plus the inlin… |
| CVE-2016-5195 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2016-5195 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2016-5195 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2016-5195 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2016-5195 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2016-5195 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2016-5696 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2016-5728 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2016-6130 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2016-6753 | process groups + sessions + job control: Task.pgid/sid/did_exec, TaskState::Stopped, Wait… | run-63 scoped audit: 4 confirmed all fixed — (c1) no-runnable teardown/hang: Stopped made "no runnable != run over" false, and hlt-idle kernel frames skipped poll_expire/rx_drain/… |
| CVE-2016-6786 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2016-6786 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2016-6786 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2016-7911 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2016-7911 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2016-7914 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2016-8399 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2016-8399 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2016-8399 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2016-8655 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2016-8655 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2016-8655 | real Debian apt-get install end-to-end: aptprobe run() children now execve with PATH envp… |  |
| CVE-2016-8655 | real Debian apt-get update over slirp: aptprobe solo-initrd stages /etc/apt+/var layout +… |  |
| CVE-2016-8826 | nvdriver-m2-msix |  |
| CVE-2017-1000111 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2017-1000255 | SA_RESTART syscall-restart semantics (depth rung — flag was stored but never honored): bl… |  |
| CVE-2017-1000255 | SA_RESTART syscall-restart semantics (depth rung — flag was stored but never honored): bl… |  |
| CVE-2017-1000255 | sigaltstack+NR-fix rung (131/274/164/306/316): NR_RENAMEAT2 was misnumbered 276 (tee) — r… |  |
| CVE-2017-1000255 | sigaltstack+NR-fix rung (131/274/164/306/316): NR_RENAMEAT2 was misnumbered 276 (tee) — r… |  |
| CVE-2017-1000255 | signal-delivery regression + installed-boot chain rung: 9c167cc (ia32 pipe2) accidentally… |  |
| CVE-2017-1000255 | signals: rt_sigaction/rt_sigreturn/kill + EINTR | frame = [signo][UCtx] pushed onto the task's own stack through its own tables; sigreturn treats it as hostile: cs=0x33/ss=0x2b pinned not restored, TF/NT/IOPL cleared, rip canonic… |
| CVE-2017-1000364 | NT process objects + CreateProcessA: NT_PROCS ledger (tgid/refs/state/exit), NTH_PROCESS… |  |
| CVE-2017-1000365 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2017-1000365 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2017-1000365 | real dpkg -i end-to-end: fcntl/flock POSIX+OFD byte-range locks (FLockReq table MAX_FLOCK… |  |
| CVE-2017-1000410 | statx(2) syscall NR 332: sys_statx (flags EINVAL on unknown AT_* bits incl AT_SYMLINK_FOL… |  |
| CVE-2017-11176 | POSIX message queues (mq_open 240 / mq_unlink 241 / mq_timedsend 242 / mq_timedreceive 24… |  |
| CVE-2017-11176 | POSIX message queues (mq_open 240 / mq_unlink 241 / mq_timedsend 242 / mq_timedreceive 24… |  |
| CVE-2017-11176 | run-497 | fixed in-tree — mq_named uses slot-index form iter().position() over Option items (same pattern as documented VFILES/pty sites); only remaining flatten().position() slot-index ins… |
| CVE-2017-12193 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2017-14489 | real CRT-linked MinGW .exe: STUB_DATA_VA writable thunk-state page (argv/envp/fake FILE[]… |  |
| CVE-2017-14489 | run-342 syscall tail — msgrcv MSG_COPY + NUMA pair (move_pages 279 / migrate_pages 256) +… |  |
| CVE-2017-14954 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2017-14954 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2017-17053 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2017-17053 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2017-18221 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2017-18221 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2017-18270 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2017-18270 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2017-18344 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2017-18344 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2017-4915 | run-541 | fixed in-tree — sound.rs card/PCM registry + static minor scheme; virtio-snd modern probe (PCM_INFO stream fold per HDA nid); dev_init mints controlC/pcmC nodes for probed streams… |
| CVE-2017-4915 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2017-4915 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2017-5226 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2017-5226 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2017-5226 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2017-5226 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2017-5426 | seccomp(317) + prctl arms (PR_GET_SECCOMP 21 / PR_SET_SECCOMP 22 / PR_SET_NO_NEW_PRIVS 38… |  |
| CVE-2017-6001 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2017-6001 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2017-6001 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2017-7308 | run-374 | fixed in-tree — `cpu::init` probes `CPUID.(EAX=7,ECX=0)` (`max_leaf >= 7`) and arms `CR4.SMEP` (bit 20) + `CR4.UMIP` (bit 11); `+smep,+umip` enabled across `Makefile` QEMU targets… |
| CVE-2017-7472 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2017-7472 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2017-7558 | real GNU bash 5.2 (dynamic, +libtinfo second DT_NEEDED — ld.so's first multi-library reso… | sockaddr-leak class structurally absent: sock_name copies min(*addrlen,16) bytes of a sockaddr_in built by sockaddr_in() which zero-fills all 16 before writing fields — every copi… |
| CVE-2017-7616 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2017-7616 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2017-9687 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2017-9687 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2018-1000199 | run-391 | fixed in-tree — unified `fix_user_rflags` (`IF \ |
| CVE-2018-1000200 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2018-1000200 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2018-1000204 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2018-1000204 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2018-10940 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2018-10940 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2018-12126 | AHCI command-header/PRDTL hardening — Command Header DW0 OR'd 1<<31 (a PRDT-DW3 bit) inst… |  |
| CVE-2018-12233 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2018-12233 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2018-1263 | sh-resolves-dash + initrd-integrity rung: /bin/sh is now real Debian dash on live AND ins… |  |
| CVE-2018-13405 | run-434 | credtest 7-check matrix: inheritance, control, propagation, grandchild, nonmember create, CVE gate (egid not victim gid), nonmember-dir-inherits — 0 failures |
| CVE-2018-13405 | run-434 | credtest 7-check matrix: inheritance, control, propagation, grandchild, nonmember create, CVE gate (egid not victim gid), nonmember-dir-inherits — 0 failures |
| CVE-2018-14634 | brk/mmap/munmap/mprotect: per-task VMA table + eager zeroed pages | VMA == ranges[] entry: gate, first-fit, and teardown share one truth, so a mapped page can never escape the syscall pointer gate; first-fit scans holes between entries (freed VA i… |
| CVE-2018-16658 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2018-18281 | NT process objects + CreateProcessA: NT_PROCS ledger (tgid/refs/state/exit), NTH_PROCESS… |  |
| CVE-2018-18397 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2018-18397 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2018-18559 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2018-18710 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2018-18955 | run-683 | fixed/protected in-tree — smp/IPI race class: callers BKL-serialized single-sender, early validation fixes wrong-target/self-IPI; livepatch/text-patching concurrency class: byte-a… |
| CVE-2018-18955 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2018-18955 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2018-18955 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2018-19824 | run-541 | fixed in-tree — sound.rs card/PCM registry + static minor scheme; virtio-snd modern probe (PCM_INFO stream fold per HDA nid); dev_init mints controlC/pcmC nodes for probed streams… |
| CVE-2018-19824 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2018-19824 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2018-20836 | run-542 | fixed in-tree — smp.rs INIT-SIPI-SIPI bring-up: MADT proc ids -> acpi::madt().procs (bounded 8), xAPIC/x2APIC ICR senders in apic.rs, 16->32->64 trampoline blob in .smptram DATA s… |
| CVE-2018-25032 | ports-inflate | verbatim state machine + canonical table construction (root/min/drop/sub-table chase, ENOUGH=2048 arena, LENS ENOUGH-MAXD cap, op&64 invalid markers), fixed tables generated from… |
| CVE-2018-3665 | FPU resume fix: resume_ctx lacked fxrstor | the tick/IRQ resume path set CUR_I/cr3/ctx but never restored the incoming task's fx image -- a timer switch left the PREVIOUS task's live xmm registers in the FPU, so a resuming… |
| CVE-2018-3665 | per-task FPU/SSE (eager fxsave/fxrstor in the context switch) | eager save+restore at every switch -- LazyFP's lazy-restore speculation class n/a by design; INIT_FX is a post-fninit capture so every task starts from a clean FPU image, exec res… |
| CVE-2018-3665 | real-binary ABI: fs_base+arch_prctl, exec initial stack (argc/argv/envp/auxv), writev/rea… | argv==NULL discipline applied (49264): argc==0 gets the binary name as argv0 (stronger than upstream's empty string -- same "never argc<1" contract glibc relies on); exec argv/env… |
| CVE-2018-5390 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2018-5390 | run-697 | structurally immune — fixed 4-cell bounded O(4) scans, no collapse/prune machinery exists (SegmentSmack class); horizon gate + farthest-cell eviction bound wire-driven cell pinning |
| CVE-2018-6003 | ports-asn1 | verbatim VM (op-length table, CONS-bit tag matching, short/long/indefinite lengths, cons/jump stacks, END_* repetition, action callbacks via C-ABI fn pointers); machines are REAL… |
| CVE-2018-6922 | run-698 | structurally immune — CVE-2018-6922 FreeBSD SegmentSmack analog (linear-growth reassembly CPU DoS): fixed 4-cell bounded O(4) queue, no unbounded growth exists; CVE-2014-3000 queu… |
| CVE-2018-6922 | run-698 | structurally immune — CVE-2018-6922 FreeBSD SegmentSmack analog (linear-growth reassembly CPU DoS): fixed 4-cell bounded O(4) queue, no unbounded growth exists; CVE-2014-3000 queu… |
| CVE-2018-7169 | run-431 |  |
| CVE-2018-7169 | run-431 |  |
| CVE-2018-8897 | per-task fault isolation (user exceptions kill the task) | a CPL3 exception on the task's own kstack (interrupt gate -> IF clear, no nested timer) kills the task with the bare-signo wstatus instead of halting the kernel — maps #BP/#DB->TR… |
| CVE-2018-8897 | run-380 | fixed in-tree — `load_data_sels` restores `wrmsr(MSR_GS_BASE, t.gs_base)` after `cpu::load_gs(...)` whenever `t.gs_sel == 0` (fixing all ~20 Windows PE32+ `.exe` tests while prese… |
| CVE-2018-9383 | ports-asn1 | verbatim VM (op-length table, CONS-bit tag matching, short/long/indefinite lengths, cons/jump stacks, END_* repetition, action callbacks via C-ABI fn pointers); machines are REAL… |
| CVE-2019-10063 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2019-10063 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2019-10063 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2019-10063 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2019-10125 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2019-11478 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2019-11478 | run-687 | not-applicable by architecture + protected in-tree — CVE-2019-11478 class (TCP retransmit-queue memory exhaustion): no SACK/reassembly fragmentation exists; send memory is a fixed… |
| CVE-2019-11478 | run-687 | not-applicable by architecture + protected in-tree — CVE-2019-11478 class (TCP retransmit-queue memory exhaustion): no SACK/reassembly fragmentation exists; send memory is a fixed… |
| CVE-2019-11478 | run-687 | not-applicable by architecture + protected in-tree — CVE-2019-11478 class (TCP retransmit-queue memory exhaustion): no SACK/reassembly fragmentation exists; send memory is a fixed… |
| CVE-2019-11810 | sigaltstack+NR-fix rung (131/274/164/306/316): NR_RENAMEAT2 was misnumbered 276 (tee) — r… |  |
| CVE-2019-11810 | sigaltstack+NR-fix rung (131/274/164/306/316): NR_RENAMEAT2 was misnumbered 276 (tee) — r… |  |
| CVE-2019-13233 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2019-13233 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2019-13272 | ptrace(101): the classic tracer subset — TRACEME, ATTACH(+reparent)/SEIZE, DETACH, CONT/K… |  |
| CVE-2019-13648 | SA_RESTART syscall-restart semantics (depth rung — flag was stored but never honored): bl… |  |
| CVE-2019-13648 | SA_RESTART syscall-restart semantics (depth rung — flag was stored but never honored): bl… |  |
| CVE-2019-13648 | signal-delivery regression + installed-boot chain rung: 9c167cc (ia32 pipe2) accidentally… |  |
| CVE-2019-14866 | run-571 | fixed in-tree — builder now fail-closed (dup/traversal/absolute/reserved names, odd argc, bad mode:, non-regular sources, >4 GiB filesize wrap, >256 MiB archive, gzip bomb, >256 B… |
| CVE-2019-20175 | AHCI command-header/PRDTL hardening — Command Header DW0 OR'd 1<<31 (a PRDT-DW3 bit) inst… |  |
| CVE-2019-3901 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2019-5094 | installed-apt rung: glibc DNS/NSS chain shipped (libnss_dns/libnss_files/libresolv + etc/… |  |
| CVE-2019-5188 | installed-apt rung: glibc DNS/NSS chain shipped (libnss_dns/libnss_files/libresolv + etc/… |  |
| CVE-2019-7303 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2019-7303 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2019-7303 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2019-7303 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2019-8998 | run-538 | fixed in-tree — PROC_GFILES+iomem emitting upstream %08llx-%08llx : name rows from the retained boot memory map; MapEnt gained a kind byte (RAM/ACPI_TBL/ACPI_NVS/PMEM/RESERVED) cl… |
| CVE-2019-9579 | File handles (name_to_handle_at 303 / open_by_handle_at 304): struct file_handle ABI {byt… |  |
| CVE-2019-9857 | fanotify_init(300)/fanotify_mark(301): bounded FAN_CLASS_NOTIF\ | permission-event lifetime classes (CVE-2026-89600 stack file_range UAF, CVE-2026-46150 cross-group mark bypass — absent: no permission classes exist, EOPNOTSUPP); mark-namespace d… |
| CVE-2020-10713 | legacy BIOS boot rung: Multiboot2 front end — kernel also builds for x86_64-unknown-none… |  |
| CVE-2020-10713 | run-574 | fixed in-tree — kernel/user/gptwrite.c: gpt_write() protective MBR + primary/backup GPT, ESP type C12A7328-… + Linux root 0FC63DAF-…, first usable 34 / last usable total-34, check… |
| CVE-2020-13753 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2020-13753 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2020-13753 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2020-13753 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2020-25221 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2020-25221 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2020-25284 | ATA PIO block driver + /dev/sda + live/install ISO: ata.rs polled LBA28 on the PIIX3 prim… |  |
| CVE-2020-25641 | loop-device rung: /dev/loop-control (misc 10:237, LOOP_CTL_GET_FREE 0x4C82 answers first… | window-bound class (off/lim saturating_sub+min — span<=backing); lifetime class (fixed in-run: OFD pin prevents VFile slot aliasing); recursion class (Dev backing EINVAL — no loop… |
| CVE-2020-25641 | loop-device rung: /dev/loop-control (misc 10:237, LOOP_CTL_GET_FREE 0x4C82 answers first… | window-bound class (off/lim saturating_sub+min — span<=backing); lifetime class (fixed in-run: OFD pin prevents VFile slot aliasing); recursion class (Dev backing EINVAL — no loop… |
| CVE-2020-29369 | brk/mmap/munmap/mprotect: per-task VMA table + eager zeroed pages | VMA == ranges[] entry: gate, first-fit, and teardown share one truth, so a mapped page can never escape the syscall pointer gate; first-fit scans holes between entries (freed VA i… |
| CVE-2020-29534 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2020-29534 | unshare(272) + modify_ldt(154) + pkey trio (329-331): unshare dissociates shared task tab… |  |
| CVE-2020-29661 | unconditional SIGTTOU gate on background TIOCSPGRP: run-91 gate core factored into shared… | 29661 n/a by construction: the Linux bug is a missing lock around a refcounted tty freed mid-jobctl-op; Rustux's console is a static singleton and pgrp/sid/FG_PGID are plain integ… |
| CVE-2020-8428 | run-673 | fixed in-tree — both UnixSend arm sites stage at syscall boundary; waker copies staged memory; exactly-once across waker/sweep/timeout/pend_one; seqpacket atomicity now structural |
| CVE-2020-8428 | run-673 | fixed in-tree — both UnixSend arm sites stage at syscall boundary; waker copies staged memory; exactly-once across waker/sweep/timeout/pend_one; seqpacket atomicity now structural |
| CVE-2021-0230 | run-539 | fixed in-tree — PROC_NFILES+snmp with upstream's six-section header+values layout; real AtomicU64 MIB counters at choke points (connect/passive-open/segment/retrans/rst/csum sites… |
| CVE-2021-20322 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2021-20322 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2021-22555 | run-381 | fixed in-tree — ChaCha20-seeded `SLAB_SECRET` (`next ^ secret ^ slot.swap_bytes()`), `PHYSMAP`+32B freelist head/next validation with corrupted-tail detachment, 64-bit `TAG_LIVE_S… |
| CVE-2021-22600 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2021-22600 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2021-32847 | modern-virtio-transport rung (non-transitional virtio-net): virtio.rs gains a second tran… | cap-parse class (CVE-2026-13216 device cap data -> OOB access — hardened in-run: no cap_len-driven copies exist, vendor caps parsed only at off<=0xe8 keeping field reads inside th… |
| CVE-2021-33574 | run-497 | fixed in-tree — mq_named uses slot-index form iter().position() over Option items (same pattern as documented VFILES/pty sites); only remaining flatten().position() slot-index ins… |
| CVE-2021-33909 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2021-33909 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2021-33909 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2021-3491 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2021-3640 | run-675 | all three holes closed structurally: vvar frame unregistered before free (ordering invariant shared with free_user_mappings); perf rings detached centrally in reap before mm_relea… |
| CVE-2021-3640 | run-675 | all three holes closed structurally: vvar frame unregistered before free (ordering invariant shared with free_user_mappings); perf rings detached centrally in reap before mm_relea… |
| CVE-2021-3759 | run-484 | fixed in-tree — compat param on all three ctl impls; compat_ipc_parse_version (IPC_64 0x100 stripped globally, STAT/SET+bit -> ENOSYS, _64 layouts deferred); compat STAT writes ol… |
| CVE-2021-3759 | run-485 | no CVE carrier — syscall-coverage rung; cve-now `sysv ipc compat syscall` sweep carried run-484's results (CVE-2021-3759 memcg-only, CVE-2022-49867 WWAN) — no new class |
| CVE-2021-3759 | run-489 | fixed in-tree — sys_ipc dispatch vs Linux ipc/syscall.c: SEMCTL arg read THROUGH ptr (NULL->EINVAL, u32 get_user), MSGRCV v0 ipc_kludge {msgp u32,msgtyp i32} vs v!=0 mtype=fifth,… |
| CVE-2021-4002 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-4002 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-4002 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-4002 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-4002 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-4002 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-4034 | shebang-exec rung: `#!` scripts all exec'd ENOENT — the shebang's absolute interp path ("… |  |
| CVE-2021-4083 | unix conn teardown order: unix_wake BEFORE the conn take() in unix_sock_close (a dead-slo… |  |
| CVE-2021-4197 | run-614 | audited: 0 confirmed, 0 fixed; name cap 32 ENAMETOOLONG, dot/dotdot/empty rejected, interface-file collision EEXIST, pids.max checked arithmetic capped u32::MAX, freeze EOPNOTSUPP… |
| CVE-2021-43267 | real Debian apt-get update over slirp: aptprobe solo-initrd stages /etc/apt+/var layout +… |  |
| CVE-2021-43975 | sigaltstack+NR-fix rung (131/274/164/306/316): NR_RENAMEAT2 was misnumbered 276 (tee) — r… |  |
| CVE-2021-43975 | sigaltstack+NR-fix rung (131/274/164/306/316): NR_RENAMEAT2 was misnumbered 276 (tee) — r… |  |
| CVE-2021-4440 | run-390 | fixed in-tree — `cld` before Rust calls in `dispatch`, `sched_dispatch`, `syscall_entry`, and `int80_entry` (preserving user `DF` in `TrapFrame`/`UCtx`); `MSR_SFMASK` widened to `… |
| CVE-2021-4440 | syscall reg preservation + boundary selftest | stub now saves/restores the full Windows-volatile set (rdx/rsi/r8-r10) so syscall clobbers only rax/rcx/r11 per Linux ABI; sysret rcx is CPU-saved rip, canonical by construction (… |
| CVE-2021-4440 | task abstraction + frame reclaim | per-task page tables + kmalloc'd syscall stack, initrd iterates as process table; teardown freeing designed-in: reap walks user PML4 slots 128-255 only, PHYS_MASK strips NX/flags… |
| CVE-2021-46960 | ports-errseq | verbatim bit arithmetic (SHIFT=12, SEEN=0x1000, MASK=0xfff, CTR_INC=0x2000); selftest covers set-clears-SEEN, ctr increments only when prior value was SEEN, WARN rejection (err=0,… |
| CVE-2021-47040 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2021-47044 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2021-47044 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2021-47044 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2021-47123 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2021-47123 | run-562 | fixed in-tree — no heap request objects (fixed 8-slot pend table, SQE copied once at park), OFD-index + pipe-id guards on retry, slot cleared before -ECANCELED post, CQ full bumps… |
| CVE-2021-47130 | ports-genalloc | verbatim bit ops (set/clear_bits_ll CAS->check+op exact single-threaded, bitmap_set/clear_ll remain counts, FIND_NEXT_BIT first-word-mask quirk), all 5 algos (first_fit, first_fit… |
| CVE-2021-47130 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2021-47200 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-47200 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-47200 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-47200 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-47200 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-47200 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2021-47283 | nvdriver-m2-msixint | validate_msix_layout single-sourced into pci.rs, nvdriver delegates; msix_cap hardened: PBA decode + split-BIR reject + authoritative size_bar (mem64 sizing added, run-504 quiet/r… |
| CVE-2021-47292 | run-492 | fixed in-tree — 24 arms wired (fadvise64_64 272 already had a pre-existing arm, split from 250: fadvise64 keeps 32-bit off_t a1..a4, _64 variant pos64-packs loff_t offset ecx:edx… |
| CVE-2021-47364 | ia32 compat foundation: ELFCLASS32/EM_386 static ELF32 loading + IA-32e compat-mode execu… |  |
| CVE-2021-47364 | physmap rung: supervisor mirror of all phys RAM at PML4 slot 256 (0xFFFF_8000_0000_0000)… | PRESENT\ |
| CVE-2021-47375 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2021-47383 | run-387 | fixed in-tree — `checked_mul` `stride >= width` & `size >= stride * 4 * height` in `from_desc` + `fb_byte_len`, `scroll_rows` `self.size` bound, full `GRID.fill(BLANK)` on `alt_sc… |
| CVE-2021-47424 | run-388 | fixed in-tree — `irq_save`/`irq_restore` + `STS_AUX` filtering in `kbd::on_irq`, Linux `mc146818_get_time` double-read snapshot equality + strict `<= 9` BCD validation in `rtc.rs`… |
| CVE-2021-47448 | run-414 | MSG_WAITALL` soft-lockup classes — n/a: no MPTCP; same defensive shape via deadline-bounded parks, never a spin), CVE-2023-53133 / CVE-2022-49973 / CVE-2024-53122 / CVE-2024-26638… |
| CVE-2021-47461 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2021-47461 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2021-47461 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2021-47461 | run-626 | no new CVE class assessed in this run; scoped audit 0 confirmed — WP-clear restores WRITE only where the pre-marker state was writable (hole pages mapped USER\ |
| CVE-2021-47461 | run-626 | no new CVE class assessed in this run; scoped audit 0 confirmed — WP-clear restores WRITE only where the pre-marker state was writable (hole pages mapped USER\ |
| CVE-2021-47461 | run-626 | no new CVE class assessed in this run; scoped audit 0 confirmed — WP-clear restores WRITE only where the pre-marker state was writable (hole pages mapped USER\ |
| CVE-2021-47462 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2021-47462 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2021-47531 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2021-47531 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2021-47557 | run-543 | fixed in-tree — stub_irq_ipi gate at 0xf6 + IRQ_IPI dispatch arm + apic::ipi_vec fixed-vector sender; cpu::load_ap_tables() lgdt/data/CS-return/lidt on AP before any IRQ can land… |
| CVE-2021-47597 | TCP sockets: socket/bind/listen/connect/accept + stream send/recv over loopback | ISN = siphash(4-tuple,rdtsc,boot-key) per isn_key; accept mints a DISTINCT conn slot (no listener-clone UAF, 99116 class); listener keeps no stale conn errors (90138); data-offset… |
| CVE-2021-47597 | UDP sockets: socket/bind/sendto/recvfrom + live RX path | sockaddr_in is fully zeroed before fields (47597 uninit-struct class structurally absent); synchronous endpoint teardown at last-fd-close — no deferred-cleanup UAF (56642 n/a); rx… |
| CVE-2021-47597 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2021-47597 | real GNU bash 5.2 (dynamic, +libtinfo second DT_NEEDED — ld.so's first multi-library reso… | sockaddr-leak class structurally absent: sock_name copies min(*addrlen,16) bytes of a sockaddr_in built by sockaddr_in() which zero-fills all 16 before writing fields — every copi… |
| CVE-2021-47597 | run-600 | fixed in-tree — socket(AF_INET6) mints v6-flagged Udp/TcpSock, IPV6_V6ONLY (IPPROTO_IPV6/41 opt 26, default 0, v4 -> ENOPROTOOPT), shared resolve_inet_dest (mapped+V6ONLY -> EADDR… |
| CVE-2021-47613 | virtio-net IRQ-RX rung (MSI-X on the legacy interface): probe_io returns the function's p… |  |
| CVE-2021-47613 | virtio-net IRQ-RX rung (MSI-X on the legacy interface): probe_io returns the function's p… |  |
| CVE-2022-0185 | real Debian apt-get update over slirp: aptprobe solo-initrd stages /etc/apt+/var layout +… |  |
| CVE-2022-0185 | run-381 | fixed in-tree — ChaCha20-seeded `SLAB_SECRET` (`next ^ secret ^ slot.swap_bytes()`), `PHYSMAP`+32B freelist head/next validation with corrupted-tail detachment, 64-bit `TAG_LIVE_S… |
| CVE-2022-0185 | run-409 | fixed in-tree — `uid == 0` `EPERM` gates on `clock_settime`/`settimeofday` (`CAP_SYS_TIME`) + `sethostname`/`setdomainname`/`fsconfig`/`fsmount` (`CAP_SYS_ADMIN`, at use time acro… |
| CVE-2022-0185 | run-493 | fixed in-tree — statfs_path/sys_fstatfs compat:bool -> fmt:u8 (0=native 120B, 1=i386 statfs 64B, 2=statfs64 packed 84B); all mount-API nrs unified across ABIs reuse the same path-… |
| CVE-2022-0435 | run-364 |  |
| CVE-2022-0435 | run-382 | fixed in-tree — deferred `release_pidns()` to `Task::reap()` (matching Linux `release_task -> put_pid`); offloaded `PGRP_CONTS` (IRQ-masked), `KILL_CONTS`, `SIGQ_CONTS`, and `PROC… |
| CVE-2022-0435 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2022-0435 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2022-0435 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2022-0435 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2022-0492 | run-614 | audited: 0 confirmed, 0 fixed; name cap 32 ENAMETOOLONG, dot/dotdot/empty rejected, interface-file collision EEXIST, pids.max checked arithmetic capped u32::MAX, freeze EOPNOTSUPP… |
| CVE-2022-0492 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2022-0847 | pipes: pipe/pipe2 + blocking IPC over fork | ring is a dedicated kernel frame — zeroed, never aliases page cache, no buffer flags at all (Dirty Pipe class structurally absent); endpoints counted per-OFD so dup/fork share cor… |
| CVE-2022-0847 | real Debian package install: busybox dpkg-deb -x extracts hello-traditional_2.10-6 (ar +… |  |
| CVE-2022-0847 | rseq(334) registration + sendfile(40): per-task rseq_va (not fork-inherited, exec-cleared… | 0847 architecturally absent: Dirty Pipe was uninit flags in pipe_buffer letting partial writes merge into shared page-cache pages; Rustux pipes are private kernel rings and sendfi… |
| CVE-2022-0847 | run-423 | fixed in-tree — `Pipe.cap` pow2-page capacity over contiguous `alloc_frames` blocks, `PIPE_BUF`=4096 kept as the atomic-write threshold across all ~31 ring-math sites, `F_SETPIPE_… |
| CVE-2022-0847 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2022-0847 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2022-1043 | run-492 | fixed in-tree — 24 arms wired (fadvise64_64 272 already had a pre-existing arm, split from 250: fadvise64 keeps 32-bit off_t a1..a4, _64 variant pos64-packs loff_t offset ecx:edx… |
| CVE-2022-1304 | installed-apt rung: glibc DNS/NSS chain shipped (libnss_dns/libnss_files/libresolv + etc/… |  |
| CVE-2022-1729 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2022-1729 | run-493 | fixed in-tree — statfs_path/sys_fstatfs compat:bool -> fmt:u8 (0=native 120B, 1=i386 statfs 64B, 2=statfs64 packed 84B); all mount-API nrs unified across ABIs reuse the same path-… |
| CVE-2022-1729 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2022-1729 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2022-2585 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2022-2590 | run-665 | fixed in-tree — mm_each_sharer replicates every ledger mutation across all live sharers of the pml4 inside the five primitives (range_add/clip/compact/protect/seal) plus the inlin… |
| CVE-2022-2590 | run-665 | fixed in-tree — mm_each_sharer replicates every ledger mutation across all live sharers of the pml4 inside the five primitives (range_add/clip/compact/protect/seal) plus the inlin… |
| CVE-2022-2590 | run-665 | fixed in-tree — mm_each_sharer replicates every ledger mutation across all live sharers of the pml4 inside the five primitives (range_add/clip/compact/protect/seal) plus the inlin… |
| CVE-2022-2590 | run-665 | fixed in-tree — mm_each_sharer replicates every ledger mutation across all live sharers of the pml4 inside the five primitives (range_add/clip/compact/protect/seal) plus the inlin… |
| CVE-2022-2590 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-2590 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-2590 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-2590 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-2590 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-2590 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-29582 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2022-29582 | run-562 | fixed in-tree — no heap request objects (fixed 8-slot pend table, SQE copied once at park), OFD-index + pipe-id guards on retry, slot cleared before -ECANCELED post, CQ full bumps… |
| CVE-2022-37434 | ports-inflate | verbatim state machine + canonical table construction (root/min/drop/sub-table chase, ENOUGH=2048 arena, LENS ENOUGH-MAXD cap, op&64 invalid markers), fixed tables generated from… |
| CVE-2022-4378 | TCP sockets: socket/bind/listen/connect/accept + stream send/recv over loopback | ISN = siphash(4-tuple,rdtsc,boot-key) per isn_key; accept mints a DISTINCT conn slot (no listener-clone UAF, 99116 class); listener keeps no stale conn errors (90138); data-offset… |
| CVE-2022-48631 | run-377 | fixed in-tree — `checked_add`/`checked_mul` across `PartIo`/`DiskIo`/`MemIo` and all block offsets; power-of-2 `inode_size <= bs` & `desc_size`, `first_data_block < blocks`, `g <… |
| CVE-2022-48631 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2022-48631 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2022-48631 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2022-48631 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2022-48631 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2022-48631 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2022-48631 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2022-48631 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2022-48633 | ports-mutex | distilled single-threaded interleaving documented: blocking instantaneous, harness delivers wake iterations; stripped ww/spin/proxy layers explicit; 447/447 corpus, gate passed, s… |
| CVE-2022-48651 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2022-48721 | ports-waitqueue | scan termination/priority-ordering/poll-exclusive semantics faithful to master; harness spec excludes the re-add-while-linked misuse class explicitly |
| CVE-2022-48732 | run-692 | protected-by-design — rom_structure_valid implements exactly the missing upstream discipline: declared-size cap against the probed window, PCIR data-structure pointer bounds-check… |
| CVE-2022-48797 | run-342 syscall tail — msgrcv MSG_COPY + NUMA pair (move_pages 279 / migrate_pages 256) +… |  |
| CVE-2022-48797 | run-342 syscall tail — msgrcv MSG_COPY + NUMA pair (move_pages 279 / migrate_pages 256) +… |  |
| CVE-2022-48832 | openat2+process_mrelease rung (437/448): sys_openat2 reads the 24B open_how {flags,mode,r… | kernel/src/user.rs (canon_beneath + fd_openat2 + fd_process_mrelease), kernel/src/syscall.rs (NR 437/448 + sys_openat2), kernel/user/oa2test.c, Makefile, lstest.S floor 60->61 |
| CVE-2022-48832 | openat2+process_mrelease rung (437/448): sys_openat2 reads the 24B open_how {flags,mode,r… | kernel/src/user.rs (canon_beneath + fd_openat2 + fd_process_mrelease), kernel/src/syscall.rs (NR 437/448 + sys_openat2), kernel/user/oa2test.c, Makefile, lstest.S floor 60->61 |
| CVE-2022-48839 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2022-48839 | af_packet rung (capture sockets): socket(AF_PACKET=17, SOCK_RAW\ | ring-corruption class (fixed in-run: IRQ re-entrancy guard, nested tap drops); hdr-parse class (sll parse bounded 8B+6B reads, family/ifindex gates -> EAFNOSUPPORT/ENODEV); ptr-va… |
| CVE-2022-48853 | virtio-scsi rung (fourth storage transport): virtio.rs gains the scsi driver — DEV_SCSI 0… |  |
| CVE-2022-48864 | virtio-net-ctrlq rung: handshake_modern generalised to handshake_modern_feat(common, acce… |  |
| CVE-2022-48864 | virtio-net-ctrlq rung: handshake_modern generalised to handshake_modern_feat(common, acce… |  |
| CVE-2022-48892 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2022-48892 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2022-48892 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2022-48892 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2022-48892 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2022-48921 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2022-48921 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2022-48923 | Ring 0 Surgeon policy-validation fuzzing — syscall 445 fault-type variants (type 1 load /… |  |
| CVE-2022-48923 | run-97 | refined campaign: 255 clean, 1 degraded-storm, 0 post-restore-incoherent, frames zero-leak, qemu exit 33; closes run-89..96 production-whitelist needs_validation |
| CVE-2022-48983 | run-520 | fixed in-tree — 13 new opcode arms in uring_run with upstream-verified layouts (addr2@8/off alias, flags@28 union, file_index@44, addr_len u16@44+pad3); all route to the audited f… |
| CVE-2022-48986 | Ring 0 Surgeon policy-validation fuzzing — syscall 445 fault-type variants (type 1 load /… |  |
| CVE-2022-49014 | tun/tap rung (/dev/net/tun packet fds): char 10:200 open mints FdKind::Tun(i) over TUNS[4… | resource-leak class (fixed in-run: tun_alloc inside kind but 3 later bail paths — ENOTDIR/OFD-EMFILE/fd-EMFILE — now release the slot; 4 failures would have exhausted TUNS); detac… |
| CVE-2022-49014 | tun/tap rung (/dev/net/tun packet fds): char 10:200 open mints FdKind::Tun(i) over TUNS[4… | resource-leak class (fixed in-run: tun_alloc inside kind but 3 later bail paths — ENOTDIR/OFD-EMFILE/fd-EMFILE — now release the slot; 4 failures would have exhausted TUNS); detac… |
| CVE-2022-49049 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2022-49049 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2022-49049 | xattrat+memfd_secret rung (463-466/447): xattrat = dfd-relative xattr with AT_SYMLINK_NOF… | secretmem classes (CVE-2024-50182 direct-map no-op — n/a, no exclusion machinery, unlinked fd is the only reachability; CVE-2022-49049 ftruncate-grow panic — n/a, MAP_SHARED EINVA… |
| CVE-2022-49049 | xattrat+memfd_secret rung (463-466/447): xattrat = dfd-relative xattr with AT_SYMLINK_NOF… | secretmem classes (CVE-2024-50182 direct-map no-op — n/a, no exclusion machinery, unlinked fd is the only reachability; CVE-2022-49049 ftruncate-grow panic — n/a, MAP_SHARED EINVA… |
| CVE-2022-49059 | vhangup(153) + console ctty re-acquire: the last unwired classic NR. uid!=0 EPERM (CAP_SY… |  |
| CVE-2022-49073 | install prompt/eject + read-cap split + ATA recovery: demomenu verifies, ATAPI-ejects /de… |  |
| CVE-2022-49077 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2022-49077 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2022-49080 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-49080 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-49080 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-49080 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-49080 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-49080 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-49080 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2022-49080 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2022-49100 | virtio-console rung (/dev/hvc0): virtio.rs gains the virtio-serial channel — transitional… |  |
| CVE-2022-49100 | virtio-console rung (/dev/hvc0): virtio.rs gains the virtio-serial channel — transitional… |  |
| CVE-2022-49146 | virtio-net IRQ-RX rung (MSI-X on the legacy interface): probe_io returns the function's p… |  |
| CVE-2022-49146 | virtio-net IRQ-RX rung (MSI-X on the legacy interface): probe_io returns the function's p… |  |
| CVE-2022-49171 | run-408 | my_uid == target.uid`) checks (allowing `uid != 0` to read/write root memory or clone root fds), `pidfd_open` and `pidfd_getfd` omitted mandatory `FD_CLOEXEC`, `process_vm` lacked… |
| CVE-2022-49264 | execve image replacement | user rip round-trips SAVED_UIP so sysret can be redirected; canonicality holds — only stub (CPU-saved rip) and exec_return (elf-bounded entry) write it; ZERO_CTX gives exec'd imag… |
| CVE-2022-49264 | real-binary ABI: fs_base+arch_prctl, exec initial stack (argc/argv/envp/auxv), writev/rea… | argv==NULL discipline applied (49264): argc==0 gets the binary name as argv0 (stronger than upstream's empty string -- same "never argc<1" contract glibc relies on); exec argv/env… |
| CVE-2022-49264 | shebang-exec rung: `#!` scripts all exec'd ENOENT — the shebang's absolute interp path ("… |  |
| CVE-2022-49264 | shebang-exec rung: `#!` scripts all exec'd ENOENT — the shebang's absolute interp path ("… |  |
| CVE-2022-49340 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2022-49349 | run-377 | fixed in-tree — `checked_add`/`checked_mul` across `PartIo`/`DiskIo`/`MemIo` and all block offsets; power-of-2 `inode_size <= bs` & `desc_size`, `first_data_block < blocks`, `g <… |
| CVE-2022-49349 | writable file layer: VFile/Ram OFDs (O_CREAT/O_EXCL/O_TRUNC/O_APPEND), write/read/pread/l… | self-review catches FIXED pre-commit: write(fd,buf,0) at pos>len allocated+extended the file (now early-0 like Linux); fd_pread on an empty VFile took null.add(0) (now n==0 early… |
| CVE-2022-49402 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2022-49443 | clone3+close_range+epoll_pwait2 rung (435/436/441): sys_clone3 parses the 88B clone_args… | kernel/src/user.rs (sys_clone3 + fd_close_range + fd_epoll_pwait2), kernel/src/syscall.rs (NR 435/436/441), kernel/user/cl3test.c, Makefile, lstest.S floor 59->60 |
| CVE-2022-49443 | clone3+close_range+epoll_pwait2 rung (435/436/441): sys_clone3 parses the 88B clone_args… | kernel/src/user.rs (sys_clone3 + fd_close_range + fd_epoll_pwait2), kernel/src/syscall.rs (NR 435/436/441), kernel/user/cl3test.c, Makefile, lstest.S floor 59->60 |
| CVE-2022-49488 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2022-49488 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2022-49623 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2022-49623 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2022-49700 | ports-slub | full/partial/empty transitions + retention policy faithful to master 28a23309c; documented scope: no sheaves/barn/cmpxchg-fastpath/debug/random/NUMA |
| CVE-2022-49700 | run-381 | fixed in-tree — ChaCha20-seeded `SLAB_SECRET` (`next ^ secret ^ slot.swap_bytes()`), `PHYSMAP`+32B freelist head/next validation with corrupted-tail detachment, 64-bit `TAG_LIVE_S… |
| CVE-2022-49810 | ports-repin-drift | xas_find shifted-node offset correction + xas_shrink parent-null order verified faithful to master via re-recorded digest corpora (891/891, 819/819, 666/666); maple-tree zero-chan… |
| CVE-2022-49823 | AHCI command-header/PRDTL hardening — Command Header DW0 OR'd 1<<31 (a PRDT-DW3 bit) inst… |  |
| CVE-2022-49867 | run-484 | fixed in-tree — compat param on all three ctl impls; compat_ipc_parse_version (IPC_64 0x100 stripped globally, STAT/SET+bit -> ENOSYS, _64 layouts deferred); compat STAT writes ol… |
| CVE-2022-49867 | run-485 | no CVE carrier — syscall-coverage rung; cve-now `sysv ipc compat syscall` sweep carried run-484's results (CVE-2021-3759 memcg-only, CVE-2022-49867 WWAN) — no new class |
| CVE-2022-49892 | run-407 | fixed in-tree — `ring_writable` + full `POS\ |
| CVE-2022-49892 | run-493 | fixed in-tree — statfs_path/sys_fstatfs compat:bool -> fmt:u8 (0=native 120B, 1=i386 statfs 64B, 2=statfs64 packed 84B); all mount-API nrs unified across ABIs reuse the same path-… |
| CVE-2022-49973 | run-414 | MSG_WAITALL` soft-lockup classes — n/a: no MPTCP; same defensive shape via deadline-bounded parks, never a spin), CVE-2023-53133 / CVE-2022-49973 / CVE-2024-53122 / CVE-2024-26638… |
| CVE-2022-50014 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-50014 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-50014 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-50014 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-50014 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-50014 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2022-50025 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2022-50025 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2022-50057 | run-409 | fixed in-tree — `uid == 0` `EPERM` gates on `clock_settime`/`settimeofday` (`CAP_SYS_TIME`) + `sethostname`/`setdomainname`/`fsconfig`/`fsmount` (`CAP_SYS_ADMIN`, at use time acro… |
| CVE-2022-50059 | ports-rwsem | distilled single-threaded interleaving documented: blocking instantaneous, harness controls jiffies, wake delivery modeled; stripped spinning/owner-tracking explicit; 444/444 corp… |
| CVE-2022-50062 | ports-dql | verbatim POSDIFF/AFTER_EQ signed-diff idioms, u32 wrapping arithmetic, jiffies modeled as u64, 4-word stall-history ring, C-order clamp (min(max(v,lo),hi)) and cast-first max_t fi… |
| CVE-2022-50095 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2022-50211 | acct(163) + personality(135) + adjtimex(159) + clock_adjtime(305): BSD process accounting… |  |
| CVE-2022-50284 | POSIX message queues (mq_open 240 / mq_unlink 241 / mq_timedsend 242 / mq_timedreceive 24… |  |
| CVE-2022-50284 | POSIX message queues (mq_open 240 / mq_unlink 241 / mq_timedsend 242 / mq_timedreceive 24… |  |
| CVE-2022-50304 | run-523 | fixed in-tree — PROC_GFILES 8->13 with partitions/diskstats/buddyinfo/interrupts/softirqs backed by real counters: Buddy.order_free per-order tracking, apic IRQ_COUNT per-vector,… |
| CVE-2022-50304 | run-528 | fixed in-tree — PROC_NFILES{tcp,udp} with upstream-verified seq_show formats (tcp_ipv4.c get_tcp4_sock 22-field, udp.c udp4_format_sock 16-field); src is 0.0.0.0 while wildcard-bo… |
| CVE-2022-50315 | AHCI command-header/PRDTL hardening — Command Header DW0 OR'd 1<<31 (a PRDT-DW3 bit) inst… |  |
| CVE-2022-50405 | Dgram-family parked-waiter gen tags + close sweeps (V-5 follow-on): UdpRecv/PktRecv/NlRec… |  |
| CVE-2022-50405 | Non-socket fd parked-waiter sweeps + flock dead-owner recheck (V-5 class completion): ofd… |  |
| CVE-2022-50451 | run-409 | fixed in-tree — `uid == 0` `EPERM` gates on `clock_settime`/`settimeofday` (`CAP_SYS_TIME`) + `sethostname`/`setdomainname`/`fsconfig`/`fsmount` (`CAP_SYS_ADMIN`, at use time acro… |
| CVE-2022-50466 | PT_INTERP dynamic ELF: Elf::interp() (first-PT_INTERP-only, absolute NUL path bounded 4Ki… | RUN-TIME BUG CAUGHT BY REAL ld.so: glibc ld.so dedupes shared objects by (st_dev,st_ino) — sys_fstat reported ino=0 for every cpio member, so libc.so.6 aliased ld.so's own object,… |
| CVE-2022-50531 | NT filesystem/path services round 2: RUX_PATH 0x100 multiplexed service (subs 0-10: GetCu… |  |
| CVE-2022-50531 | newfstatat: 144-byte Linux struct stat over the cpio fs | the stat buffer is [0u64;18] zeroed before any field is set -- the uninit-kernel-struct copy_to_user info-leak class (50531/KMSAN family) is structurally absent; copy_user_path ge… |
| CVE-2022-50531 | real statfs/fstatfs: frame-allocator capacity + vfile inode counts, procfs superblock dis… |  |
| CVE-2022-50531 | real-busybox verification: sysinfo struct fill (totalram/freeram/procs/mem_unit) + lstat/… |  |
| CVE-2022-50652 | select+msync+getcpu+sched_attr rung (23/26/309/314/315): fd_select — tv range_ok_w'd once… | BATCH\ |
| CVE-2022-50652 | select+msync+getcpu+sched_attr rung (23/26/309/314/315): fd_select — tv range_ok_w'd once… | BATCH\ |
| CVE-2022-50661 | fork/wait4/getpid + full-ctx syscall stub | eager deep copy of user space — no COW, so the 5195 COW-breakage race class is structurally absent; child ctx = parent syscall UCtx with rax=0, parent gets pid (user-only regs, no… |
| CVE-2022-50661 | run-404 | CVE-2009-0835 (Linux x86_64 `seccomp` 32/64-bit syscall architecture bypass), CVE-2022-50661 & CVE-2025-21834 (`seccomp` filter lifecycle), CVE-2024-56695 (kernel stack overflow) |
| CVE-2022-50661 | seccomp(317) + prctl arms (PR_GET_SECCOMP 21 / PR_SET_SECCOMP 22 / PR_SET_NO_NEW_PRIVS 38… |  |
| CVE-2022-50661 | seccomp(317) + prctl arms (PR_GET_SECCOMP 21 / PR_SET_SECCOMP 22 / PR_SET_NO_NEW_PRIVS 38… |  |
| CVE-2022-50661 | task abstraction + frame reclaim | per-task page tables + kmalloc'd syscall stack, initrd iterates as process table; teardown freeing designed-in: reap walks user PML4 slots 128-255 only, PHYS_MASK strips NX/flags… |
| CVE-2022-50674 | run-540 | fixed in-tree — prebuilt prelinked vdso.so (RX+RW LOADs, phdr-patched so headers sit inside first LOAD for glibc l_addr=0) mapped via map_loads at 0x7f80_0000_0000, per-task RO vv… |
| CVE-2022-50748 | POSIX message queues (mq_open 240 / mq_unlink 241 / mq_timedsend 242 / mq_timedreceive 24… |  |
| CVE-2022-50748 | POSIX message queues (mq_open 240 / mq_unlink 241 / mq_timedsend 242 / mq_timedreceive 24… |  |
| CVE-2023-0468 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2023-0468 | run-562 | fixed in-tree — no heap request objects (fixed 8-slot pend table, SQE copied once at park), OFD-index + pipe-id guards on retry, slot cleared before -ECANCELED post, CQ full bumps… |
| CVE-2023-1872 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2023-2236 | run-405 | fixed in-tree — `EVENTFD_GEN` `e.gen == u.efd_gen` guard, `&mut Uring`-free `io_uring_enter` with `sq.dropped` + `cq.overflow` accounting, zero-initialized `REGISTER_PROBE` (`nr_a… |
| CVE-2023-3106 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2023-3106 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2023-3161 | fbcon VT100/xterm-subset terminal emulator (cell grid, CSI cursor/ED/EL/ICH/DCH, SGR pale… |  |
| CVE-2023-3161 | fbcon param/bold/stime/echo + livemenu auth rung: CSI digit accumulation fixed (params no… |  |
| CVE-2023-3161 | live-payload rung: cpio S_IFLNK following in resolve_links (link: records — every busybox… |  |
| CVE-2023-32233 | run-608 | fixed in-tree — the rung + gate fixes in 64b47742: ProcMap struct + PROC_MAP_NONE moved out of enum FdKind; sys_unshare dup owner args (t.userni, the fork paths' convention); fd_w… |
| CVE-2023-32233 | run-608 | fixed in-tree — the rung + gate fixes in 64b47742: ProcMap struct + PROC_MAP_NONE moved out of enum FdKind; sys_unshare dup owner args (t.userni, the fork paths' convention); fd_w… |
| CVE-2023-3389 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2023-3389 | run-562 | fixed in-tree — no heap request objects (fixed 8-slot pend table, SQE copied once at park), OFD-index + pipe-id guards on retry, slot cleared before -ECANCELED post, CQ full bumps… |
| CVE-2023-3812 | run-688 | not-applicable by architecture + protected in-tree — CVE-2026-143711 class (tun NAPI receive queue unbounded growth to memory-exhaustion DoS): the rustux tun queue is a fixed-cap… |
| CVE-2023-4091 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2023-4091 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2023-42573 | run-98 | root-ns isolation, fork-share, copy-independence all live-proven; frames zero-leak, qemu exit 33 |
| CVE-2023-46277 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-46277 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-46277 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-46277 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-52138 | sh-resolves-dash + initrd-integrity rung: /bin/sh is now real Debian dash on live AND ins… |  |
| CVE-2023-52504 | run-373 | fixed in-tree — `cpu::init` arms `EFER.NXE` + `CR0.WP` (`0x10000`) pre-CR3; `PHYSMAP` 2 MiB leaves gain `NX`; `surgeon::enforce_wx` + `mm::set_kernel_range_prot` split PE sections… |
| CVE-2023-52504 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2023-52646 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2023-52646 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2023-52654 | run-492 | fixed in-tree — 24 arms wired (fadvise64_64 272 already had a pre-existing arm, split from 250: fadvise64 keeps 32-bit off_t a1..a4, _64 variant pos64-packs loff_t offset ecx:edx… |
| CVE-2023-52672 | run-423 | fixed in-tree — `Pipe.cap` pow2-page capacity over contiguous `alloc_frames` blocks, `PIPE_BUF`=4096 kept as the atomic-write threshold across all ~31 ring-math sites, `F_SETPIPE_… |
| CVE-2023-52705 | install prompt/eject + read-cap split + ATA recovery: demomenu verifies, ATAPI-ejects /de… |  |
| CVE-2023-52736 | run-541 | fixed in-tree — sound.rs card/PCM registry + static minor scheme; virtio-snd modern probe (PCM_INFO stream fold per HDA nid); dev_init mints controlC/pcmC nodes for probed streams… |
| CVE-2023-52736 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2023-52736 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2023-52761 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2023-52761 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2023-52761 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2023-52761 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2023-52772 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2023-52772 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2023-52772 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2023-52791 | preemptive round-robin scheduler | every switch is a UCtx resume (15 GPRs + iret frame) — launch/preemption/exit share one path; dedicated 0xf0 stub saves the FULL register file; cs&3==0 ticks never switch (58090 c… |
| CVE-2023-52839 | virtio-net IRQ-RX rung (MSI-X on the legacy interface): probe_io returns the function's p… |  |
| CVE-2023-52872 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2023-52879 | pty open-count accounting hardening — the documented run-138 flake family root-caused and… | fd-table/vfile identity-confusion class (an index into the wrong table row reaching a lifecycle op — the flatten().position() class; CLOSED: both remaining sites converted, commen… |
| CVE-2023-52903 | run-405 | fixed in-tree — `EVENTFD_GEN` `e.gen == u.efd_gen` guard, `&mut Uring`-free `io_uring_enter` with `sq.dropped` + `cq.overflow` accounting, zero-initialized `REGISTER_PROBE` (`nr_a… |
| CVE-2023-52903 | run-562 | fixed in-tree — no heap request objects (fixed 8-slot pend table, SQE copied once at park), OFD-index + pipe-id guards on retry, slot cleared before -ECANCELED post, CQ full bumps… |
| CVE-2023-52903 | run-596 | fixed in-tree — 16 new uring_run arms with Linux field validation (host io_uring.h 6.8 + in-tree 6.9+ numbers); TIMEOUT -ETIME / TIMEOUT_REMOVE -ENOENT / LINK_TIMEOUT -ECANCELED s… |
| CVE-2023-53035 | ia32 compat foundation: ELFCLASS32/EM_386 static ELF32 loading + IA-32e compat-mode execu… |  |
| CVE-2023-53035 | physmap rung: supervisor mirror of all phys RAM at PML4 slot 256 (0xFFFF_8000_0000_0000)… | PRESENT\ |
| CVE-2023-53052 | mount(165) + umount2(166) + mount table: real MOUNTS table (16 slots, seeded rustux-root… | noexec + devtmpfs) recording point-path/fstype/source/minted mount_id/MS_* flags; longest-prefix coverage drives ST_RDONLY enforcement — mount_ro() gates every mutation under a co… |
| CVE-2023-53052 | mount(165) + umount2(166) + mount table: real MOUNTS table (16 slots, seeded rustux-root… | noexec + devtmpfs) recording point-path/fstype/source/minted mount_id/MS_* flags; longest-prefix coverage drives ST_RDONLY enforcement — mount_ro() gates every mutation under a co… |
| CVE-2023-53055 | run-499 | fixed in-tree — ABI v1 surface both ABIs (nr445 collision: surgeon test hook moved to nr400); LANDLOCKS[16] ruleset table {handled_fs ABI-v1 bits only, rules[16] PATH_BENEATH, ref… |
| CVE-2023-53082 | run-549 | fixed in-tree — WORK_Q[9][32] per-cpu rings under one WORK_LOCK, queue_work_to pinned + queue_work round-robin over all online cpus, work_drain picks ring by current_cpu(), AP_API… |
| CVE-2023-53084 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2023-53084 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2023-53084 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2023-53084 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2023-53084 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2023-53084 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2023-53088 | run-389 | fixed in-tree — per-family `shut: u8` mask with `inet_shutdown`/`unix_shutdown` arm parity (ENOTCONN-latch, listener hangup on RCV bit, SYN_SENT abort+fallthrough, unix always-0 +… |
| CVE-2023-53133 | run-414 | MSG_WAITALL` soft-lockup classes — n/a: no MPTCP; same defensive shape via deadline-bounded parks, never a spin), CVE-2023-53133 / CVE-2022-49973 / CVE-2024-53122 / CVE-2024-26638… |
| CVE-2023-53176 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-53176 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-53176 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-53176 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-53176 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-53176 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2023-53329 | ports-workqueue | queue-ordering/throttle state machine faithful to master 28a23309c incl. inactive-backlog ordering rule; documented scope: single pool/pwq, no flush colors/unbound/BH/hotplug — co… |
| CVE-2023-53344 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2023-53344 | run-405 | fixed in-tree — `EVENTFD_GEN` `e.gen == u.efd_gen` guard, `&mut Uring`-free `io_uring_enter` with `sq.dropped` + `cq.overflow` accounting, zero-initialized `REGISTER_PROBE` (`nr_a… |
| CVE-2023-53376 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2023-53376 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2023-53463 | ports-dql | verbatim POSDIFF/AFTER_EQ signed-diff idioms, u32 wrapping arithmetic, jiffies modeled as u64, 4-word stall-history ring, C-order clamp (min(max(v,lo),hi)) and cast-first max_t fi… |
| CVE-2023-53515 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2023-53515 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2023-53578 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2023-53614 | run-465 | every level clears its entry BEFORE the free: leaf PTEs (both loops), PD/PDPT entries before table frees, PML4 slot before the PDPT free (was backwards — cleared after); TEARDOWN_… |
| CVE-2023-53614 | run-465 | every level clears its entry BEFORE the free: leaf PTEs (both loops), PD/PDPT entries before table frees, PML4 slot before the PDPT free (was backwards — cleared after); TEARDOWN_… |
| CVE-2023-53614 | run-558b | fixed in-tree — child inserts into TASKS before the eager copy in new TaskState::Forking (never picked, never reaped); forkwin yields disabled in fork so the copy is atomic under… |
| CVE-2023-53642 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2023-53642 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2023-53709 | run-401 | fixed in-tree — monotonic `REC_HEAD`/`REC_TAIL` indexed `% RING` under `irq_save` (user copy outside `irq_save`), `x86dec::verify_patch` gate in `patch_nops`, cyclic-dir `seen` +… |
| CVE-2023-53726 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2023-53726 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2023-53726 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2023-53728 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2023-53798 | real statfs/fstatfs: frame-allocator capacity + vfile inode counts, procfs superblock dis… |  |
| CVE-2023-53798 | real-busybox verification: sysinfo struct fill (totalram/freeram/procs/mem_unit) + lstat/… |  |
| CVE-2023-53815 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2023-53998 | virtio-rng entropy rung: DEV_RNG 0x1005 transitional probe through probe_io/handshake/Vq:… |  |
| CVE-2023-53998 | virtio-rng entropy rung: DEV_RNG 0x1005 transitional probe through probe_io/handshake/Vq:… |  |
| CVE-2023-54008 | block-flush rung (write-cache durability): transport flush across all three write-capable… |  |
| CVE-2023-54008 | block-flush rung (write-cache durability): transport flush across all three write-capable… |  |
| CVE-2023-54019 | TCP sockets: socket/bind/listen/connect/accept + stream send/recv over loopback | ISN = siphash(4-tuple,rdtsc,boot-key) per isn_key; accept mints a DISTINCT conn slot (no listener-clone UAF, 99116 class); listener keeps no stale conn errors (90138); data-offset… |
| CVE-2023-54019 | epoll: create(213)/create1(291)/ctl(233)/wait(232)/pwait(281) — interest pins OFD index (… | all n/a by construction: single-threaded kernel so no refcount-under-lock; interests pin OFD indices validated per scan and purged at OFD teardown (no dangling epitem); fixed-slot… |
| CVE-2023-54019 | poll(2): pollfd readiness + timeout wait | poller-vs-polled lifetime class structurally absent: no waitqueue pointers -- wait state is (wait_ptr,wait_len) into the sleeper's OWN address space and every wake re-derives read… |
| CVE-2023-54119 | inotify: init/init1/add_watch/rm_watch + path-keyed watch table, dir vs self event routin… |  |
| CVE-2023-54125 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2023-54125 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2023-54157 | run-466 | fixed in-tree — MM_BUSY[(pml4,walker_pid)] marks the walk; process_vm/madvise/proc-mem/mrelease/move_pages/stat+statm fail closed; reap entries skip busy zombies, wait collectors… |
| CVE-2023-54166 | `e1000`/IRQ | **design note** — no TX timeout/reset path yet; ordering rules apply when added |
| CVE-2023-54170 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2023-54220 | rung-95 | N/A by construction — RBR read only when LSR_DR set (no PSLVERR on QEMU 16550); no driver unload, no pm callbacks, no fn pointers in the UART path; RX ring is a never-freed static… |
| CVE-2023-54226 | run-389 | fixed in-tree — per-family `shut: u8` mask with `inet_shutdown`/`unix_shutdown` arm parity (ENOTCONN-latch, listener hangup on RCV bit, SYN_SENT abort+fallthrough, unix always-0 +… |
| CVE-2023-54242 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2023-54242 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2023-54280 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2023-54280 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2023-6238 | NVMe storage rung: nvme.rs — PCI MMIO probe (1b36:0010, QEMU's newer id; 0004 fallback),… |  |
| CVE-2023-6238 | NVMe storage rung: nvme.rs — PCI MMIO probe (1b36:0010, QEMU's newer id; 0004 fallback),… |  |
| CVE-2023-6238 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2023-6238 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2023-6238 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2023-6238 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2023-6535 | NVMe storage rung: nvme.rs — PCI MMIO probe (1b36:0010, QEMU's newer id; 0004 fallback),… |  |
| CVE-2023-6536 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2023-6536 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2023-7216 | run-571 | fixed in-tree — builder now fail-closed (dup/traversal/absolute/reserved names, odd argc, bad mode:, non-regular sources, >4 GiB filesize wrap, >256 MiB archive, gzip bomb, >256 B… |
| CVE-2024-0582 | run-492 | fixed in-tree — 24 arms wired (fadvise64_64 272 already had a pre-existing arm, split from 250: fadvise64 keeps 32-bit off_t a1..a4, _64 variant pos64-packs loff_t offset ecx:edx… |
| CVE-2024-21626 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2024-21626 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2024-26602 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2024-26602 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2024-26630 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2024-26630 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2024-26638 | run-414 | MSG_WAITALL` soft-lockup classes — n/a: no MPTCP; same defensive shape via deadline-bounded parks, never a spin), CVE-2023-53133 / CVE-2022-49973 / CVE-2024-53122 / CVE-2024-26638… |
| CVE-2024-26665 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2024-26676 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2024-26732 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2024-26764 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2024-26768 | nvdriver-m2-acpi |  |
| CVE-2024-26838 | run-543 | fixed in-tree — stub_irq_ipi gate at 0xf6 + IRQ_IPI dispatch arm + apic::ipi_vec fixed-vector sender; cpu::load_ap_tables() lgdt/data/CS-return/lidt on AP before any IRQ can land… |
| CVE-2024-26899 | run-400 | fixed in-tree — enforced `MyLBA == 1`, power-of-2 `esz` `128..=1024` over a 1024B buffer, `first_usable >= 2`, `elba` disjoint from usable LBAs, MBR `start >= 1` + checked math, p… |
| CVE-2024-26923 | SCM_RIGHTS through a parked stream sendmsg — unix_send_stream_slice took the pre-parsed U… |  |
| CVE-2024-26923 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2024-26923 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2024-26923 | unix conn teardown order: unix_wake BEFORE the conn take() in unix_sock_close (a dead-slo… |  |
| CVE-2024-26923 | unix dgram peer pin: generation-tagged slot — UnixPeer was a bare enum: Name(n) stored by… |  |
| CVE-2024-26923 | unix sk_err soft-error latch — the ECONNRESET model source-verified against af_unix.c v6.… | kernel/src/user.rs (UnixSock.err + literals, unix_dgram_disconnected + unix_stream_err helpers, close stream/listen latch arms, dgram consume x2 + stream consume x3 + push preempt… |
| CVE-2024-26935 | run-523 | fixed in-tree — PROC_GFILES 8->13 with partitions/diskstats/buddyinfo/interrupts/softirqs backed by real counters: Buddy.order_free per-order tracking, apic IRQ_COUNT per-vector,… |
| CVE-2024-26935 | run-526 | fixed in-tree — ProcEnt::ThreadSelf + proc_parse thread-self/{leaf} arms resolving to Task(CUR_I); dir_exists/is_file/lstat-S_IFLNK/stat-dir/open-Dir/proc_link_target "/proc/<tgid… |
| CVE-2024-26935 | run-528 | fixed in-tree — PROC_NFILES{tcp,udp} with upstream-verified seq_show formats (tcp_ipv4.c get_tcp4_sock 22-field, udp.c udp4_format_sock 16-field); src is 0.0.0.0 while wildcard-bo… |
| CVE-2024-26983 | ports-bootconfig | verbatim node tree (u16 next/child/parent/data, VALUE flag bit packing, XBC_NODE_MAX=8192), in-place parser (NUL-terminating tokens, strim trailing+leading, skip_comment stops at… |
| CVE-2024-26998 | run-394 | fixed in-tree — `NEXT_SEQ = info.seq.saturating_add(1)` + `DROPPED += info.seq - want`, `.min(buf.len())` clamp in `drain` & `kmsg_render`, `DESC_BITS = 6` (`64` descriptors over… |
| CVE-2024-26998 | rung-95 | N/A by construction — RBR read only when LSR_DR set (no PSLVERR on QEMU 16550); no driver unload, no pm callbacks, no fn pointers in the UART path; RX ring is a never-freed static… |
| CVE-2024-27007 | run-623 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2024-27007 n/a (no huge pages/THP/hugetlbfs, no folio mapping/index, no swap/m… |
| CVE-2024-27007 | run-623 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2024-27007 n/a (no huge pages/THP/hugetlbfs, no folio mapping/index, no swap/m… |
| CVE-2024-27007 | run-623 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2024-27007 n/a (no huge pages/THP/hugetlbfs, no folio mapping/index, no swap/m… |
| CVE-2024-27007 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2024-27007 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2024-27395 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2024-27395 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2024-31076 | run-523 | fixed in-tree — PROC_GFILES 8->13 with partitions/diskstats/buddyinfo/interrupts/softirqs backed by real counters: Buddy.order_free per-order tracking, apic IRQ_COUNT per-vector,… |
| CVE-2024-31076 | run-528 | fixed in-tree — PROC_NFILES{tcp,udp} with upstream-verified seq_show formats (tcp_ipv4.c get_tcp4_sock 22-field, udp.c udp4_format_sock 16-field); src is 0.0.0.0 while wildcard-bo… |
| CVE-2024-35795 | ports-mutex | distilled single-threaded interleaving documented: blocking instantaneous, harness delivers wake iterations; stripped ww/spin/proxy layers explicit; 447/447 corpus, gate passed, s… |
| CVE-2024-35797 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2024-35797 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2024-35849 | real statfs/fstatfs: frame-allocator capacity + vfile inode counts, procfs superblock dis… |  |
| CVE-2024-35849 | real-busybox verification: sysinfo struct fill (totalram/freeram/procs/mem_unit) + lstat/… |  |
| CVE-2024-35875 | csprng (rand.rs) | RDRAND-seeded ChaCha20 (256b key, per-block counter, key block burned after isn_key draw); weak-seed fallback reported honestly not hidden; per-boot ISN key closes NV-44-1; random… |
| CVE-2024-35875 | run-398 | fixed in-tree — `irq_save`/`irq_restore` + `Release`/`Acquire` `SEEDED` around `RNG`, Linux `crng_fast_key_erasure` 32B ChaCha20 key ratcheting + `write_volatile` zeroization of s… |
| CVE-2024-35909 | run-549 | fixed in-tree — WORK_Q[9][32] per-cpu rings under one WORK_LOCK, queue_work_to pinned + queue_work round-robin over all online cpus, work_drain picks ring by current_cpu(), AP_API… |
| CVE-2024-35934 | ports-rwsem | distilled single-threaded interleaving documented: blocking instantaneous, harness controls jiffies, wake delivery modeled; stripped spinning/owner-tracking explicit; 444/444 corp… |
| CVE-2024-35970 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2024-35970 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2024-35970 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2024-35970 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2024-36881 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2024-36881 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2024-36972 | unix conn teardown order: unix_wake BEFORE the conn take() in unix_sock_close (a dead-slo… |  |
| CVE-2024-38306 | ports-lockutils | verbatim add_unless/dec_and_test fast+slow paths incl. INT_MIN wrap, nr_pcpus<=64 clamp + min(n*mult,max_size) sizing, ENOMEM leaves outputs untouched; selftest covers boundary co… |
| CVE-2024-38596 | run-389 | fixed in-tree — per-family `shut: u8` mask with `inet_shutdown`/`unix_shutdown` arm parity (ENOTCONN-latch, listener hangup on RCV bit, SYN_SENT abort+fallthrough, unix always-0 +… |
| CVE-2024-38613 | run-550 | fixed in-tree — kctx_switch naked 8-reg Win64 save + per-context rflags, KSlot state machine (CAS wake, absorbed races), kthread_spawn/block/wake, EXIT_SP respawn-clobber fix, sta… |
| CVE-2024-38613 | run-550 | fixed in-tree — kctx_switch naked 8-reg Win64 save + per-context rflags, KSlot state machine (CAS wake, absorbed races), kthread_spawn/block/wake, EXIT_SP respawn-clobber fix, sta… |
| CVE-2024-38613 | run-558 | fixed in-tree — Task.cpu_mask (cpus_allowed) + pick_held guard, real sched_set/getaffinity with ESRCH->EPERM->EINVAL ordering + uid/ruid perm check + lazy migration + masked-AP ki… |
| CVE-2024-38613 | run-558 | fixed in-tree — Task.cpu_mask (cpus_allowed) + pick_held guard, real sched_set/getaffinity with ESRCH->EPERM->EINVAL ordering + uid/ruid perm check + lazy migration + masked-AP ki… |
| CVE-2024-38613 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2024-38613 | run-598 | fixed in-tree — `pend_one` SIGCONT branch: when CONT arrives with a stop (19-22) still in flight and the task never reached Stopped, run `restart_apply` on the armed ctx right the… |
| CVE-2024-38636 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2024-38661 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2024-38661 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2024-39500 | unix conn teardown order: unix_wake BEFORE the conn take() in unix_sock_close (a dead-slo… |  |
| CVE-2024-39510 | real Debian apt-get update over slirp: aptprobe solo-initrd stages /etc/apt+/var layout +… |  |
| CVE-2024-40927 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2024-40927 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2024-40938 | run-503 | fixed in-tree — VERSION→5, LL_FS_KNOWN bits 0..=15, IOCTL_DEV in LL_FILE_RIGHTS/out of LL_DIR_ONLY; sys_ioctl hook_file_ioctl equivalent (ofd_is_device: Stdin/Console/Tun/Dev-S_IF… |
| CVE-2024-40949 | `tmpfs`/`ramfs` | **fixed in-tree (99741 class)** — remount is an overlay over the mount's current ceilings (`parse_opts_from`), a flag-only remount keeps them; **n/a to mechanism** for the rest —… |
| CVE-2024-40949 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2024-40949 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2024-41033 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2024-41033 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2024-41087 | AHCI command-header/PRDTL hardening — Command Header DW0 OR'd 1<<31 (a PRDT-DW3 bit) inst… |  |
| CVE-2024-41094 | nvdriver-m2-dma | implemented in-tree — dma::Backend/CpuAccessBackend/SystemMemoryBackend over buddy frames; Backend token generation checked, mapped backing refuses release, CPU copies bounds-chec… |
| CVE-2024-41098 | AHCI command-header/PRDTL hardening — Command Header DW0 OR'd 1<<31 (a PRDT-DW3 bit) inst… |  |
| CVE-2024-41932 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2024-41932 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2024-41932 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2024-41932 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2024-41932 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2024-42084 | run-514 | fixed in-tree — 11 dispatch arms reuse native impls (numbers coincide per syscall_32.tbl); 453 map_shadow_stack stays ENOSYS (no CET); older gaps surveyed = deliberate (obsolete A… |
| CVE-2024-42136 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2024-42136 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2024-42241 | `tmpfs`/`ramfs` | **fixed in-tree (99741 class)** — remount is an overlay over the mount's current ceilings (`parse_opts_from`), a flag-only remount keeps them; **n/a to mechanism** for the rest —… |
| CVE-2024-42241 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2024-42241 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2024-42243 | ports-repin-drift | xas_find shifted-node offset correction + xas_shrink parent-null order verified faithful to master via re-recorded digest corpora (891/891, 819/819, 666/666); maple-tree zero-chan… |
| CVE-2024-42245 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2024-42245 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2024-42245 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2024-42245 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2024-42245 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2024-42245 | run-593 | fixed in-tree — tick/ap_tick resume cur only when affine (klib::mig::affine), else park loop so an allowed cpu steals it; tick() idle loop releases the BKL across hlt like ap_tick… |
| CVE-2024-42318 | run-499 | fixed in-tree — ABI v1 surface both ABIs (nr445 collision: surgeon test hook moved to nr400); LANDLOCKS[16] ruleset table {handled_fs ABI-v1 bits only, rules[16] PATH_BENEATH, ref… |
| CVE-2024-42318 | run-500 | fixed in-tree — VERSION→2, LL_FS_KNOWN bits 0..=13; REFER cross-parent gate; EACCES checks precede EXDEV; no-gain ceiling runs for every link/rename because flat path-string rules… |
| CVE-2024-42318 | run-502 | fixed in-tree — VERSION→4; handled_access_net accepts TCP BIND/CONNECT only; NET_PORT rule type 2 (16B attr, ENOMSG empty, EINVAL unhandled/port>65535, EBUSY frozen, OR-merge same… |
| CVE-2024-42318 | run-503 | fixed in-tree — VERSION→5, LL_FS_KNOWN bits 0..=15, IOCTL_DEV in LL_FILE_RIGHTS/out of LL_DIR_ONLY; sys_ioctl hook_file_ioctl equivalent (ofd_is_device: Stdin/Console/Tun/Dev-S_IF… |
| CVE-2024-42318 | run-504 | fixed in-tree — VERSION→6, ruleset attr size 24 + scoped u64 (MASK_SCOPE=3, ENOMSG all-zero); LlLayer{rs,node} per-push hierarchy ids; ll_domain_scoped port; gates on unix stream/… |
| CVE-2024-42318 | run-507 | fixed in-tree — VERSION→9, LL_FS_KNOWN bits 0..=16; RESOLVE_UNIX file-right classification; ll_resolve_unix_denied ports unmask_scoped_access (outermost-aligned hierarchy-node equ… |
| CVE-2024-42318 | run-508 | fixed in-tree — VERSION→10, LL_NET_KNOWN widened to bits 0..=4 (BIND_UDP bit2, CONNECT_SEND_UDP bit3); udp connect arm gates CONNECT_SEND_UDP post-parse + BIND_UDP-0 at autobind;… |
| CVE-2024-42318 | run-509 | fixed in-tree — VERSION→11 (v10 quiet masks + v11 NNP flag both complete); create_ruleset: flags require NULL attr/size, size 8..=4096 (E2BIG >PAGE, EINVAL <8), word-wise zero-tai… |
| CVE-2024-42318 | run-510 | fixed in-tree — VERSION→12 (CAPABILITY_USE deliberately EINVAL: no capable() model exists); attr 56B with handled_permissions@48 + tail>56; NAMESPACE_USE=bit0 only known permissio… |
| CVE-2024-42318 | run-566 | fixed in-tree — VERSION→13, CAPABILITY_USE=bit1, RULE_CAPABILITY type 4 (24B attr, upstream validation order ENOMSG/EINVAL, CAP_LAST_CAP=40 mask, bits above ignored), LandlockRs.c… |
| CVE-2024-42318 | run-627 | CVE-2026-99514 N/A by construction — no release_inode/sb_delete/inode_refs/landlock_superblock in kernel/src (flat ruleset store, no superblock refcount model, single-CPU IF-maske… |
| CVE-2024-43897 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2024-45013 | NVMe storage rung: nvme.rs — PCI MMIO probe (1b36:0010, QEMU's newer id; 0004 fallback),… |  |
| CVE-2024-45013 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2024-45013 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2024-46684 | run-376 | fixed in-tree — `pe.rs` checked header offsets + `opt_size >= 112` + `entry_rva < size` + `raw_len` page-span clamp; `elf.rs` upfront `PT_LOAD` (`filesz <= memsz`, checked extents… |
| CVE-2024-46704 | ports-workqueue | queue-ordering/throttle state machine faithful to master 28a23309c incl. inactive-backlog ordering rule; documented scope: single pool/pwq, no flush colors/unbound/BH/hotplug — co… |
| CVE-2024-46734 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2024-46786 | ports-timer-wheel | wheel algorithm CVE-free per cve-now; shutdown-blocks-rearm + function==NULL-discard contracts preserved verbatim and selftested; digest corpus 664/664 exact |
| CVE-2024-46830 | run-555 | fixed in-tree — all entry statics per-cpu arrays, 9 hardcoded LSTAR stubs join shared body, int80/sched_launch/user_terminate/kframe_yield rdmsr-index inline, pick_next reap guard… |
| CVE-2024-46830 | run-555 | fixed in-tree — all entry statics per-cpu arrays, 9 hardcoded LSTAR stubs join shared body, int80/sched_launch/user_terminate/kframe_yield rdmsr-index inline, pick_next reap guard… |
| CVE-2024-46851 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2024-46851 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2024-47502 | run-699 | n/a — state-machine semantics correction, no memory-safety/DoS surface change; cve-now sweep of tcp shutdown/close classes: nearest analog CVE-2024-47502 (Junos state-not-cleared… |
| CVE-2024-47680 | block-flush rung (write-cache durability): transport flush across all three write-capable… |  |
| CVE-2024-47680 | block-flush rung (write-cache durability): transport flush across all three write-capable… |  |
| CVE-2024-47740 | run-501 | fixed in-tree — OpenFile.ll_allowed records ll_path_allowed() mask at mint (16 sites; fd_open/opath_mint evaluate the resolved open path = upstream f_path; synthetic kinds LL_MASK… |
| CVE-2024-47742 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2024-47742 | nvdriver-m2-fw | implemented in-tree — firmware_load canonical-path policy + fs_lookup resolution (vfiles override initrd, /lib/firmware semantics); stage_firmware coherent-DMA copy through the li… |
| CVE-2024-47745 | acct(163) + personality(135) + adjtimex(159) + clock_adjtime(305): BSD process accounting… |  |
| CVE-2024-47745 | acct(163) + personality(135) + adjtimex(159) + clock_adjtime(305): BSD process accounting… |  |
| CVE-2024-49886 | run-555 | fixed in-tree — all entry statics per-cpu arrays, 9 hardcoded LSTAR stubs join shared body, int80/sched_launch/user_terminate/kframe_yield rdmsr-index inline, pick_next reap guard… |
| CVE-2024-49886 | run-555 | fixed in-tree — all entry statics per-cpu arrays, 9 hardcoded LSTAR stubs join shared body, int80/sched_launch/user_terminate/kframe_yield rdmsr-index inline, pick_next reap guard… |
| CVE-2024-49889 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2024-49889 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2024-49889 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2024-49992 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2024-49992 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2024-49992 | run-648 | fixed in-tree — checked geometry (ENOMEM over cap), fb2 validated against object, frames free only when handle dead AND fb_refs==0, owns_phys guards unmap/teardown/fork, mmap len<… |
| CVE-2024-49992 | run-648 | fixed in-tree — checked geometry (ENOMEM over cap), fb2 validated against object, frames free only when handle dead AND fb_refs==0, owns_phys guards unmap/teardown/fork, mmap len<… |
| CVE-2024-49992 | run-648 | fixed in-tree — checked geometry (ENOMEM over cap), fb2 validated against object, frames free only when handle dead AND fb_refs==0, owns_phys guards unmap/teardown/fork, mmap len<… |
| CVE-2024-49992 | run-648 | fixed in-tree — checked geometry (ENOMEM over cap), fb2 validated against object, frames free only when handle dead AND fb_refs==0, owns_phys guards unmap/teardown/fork, mmap len<… |
| CVE-2024-49992 | run-661 | fixed in-tree — per-file object_idr model (foreign DESTROY_DUMB/GEM_CLOSE -EINVAL, MAP_DUMB/ADDFB2 -ENOENT), mmap needs a held handle (-EACCES), drm_ioctl_permit flag table on eve… |
| CVE-2024-49992 | run-661 | fixed in-tree — per-file object_idr model (foreign DESTROY_DUMB/GEM_CLOSE -EINVAL, MAP_DUMB/ADDFB2 -ENOENT), mmap needs a held handle (-EACCES), drm_ioctl_permit flag table on eve… |
| CVE-2024-50066 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2024-50066 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2024-50066 | writable file layer: VFile/Ram OFDs (O_CREAT/O_EXCL/O_TRUNC/O_APPEND), write/read/pread/l… | self-review catches FIXED pre-commit: write(fd,buf,0) at pos>len allocated+extended the file (now early-0 like Linux); fd_pread on an empty VFile took null.add(0) (now n==0 early… |
| CVE-2024-50126 | run-522 | fixed in-tree — nl_route_reply rewritten to upstream dispatch semantics; single-get RTM_GETLINK (ifi_index/IFLA_IFNAME); unmodelled GET dumps -> DONE-only; ACK{0} precedes dump me… |
| CVE-2024-50133 | run-540 | fixed in-tree — prebuilt prelinked vdso.so (RX+RW LOADs, phdr-patched so headers sit inside first LOAD for glibc l_addr=0) mapped via map_loads at 0x7f80_0000_0000, per-task RO vv… |
| CVE-2024-50182 | memfd rung (anon files + sealing): memfd_create NR 319 mints an O_RDWR Ram-backed VFile b… | kernel/src/user.rs (VFile fields + mint + fcntl arms + 3 write gates + link suffix), kernel/src/syscall.rs (NR 319), kernel/user/memfdtest.c, Makefile |
| CVE-2024-50182 | run-373 | fixed in-tree — `cpu::init` arms `EFER.NXE` + `CR0.WP` (`0x10000`) pre-CR3; `PHYSMAP` 2 MiB leaves gain `NX`; `surgeon::enforce_wx` + `mm::set_kernel_range_prot` split PE sections… |
| CVE-2024-50182 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2024-50182 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2024-50182 | xattrat+memfd_secret rung (463-466/447): xattrat = dfd-relative xattr with AT_SYMLINK_NOF… | secretmem classes (CVE-2024-50182 direct-map no-op — n/a, no exclusion machinery, unlinked fd is the only reachability; CVE-2022-49049 ftruncate-grow panic — n/a, MAP_SHARED EINVA… |
| CVE-2024-50182 | xattrat+memfd_secret rung (463-466/447): xattrat = dfd-relative xattr with AT_SYMLINK_NOF… | secretmem classes (CVE-2024-50182 direct-map no-op — n/a, no exclusion machinery, unlinked fd is the only reachability; CVE-2022-49049 ftruncate-grow panic — n/a, MAP_SHARED EINVA… |
| CVE-2024-50207 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2024-50207 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2024-50227 | run-549 | fixed in-tree — WORK_Q[9][32] per-cpu rings under one WORK_LOCK, queue_work_to pinned + queue_work round-robin over all online cpus, work_drain picks ring by current_cpu(), AP_API… |
| CVE-2024-51566 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2024-51566 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2024-53105 | `swap` (RAM-backed device) | **mitigated in port** — `slot_free` refuses double-free (`frame == 0 \ |
| CVE-2024-53105 | run-399 | fixed in-tree — clamped `map_gib` to `[4, 131_072]` GiB, rounded `reserved` spans outward to `PAGE` across `32` segments, added `BUDDY_FREE_MAGIC ^ order` free-canaries + `+0`/`+8… |
| CVE-2024-53122 | run-414 | MSG_WAITALL` soft-lockup classes — n/a: no MPTCP; same defensive shape via deadline-bounded parks, never a spin), CVE-2023-53133 / CVE-2022-49973 / CVE-2024-53122 / CVE-2024-26638… |
| CVE-2024-53140 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2024-53140 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2024-53142 | initrd/cpio loader | namesize-1 byte must be NUL (53142 shape); every hex field validated, all extents checked_add + img.get-bounded; namesize 1..4096, MAX_ENTRIES 256, filesize u32-bounded; fail-clos… |
| CVE-2024-53142 | live-payload rung: cpio S_IFLNK following in resolve_links (link: records — every busybox… |  |
| CVE-2024-53142 | run-376 | fixed in-tree — `pe.rs` checked header offsets + `opt_size >= 112` + `entry_rva < size` + `raw_len` page-span clamp; `elf.rs` upfront `PT_LOAD` (`filesz <= memsz`, checked extents… |
| CVE-2024-53142 | run-401 | fixed in-tree — monotonic `REC_HEAD`/`REC_TAIL` indexed `% RING` under `irq_save` (user copy outside `irq_save`), `x86dec::verify_patch` gate in `patch_nops`, cyclic-dir `seen` +… |
| CVE-2024-53142 | run-571 | fixed in-tree — builder now fail-closed (dup/traversal/absolute/reserved names, odd argc, bad mode:, non-regular sources, >4 GiB filesize wrap, >256 MiB archive, gzip bomb, >256 B… |
| CVE-2024-53142 | run-624 | N/A by construction — the diff only changes which permission bits the packager records in the cpio archive; no kernel code, no filename handling, no new mode surface (0644/0755/06… |
| CVE-2024-53142 | run-624 | N/A by construction — the diff only changes which permission bits the packager records in the cpio archive; no kernel code, no filename handling, no new mode surface (0644/0755/06… |
| CVE-2024-53151 | legacy BIOS boot rung: Multiboot2 front end — kernel also builds for x86_64-unknown-none… |  |
| CVE-2024-53168 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2024-56548 | loop-device rung: /dev/loop-control (misc 10:237, LOOP_CTL_GET_FREE 0x4C82 answers first… | window-bound class (off/lim saturating_sub+min — span<=backing); lifetime class (fixed in-run: OFD pin prevents VFile slot aliasing); recursion class (Dev backing EINVAL — no loop… |
| CVE-2024-56610 | run-552 | fixed in-tree — kthr_preempt in IRQ_APTIMER suspends via isr_sp + KTHR_PREEMPTED, poll/preempt resume paths, eoi-before-switch + owned-EOI, irq_exit/enter depth pairing |
| CVE-2024-56642 | UDP sockets: socket/bind/sendto/recvfrom + live RX path | sockaddr_in is fully zeroed before fields (47597 uninit-struct class structurally absent); synchronous endpoint teardown at last-fd-close — no deferred-cleanup UAF (56642 n/a); rx… |
| CVE-2024-56644 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2024-56644 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2024-56664 | unix conn teardown order: unix_wake BEFORE the conn take() in unix_sock_close (a dead-slo… |  |
| CVE-2024-56695 | run-382 | fixed in-tree — deferred `release_pidns()` to `Task::reap()` (matching Linux `release_task -> put_pid`); offloaded `PGRP_CONTS` (IRQ-masked), `KILL_CONTS`, `SIGQ_CONTS`, and `PROC… |
| CVE-2024-56695 | run-404 | CVE-2009-0835 (Linux x86_64 `seccomp` 32/64-bit syscall architecture bypass), CVE-2022-50661 & CVE-2025-21834 (`seccomp` filter lifecycle), CVE-2024-56695 (kernel stack overflow) |
| CVE-2024-56763 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2024-56763 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2024-57897 | nvdriver-m2-dma | implemented in-tree — dma::Backend/CpuAccessBackend/SystemMemoryBackend over buddy frames; Backend token generation checked, mapped backing refuses release, CPU copies bounds-chec… |
| CVE-2024-57921 | run-399 | fixed in-tree — clamped `map_gib` to `[4, 131_072]` GiB, rounded `reserved` spans outward to `PAGE` across `32` segments, added `BUDDY_FREE_MAGIC ^ order` free-canaries + `+0`/`+8… |
| CVE-2024-57974 | run-616 | checked N/A by construction — CVE-2026-99077 needs a route-exception cache (none in Rustux), CVE-2024-57974 needs a rehash window (linear scan under BKL), LKML socketless PMTU nee… |
| CVE-2024-57974 | run-616 | checked N/A by construction — CVE-2026-99077 needs a route-exception cache (none in Rustux), CVE-2024-57974 needs a rehash window (linear scan under BKL), LKML socketless PMTU nee… |
| CVE-2024-57974 | run-616 | checked N/A by construction — CVE-2026-99077 needs a route-exception cache (none in Rustux), CVE-2024-57974 needs a rehash window (linear scan under BKL), LKML socketless PMTU nee… |
| CVE-2024-58090 | fork/wait4/getpid + full-ctx syscall stub | eager deep copy of user space — no COW, so the 5195 COW-breakage race class is structurally absent; child ctx = parent syscall UCtx with rax=0, parent gets pid (user-only regs, no… |
| CVE-2024-58090 | preemptive round-robin scheduler | every switch is a UCtx resume (15 GPRs + iret frame) — launch/preemption/exit share one path; dedicated 0xf0 stub saves the FULL register file; cs&3==0 ticks never switch (58090 c… |
| CVE-2024-8612 | virtio-scsi rung (fourth storage transport): virtio.rs gains the scsi driver — DEV_SCSI 0… |  |
| CVE-2025-21645 | run-388 | fixed in-tree — `irq_save`/`irq_restore` + `STS_AUX` filtering in `kbd::on_irq`, Linux `mc146818_get_time` double-read snapshot equality + strict `<= 9` BCD validation in `rtc.rs`… |
| CVE-2025-21688 | run-548 | fixed in-tree — WORK_Q[32] ring under bounded test-and-test-and-set WORK_LOCK (4M-spin -> counted drop), round-robin IRQ_IPI kick, work_drain batches of 8 per hlt wake with IRQ_AP… |
| CVE-2025-21691 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2025-21691 | mseal+cachestat rung (462/451): sys_mseal — flags!=0/unaligned EINVAL, len0 trivial, ENOE… | gate-coverage class (fixed in-run: four of eight mutator sites lost in an aborted apply — compiled proof caught EPERM checks passing; all sites verified); seal-strip class (RNG_SE… |
| CVE-2025-21696 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2025-21696 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2025-21772 | run-625 | fixed in-tree — nm[..4].copy_from_slice(b"loop"), digit at nm[4], &nm[..5] (a bare nm[..4] fix would emit "loop\0N" through length-based putmem); scripted audit of all 29 literal… |
| CVE-2025-21772 | run-625 | fixed in-tree — nm[..4].copy_from_slice(b"loop"), digit at nm[4], &nm[..5] (a bare nm[..4] fix would emit "loop\0N" through length-based putmem); scripted audit of all 29 literal… |
| CVE-2025-21816 | run-519 | fixed in-tree — ptimer_expire checks sig_ignored (upstream send-time drop): periodic expiries set p.parked, one-shots drop; sig_dispo_commit gains was_ign (strict old==SIG_IGN per… |
| CVE-2025-21834 | run-404 | CVE-2009-0835 (Linux x86_64 `seccomp` 32/64-bit syscall architecture bypass), CVE-2022-50661 & CVE-2025-21834 (`seccomp` filter lifecycle), CVE-2024-56695 (kernel stack overflow) |
| CVE-2025-21834 | seccomp(317) + prctl arms (PR_GET_SECCOMP 21 / PR_SET_SECCOMP 22 / PR_SET_NO_NEW_PRIVS 38… |  |
| CVE-2025-21834 | seccomp(317) + prctl arms (PR_GET_SECCOMP 21 / PR_SET_SECCOMP 22 / PR_SET_NO_NEW_PRIVS 38… |  |
| CVE-2025-21850 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2025-21850 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2025-21863 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2025-21863 | run-520 | fixed in-tree — 13 new opcode arms in uring_run with upstream-verified layouts (addr2@8/off alias, flags@28 union, file_index@44, addr_len u16@44+pad3); all route to the audited f… |
| CVE-2025-21866 | seccomp(317) + prctl arms (PR_GET_SECCOMP 21 / PR_SET_SECCOMP 22 / PR_SET_NO_NEW_PRIVS 38… |  |
| CVE-2025-21881 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2025-21881 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2025-21884 | run-683 | fixed/protected in-tree — smp/IPI race class: callers BKL-serialized single-sender, early validation fixes wrong-target/self-IPI; livepatch/text-patching concurrency class: byte-a… |
| CVE-2025-21884 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2025-21884 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2025-21887 | writable file layer: VFile/Ram OFDs (O_CREAT/O_EXCL/O_TRUNC/O_APPEND), write/read/pread/l… | self-review catches FIXED pre-commit: write(fd,buf,0) at pos>len allocated+extended the file (now early-0 like Linux); fd_pread on an empty VFile took null.add(0) (now n==0 early… |
| CVE-2025-21927 | NVMe storage rung: nvme.rs — PCI MMIO probe (1b36:0010, QEMU's newer id; 0004 fallback),… |  |
| CVE-2025-21927 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2025-21984 | run-406 | fixed in-tree — routed `uffd_fill` writes through `mm::pmap(phys)`, enforced `checked_add` + non-zero page alignment + `<= USER_VA_HI` across all `UFFDIO_*` ioctls, rejected `flag… |
| CVE-2025-22015 | ports-repin-drift | xas_find shifted-node offset correction + xas_shrink parent-null order verified faithful to master via re-recorded digest corpora (891/891, 819/819, 666/666); maple-tree zero-chan… |
| CVE-2025-22022 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2025-22022 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2025-22060 | Windows-personality groundwork: Task.pers dual-personality dispatch, PE32+ parser/loader… |  |
| CVE-2025-22077 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2025-22077 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2025-22077 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2025-23141 | run-555 | fixed in-tree — all entry statics per-cpu arrays, 9 hardcoded LSTAR stubs join shared body, int80/sched_launch/user_terminate/kframe_yield rdmsr-index inline, pick_next reap guard… |
| CVE-2025-23141 | run-555 | fixed in-tree — all entry statics per-cpu arrays, 9 hardcoded LSTAR stubs join shared body, int80/sched_launch/user_terminate/kframe_yield rdmsr-index inline, pick_next reap guard… |
| CVE-2025-23161 | `pci` | **n/a to mechanism** — our CF8/CFC access has no save/restore arrays; reminder: all config ops must stay IRQ-safe (they are — port I/O only) |
| CVE-2025-31171 | run-411 | fixed in-tree — `dac_check` owner/group/other class selection (collapsed-gid group class; uid 0 bypasses r/w but still requires an x bit for exec) wired into `fd_open`/`exec`/`chm… |
| CVE-2025-37739 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2025-37747 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2025-37747 | run-407 | fixed in-tree — `ring_writable` + full `POS\ |
| CVE-2025-37747 | run-493 | fixed in-tree — statfs_path/sys_fstatfs compat:bool -> fmt:u8 (0=native 120B, 1=i386 statfs 64B, 2=statfs64 packed 84B); all mount-API nrs unified across ABIs reuse the same path-… |
| CVE-2025-37747 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2025-37747 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2025-37814 | run-557 | fixed in-tree — per-cpu DISP_STACK seeded dispatch frames (physmap-VA, survives the task-cr3 load), ap_dispatch hint-gated park-loop hook, AP exit detaches to kernel_pml4 + bkl_re… |
| CVE-2025-37814 | run-557 | fixed in-tree — per-cpu DISP_STACK seeded dispatch frames (physmap-VA, survives the task-cr3 load), ap_dispatch hint-gated park-loop hook, AP exit detaches to kernel_pml4 + bkl_re… |
| CVE-2025-37814 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2025-37814 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2025-37814 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2025-37814 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2025-37814 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2025-37814 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2025-37833 | run-386 | fixed in-tree — `mm::pmap(pa)` + `checked_add` in `msix_set`/`msix_cap`, header-type `bar_max` + 64-bit BAR bound + 256-bit `seen` bus bitmap in `pci::scan_bus`, `sectors_d(d)` +… |
| CVE-2025-37882 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2025-37882 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2025-37923 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2025-37923 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2025-38002 | run-492 | fixed in-tree — 24 arms wired (fadvise64_64 272 already had a pre-existing arm, split from 250: fadvise64 keeps 32-bit off_t a1..a4, _64 variant pos64-packs loff_t offset ecx:edx… |
| CVE-2025-38017 | epoll EPOLLET+EPOLLONESHOT (depth rung — syscall surface already wired): the documented "… |  |
| CVE-2025-38048 | virtio-net IRQ-RX rung (MSI-X on the legacy interface): probe_io returns the function's p… |  |
| CVE-2025-38048 | virtio-net IRQ-RX rung (MSI-X on the legacy interface): probe_io returns the function's p… |  |
| CVE-2025-38051 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2025-38051 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2025-38051 | run-488 | fixed in-tree — fd_getdents legacy:bool -> fmt:u8 (0=dirent64 both ABIs, 1=x86-64 legacy nr78, 2=i386 dirent); fmt2 reclen (11+namelen+1+3)&!3, u32 ino/off@0/4, u16 reclen@8, u8 t… |
| CVE-2025-38064 | run-384 | fixed in-tree — single-post `poll_once(0)` in `net_ctrl`, `qsz.is_power_of_two()` + `(phys >> 12) <= u32::MAX`, `slot < 4` ctrl gate, posted-descriptor bitmasks + bounded drains a… |
| CVE-2025-38064 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2025-38064 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2025-38064 | virtio-console rung (/dev/hvc0): virtio.rs gains the virtio-serial channel — transitional… |  |
| CVE-2025-38064 | virtio-console rung (/dev/hvc0): virtio.rs gains the virtio-serial channel — transitional… |  |
| CVE-2025-38175 | mount(165) + umount2(166) + mount table: real MOUNTS table (16 slots, seeded rustux-root… | noexec + devtmpfs) recording point-path/fstype/source/minted mount_id/MS_* flags; longest-prefix coverage drives ST_RDONLY enforcement — mount_ro() gates every mutation under a co… |
| CVE-2025-38195 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2025-38195 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2025-38222 | ext-family + virtio-blk rung: ext3/ext4 read support in ext2.rs — incompat whitelist (JOU… |  |
| CVE-2025-38233 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2025-38234 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2025-38234 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2025-38234 | run-693 | protected-by-design after fix — CVE-2025-38234 class (Linux push_rt_task cross-cpu migration race: a task already migrated and executing elsewhere re-operated as if still queued,… |
| CVE-2025-38234 | run-693 | protected-by-design after fix — CVE-2025-38234 class (Linux push_rt_task cross-cpu migration race: a task already migrated and executing elsewhere re-operated as if still queued,… |
| CVE-2025-38234 | run-693 | protected-by-design after fix — CVE-2025-38234 class (Linux push_rt_task cross-cpu migration race: a task already migrated and executing elsewhere re-operated as if still queued,… |
| CVE-2025-38236 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2025-38236 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2025-38242 | run-406 | fixed in-tree — routed `uffd_fill` writes through `mm::pmap(phys)`, enforced `checked_add` + non-zero page alignment + `<= USER_VA_HI` across all `UFFDIO_*` ioctls, rejected `flag… |
| CVE-2025-38260 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2025-38314 | ext-family + virtio-blk rung: ext3/ext4 read support in ext2.rs — incompat whitelist (JOU… |  |
| CVE-2025-38314 | ext-family + virtio-blk rung: ext3/ext4 read support in ext2.rs — incompat whitelist (JOU… |  |
| CVE-2025-38314 | virtio-net datapath rung: virtio.rs refactored to a shared Vq split-ring (blk+net); net_i… |  |
| CVE-2025-38345 | run-524 | fixed in-tree — ProcEnt::NetDir/NetFile + PROC_NFILES{arp,dev,route}; DEV_STATS per-ifindex counters at driver choke points (rx drains, tx_once/net_tx, LO_Q+lo_drain); route mirro… |
| CVE-2025-38349 | epoll: create(213)/create1(291)/ctl(233)/wait(232)/pwait(281) — interest pins OFD index (… | all n/a by construction: single-threaded kernel so no refcount-under-lock; interests pin OFD indices validated per scan and purged at OFD teardown (no dangling epitem); fixed-slot… |
| CVE-2025-38352 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2025-38398 | ports-bch | verbatim GF arithmetic (a_pow signed-to-unsigned conversion, strictly-decreasing modulo fold), byte-wise encode mathematically identical to upstream word path (corpus-verified), n… |
| CVE-2025-38432 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2025-38432 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2025-38432 | udp/dhcp (ipv4) | csum field zeroed before csum4 (CVE-2025-38432 fix shape); no MSG_PEEK/socket layer — 2016-10229 n/a; malformed csums dropped-and-reposted not error-looped (2015-5364/66 class abs… |
| CVE-2025-38432 | udp/dhcp (ipv4) | csum field zeroed before csum4 (CVE-2025-38432 fix shape); no MSG_PEEK/socket layer — 2016-10229 n/a; malformed csums dropped-and-reposted not error-looped (2015-5364/66 class abs… |
| CVE-2025-38465 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2025-38465 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2025-38485 | run-403 | fixed in-tree — capability-gated `nt_terminate_thread` (`0`/`-2`/self `task_exit`, dead-handle `STATUS_SUCCESS` preserving exit code, live `NTH_THREAD` two-phase teardown + `NT_TH… |
| CVE-2025-38489 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2025-38528 | run-642 | CVE-2026-31630 checked, safe by construction — port implements ipv6_addr_is_isatap byte-for-byte vs include/net/addrconf.h:528, pinned by klib test isatap_dotted_quad_tail (%pI6c… |
| CVE-2025-38528 | run-642 | CVE-2026-31630 checked, safe by construction — port implements ipv6_addr_is_isatap byte-for-byte vs include/net/addrconf.h:528, pinned by klib test isatap_dotted_quad_tail (%pI6c… |
| CVE-2025-38528 | run-642 | CVE-2026-31630 checked, safe by construction — port implements ipv6_addr_is_isatap byte-for-byte vs include/net/addrconf.h:528, pinned by klib test isatap_dotted_quad_tail (%pI6c… |
| CVE-2025-38528 | run-642 follow-up | both still safe/N/A by construction (run-642 row): bounded Out writes, no 50-byte caller buffer, no RxRPC, no BPF bprintf path; invalid conversions now stop silently exactly like… |
| CVE-2025-38528 | run-642 follow-up | both still safe/N/A by construction (run-642 row): bounded Out writes, no 50-byte caller buffer, no RxRPC, no BPF bprintf path; invalid conversions now stop silently exactly like… |
| CVE-2025-38549 | run-409 | fixed in-tree — `uid == 0` `EPERM` gates on `clock_settime`/`settimeofday` (`CAP_SYS_TIME`) + `sethostname`/`setdomainname`/`fsconfig`/`fsmount` (`CAP_SYS_ADMIN`, at use time acro… |
| CVE-2025-38550 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2025-38550 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2025-38551 | virtio-net datapath rung: virtio.rs refactored to a shared Vq split-ring (blk+net); net_i… |  |
| CVE-2025-38551 | virtio-net datapath rung: virtio.rs refactored to a shared Vq split-ring (blk+net); net_i… |  |
| CVE-2025-38563 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2025-38563 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2025-38595 | CLONE_FILES: shared fd table via FDTABS (users refcount) ledger — files_struct analogue;… | fd_install-then-touch race family: a shared-table close() UAFs the post-install kernel access — structurally absent: IF-masked single-CPU syscalls make slot-fill to syscall-return… |
| CVE-2025-38651 | run-502 | fixed in-tree — VERSION→4; handled_access_net accepts TCP BIND/CONNECT only; NET_PORT rule type 2 (16B attr, ENOMSG empty, EINVAL unhandled/port>65535, EBUSY frozen, OR-merge same… |
| CVE-2025-38651 | run-507 | fixed in-tree — VERSION→9, LL_FS_KNOWN bits 0..=16; RESOLVE_UNIX file-right classification; ll_resolve_unix_denied ports unmask_scoped_access (outermost-aligned hierarchy-node equ… |
| CVE-2025-38651 | run-508 | fixed in-tree — VERSION→10, LL_NET_KNOWN widened to bits 0..=4 (BIND_UDP bit2, CONNECT_SEND_UDP bit3); udp connect arm gates CONNECT_SEND_UDP post-parse + BIND_UDP-0 at autobind;… |
| CVE-2025-38651 | run-509 | fixed in-tree — VERSION→11 (v10 quiet masks + v11 NNP flag both complete); create_ruleset: flags require NULL attr/size, size 8..=4096 (E2BIG >PAGE, EINVAL <8), word-wise zero-tai… |
| CVE-2025-38651 | run-510 | fixed in-tree — VERSION→12 (CAPABILITY_USE deliberately EINVAL: no capable() model exists); attr 56B with handled_permissions@48 + tail>56; NAMESPACE_USE=bit0 only known permissio… |
| CVE-2025-38685 | /dev/fb0 fbdev + DOOM proof: GOP framebuffer exposed as Linux fb major 29 — char node, EN… |  |
| CVE-2025-38685 | run-387 | fixed in-tree — `checked_mul` `stride >= width` & `size >= stride * 4 * height` in `from_desc` + `fb_byte_len`, `scroll_rows` `self.size` bound, full `GRID.fill(BLANK)` on `alt_sc… |
| CVE-2025-38686 | run-623 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2024-27007 n/a (no huge pages/THP/hugetlbfs, no folio mapping/index, no swap/m… |
| CVE-2025-38686 | run-623 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2024-27007 n/a (no huge pages/THP/hugetlbfs, no folio mapping/index, no swap/m… |
| CVE-2025-38686 | run-623 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2024-27007 n/a (no huge pages/THP/hugetlbfs, no folio mapping/index, no swap/m… |
| CVE-2025-38686 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2025-38686 | userfaultfd(323) + UFFDIO_{API,REGISTER,UNREGISTER,WAKE,COPY,ZEROPAGE}: real missing-page… | huge-range fill livelock (CONFIRMED + FIXED in audit run-97: uffd_fill originally stepped every 4K page of [dst,dst+len) rescanning the task table — a REGISTER'd ~47-bit range + o… |
| CVE-2025-38696 | run-540 | fixed in-tree — prebuilt prelinked vdso.so (RX+RW LOADs, phdr-patched so headers sit inside first LOAD for glibc l_addr=0) mapped via map_loads at 0x7f80_0000_0000, per-task RO vv… |
| CVE-2025-38709 | loop-device rung: /dev/loop-control (misc 10:237, LOOP_CTL_GET_FREE 0x4C82 answers first… | window-bound class (off/lim saturating_sub+min — span<=backing); lifetime class (fixed in-run: OFD pin prevents VFile slot aliasing); recursion class (Dev backing EINVAL — no loop… |
| CVE-2025-38709 | loop-device rung: /dev/loop-control (misc 10:237, LOOP_CTL_GET_FREE 0x4C82 answers first… | window-bound class (off/lim saturating_sub+min — span<=backing); lifetime class (fixed in-run: OFD pin prevents VFile slot aliasing); recursion class (Dev backing EINVAL — no loop… |
| CVE-2025-38722 | CLONE_FILES: shared fd table via FDTABS (users refcount) ledger — files_struct analogue;… | fd_install-then-touch race family: a shared-table close() UAFs the post-install kernel access — structurally absent: IF-masked single-CPU syscalls make slot-fill to syscall-return… |
| CVE-2025-38722 | exit-time fd release (exit_files ordering) + shell-pipeline proof | CONFIRMED-BY-TEST kernel bug: task fds were only released in reap(), so a dying pipe writer OFD stayed alive and blocked readers starved for EOF forever -- the shell-shaped test (… |
| CVE-2025-38727 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2025-38727 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2025-39684 | NT filesystem/path services round 2: RUX_PATH 0x100 multiplexed service (subs 0-10: GetCu… |  |
| CVE-2025-39717 | Detached-mount API (open_tree 428 / move_mount 429 / fspick 433 / mount_setattr 442): FdK… |  |
| CVE-2025-39717 | Detached-mount API (open_tree 428 / move_mount 429 / fspick 433 / mount_setattr 442): FdK… |  |
| CVE-2025-39724 | rung-95 | N/A by construction — RBR read only when LSR_DR set (no PSLVERR on QEMU 16550); no driver unload, no pm callbacks, no fn pointers in the UART path; RX ring is a never-freed static… |
| CVE-2025-39756 | open-file descriptions (lseek/dup/dup2) | fds index a shared OFD table (kind/pos/refs) — Linux files_struct split; dup shares offset (proven M/O/T byte reads across fd3/fd4/fd9); fixed 16-slot bound kills the 39756 class… |
| CVE-2025-39770 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2025-39770 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2025-39770 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2025-39770 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2025-39813 | real shell + oversized-read clamp: rsh static-pie binary (prompt/parse/fork/execve/waitpi… | CONFIRMED-BY-TEST userspace-visible divergence, not a ref bug: rshtest read(out[0], buf, 8191) crossed the 4096 MAX_COPY gate and got EINVAL -> break -> close(out[0]) -> the out-p… |
| CVE-2025-39881 | epoll: create(213)/create1(291)/ctl(233)/wait(232)/pwait(281) — interest pins OFD index (… | all n/a by construction: single-threaded kernel so no refcount-under-lock; interests pin OFD indices validated per scan and purged at OFD teardown (no dangling epitem); fixed-slot… |
| CVE-2025-39887 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2025-39887 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2025-39898 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2025-39898 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2025-39944 | run-546 | fixed in-tree — IRQ_APTIMER 0xf7 + stub/gate + irq_dispatch arm -> smp::ap_timer_tick (bounded AP_TICKS count, no scheduler touch); apic::ap_timer_arm on the AP post-load_ap_table… |
| CVE-2025-39966 | exit-time fd release (exit_files ordering) + shell-pipeline proof | CONFIRMED-BY-TEST kernel bug: task fds were only released in reap(), so a dying pipe writer OFD stayed alive and blocked readers starved for EOF forever -- the shell-shaped test (… |
| CVE-2025-39977 | CLOCK_REALTIME absolute-deadline semantics — four ABI sites accepted CLOCK_REALTIME then… |  |
| CVE-2025-39977 | futex(202): FUTEX_WAIT/WAKE + real CHILD_CLEARTID (exit zeroes *ctid + futex-wakes = pthr… | all hits are requeue-PI and private-hash-pivot races — structurally absent: no PI/requeue ops (ENOSYS), no hash table to pivot (waiters live as WaitOn::Futex in TASKS), synchronou… |
| CVE-2025-39977 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2025-39977 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2025-39977 | ports-futex | priority-before-FIFO wake ordering faithful to master 28a23309c incl. min(normal_prio, MAX_RT_PRIO) clamp; documented scope: no PI/bitsets/requeue/private-hash-resize |
| CVE-2025-39996 | run-546 | fixed in-tree — IRQ_APTIMER 0xf7 + stub/gate + irq_dispatch arm -> smp::ap_timer_tick (bounded AP_TICKS count, no scheduler touch); apic::ap_timer_arm on the AP post-load_ap_table… |
| CVE-2025-40026 | Ring 0 Surgeon Phase B — SKIP/PATCH self-surgery on whitelisted stores. Survivable CPL0 f… |  |
| CVE-2025-40026 | klib::x86dec — x86-64 instruction length/class decoder + static patch verifier for Ring 0… |  |
| CVE-2025-40038 | Ring 0 Surgeon Phase B — SKIP/PATCH self-surgery on whitelisted stores. Survivable CPL0 f… |  |
| CVE-2025-40038 | klib::x86dec — x86-64 instruction length/class decoder + static patch verifier for Ring 0… |  |
| CVE-2025-40042 | run-370 |  |
| CVE-2025-40042 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2025-40047 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2025-40047 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2025-40072 | fanotify_init(300)/fanotify_mark(301): bounded FAN_CLASS_NOTIF\ | permission-event lifetime classes (CVE-2026-89600 stack file_range UAF, CVE-2026-46150 cross-group mark bypass — absent: no permission classes exist, EOPNOTSUPP); mark-namespace d… |
| CVE-2025-40249 | run-559 | fixed in-tree — reap_all s.take() before t.reap() (visibility removed before fd release fires wake_pollers); run_over Poll/Pselect/Epoll waits checked via wait_revives_externally… |
| CVE-2025-40249 | run-559 | fixed in-tree — reap_all s.take() before t.reap() (visibility removed before fd release fires wake_pollers); run_over Poll/Pselect/Epoll waits checked via wait_revives_externally… |
| CVE-2025-40254 | ports-nlattr | verbatim policy engine (fixed-len table, NESTED flag enforcement, REJECT, NUL_STRING scan, NESTED/NESTED_ARRAY recursion, BITFIELD32 triple-check, MASK, s16-packed ranges + range… |
| CVE-2025-40271 | NT directory enumeration: NtQueryDirectoryFile (FileDirectoryInformation records, wildcar… |  |
| CVE-2025-40272 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2025-40272 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2025-40292 | virtio-net datapath rung: virtio.rs refactored to a shared Vq split-ring (blk+net); net_i… |  |
| CVE-2025-40292 | virtio-net datapath rung: virtio.rs refactored to a shared Vq split-ring (blk+net); net_i… |  |
| CVE-2025-40292 | virtio-net socket wiring rung (NIC abstraction): e1000.rs becomes the NIC-agnostic IP sta… |  |
| CVE-2025-40295 | partition-minors rung (sd1/vd1/nvme0n1pN nodes): user.rs gains DEV_PARTS[32] registry + d… |  |
| CVE-2025-40341 | run-516 | fixed in-tree — signal() BSD install on SigTab (SA_RESETHAND\ |
| CVE-2025-40341 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2025-68146 | run-413 | fixed in-tree — `may_hardlink` (owner-or-write-permission-or-uid-0) evaluated on the RESOLVED inode in `fs_linkat` before slot allocation with EPERM, `may_follow_link` enforced on… |
| CVE-2025-68146 | run-415 | fixed in-tree — `may_open_protected_regular` level-1 semantics in `fd_open` after DAC passes: write-accmode opens of foreign regular files inside tracked sticky+other-write dirs a… |
| CVE-2025-68219 | run-409 | fixed in-tree — `uid == 0` `EPERM` gates on `clock_settime`/`settimeofday` (`CAP_SYS_TIME`) + `sethostname`/`setdomainname`/`fsconfig`/`fsmount` (`CAP_SYS_ADMIN`, at use time acro… |
| CVE-2025-68247 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2025-68263 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2025-68263 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2025-68265 | run-683 | fixed/protected in-tree — smp/IPI race class: callers BKL-serialized single-sender, early validation fixes wrong-target/self-IPI; livepatch/text-patching concurrency class: byte-a… |
| CVE-2025-68265 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2025-68265 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2025-68736 | run-500 | fixed in-tree — VERSION→2, LL_FS_KNOWN bits 0..=13; REFER cross-parent gate; EACCES checks precede EXDEV; no-gain ceiling runs for every link/rename because flat path-string rules… |
| CVE-2025-68736 | run-503 | fixed in-tree — VERSION→5, LL_FS_KNOWN bits 0..=15, IOCTL_DEV in LL_FILE_RIGHTS/out of LL_DIR_ONLY; sys_ioctl hook_file_ioctl equivalent (ofd_is_device: Stdin/Console/Tun/Dev-S_IF… |
| CVE-2025-68736 | run-566 | fixed in-tree — VERSION→13, CAPABILITY_USE=bit1, RULE_CAPABILITY type 4 (24B attr, upstream validation order ENOMSG/EINVAL, CAP_LAST_CAP=40 mask, bits above ignored), LandlockRs.c… |
| CVE-2025-68736 | run-627 | CVE-2026-99514 N/A by construction — no release_inode/sb_delete/inode_refs/landlock_superblock in kernel/src (flat ruleset store, no superblock refcount model, single-CPU IF-maske… |
| CVE-2025-68756 | NVMe write rung: nvme.rs gains write_range — OP_WRITE (0x01) NVM command mirroring the au… |  |
| CVE-2025-68780 | run-554 | fixed in-tree — CUR_I per-cpu array via cpu::cpu_slot() TSC_AUX resolver, Task.cpu hard-pin affinity field, pick_next Runnable filter by affinity; behaviorally no-op v1 (all cpu 0… |
| CVE-2025-68780 | run-554 | fixed in-tree — CUR_I per-cpu array via cpu::cpu_slot() TSC_AUX resolver, Task.cpu hard-pin affinity field, pick_next Runnable filter by affinity; behaviorally no-op v1 (all cpu 0… |
| CVE-2025-68780 | run-563 | fixed in-tree — one FIFO RunQueue per cpu slot (runq.rs), Task.home_cpu + on_runq dedupe, least-loaded placement at spawn, reconcile repair pass, work stealing only from len>=2 vi… |
| CVE-2025-68780 | run-563 | fixed in-tree — one FIFO RunQueue per cpu slot (runq.rs), Task.home_cpu + on_runq dedupe, least-loaded placement at spawn, reconcile repair pass, work stealing only from len>=2 vi… |
| CVE-2025-68785 | ports-nlattr | verbatim policy engine (fixed-len table, NESTED flag enforcement, REJECT, NUL_STRING scan, NESTED/NESTED_ARRAY recursion, BITFIELD32 triple-check, MASK, s16-packed ranges + range… |
| CVE-2025-68805 | run-596 | fixed in-tree — 16 new uring_run arms with Linux field validation (host io_uring.h 6.8 + in-tree 6.9+ numbers); TIMEOUT -ETIME / TIMEOUT_REMOVE -ENOENT / LINK_TIMEOUT -ECANCELED s… |
| CVE-2025-68805 | run-596 | fixed in-tree — 16 new uring_run arms with Linux field validation (host io_uring.h 6.8 + in-tree 6.9+ numbers); TIMEOUT -ETIME / TIMEOUT_REMOVE -ENOENT / LINK_TIMEOUT -ECANCELED s… |
| CVE-2025-68814 | fd table + initrd-as-rootfs (read/open/close) | 16-slot table bounded EMFILE; pathname copied byte-wise under range_ok, 256B cap ENAMETOOLONG (getname class); read target must be user-writable range; File borrows immortal LOADE… |
| CVE-2025-68814 | file-I/O ABI: openat(257)+dirfd int32 semantics, pread64(17), fcntl(72) FD flags, dup(32)… | RUN-TIME BUG CAUGHT BY THE REAL BINARY: glibc passes dirfd as a 32-bit int (mov edi,-100 zero-extends to 0xffffff9c) so a u64 compare vs sign-extended AT_FDCWD never matched -- ev… |
| CVE-2025-71089 | nvdriver-m2-dma | implemented in-tree — dma::Backend/CpuAccessBackend/SystemMemoryBackend over buddy frames; Backend token generation checked, mapped backing refuses release, CPU copies bounds-chec… |
| CVE-2025-71089 | physmap rung: supervisor mirror of all phys RAM at PML4 slot 256 (0xFFFF_8000_0000_0000)… | PRESENT\ |
| CVE-2025-71096 | ports-nlattr | verbatim policy engine (fixed-len table, NESTED flag enforcement, REJECT, NUL_STRING scan, NESTED/NESTED_ARRAY recursion, BITFIELD32 triple-check, MASK, s16-packed ranges + range… |
| CVE-2025-71110 | ports-slub | full/partial/empty transitions + retention policy faithful to master 28a23309c; documented scope: no sheaves/barn/cmpxchg-fastpath/debug/random/NUMA |
| CVE-2025-71239 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2025-71239 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-100037 | run-545 | fixed in-tree — shoot_invlpg/shoot_flush_tlb callees + shootdown_invlpg/shootdown_all via smp::call to every online AP; flush reads CR3 and writes it back (flushes loaded mm, neve… |
| CVE-2026-100039 | run-545 | fixed in-tree — shoot_invlpg/shoot_flush_tlb callees + shootdown_invlpg/shootdown_all via smp::call to every online AP; flush reads CR3 and writes it back (flushes loaded mm, neve… |
| CVE-2026-100052 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2026-100059 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-100059 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-100059 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-100059 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-102068 | TCP sockets: socket/bind/listen/connect/accept + stream send/recv over loopback | ISN = siphash(4-tuple,rdtsc,boot-key) per isn_key; accept mints a DISTINCT conn slot (no listener-clone UAF, 99116 class); listener keeps no stale conn errors (90138); data-offset… |
| CVE-2026-102643 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2026-104795 | run-511 | fixed in-tree — FdKind::NsFd pinning target's current slot; proc ns subdir parse/enum/link/open; sys_setns nsfd+pidfd paths all-or-nothing validate (Landlock→uid→mntns rules→pidns… |
| CVE-2026-10645 | installed-root pivot rung: the mounted ext2 root is copied whole into the RAM fs at boot… |  |
| CVE-2026-115392 | openat2+process_mrelease rung (437/448): sys_openat2 reads the 24B open_how {flags,mode,r… | kernel/src/user.rs (canon_beneath + fd_openat2 + fd_process_mrelease), kernel/src/syscall.rs (NR 437/448 + sys_openat2), kernel/user/oa2test.c, Makefile, lstest.S floor 60->61 |
| CVE-2026-115392 | openat2+process_mrelease rung (437/448): sys_openat2 reads the 24B open_how {flags,mode,r… | kernel/src/user.rs (canon_beneath + fd_openat2 + fd_process_mrelease), kernel/src/syscall.rs (NR 437/448 + sys_openat2), kernel/user/oa2test.c, Makefile, lstest.S floor 60->61 |
| CVE-2026-12365 | wall clock + NT time/system services: rtc.rs CMOS/RTC reader (BCD/binary, UIP-bounded, ce… |  |
| CVE-2026-12365 | wall clock + NT time/system services: rtc.rs CMOS/RTC reader (BCD/binary, UIP-bounded, ce… |  |
| CVE-2026-12366 | real NT threads + per-thread TLS: NT_THREADS ledger (16, handle-refed, exit-status surviv… |  |
| CVE-2026-128422 | run-574 | fixed in-tree — kernel/user/gptwrite.c: gpt_write() protective MBR + primary/backup GPT, ESP type C12A7328-… + Linux root 0FC63DAF-…, first usable 34 / last usable total-34, check… |
| CVE-2026-13216 | legacy BIOS boot rung: Multiboot2 front end — kernel also builds for x86_64-unknown-none… |  |
| CVE-2026-13216 | modern-virtio-transport rung (non-transitional virtio-net): virtio.rs gains a second tran… | cap-parse class (CVE-2026-13216 device cap data -> OOB access — hardened in-run: no cap_len-driven copies exist, vendor caps parsed only at off<=0xe8 keeping field reads inside th… |
| CVE-2026-13216 | modern-virtio-transport rung (non-transitional virtio-net): virtio.rs gains a second tran… | cap-parse class (CVE-2026-13216 device cap data -> OOB access — hardened in-run: no cap_len-driven copies exist, vendor caps parsed only at off<=0xe8 keeping field reads inside th… |
| CVE-2026-13216 | virtio-input rung (/dev/input/event0 device events): virtio.rs gains virtio-input — DEV_V… |  |
| CVE-2026-13216 | virtio-input rung (/dev/input/event0 device events): virtio.rs gains virtio-input — DEV_V… |  |
| CVE-2026-13478 | installed-root pivot rung: the mounted ext2 root is copied whole into the RAM fs at boot… |  |
| CVE-2026-138831 | `tmpfs`/`ramfs` | **fixed in-tree (99741 class)** — remount is an overlay over the mount's current ceilings (`parse_opts_from`), a flag-only remount keeps them; **n/a to mechanism** for the rest —… |
| CVE-2026-138831 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2026-138831 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2026-138842 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-138842 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-138875 | run-621 | FAST_COMMIT rejected in supported(), num_fc_blks parsed but never drives geometry, no fast-commit path exists — all three CVEs closed by design (no code path reaches them); recove… |
| CVE-2026-138875 | run-621 | FAST_COMMIT rejected in supported(), num_fc_blks parsed but never drives geometry, no fast-commit path exists — all three CVEs closed by design (no code path reaches them); recove… |
| CVE-2026-138875 | run-644 | fixed in-tree — journal connected to mount/write/sync/umount path with Linux RECOVER lifecycle; host oracle 17/17 on real ext3/ext4 images (crash-after-commit replays exactly 1 tx… |
| CVE-2026-138875 | run-644 | fixed in-tree — journal connected to mount/write/sync/umount path with Linux RECOVER lifecycle; host oracle 17/17 on real ext3/ext4 images (crash-after-commit replays exactly 1 tx… |
| CVE-2026-138922 | run-576 | fixed-in-Rustux by construction — export writes into a caller-sized statesize blob with bounds-checked indexing (panic, not overflow); HMAC long keys hashed per spec (k131 case, d… |
| CVE-2026-138922 | run-576 | fixed-in-Rustux by construction — export writes into a caller-sized statesize blob with bounds-checked indexing (panic, not overflow); HMAC long keys hashed per spec (k131 case, d… |
| CVE-2026-139011 | run-587 | fixed in-tree — best-effort GHC.HR reset + BOHC handoff (OOS, wait BOS clear) before programming ports; CAP.SSS sets PxCMD.SUD + bounded link-up wait; DISK_SECTORS u64 + saturatin… |
| CVE-2026-139064 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-139064 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-139064 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-139064 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-139087 | run-597 | in-tree — see scope column; `freeable` pre-check (simple map + size within single-indirect capacity) before any `dir_remove` in unlink (last link), rmdir and truncate-shrink, so a… |
| CVE-2026-139087 | run-597 | in-tree — see scope column; `freeable` pre-check (simple map + size within single-indirect capacity) before any `dir_remove` in unlink (last link), rmdir and truncate-shrink, so a… |
| CVE-2026-139201 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2026-139201 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2026-139218 | ports-timer-wheel | wheel algorithm CVE-free per cve-now; shutdown-blocks-rearm + function==NULL-discard contracts preserved verbatim and selftested; digest corpus 664/664 exact |
| CVE-2026-139240 | run-529 | fixed in-tree — ProcEnt::Kmsg + FdKind::Kmsg; kmsg_syslog_read extracted verbatim from sys_syslog's READ/READ_ALL/READ_CLEAR arm so /proc/kmsg and syslog(2) share syslog_seq posit… |
| CVE-2026-139273 | run-541 | fixed in-tree — sound.rs card/PCM registry + static minor scheme; virtio-snd modern probe (PCM_INFO stream fold per HDA nid); dev_init mints controlC/pcmC nodes for probed streams… |
| CVE-2026-139273 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2026-139273 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2026-139274 | run-518 | fixed in-tree — shared sig_dispo_commit across native sigaction + ia32 sigaction_abi + signal(48): mask strip bits 8/18, ignore-shaped flush over all same-tgid tasks; audit also f… |
| CVE-2026-139280 | run-578 | N/A to the ported mechanism — klib::rbtree has no BPF/netfilter consumer and no allocator; nodes live in caller-owned pools; the stale-linkage class is closed by construction in t… |
| CVE-2026-139281 | run-600 | fixed in-tree — socket(AF_INET6) mints v6-flagged Udp/TcpSock, IPV6_V6ONLY (IPPROTO_IPV6/41 opt 26, default 0, v4 -> ENOPROTOOPT), shared resolve_inet_dest (mapped+V6ONLY -> EADDR… |
| CVE-2026-139281 | run-600 | fixed in-tree — socket(AF_INET6) mints v6-flagged Udp/TcpSock, IPV6_V6ONLY (IPPROTO_IPV6/41 opt 26, default 0, v4 -> ENOPROTOOPT), shared resolve_inet_dest (mapped+V6ONLY -> EADDR… |
| CVE-2026-139401 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-139401 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-139401 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-139451 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2026-139678 | ports-rwsem | distilled single-threaded interleaving documented: blocking instantaneous, harness controls jiffies, wake delivery modeled; stripped spinning/owner-tracking explicit; 444/444 corp… |
| CVE-2026-139789 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-139789 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-142818 | run-527 | fixed in-tree — ProcEnt::IpcDir/IpcFile + PROC_SFILES{msg,shm,sem} with upstream-verified seq_show formats (shm/msg/sem.c fetched line-exact); real key/id=(gen<<16)\ |
| CVE-2026-142818 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-142818 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-142818 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-142818 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-142842 | run-621 | FAST_COMMIT rejected in supported(), num_fc_blks parsed but never drives geometry, no fast-commit path exists — all three CVEs closed by design (no code path reaches them); recove… |
| CVE-2026-142842 | run-621 | FAST_COMMIT rejected in supported(), num_fc_blks parsed but never drives geometry, no fast-commit path exists — all three CVEs closed by design (no code path reaches them); recove… |
| CVE-2026-142842 | run-644 | fixed in-tree — journal connected to mount/write/sync/umount path with Linux RECOVER lifecycle; host oracle 17/17 on real ext3/ext4 images (crash-after-commit replays exactly 1 tx… |
| CVE-2026-142842 | run-644 | fixed in-tree — journal connected to mount/write/sync/umount path with Linux RECOVER lifecycle; host oracle 17/17 on real ext3/ext4 images (crash-after-commit replays exactly 1 tx… |
| CVE-2026-142843 | ports-genalloc | verbatim bit ops (set/clear_bits_ll CAS->check+op exact single-threaded, bitmap_set/clear_ll remain counts, FIND_NEXT_BIT first-word-mask quirk), all 5 algos (first_fit, first_fit… |
| CVE-2026-142843 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2026-142872 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-142872 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-142872 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-142872 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-142897 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2026-142897 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2026-142947 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2026-142947 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2026-142988 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-142988 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-143047 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2026-143047 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2026-143047 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2026-143087 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-143087 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-143115 | run-657 | zap_pid_ns freezable-wait and cgroup-freezer exiting-task stalls — N/A by construction: no freezer, no zap wait; init waitpid(-1)-reaps adopted orphans promptly, kernel change onl… |
| CVE-2026-143115 | run-657 | zap_pid_ns freezable-wait and cgroup-freezer exiting-task stalls — N/A by construction: no freezer, no zap wait; init waitpid(-1)-reaps adopted orphans promptly, kernel change onl… |
| CVE-2026-143128 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-143128 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-143128 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-143138 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-143138 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-143155 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-143155 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-143175 | run-609 | fixed in-tree — getpgrp/getpgid/getsid via pid_val_in_viewer (0 for outside leaders), setsid returns caller-visible id, setpgid/kill(-pgid)/wait4(-pgid)/waitid translate via vpid_… |
| CVE-2026-143175 | run-609 | fixed in-tree — getpgrp/getpgid/getsid via pid_val_in_viewer (0 for outside leaders), setsid returns caller-visible id, setpgid/kill(-pgid)/wait4(-pgid)/waitid translate via vpid_… |
| CVE-2026-143176 | ports-errseq | verbatim bit arithmetic (SHIFT=12, SEEN=0x1000, MASK=0xfff, CTR_INC=0x2000); selftest covers set-clears-SEEN, ctr increments only when prior value was SEEN, WARN rejection (err=0,… |
| CVE-2026-143176 | ports-errseq | verbatim bit arithmetic (SHIFT=12, SEEN=0x1000, MASK=0xfff, CTR_INC=0x2000); selftest covers set-clears-SEEN, ctr increments only when prior value was SEEN, WARN rejection (err=0,… |
| CVE-2026-143196 | run-522 | fixed in-tree — nl_route_reply rewritten to upstream dispatch semantics; single-get RTM_GETLINK (ifi_index/IFLA_IFNAME); unmodelled GET dumps -> DONE-only; ACK{0} precedes dump me… |
| CVE-2026-143202 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-143202 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-143202 | run-600 | fixed in-tree — socket(AF_INET6) mints v6-flagged Udp/TcpSock, IPV6_V6ONLY (IPPROTO_IPV6/41 opt 26, default 0, v4 -> ENOPROTOOPT), shared resolve_inet_dest (mapped+V6ONLY -> EADDR… |
| CVE-2026-143202 | run-600 | fixed in-tree — socket(AF_INET6) mints v6-flagged Udp/TcpSock, IPV6_V6ONLY (IPPROTO_IPV6/41 opt 26, default 0, v4 -> ENOPROTOOPT), shared resolve_inet_dest (mapped+V6ONLY -> EADDR… |
| CVE-2026-143202 | run-600 | fixed in-tree — socket(AF_INET6) mints v6-flagged Udp/TcpSock, IPV6_V6ONLY (IPPROTO_IPV6/41 opt 26, default 0, v4 -> ENOPROTOOPT), shared resolve_inet_dest (mapped+V6ONLY -> EADDR… |
| CVE-2026-143209 | ports-locking-core | distilled single-threaded interleaving documented: blocking is instantaneous enqueue, harness delivers wakes; 445/445 corpus, gate passed, selftest PASS (13 groups) |
| CVE-2026-143255 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-143255 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-143255 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-143259 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-143259 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-143259 | run-599 | fixed/protected in-tree — CVE-2026-143259 class absent: dead tasks unresolvable (task_slot_by_pid requires !proc_dead → ESRCH) and exit release zeroes dl_bw (idempotent); exited-t… |
| CVE-2026-143259 | run-599 | fixed/protected in-tree — CVE-2026-143259 class absent: dead tasks unresolvable (task_slot_by_pid requires !proc_dead → ESRCH) and exit release zeroes dl_bw (idempotent); exited-t… |
| CVE-2026-143259 | run-599 | fixed/protected in-tree — CVE-2026-143259 class absent: dead tasks unresolvable (task_slot_by_pid requires !proc_dead → ESRCH) and exit release zeroes dl_bw (idempotent); exited-t… |
| CVE-2026-143259 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-143259 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-143259 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-143259 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-143259 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-143259 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-143262 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-143262 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-143276 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-143276 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-143288 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-143288 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-143288 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-143295 | run-574 | fixed in-tree — kernel/user/gptwrite.c: gpt_write() protective MBR + primary/backup GPT, ESP type C12A7328-… + Linux root 0FC63DAF-…, first usable 34 / last usable total-34, check… |
| CVE-2026-143295 | run-574 | fixed in-tree — kernel/user/gptwrite.c: gpt_write() protective MBR + primary/backup GPT, ESP type C12A7328-… + Linux root 0FC63DAF-…, first usable 34 / last usable total-34, check… |
| CVE-2026-143299 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-143299 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-143341 | nvdriver-m2-dma | implemented in-tree — dma::Backend/CpuAccessBackend/SystemMemoryBackend over buddy frames; Backend token generation checked, mapped backing refuses release, CPU copies bounds-chec… |
| CVE-2026-143398 | run-591 | 98205 n/a by construction — EVIOCSABS returns EINVAL, no absinfo struct ever touched (already ledgered); 74683 n/a — no EVIOCGMASK/EVIOCSMASK ioctls, no mask array (already ledger… |
| CVE-2026-143398 | run-591 | 98205 n/a by construction — EVIOCSABS returns EINVAL, no absinfo struct ever touched (already ledgered); 74683 n/a — no EVIOCGMASK/EVIOCSMASK ioctls, no mask array (already ledger… |
| CVE-2026-143400 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2026-143400 | run-585 | fixed in-tree — TCTL.EN cleared before TDH reprogram; RX base programmed once (RX_ARMED, cleared by reset()); RCTL + SECRC; IVAR + Other entry (0x80008); TXDCTL bit 22; rx_repost… |
| CVE-2026-143401 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2026-143467 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-143467 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-143493 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-143493 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-143517 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-143517 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-143517 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-143532 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-143532 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-143532 | run-600 | fixed in-tree — socket(AF_INET6) mints v6-flagged Udp/TcpSock, IPV6_V6ONLY (IPPROTO_IPV6/41 opt 26, default 0, v4 -> ENOPROTOOPT), shared resolve_inet_dest (mapped+V6ONLY -> EADDR… |
| CVE-2026-143532 | run-600 | fixed in-tree — socket(AF_INET6) mints v6-flagged Udp/TcpSock, IPV6_V6ONLY (IPPROTO_IPV6/41 opt 26, default 0, v4 -> ENOPROTOOPT), shared resolve_inet_dest (mapped+V6ONLY -> EADDR… |
| CVE-2026-143560 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-143560 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-143664 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-143664 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-143672 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-143672 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-143711 | run-688 | not-applicable by architecture + protected in-tree — CVE-2026-143711 class (tun NAPI receive queue unbounded growth to memory-exhaustion DoS): the rustux tun queue is a fixed-cap… |
| CVE-2026-143711 | run-688 | not-applicable by architecture + protected in-tree — CVE-2026-143711 class (tun NAPI receive queue unbounded growth to memory-exhaustion DoS): the rustux tun queue is a fixed-cap… |
| CVE-2026-143711 | run-688 | not-applicable by architecture + protected in-tree — CVE-2026-143711 class (tun NAPI receive queue unbounded growth to memory-exhaustion DoS): the rustux tun queue is a fixed-cap… |
| CVE-2026-145930 | run-691 | protected-by-design for the starvation class — voluntary preemption windows in long kernel work are the upstream mitigation shape; CVE-2026-145930 (DirtyWrap) reviewed — structura… |
| CVE-2026-17588 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-17588 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-19669 | run-364 |  |
| CVE-2026-19669 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2026-19669 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2026-19669 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2026-19669 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2026-22980 | run-556 | fixed in-tree — cpu-owner BKL + per-cpu recursion depth, TTAS interruptible spin (IF=1 between polls keeps IPI service alive), trylock-only IRQ clients with NEED_RESCHED defer+rep… |
| CVE-2026-22980 | run-556 | fixed in-tree — cpu-owner BKL + per-cpu recursion depth, TTAS interruptible spin (IF=1 between polls keeps IPI service alive), trylock-only IRQ clients with NEED_RESCHED defer+rep… |
| CVE-2026-22983 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2026-22983 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2026-22983 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2026-23077 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2026-23077 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2026-23115 | TOSTOP + SIGTTOU tty write gate: tty_tostop_gate() in sys_write's console arm — backgroun… | run-65 scoped audit: 0 confirmed — irq_save single-threaded critical section kills the TOCTOU class; SIGTTOU-storm DoS bounded (one TASKS sweep + one kill_pgrp sweep per gated wri… |
| CVE-2026-23127 | run-407 | fixed in-tree — `ring_writable` + full `POS\ |
| CVE-2026-23127 | run-493 | fixed in-tree — statfs_path/sys_fstatfs compat:bool -> fmt:u8 (0=native 120B, 1=i386 statfs 64B, 2=statfs64 packed 84B); all mount-API nrs unified across ABIs reuse the same path-… |
| CVE-2026-23127 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23127 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23127 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23127 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23127 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23127 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23127 | shm-anon rung: MAP_SHARED\ | refcount-lifecycle class (double-free in shm_mmap rollback — unmap_page freed mapped frames then s.frames freed again; fixed by single-free-path); ownership-attribution class (ran… |
| CVE-2026-23211 | ports-errseq | verbatim bit arithmetic (SHIFT=12, SEEN=0x1000, MASK=0xfff, CTR_INC=0x2000); selftest covers set-clears-SEEN, ctr increments only when prior value was SEEN, WARN rejection (err=0,… |
| CVE-2026-23226 | ports-repin-drift | xas_find shifted-node offset correction + xas_shrink parent-null order verified faithful to master via re-recorded digest corpora (891/891, 819/819, 666/666); maple-tree zero-chan… |
| CVE-2026-23234 | mount(165) + umount2(166) + mount table: real MOUNTS table (16 slots, seeded rustux-root… | noexec + devtmpfs) recording point-path/fstype/source/minted mount_id/MS_* flags; longest-prefix coverage drives ST_RDONLY enforcement — mount_ro() gates every mutation under a co… |
| CVE-2026-23234 | mount(165) + umount2(166) + mount table: real MOUNTS table (16 slots, seeded rustux-root… | noexec + devtmpfs) recording point-path/fstype/source/minted mount_id/MS_* flags; longest-prefix coverage drives ST_RDONLY enforcement — mount_ro() gates every mutation under a co… |
| CVE-2026-23238 | loop-device rung: /dev/loop-control (misc 10:237, LOOP_CTL_GET_FREE 0x4C82 answers first… | window-bound class (off/lim saturating_sub+min — span<=backing); lifetime class (fixed in-run: OFD pin prevents VFile slot aliasing); recursion class (Dev backing EINVAL — no loop… |
| CVE-2026-23248 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2026-23248 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2026-23248 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23248 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23248 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23248 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23248 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23248 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-23253 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-23253 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-23361 | nvdriver-m2-msixint | validate_msix_layout single-sourced into pci.rs, nvdriver delegates; msix_cap hardened: PBA decode + split-BIR reject + authoritative size_bar (mem64 sizing added, run-504 quiet/r… |
| CVE-2026-23371 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-23371 | run-584 | fixed in-tree — pure load.rs (no alloc, no unsafe), lazy 5 s advancement on read, PROC_GFILES 18→19 (lstest.S floor already 105 in base); 3 hardening fixes pre-commit (saturating… |
| CVE-2026-23371 | run-599 | fixed/protected in-tree — CVE-2026-143259 class absent: dead tasks unresolvable (task_slot_by_pid requires !proc_dead → ESRCH) and exit release zeroes dl_bw (idempotent); exited-t… |
| CVE-2026-23371 | run-599 | fixed/protected in-tree — CVE-2026-143259 class absent: dead tasks unresolvable (task_slot_by_pid requires !proc_dead → ESRCH) and exit release zeroes dl_bw (idempotent); exited-t… |
| CVE-2026-23371 | run-599 | fixed/protected in-tree — CVE-2026-143259 class absent: dead tasks unresolvable (task_slot_by_pid requires !proc_dead → ESRCH) and exit release zeroes dl_bw (idempotent); exited-t… |
| CVE-2026-23371 | run-653 | fixed/protected in-tree — owner TID validated live + same-mm before queueing (bogus/dead -ESRCH, foreign -EPERM), word only via range_ok_w, bounded cycle-safe walk refuses deadloc… |
| CVE-2026-23371 | run-653 | fixed/protected in-tree — owner TID validated live + same-mm before queueing (bogus/dead -ESRCH, foreign -EPERM), word only via range_ok_w, bounded cycle-safe walk refuses deadloc… |
| CVE-2026-23371 | run-653 | fixed/protected in-tree — owner TID validated live + same-mm before queueing (bogus/dead -ESRCH, foreign -EPERM), word only via range_ok_w, bounded cycle-safe walk refuses deadloc… |
| CVE-2026-23371 | run-653 | fixed/protected in-tree — owner TID validated live + same-mm before queueing (bogus/dead -ESRCH, foreign -EPERM), word only via range_ok_w, bounded cycle-safe walk refuses deadloc… |
| CVE-2026-23371 | run-653 | fixed/protected in-tree — owner TID validated live + same-mm before queueing (bogus/dead -ESRCH, foreign -EPERM), word only via range_ok_w, bounded cycle-safe walk refuses deadloc… |
| CVE-2026-23371 | run-653 | fixed/protected in-tree — owner TID validated live + same-mm before queueing (bogus/dead -ESRCH, foreign -EPERM), word only via range_ok_w, bounded cycle-safe walk refuses deadloc… |
| CVE-2026-23371 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-23371 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-23371 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-23371 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-23371 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-23371 | sched-deadline-live | fixed/protected in-tree — CVE-2026-143259 class absent: exit/leave bandwidth release unchanged and idempotent, live CBS state cleared on leave/exit including dl_bw=0 rounding, dea… |
| CVE-2026-23374 | preemptive round-robin scheduler | every switch is a UCtx resume (15 GPRs + iret frame) — launch/preemption/exit share one path; dedicated 0xf0 stub saves the FULL register file; cs&3==0 ticks never switch (58090 c… |
| CVE-2026-23394 | unix conn teardown order: unix_wake BEFORE the conn take() in unix_sock_close (a dead-slo… |  |
| CVE-2026-23398 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2026-23398 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2026-23415 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2026-23415 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2026-23450 | run-368 | fixed in-tree — wake_tcp_recv+epoll_edge+wake_pollers on shutdown RD arm (ENOTCONN-proof placement), parent cleared at accept-mint, listener close sweeps whole accept queue parent… |
| CVE-2026-23450 | run-368 | fixed in-tree — wake_tcp_recv+epoll_edge+wake_pollers on shutdown RD arm (ENOTCONN-proof placement), parent cleared at accept-mint, listener close sweeps whole accept queue parent… |
| CVE-2026-23450 | run-372 | fixed in-tree — broadcast-while-possible in both wakers (dead/fin resolve ALL, rxl drains per-task disjoint ranges), `wait_deadline` clear parity with unix_wake_accept, `len==0→0`… |
| CVE-2026-31407 | ports-nlattr | verbatim policy engine (fixed-len table, NESTED flag enforcement, REJECT, NUL_STRING scan, NESTED/NESTED_ARRAY recursion, BITFIELD32 triple-check, MASK, s16-packed ranges + range… |
| CVE-2026-31433 | NT directory enumeration: NtQueryDirectoryFile (FileDirectoryInformation records, wildcar… |  |
| CVE-2026-31446 | mount(165) + umount2(166) + mount table: real MOUNTS table (16 slots, seeded rustux-root… | noexec + devtmpfs) recording point-path/fstype/source/minted mount_id/MS_* flags; longest-prefix coverage drives ST_RDONLY enforcement — mount_ro() gates every mutation under a co… |
| CVE-2026-31446 | mount(165) + umount2(166) + mount table: real MOUNTS table (16 slots, seeded rustux-root… | noexec + devtmpfs) recording point-path/fstype/source/minted mount_id/MS_* flags; longest-prefix coverage drives ST_RDONLY enforcement — mount_ro() gates every mutation under a co… |
| CVE-2026-31448 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-31448 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-31448 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-31449 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-31449 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-31449 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-31449 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2026-31449 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2026-31449 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2026-31449 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-31449 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-31484 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2026-31495 | tcp/ipv4 (mini) | exact seq+ack required on every transition (no blind RST/state jumps — 63913 class out); option walk bounded, wscale never shifted (31495); seq state fully initialized (72020); do… |
| CVE-2026-31507 | run-423 | fixed in-tree — `Pipe.cap` pow2-page capacity over contiguous `alloc_frames` blocks, `PIPE_BUF`=4096 kept as the atomic-write threshold across all ~31 ring-math sites, `F_SETPIPE_… |
| CVE-2026-31507 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2026-31507 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2026-31554 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2026-31554 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2026-31555 | ports-futex | priority-before-FIFO wake ordering faithful to master 28a23309c incl. min(normal_prio, MAX_RT_PRIO) clamp; documented scope: no PI/bitsets/requeue/private-hash-resize |
| CVE-2026-31613 | legacy BIOS boot rung: Multiboot2 front end — kernel also builds for x86_64-unknown-none… |  |
| CVE-2026-31630 | run-642 | CVE-2026-31630 checked, safe by construction — port implements ipv6_addr_is_isatap byte-for-byte vs include/net/addrconf.h:528, pinned by klib test isatap_dotted_quad_tail (%pI6c… |
| CVE-2026-31630 | run-642 | CVE-2026-31630 checked, safe by construction — port implements ipv6_addr_is_isatap byte-for-byte vs include/net/addrconf.h:528, pinned by klib test isatap_dotted_quad_tail (%pI6c… |
| CVE-2026-31630 | run-642 | CVE-2026-31630 checked, safe by construction — port implements ipv6_addr_is_isatap byte-for-byte vs include/net/addrconf.h:528, pinned by klib test isatap_dotted_quad_tail (%pI6c… |
| CVE-2026-31630 | run-642 follow-up | both still safe/N/A by construction (run-642 row): bounded Out writes, no 50-byte caller buffer, no RxRPC, no BPF bprintf path; invalid conversions now stop silently exactly like… |
| CVE-2026-31630 | run-642 follow-up | both still safe/N/A by construction (run-642 row): bounded Out writes, no 50-byte caller buffer, no RxRPC, no BPF bprintf path; invalid conversions now stop silently exactly like… |
| CVE-2026-31665 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-31665 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-31667 | run-620 | N/A or immune by construction — records marshalled from a zeroed 24-byte struct with every byte written (the CVE-2026-74673 shape); device-supplied sizes/ids bounded at each use;… |
| CVE-2026-31669 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-31669 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-31682 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-31682 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-31692 | run-522 | fixed in-tree — nl_route_reply rewritten to upstream dispatch semantics; single-get RTM_GETLINK (ifi_index/IFLA_IFNAME); unmodelled GET dumps -> DONE-only; ACK{0} precedes dump me… |
| CVE-2026-31717 | File handles (name_to_handle_at 303 / open_by_handle_at 304): struct file_handle ABI {byt… |  |
| CVE-2026-31721 | epoll EPOLLET+EPOLLONESHOT (depth rung — syscall surface already wired): the documented "… |  |
| CVE-2026-32147 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2026-34961 | ext-family + virtio-blk rung: ext3/ext4 read support in ext2.rs — incompat whitelist (JOU… |  |
| CVE-2026-34961 | ext-family + virtio-blk rung: ext3/ext4 read support in ext2.rs — incompat whitelist (JOU… |  |
| CVE-2026-35368 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2026-35368 | run-513 | fixed in-tree — sys_fchroot flags/order/perm chain (EINVAL→EBADF→ENOTDIR→ENOENT/ENAMETOOLONG→EPERM→FsTab root repoint, cwd unmoved); DirPath.trunc flag set on >128B sources, fchro… |
| CVE-2026-39804 | ports-inflate | verbatim state machine + canonical table construction (root/min/drop/sub-table chase, ENOUGH=2048 arena, LENS ENOUGH-MAXD cap, op&64 invalid markers), fixed tables generated from… |
| CVE-2026-40988 | ports-inflate | verbatim state machine + canonical table construction (root/min/drop/sub-table chase, ENOUGH=2048 arena, LENS ENOUGH-MAXD cap, op&64 invalid markers), fixed tables generated from… |
| CVE-2026-43016 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2026-43029 | run-414 | MSG_WAITALL` soft-lockup classes — n/a: no MPTCP; same defensive shape via deadline-bounded parks, never a spin), CVE-2023-53133 / CVE-2022-49973 / CVE-2024-53122 / CVE-2024-26638… |
| CVE-2026-43075 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2026-43075 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2026-43258 | run-545 | fixed in-tree — shoot_invlpg/shoot_flush_tlb callees + shootdown_invlpg/shootdown_all via smp::call to every online AP; flush reads CR3 and writes it back (flushes loaded mm, neve… |
| CVE-2026-43269 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2026-43269 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2026-43330 | run-666 | fixed in-tree — cap check moved ahead of the capacity short-cut (deterministic ENOSPC at the first write crossing the ceiling regardless of pow2 slack), dead duplicate removed, VF… |
| CVE-2026-43330 | run-666 | fixed in-tree — cap check moved ahead of the capacity short-cut (deterministic ENOSPC at the first write crossing the ceiling regardless of pow2 slack), dead duplicate removed, VF… |
| CVE-2026-43330 | run-666 | fixed in-tree — cap check moved ahead of the capacity short-cut (deterministic ENOSPC at the first write crossing the ceiling regardless of pow2 slack), dead duplicate removed, VF… |
| CVE-2026-43330 | run-666 | fixed in-tree — cap check moved ahead of the capacity short-cut (deterministic ENOSPC at the first write crossing the ceiling regardless of pow2 slack), dead duplicate removed, VF… |
| CVE-2026-43330 | run-686 | fixed in-tree — same allocation-size/rounding family as run-666 (CVE-2026-43330, already in ledger): grow sizing is checked_add + checked_next_power_of_two so an absurd need ENOSP… |
| CVE-2026-43330 | run-686 | fixed in-tree — same allocation-size/rounding family as run-666 (CVE-2026-43330, already in ledger): grow sizing is checked_add + checked_next_power_of_two so an absurd need ENOSP… |
| CVE-2026-43330 | run-686 | fixed in-tree — same allocation-size/rounding family as run-666 (CVE-2026-43330, already in ledger): grow sizing is checked_add + checked_next_power_of_two so an absurd need ENOSP… |
| CVE-2026-43330 | run-700 | namespace-identity confusion class reviewed — returning self let a child userns obtain a fd naming itself where upstream denies it, breaking owner-based authorization checks in co… |
| CVE-2026-43330 | run-702 | namespace-identity confusion class reviewed — unconditional parent handout let a child userns obtain a fd naming its parent where upstream denies it, breaking owner/ancestry-based… |
| CVE-2026-43341 | run-401 | fixed in-tree — monotonic `REC_HEAD`/`REC_TAIL` indexed `% RING` under `irq_save` (user copy outside `irq_save`), `x86dec::verify_patch` gate in `patch_nops`, cyclic-dir `seen` +… |
| CVE-2026-43404 | run-691 | protected-by-design for the starvation class — voluntary preemption windows in long kernel work are the upstream mitigation shape; CVE-2026-145930 (DirtyWrap) reviewed — structura… |
| CVE-2026-43432 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-43432 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-43441 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-43441 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-43442 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2026-43445 | `e1000` TX | **design note** — no multi-buffer skb mapping yet; when TX gains error paths, unmap exactly the buffers mapped |
| CVE-2026-43472 | pivot_root(155) + fsopen(430)/fsconfig(431)/fsmount(432) + quotactl_fd(443): pivot_root r… |  |
| CVE-2026-43472 | pivot_root(155) + fsopen(430)/fsconfig(431)/fsmount(432) + quotactl_fd(443): pivot_root r… |  |
| CVE-2026-43472 | run-371 | CVE-2026-43472 (`unshare(CLONE_NEWNS)` `unshare_fs()` transactional `fs_struct` handling), CVE-2026-99170 & CVE-2026-98988 (mount-namespace copy cover invariants — unpriv vector b… |
| CVE-2026-43499 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2026-43499 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2026-45536 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2026-45536 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2026-45837 | NT VM reserve/commit split: MEM_RESERVE RNG_RES ledger entries (VA held, placeholder prot… |  |
| CVE-2026-45850 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-45850 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-45853 | run-676 | free-side mismatch closed by construction: dispatch on band pointer range, never caller metadata; alloc-side rollback verified; TLB stale-translation reuse closed by generation-sy… |
| CVE-2026-45853 | run-676 | free-side mismatch closed by construction: dispatch on band pointer range, never caller metadata; alloc-side rollback verified; TLB stale-translation reuse closed by generation-sy… |
| CVE-2026-45866 | TOSTOP + SIGTTOU tty write gate: tty_tostop_gate() in sys_write's console arm — backgroun… | run-65 scoped audit: 0 confirmed — irq_save single-threaded critical section kills the TOCTOU class; SIGTTOU-storm DoS bounded (one TASKS sweep + one kill_pgrp sweep per gated wri… |
| CVE-2026-45899 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-45899 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-45899 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-45975 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2026-45985 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-45985 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-45985 | run-595 | fixed in-tree — read_node enforces entries <= eh_max <= cap + depth <= 5 + non-empty interior nodes (CVE-2022-48631); CVE-2026-31449 class was a REAL bug found by the host-side mo… |
| CVE-2026-45990 | run-381 | fixed in-tree — ChaCha20-seeded `SLAB_SECRET` (`next ^ secret ^ slot.swap_bytes()`), `PHYSMAP`+32B freelist head/next validation with corrupted-tail detachment, 64-bit `TAG_LIVE_S… |
| CVE-2026-46002 | run-597 | in-tree — see scope column; `freeable` pre-check (simple map + size within single-indirect capacity) before any `dir_remove` in unlink (last link), rmdir and truncate-shrink, so a… |
| CVE-2026-46002 | run-597 | in-tree — see scope column; `freeable` pre-check (simple map + size within single-indirect capacity) before any `dir_remove` in unlink (last link), rmdir and truncate-shrink, so a… |
| CVE-2026-46022 | nvdriver-m1 | implemented in-tree — scan selects only vendor 0x10de base-class 0x03 display functions; probe rejects I/O/64-bit/zero BAR0, requires memory decode, checked-adds [base,base+0xa04)… |
| CVE-2026-46037 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2026-46037 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2026-46040 | inotify: init/init1/add_watch/rm_watch + path-keyed watch table, dir vs self event routin… |  |
| CVE-2026-46057 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-46057 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-46057 | run-500 | fixed in-tree — VERSION→2, LL_FS_KNOWN bits 0..=13; REFER cross-parent gate; EACCES checks precede EXDEV; no-gain ceiling runs for every link/rename because flat path-string rules… |
| CVE-2026-46057 | run-502 | fixed in-tree — VERSION→4; handled_access_net accepts TCP BIND/CONNECT only; NET_PORT rule type 2 (16B attr, ENOMSG empty, EINVAL unhandled/port>65535, EBUSY frozen, OR-merge same… |
| CVE-2026-46057 | run-503 | fixed in-tree — VERSION→5, LL_FS_KNOWN bits 0..=15, IOCTL_DEV in LL_FILE_RIGHTS/out of LL_DIR_ONLY; sys_ioctl hook_file_ioctl equivalent (ofd_is_device: Stdin/Console/Tun/Dev-S_IF… |
| CVE-2026-46057 | run-504 | fixed in-tree — VERSION→6, ruleset attr size 24 + scoped u64 (MASK_SCOPE=3, ENOMSG all-zero); LlLayer{rs,node} per-push hierarchy ids; ll_domain_scoped port; gates on unix stream/… |
| CVE-2026-46057 | run-505 | fixed in-tree — flag mask 0x1f (LOG_* no-op, TSYNC, NNP); EPERM gate honors NNP substitution; -1 flags-only noop; TSYNC converges all live same-tgid tasks onto caller's post-merge… |
| CVE-2026-46057 | run-507 | fixed in-tree — VERSION→9, LL_FS_KNOWN bits 0..=16; RESOLVE_UNIX file-right classification; ll_resolve_unix_denied ports unmask_scoped_access (outermost-aligned hierarchy-node equ… |
| CVE-2026-46057 | run-508 | fixed in-tree — VERSION→10, LL_NET_KNOWN widened to bits 0..=4 (BIND_UDP bit2, CONNECT_SEND_UDP bit3); udp connect arm gates CONNECT_SEND_UDP post-parse + BIND_UDP-0 at autobind;… |
| CVE-2026-46057 | run-509 | fixed in-tree — VERSION→11 (v10 quiet masks + v11 NNP flag both complete); create_ruleset: flags require NULL attr/size, size 8..=4096 (E2BIG >PAGE, EINVAL <8), word-wise zero-tai… |
| CVE-2026-46057 | run-510 | fixed in-tree — VERSION→12 (CAPABILITY_USE deliberately EINVAL: no capable() model exists); attr 56B with handled_permissions@48 + tail>56; NAMESPACE_USE=bit0 only known permissio… |
| CVE-2026-46063 | SA_RESTART syscall-restart semantics (depth rung — flag was stored but never honored): bl… |  |
| CVE-2026-46063 | queued signals: rt_sigqueueinfo(129)/rt_tgsigqueueinfo(297) + per-bit SigSrc provenance,… |  |
| CVE-2026-46063 | sigaltstack+NR-fix rung (131/274/164/306/316): NR_RENAMEAT2 was misnumbered 276 (tee) — r… |  |
| CVE-2026-46063 | sigaltstack+NR-fix rung (131/274/164/306/316): NR_RENAMEAT2 was misnumbered 276 (tee) — r… |  |
| CVE-2026-46063 | signal-delivery regression + installed-boot chain rung: 9c167cc (ia32 pipe2) accidentally… |  |
| CVE-2026-46063 | signals: rt_sigaction/rt_sigreturn/kill + EINTR | frame = [signo][UCtx] pushed onto the task's own stack through its own tables; sigreturn treats it as hostile: cs=0x33/ss=0x2b pinned not restored, TF/NT/IOPL cleared, rip canonic… |
| CVE-2026-46077 | nvdriver-m2-dma | implemented in-tree — dma::Backend/CpuAccessBackend/SystemMemoryBackend over buddy frames; Backend token generation checked, mapped backing refuses release, CPU copies bounds-chec… |
| CVE-2026-46141 | NVMe-MSI-X rung: I/O CQ interrupt delivery — msix_cap 64-bit BAR fix (type bits 0b100 rec… |  |
| CVE-2026-46141 | NVMe-MSI-X rung: I/O CQ interrupt delivery — msix_cap 64-bit BAR fix (type bits 0b100 rec… |  |
| CVE-2026-46150 | fanotify_init(300)/fanotify_mark(301): bounded FAN_CLASS_NOTIF\ | permission-event lifetime classes (CVE-2026-89600 stack file_range UAF, CVE-2026-46150 cross-group mark bypass — absent: no permission classes exist, EOPNOTSUPP); mark-namespace d… |
| CVE-2026-46201 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46201 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46201 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46201 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46201 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46201 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46215 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46215 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46215 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46215 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46215 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46215 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-46279 | ports-buddy | merge/split/type-accounting faithful to master 28a23309c incl. the buddy_pfn-written-even-when-invalid subtlety; harness scope documented: no rmqueue_fallback, single zone, pagebl… |
| CVE-2026-46315 | run-405 | fixed in-tree — `EVENTFD_GEN` `e.gen == u.efd_gen` guard, `&mut Uring`-free `io_uring_enter` with `sq.dropped` + `cq.overflow` accounting, zero-initialized `REGISTER_PROBE` (`nr_a… |
| CVE-2026-46315 | run-487 | fixed in-tree — waitid gained compat param (x86-64 arm false, int80 284 true); new waitid_sig_rec emits the i386 siginfo_t layout (signo@0, code@8, pid@12, uid@16, status@20, utim… |
| CVE-2026-46315 | run-596 | fixed in-tree — 16 new uring_run arms with Linux field validation (host io_uring.h 6.8 + in-tree 6.9+ numbers); TIMEOUT -ETIME / TIMEOUT_REMOVE -ENOENT / LINK_TIMEOUT -ECANCELED s… |
| CVE-2026-46315 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-46315 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-46328 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2026-46333 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-46333 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-46333 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-46655 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-46655 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-48914 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-48914 | run-615 | fixed in-tree — MmioBus (Real volatile u32 / Model static loopback) with probe (Magic 0x74726976, Version==2 only, legacy v1 refused), handshake (FEATURES_OK only if accepted ⊆ of… |
| CVE-2026-49415 | run-467 | fixed in-tree — exec_args_alloc/free (kmalloc 34KiB + ExecArgs::empty) replaces EXEC_BUF; execve heap-stages before teardown (ENOMEM pre-teardown, freed after exec() returns on bo… |
| CVE-2026-49424 | run-487 | fixed in-tree — waitid gained compat param (x86-64 arm false, int80 284 true); new waitid_sig_rec emits the i386 siginfo_t layout (signo@0, code@8, pid@12, uid@16, status@20, utim… |
| CVE-2026-49424 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-49424 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-52923 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2026-52923 | SysV SHM rung (29/30/31/67): syscall layer over the existing SHMSEGS machinery — ShmSeg g… | rmid gate), STAT zero-fills 112B shmid_ds + stamps {key,mode,seq,size,nattch}, SET writes mode, LOCK/UNLOCK inert |
| CVE-2026-52923 | SysV message queues (msgget 68 / msgsnd 69 / msgrcv 70 / msgctl 71): gen<<16\ | ), E2BIG consumes like Linux, MSG_NOERROR truncates, ENOMSG NOWAIT, buffer range_ok_w'd up-front. msgctl — IPC_STAT writes msqid_ds fields into range_ok_w'd buf, IPC_SET accepts m… |
| CVE-2026-52923 | SysV semaphores (semget 64 / semop 65 / semctl 66 / semtimedop 220): (gen<<16)\ | semop seq-wraparound OOB (CVE-2026-58098 — n/a: waiters die EIDRM before slot reuse); SysV id truncation (CVE-2026-52923 — gen-bounded slots, still n/a); blocked-waiter staged-buf… |
| CVE-2026-52923 | run-402 | fixed in-tree — `sem_id_resolve_ns(a.semid, ns)` + `sem_undo_all(cpid, cipci)` in `exit_bookkeeping_body` before `release_ipc` & `wait4` wake; `ipcns_purge(i)` reclaiming `SHMSEGS… |
| CVE-2026-52923 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-52923 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-52923 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-52923 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-52923 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-52923 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-52923 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-52923 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-52923 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-52923 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-52928 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2026-52928 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2026-52928 | unix-seqpacket + recvmmsg rung: SOCK_SEQPACKET (5) for AF_UNIX — socketpair + bind/listen… |  |
| CVE-2026-52928 | unix-seqpacket + recvmmsg rung: SOCK_SEQPACKET (5) for AF_UNIX — socketpair + bind/listen… |  |
| CVE-2026-52937 | real GNU bash 5.2 (dynamic, +libtinfo second DT_NEEDED — ld.so's first multi-library reso… | sockaddr-leak class structurally absent: sock_name copies min(*addrlen,16) bytes of a sockaddr_in built by sockaddr_in() which zero-fills all 16 before writing fields — every copi… |
| CVE-2026-52944 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2026-52944 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2026-52973 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-52977 | CLOCK_REALTIME absolute-deadline semantics — four ABI sites accepted CLOCK_REALTIME then… |  |
| CVE-2026-52977 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2026-52977 | futex2-ops+membarrier rung (454/455/456/324): sys_futex_wait — compare-then-block like FU… | kernel/src/user.rs (futex2_flags_ok + sys_futex_wait + sys_futex_wake + sys_futex_requeue + sys_membarrier + waitv res/size tightening), kernel/src/syscall.rs (NR 454/455/456/324)… |
| CVE-2026-52977 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-52977 | ports-futex | priority-before-FIFO wake ordering faithful to master 28a23309c incl. min(normal_prio, MAX_RT_PRIO) clamp; documented scope: no PI/bitsets/requeue/private-hash-resize |
| CVE-2026-52977 | run-519 | fixed in-tree — ptimer_expire checks sig_ignored (upstream send-time drop): periodic expiries set p.parked, one-shots drop; sig_dispo_commit gains was_ign (strict old==SIG_IGN per… |
| CVE-2026-52980 | ports-sched-eevdf | distilled flat model documented: single cfs_rq, no groups/PELT/migration/bandwidth/delayed-dequeue/buddies/protect-slice; timeline = (deadline, insertion-seq) order, rbtree in-ord… |
| CVE-2026-52990 | run-403 | fixed in-tree — capability-gated `nt_terminate_thread` (`0`/`-2`/self `task_exit`, dead-handle `STATUS_SUCCESS` preserving exit code, live `NTH_THREAD` two-phase teardown + `NT_TH… |
| CVE-2026-53005 | recvmsg+SCM_RIGHTS rung (fd passing): recvmsg NR 47 (was a silent =>0 stub in the uid-fam… |  |
| CVE-2026-53005 | run-525 | fixed in-tree — PROC_NFILES{sockstat,unix}; sockstat sums live entries across UDPSOCKS/TCPSOCKS/UNIXSOCKS/PKTSOCKS/NLSOCKS with upstream line format; unix emits one row per live U… |
| CVE-2026-53033 | unix conn teardown order: unix_wake BEFORE the conn take() in unix_sock_close (a dead-slo… |  |
| CVE-2026-53033 | unix dgram peer pin: generation-tagged slot — UnixPeer was a bare enum: Name(n) stored by… |  |
| CVE-2026-53157 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-53157 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-53162 | run-398 | fixed in-tree — `irq_save`/`irq_restore` + `Release`/`Acquire` `SEEDED` around `RNG`, Linux `crng_fast_key_erasure` 32B ChaCha20 key ratcheting + `write_volatile` zeroization of s… |
| CVE-2026-53192 | ports-timer-wheel | wheel algorithm CVE-free per cve-now; shutdown-blocks-rearm + function==NULL-discard contracts preserved verbatim and selftested; digest corpus 664/664 exact |
| CVE-2026-53275 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-53275 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-53322 | nvdriver-m2-bar0 | implemented in-tree — type-00 BAR32 sizing with quiet command verification, fail-closed BAR/command restoration, power-of-two/natural-alignment/checked-end validation, full-apertu… |
| CVE-2026-53347 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2026-53347 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2026-53347 | run-648 | fixed in-tree — checked geometry (ENOMEM over cap), fb2 validated against object, frames free only when handle dead AND fb_refs==0, owns_phys guards unmap/teardown/fork, mmap len<… |
| CVE-2026-53347 | run-648 | fixed in-tree — checked geometry (ENOMEM over cap), fb2 validated against object, frames free only when handle dead AND fb_refs==0, owns_phys guards unmap/teardown/fork, mmap len<… |
| CVE-2026-53347 | run-648 | fixed in-tree — checked geometry (ENOMEM over cap), fb2 validated against object, frames free only when handle dead AND fb_refs==0, owns_phys guards unmap/teardown/fork, mmap len<… |
| CVE-2026-53347 | run-648 | fixed in-tree — checked geometry (ENOMEM over cap), fb2 validated against object, frames free only when handle dead AND fb_refs==0, owns_phys guards unmap/teardown/fork, mmap len<… |
| CVE-2026-53352 | run-369 |  |
| CVE-2026-53352 | run-378 | fixed in-tree — upfront ELF/PE/`PT_INTERP` validation + pre-allocated `fdtab_dup`/`sigtab_dup`/`pml4`, `de_thread` PID/VPID exchange + leader parentage adoption + `zap_group_threa… |
| CVE-2026-53402 | run-387 | fixed in-tree — `checked_mul` `stride >= width` & `size >= stride * 4 * height` in `from_desc` + `fb_byte_len`, `scroll_rows` `self.size` bound, full `GRID.fill(BLANK)` on `alt_sc… |
| CVE-2026-53793 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2026-55554 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2026-58084 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2026-58084 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2026-58084 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2026-58098 | SysV semaphores (semget 64 / semop 65 / semctl 66 / semtimedop 220): (gen<<16)\ | semop seq-wraparound OOB (CVE-2026-58098 — n/a: waiters die EIDRM before slot reuse); SysV id truncation (CVE-2026-52923 — gen-bounded slots, still n/a); blocked-waiter staged-buf… |
| CVE-2026-58098 | SysV semaphores (semget 64 / semop 65 / semctl 66 / semtimedop 220): (gen<<16)\ | semop seq-wraparound OOB (CVE-2026-58098 — n/a: waiters die EIDRM before slot reuse); SysV id truncation (CVE-2026-52923 — gen-bounded slots, still n/a); blocked-waiter staged-buf… |
| CVE-2026-58098 | SysV semaphores (semget 64 / semop 65 / semctl 66 / semtimedop 220): (gen<<16)\ | semop seq-wraparound OOB (CVE-2026-58098 — n/a: waiters die EIDRM before slot reuse); SysV id truncation (CVE-2026-52923 — gen-bounded slots, still n/a); blocked-waiter staged-buf… |
| CVE-2026-63805 | run-576 | fixed-in-Rustux by construction — export writes into a caller-sized statesize blob with bounds-checked indexing (panic, not overflow); HMAC long keys hashed per spec (k131 case, d… |
| CVE-2026-63805 | run-576 | fixed-in-Rustux by construction — export writes into a caller-sized statesize blob with bounds-checked indexing (panic, not overflow); HMAC long keys hashed per spec (k131 case, d… |
| CVE-2026-63833 | real file metadata: chmod/fchmod/fchmodat + chown/lchown/fchown/fchownat + utime/utimensa… |  |
| CVE-2026-63886 | ports-smallutils | distilled verbatim incl. all three base64 variants and padding edge cases; byte_rev_table byte-compared vs upstream (256/256); selftest verifies bsearch index/NULL semantics, bcd… |
| CVE-2026-63886 | ports-smallutils | distilled verbatim incl. all three base64 variants and padding edge cases; byte_rev_table byte-compared vs upstream (256/256); selftest verifies bsearch index/NULL semantics, bcd… |
| CVE-2026-63910 | CLONE_FILES: shared fd table via FDTABS (users refcount) ledger — files_struct analogue;… | fd_install-then-touch race family: a shared-table close() UAFs the post-install kernel access — structurally absent: IF-masked single-CPU syscalls make slot-fill to syscall-return… |
| CVE-2026-63910 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-63910 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-63910 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-63910 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-63910 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-63910 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-63913 | tcp/ipv4 (mini) | exact seq+ack required on every transition (no blind RST/state jumps — 63913 class out); option walk bounded, wscale never shifted (31495); seq state fully initialized (72020); do… |
| CVE-2026-63952 | memfd rung (anon files + sealing): memfd_create NR 319 mints an O_RDWR Ram-backed VFile b… | kernel/src/user.rs (VFile fields + mint + fcntl arms + 3 write gates + link suffix), kernel/src/syscall.rs (NR 319), kernel/user/memfdtest.c, Makefile |
| CVE-2026-63952 | memfd rung (anon files + sealing): memfd_create NR 319 mints an O_RDWR Ram-backed VFile b… | kernel/src/user.rs (VFile fields + mint + fcntl arms + 3 write gates + link suffix), kernel/src/syscall.rs (NR 319), kernel/user/memfdtest.c, Makefile |
| CVE-2026-63952 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-63952 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-63981 | run-105 |  |
| CVE-2026-63981 | run-364 |  |
| CVE-2026-63981 | run-382 | fixed in-tree — deferred `release_pidns()` to `Task::reap()` (matching Linux `release_task -> put_pid`); offloaded `PGRP_CONTS` (IRQ-masked), `KILL_CONTS`, `SIGQ_CONTS`, and `PROC… |
| CVE-2026-63981 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-63981 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-63981 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-63981 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2026-63981 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2026-63981 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2026-63981 | run-664 | fixed in-tree — teardown frees frames in place through borrows and clears slots by overwrite (no by-value moves anywhere), mints build in place: shmseg_reserve byte-copies a stati… |
| CVE-2026-64024 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-64024 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-64045 | TCP parked-waiter generation tags + close-time waiter sweep (V-5 wrong-party close): Wait… |  |
| CVE-2026-64052 | Ring 0 Surgeon policy-validation fuzzing — syscall 445 fault-type variants (type 1 load /… |  |
| CVE-2026-64074 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2026-64074 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2026-64074 | run-581 | fixed in-tree — verbatim seq_write strict `<` (exact fill overflows) + verbatim seq_mangle_path; d_path model end-anchored with ENAMETOOLONG; vbin/bstr follow upstream save_arg/ge… |
| CVE-2026-64075 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-64075 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-64075 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-64103 | nvdriver-m2-msixint | validate_msix_layout single-sourced into pci.rs, nvdriver delegates; msix_cap hardened: PBA decode + split-BIR reject + authoritative size_bar (mem64 sizing added, run-504 quiet/r… |
| CVE-2026-64109 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2026-64109 | af_unix rung (local IPC sockets): socket(AF_UNIX=1, SOCK_STREAM\ | name-parse class (bounded 3..=110 len gate, len+full-bytes name equality — abstract/path can't collide, zeroed marshal = no padding disclosure); peer-boundary class (kernel-owned… |
| CVE-2026-64109 | run-389 | fixed in-tree — per-family `shut: u8` mask with `inet_shutdown`/`unix_shutdown` arm parity (ENOTCONN-latch, listener hangup on RCV bit, SYN_SENT abort+fallthrough, unix always-0 +… |
| CVE-2026-64115 | run-368 | fixed in-tree — wake_tcp_recv+epoll_edge+wake_pollers on shutdown RD arm (ENOTCONN-proof placement), parent cleared at accept-mint, listener close sweeps whole accept queue parent… |
| CVE-2026-64214 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2026-64262 | run-492 | fixed in-tree — 24 arms wired (fadvise64_64 272 already had a pre-existing arm, split from 250: fadvise64 keeps 32-bit off_t a1..a4, _64 variant pos64-packs loff_t offset ecx:edx… |
| CVE-2026-64283 | memfd rung (anon files + sealing): memfd_create NR 319 mints an O_RDWR Ram-backed VFile b… | kernel/src/user.rs (VFile fields + mint + fcntl arms + 3 write gates + link suffix), kernel/src/syscall.rs (NR 319), kernel/user/memfdtest.c, Makefile |
| CVE-2026-64294 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2026-64294 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2026-64300 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2026-64300 | run-572 | fixed in-tree — sampling mode in user.rs/cpu.rs, PerfRing reserve/write with zeroed-gap wrap + detach on unmapped page, wakeup latch + perf_wake_drain + fasync SIGIO, perf_munmap_… |
| CVE-2026-64318 | GPT-partition rung: protective-MBR 0xEE detect -> gpt_scan parses the LBA-1 header (EFI P… |  |
| CVE-2026-64318 | GPT-partition rung: protective-MBR 0xEE detect -> gpt_scan parses the LBA-1 header (EFI P… |  |
| CVE-2026-64318 | partition-minors rung (sd1/vd1/nvme0n1pN nodes): user.rs gains DEV_PARTS[32] registry + d… |  |
| CVE-2026-64318 | partition-minors rung (sd1/vd1/nvme0n1pN nodes): user.rs gains DEV_PARTS[32] registry + d… |  |
| CVE-2026-64370 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2026-64371 | procfs breadth: generated /proc — global uptime/meminfo/loadavg/version/stat + per-pid di… | 64371 n/a by construction: single-CPU IF-masked syscall context means a task cannot exec while its stat is read, and the seq_file snapshot freezes content at open — reads never sa… |
| CVE-2026-64394 | run-411 | fixed in-tree — `dac_check` owner/group/other class selection (collapsed-gid group class; uid 0 bypasses r/w but still requires an x bit for exec) wired into `fd_open`/`exec`/`chm… |
| CVE-2026-64394 | run-412 | fixed in-tree — `path_x_allow` enforces the x class bit on every tracked intermediate VDir prefix inside `canon_path`/`canon_beneath` (EACCES outranks downstream ENOENT exactly li… |
| CVE-2026-64394 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2026-64394 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2026-64398 | run-411 | fixed in-tree — `dac_check` owner/group/other class selection (collapsed-gid group class; uid 0 bypasses r/w but still requires an x bit for exec) wired into `fd_open`/`exec`/`chm… |
| CVE-2026-64398 | run-412 | fixed in-tree — `path_x_allow` enforces the x class bit on every tracked intermediate VDir prefix inside `canon_path`/`canon_beneath` (EACCES outranks downstream ENOENT exactly li… |
| CVE-2026-64398 | run-413 | fixed in-tree — `may_hardlink` (owner-or-write-permission-or-uid-0) evaluated on the RESOLVED inode in `fs_linkat` before slot allocation with EPERM, `may_follow_link` enforced on… |
| CVE-2026-64398 | run-415 | fixed in-tree — `may_open_protected_regular` level-1 semantics in `fd_open` after DAC passes: write-accmode opens of foreign regular files inside tracked sticky+other-write dirs a… |
| CVE-2026-64400 | chroot (161): FsTab gains a shared `root` (CLONE_FS-shared like cwd — siblings share the… |  |
| CVE-2026-64400 | hierarchical VFS: per-task cwd in FsTab, canon_path resolution (. .. rel/abs, root-clampe… | 64400 structurally absent: canon clamps .. AT root with no retry/reconstruct path, and there are no mount/share boundaries to escape through (cwd is the only base). getdents-leak… |
| CVE-2026-64418 | run-466 | fixed in-tree — MM_BUSY[(pml4,walker_pid)] marks the walk; process_vm/madvise/proc-mem/mrelease/move_pages/stat+statm fail closed; reap entries skip busy zombies, wait collectors… |
| CVE-2026-64448 | ports-asn1 | verbatim VM (op-length table, CONS-bit tag matching, short/long/indefinite lengths, cons/jump stacks, END_* repetition, action callbacks via C-ABI fn pointers); machines are REAL… |
| CVE-2026-64460 | nvdriver-m2-bar0 | implemented in-tree — type-00 BAR32 sizing with quiet command verification, fail-closed BAR/command restoration, power-of-two/natural-alignment/checked-end validation, full-apertu… |
| CVE-2026-64460 | nvdriver-m2-regio | implemented in-tree — Bar0Io requires the validated sized NVIDIA BAR0 type, enforces dword alignment and end bounds before volatile physmap access, uses checked base arithmetic, C… |
| CVE-2026-64460 | nvdriver-m2-timer | implemented in-tree — HostClock calibrated TSC monotonic_ns + round-up div_ceil delay_us busywait (degenerate <1MHz calibration rejected); GspSequencerIo implements nv_rs_core Seq… |
| CVE-2026-64465 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-64465 | run-592 | fixed-pattern in-tree — completion TRB pointer equality-checked only, never dereferenced (37882 family); slot id from Enable Slot event used verbatim + range-checked vs MaxSlotsEn… |
| CVE-2026-64490 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2026-64490 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2026-64496 | CLONE_FILES: shared fd table via FDTABS (users refcount) ledger — files_struct analogue;… | fd_install-then-touch race family: a shared-table close() UAFs the post-install kernel access — structurally absent: IF-masked single-CPU syscalls make slot-fill to syscall-return… |
| CVE-2026-64498 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2026-64498 | run-579 | fixed in-tree — port `ports/bitmap-alloc/` (extracted `lib/bitmap.c:753-816` span, 11 scalar wrappers, safe-Rust port; `BITS_TO_LONGS(UINT_MAX)` verified 67108864 words, node igno… |
| CVE-2026-64542 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-64542 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-64560 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2026-64560 | REALTIME deadline rebasing on clock_settime + TFD_TIMER_CANCEL_ON_SET — the run-348 docum… |  |
| CVE-2026-64580 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-64580 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-64580 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-64580 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-66484 | run-571 | fixed in-tree — builder now fail-closed (dup/traversal/absolute/reserved names, odd argc, bad mode:, non-regular sources, >4 GiB filesize wrap, >256 MiB archive, gzip bomb, >256 B… |
| CVE-2026-66484 | sh-resolves-dash + initrd-integrity rung: /bin/sh is now real Debian dash on live AND ins… |  |
| CVE-2026-66485 | run-571 | fixed in-tree — builder now fail-closed (dup/traversal/absolute/reserved names, odd argc, bad mode:, non-regular sources, >4 GiB filesize wrap, >256 MiB archive, gzip bomb, >256 B… |
| CVE-2026-66486 | run-571 | fixed in-tree — builder now fail-closed (dup/traversal/absolute/reserved names, odd argc, bad mode:, non-regular sources, >4 GiB filesize wrap, >256 MiB archive, gzip bomb, >256 B… |
| CVE-2026-68120 | ipv6/ndp/icmpv6 | no direct CVEs; frag-header CVEs reinforce the no-extension-headers/no-fragments design; hop==255 + solicited-dst + target==us enforced; pseudo-header csum validated (neg-zero res… |
| CVE-2026-68124 | terminal ABI: ioctl(16) dispatch — TCGETS/TCSETS-family on the console pair, TIOCGWINSZ r… | every ioctl arg extent is range_ok(_w)-gated with the exact struct size BEFORE any copy (36/8/4B) — the run-68 translate bound already confines arg to the user window; termios is… |
| CVE-2026-68124 | tty stdin: IRQ1->scancode ring->line discipline->read(0)/poll(0)/FIONREAD, WaitOn::Stdin,… | bounded queues throughout: 256B canonical edit buffer + 4KiB ready queue, drop-on-full = Linux input discard; feed runs from the timer tick (printk is irq_save-safe, kill marks pe… |
| CVE-2026-68146 | run-370 |  |
| CVE-2026-68146 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-68146 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-68150 | ports-rwsem | distilled single-threaded interleaving documented: blocking instantaneous, harness controls jiffies, wake delivery modeled; stripped spinning/owner-tracking explicit; 444/444 corp… |
| CVE-2026-68151 | PT_INTERP dynamic ELF: Elf::interp() (first-PT_INTERP-only, absolute NUL path bounded 4Ki… | RUN-TIME BUG CAUGHT BY REAL ld.so: glibc ld.so dedupes shared objects by (st_dev,st_ino) — sys_fstat reported ino=0 for every cpio member, so libc.so.6 aliased ld.so's own object,… |
| CVE-2026-68151 | run-376 | fixed in-tree — `pe.rs` checked header offsets + `opt_size >= 112` + `entry_rva < size` + `raw_len` page-span clamp; `elf.rs` upfront `PT_LOAD` (`filesz <= memsz`, checked extents… |
| CVE-2026-68184 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2026-68184 | cdrom-ioctl rung: /dev/sr0 grows the CDROM* family — the CD is an AHCI ATAPI device on SA… |  |
| CVE-2026-68186 | run-376 | fixed in-tree — `pe.rs` checked header offsets + `opt_size >= 112` + `entry_rva < size` + `raw_len` page-span clamp; `elf.rs` upfront `PT_LOAD` (`filesz <= memsz`, checked extents… |
| CVE-2026-68187 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-68187 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-68187 | run-376 | fixed in-tree — `pe.rs` checked header offsets + `opt_size >= 112` + `entry_rva < size` + `raw_len` page-span clamp; `elf.rs` upfront `PT_LOAD` (`filesz <= memsz`, checked extents… |
| CVE-2026-68266 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-68266 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-68266 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-68266 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-68266 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-68266 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-68294 | run-105 |  |
| CVE-2026-68294 | run-105 |  |
| CVE-2026-68294 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-68294 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-68294 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-68335 | run-105 |  |
| CVE-2026-68335 | run-371 | CVE-2026-43472 (`unshare(CLONE_NEWNS)` `unshare_fs()` transactional `fs_struct` handling), CVE-2026-99170 & CVE-2026-98988 (mount-namespace copy cover invariants — unpriv vector b… |
| CVE-2026-68335 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-68335 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-68335 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-68347 | run-385 | fixed in-tree — forced `PSDT = 0` and zeroed `MPTR` + `PRP2` in `nvme::passthrough`, gated `BAR1` on `bar & 6 == 4` in `nvme` & `e1000`, added checked/saturating NVMe sector math,… |
| CVE-2026-68379 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-68379 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-68385 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2026-68388 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-68388 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-68398 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-68398 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-68477 | tcp/ipv4 (mini) | exact seq+ack required on every transition (no blind RST/state jumps — 63913 class out); option walk bounded, wscale never shifted (31495); seq state fully initialized (72020); do… |
| CVE-2026-72020 | tcp/ipv4 (mini) | exact seq+ack required on every transition (no blind RST/state jumps — 63913 class out); option walk bounded, wscale never shifted (31495); seq state fully initialized (72020); do… |
| CVE-2026-72030 | run-386 | fixed in-tree — `mm::pmap(pa)` + `checked_add` in `msix_set`/`msix_cap`, header-type `bar_max` + 64-bit BAR bound + 256-bit `seen` bus bitmap in `pci::scan_bus`, `sectors_d(d)` +… |
| CVE-2026-72034 | Detached-mount API (open_tree 428 / move_mount 429 / fspick 433 / mount_setattr 442): FdK… |  |
| CVE-2026-72034 | Detached-mount API (open_tree 428 / move_mount 429 / fspick 433 / mount_setattr 442): FdK… |  |
| CVE-2026-72068 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2026-72110 | process lifecycle: clone(56) fork-subset + SETTID writes, rt_sigprocmask(14) real sigmask… | RUN-TIME BUG CAUGHT BY REVIEW: translate/translate_r walked ANY va through the task pml4 -- which shares kernel upper-half slots by reference -- so a user-controlled VA reached ke… |
| CVE-2026-72127 | run-609 | fixed in-tree — getpgrp/getpgid/getsid via pid_val_in_viewer (0 for outside leaders), setsid returns caller-visible id, setpgid/kill(-pgid)/wait4(-pgid)/waitid translate via vpid_… |
| CVE-2026-72127 | run-609 | fixed in-tree — getpgrp/getpgid/getsid via pid_val_in_viewer (0 for outside leaders), setsid returns caller-visible id, setpgid/kill(-pgid)/wait4(-pgid)/waitid translate via vpid_… |
| CVE-2026-72135 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-72135 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-72183 | process groups + sessions + job control: Task.pgid/sid/did_exec, TaskState::Stopped, Wait… | run-63 scoped audit: 4 confirmed all fixed — (c1) no-runnable teardown/hang: Stopped made "no runnable != run over" false, and hlt-idle kernel frames skipped poll_expire/rx_drain/… |
| CVE-2026-72183 | run-500 | fixed in-tree — VERSION→2, LL_FS_KNOWN bits 0..=13; REFER cross-parent gate; EACCES checks precede EXDEV; no-gain ceiling runs for every link/rename because flat path-string rules… |
| CVE-2026-72183 | run-502 | fixed in-tree — VERSION→4; handled_access_net accepts TCP BIND/CONNECT only; NET_PORT rule type 2 (16B attr, ENOMSG empty, EINVAL unhandled/port>65535, EBUSY frozen, OR-merge same… |
| CVE-2026-72183 | run-503 | fixed in-tree — VERSION→5, LL_FS_KNOWN bits 0..=15, IOCTL_DEV in LL_FILE_RIGHTS/out of LL_DIR_ONLY; sys_ioctl hook_file_ioctl equivalent (ofd_is_device: Stdin/Console/Tun/Dev-S_IF… |
| CVE-2026-72183 | run-504 | fixed in-tree — VERSION→6, ruleset attr size 24 + scoped u64 (MASK_SCOPE=3, ENOMSG all-zero); LlLayer{rs,node} per-push hierarchy ids; ll_domain_scoped port; gates on unix stream/… |
| CVE-2026-72183 | run-505 | fixed in-tree — flag mask 0x1f (LOG_* no-op, TSYNC, NNP); EPERM gate honors NNP substitution; -1 flags-only noop; TSYNC converges all live same-tgid tasks onto caller's post-merge… |
| CVE-2026-72183 | run-507 | fixed in-tree — VERSION→9, LL_FS_KNOWN bits 0..=16; RESOLVE_UNIX file-right classification; ll_resolve_unix_denied ports unmask_scoped_access (outermost-aligned hierarchy-node equ… |
| CVE-2026-72183 | run-508 | fixed in-tree — VERSION→10, LL_NET_KNOWN widened to bits 0..=4 (BIND_UDP bit2, CONNECT_SEND_UDP bit3); udp connect arm gates CONNECT_SEND_UDP post-parse + BIND_UDP-0 at autobind;… |
| CVE-2026-72183 | run-509 | fixed in-tree — VERSION→11 (v10 quiet masks + v11 NNP flag both complete); create_ruleset: flags require NULL attr/size, size 8..=4096 (E2BIG >PAGE, EINVAL <8), word-wise zero-tai… |
| CVE-2026-72183 | run-510 | fixed in-tree — VERSION→12 (CAPABILITY_USE deliberately EINVAL: no capable() model exists); attr 56B with handled_permissions@48 + tail>56; NAMESPACE_USE=bit0 only known permissio… |
| CVE-2026-72188 | ports-errname | table GENERATED from the reference errno headers (x86-64 asm-generic) by resolving each upstream E() name — EDEADLOCK deduped per upstream's `#if EDEADLK != EDEADLK`, EINIT/EPROCL… |
| CVE-2026-72225 | run-621 | FAST_COMMIT rejected in supported(), num_fc_blks parsed but never drives geometry, no fast-commit path exists — all three CVEs closed by design (no code path reaches them); recove… |
| CVE-2026-72225 | run-621 | FAST_COMMIT rejected in supported(), num_fc_blks parsed but never drives geometry, no fast-commit path exists — all three CVEs closed by design (no code path reaches them); recove… |
| CVE-2026-72225 | run-644 | fixed in-tree — journal connected to mount/write/sync/umount path with Linux RECOVER lifecycle; host oracle 17/17 on real ext3/ext4 images (crash-after-commit replays exactly 1 tx… |
| CVE-2026-72225 | run-644 | fixed in-tree — journal connected to mount/write/sync/umount path with Linux RECOVER lifecycle; host oracle 17/17 on real ext3/ext4 images (crash-after-commit replays exactly 1 tx… |
| CVE-2026-72353 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-72353 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-72379 | open(2)/openat(2) O_TMPFILE: unnamed-inode creates in the naming dir — O_TMPFILE_BIT=0o20… | tmpfile link-back / name-leak classes (CVE-2015-5706 path_openat UAF — absent: no dentry/inode split, unlinked vfiles are invisible to every lookup/getdents/link op and reclaimed… |
| CVE-2026-72379 | open(2)/openat(2) O_TMPFILE: unnamed-inode creates in the naming dir — O_TMPFILE_BIT=0o20… | tmpfile link-back / name-leak classes (CVE-2015-5706 path_openat UAF — absent: no dentry/inode split, unlinked vfiles are invisible to every lookup/getdents/link op and reclaimed… |
| CVE-2026-72487 | run-692 | protected-by-design — rom_structure_valid implements exactly the missing upstream discipline: declared-size cap against the probed window, PCIR data-structure pointer bounds-check… |
| CVE-2026-74264 | run-548 | fixed in-tree — WORK_Q[32] ring under bounded test-and-test-and-set WORK_LOCK (4M-spin -> counted drop), round-robin IRQ_IPI kick, work_drain batches of 8 per hlt wake with IRQ_AP… |
| CVE-2026-74264 | run-551 | fixed in-tree — KTHR[c][KTHR_MAX=4], kthr_own_slot rsp-range scan (doubles as wrong-context guard), kthr_poll FCFS lowest-index RUNNABLE, spawn returns slot idx, wake(cpu,slot), c… |
| CVE-2026-74344 | run-578 | N/A to the ported mechanism — klib::rbtree has no BPF/netfilter consumer and no allocator; nodes live in caller-owned pools; the stale-linkage class is closed by construction in t… |
| CVE-2026-74359 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2026-74359 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2026-74359 | run-488 | fixed in-tree — fd_getdents legacy:bool -> fmt:u8 (0=dirent64 both ABIs, 1=x86-64 legacy nr78, 2=i386 dirent); fmt2 reclen (11+namelen+1+3)&!3, u32 ino/off@0/4, u16 reclen@8, u8 t… |
| CVE-2026-74362 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-74362 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-74441 | run-543 | fixed in-tree — stub_irq_ipi gate at 0xf6 + IRQ_IPI dispatch arm + apic::ipi_vec fixed-vector sender; cpu::load_ap_tables() lgdt/data/CS-return/lidt on AP before any IRQ can land… |
| CVE-2026-74441 | run-548 | fixed in-tree — WORK_Q[32] ring under bounded test-and-test-and-set WORK_LOCK (4M-spin -> counted drop), round-robin IRQ_IPI kick, work_drain batches of 8 per hlt wake with IRQ_AP… |
| CVE-2026-74441 | run-551 | fixed in-tree — KTHR[c][KTHR_MAX=4], kthr_own_slot rsp-range scan (doubles as wrong-context guard), kthr_poll FCFS lowest-index RUNNABLE, spawn returns slot idx, wake(cpu,slot), c… |
| CVE-2026-74441 | run-557 | fixed in-tree — per-cpu DISP_STACK seeded dispatch frames (physmap-VA, survives the task-cr3 load), ap_dispatch hint-gated park-loop hook, AP exit detaches to kernel_pml4 + bkl_re… |
| CVE-2026-74441 | run-557 | fixed in-tree — per-cpu DISP_STACK seeded dispatch frames (physmap-VA, survives the task-cr3 load), ap_dispatch hint-gated park-loop hook, AP exit detaches to kernel_pml4 + bkl_re… |
| CVE-2026-74441 | run-558 | fixed in-tree — Task.cpu_mask (cpus_allowed) + pick_held guard, real sched_set/getaffinity with ESRCH->EPERM->EINVAL ordering + uid/ruid perm check + lazy migration + masked-AP ki… |
| CVE-2026-74441 | run-558 | fixed in-tree — Task.cpu_mask (cpus_allowed) + pick_held guard, real sched_set/getaffinity with ESRCH->EPERM->EINVAL ordering + uid/ruid perm check + lazy migration + masked-AP ki… |
| CVE-2026-74441 | run-598 | fixed in-tree — `pend_one` SIGCONT branch: when CONT arrives with a stop (19-22) still in flight and the task never reached Stopped, run `restart_apply` on the armed ctx right the… |
| CVE-2026-74481 | virtio-balloon rung: virtio.rs gains the balloon driver — DEV_BALLOON 0x1002 transitional… |  |
| CVE-2026-74481 | virtio-balloon rung: virtio.rs gains the balloon driver — DEV_BALLOON 0x1002 transitional… |  |
| CVE-2026-74513 | ports-lockutils | verbatim add_unless/dec_and_test fast+slow paths incl. INT_MIN wrap, nr_pcpus<=64 clamp + min(n*mult,max_size) sizing, ENOMEM leaves outputs untouched; selftest covers boundary co… |
| CVE-2026-74568 | ports-lockutils | verbatim add_unless/dec_and_test fast+slow paths incl. INT_MIN wrap, nr_pcpus<=64 clamp + min(n*mult,max_size) sizing, ENOMEM leaves outputs untouched; selftest covers boundary co… |
| CVE-2026-74576 | run-381 | fixed in-tree — ChaCha20-seeded `SLAB_SECRET` (`next ^ secret ^ slot.swap_bytes()`), `PHYSMAP`+32B freelist head/next validation with corrupted-tail detachment, 64-bit `TAG_LIVE_S… |
| CVE-2026-74584 | ports-buddy | merge/split/type-accounting faithful to master 28a23309c incl. the buddy_pfn-written-even-when-invalid subtlety; harness scope documented: no rmqueue_fallback, single zone, pagebl… |
| CVE-2026-74631 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2026-74631 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2026-74635 | run-387 | fixed in-tree — `checked_mul` `stride >= width` & `size >= stride * 4 * height` in `from_desc` + `fb_byte_len`, `scroll_rows` `self.size` bound, full `GRID.fill(BLANK)` on `alt_sc… |
| CVE-2026-74653 | run-394 | fixed in-tree — `NEXT_SEQ = info.seq.saturating_add(1)` + `DROPPED += info.seq - want`, `.min(buf.len())` clamp in `drain` & `kmsg_render`, `DESC_BITS = 6` (`64` descriptors over… |
| CVE-2026-74658 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-74658 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-74658 | ports-futex | priority-before-FIFO wake ordering faithful to master 28a23309c incl. min(normal_prio, MAX_RT_PRIO) clamp; documented scope: no PI/bitsets/requeue/private-hash-resize |
| CVE-2026-74673 | /dev/input/event0 evdev + DOOM keyboard input: PS/2 decoder now emits Linux keycode press… |  |
| CVE-2026-74673 | i386 stat64 shims rung: glibc's stat family — fstatat64 (300), stat64/lstat64/fstat64 (19… |  |
| CVE-2026-74673 | run-591 | 98205 n/a by construction — EVIOCSABS returns EINVAL, no absinfo struct ever touched (already ledgered); 74683 n/a — no EVIOCGMASK/EVIOCSMASK ioctls, no mask array (already ledger… |
| CVE-2026-74673 | run-620 | N/A or immune by construction — records marshalled from a zeroed 24-byte struct with every byte written (the CVE-2026-74673 shape); device-supplied sizes/ids bounded at each use;… |
| CVE-2026-74673 | run-620 | N/A or immune by construction — records marshalled from a zeroed 24-byte struct with every byte written (the CVE-2026-74673 shape); device-supplied sizes/ids bounded at each use;… |
| CVE-2026-74673 | run-620 | N/A or immune by construction — records marshalled from a zeroed 24-byte struct with every byte written (the CVE-2026-74673 shape); device-supplied sizes/ids bounded at each use;… |
| CVE-2026-74683 | /dev/input/event0 evdev + DOOM keyboard input: PS/2 decoder now emits Linux keycode press… |  |
| CVE-2026-74683 | run-591 | 98205 n/a by construction — EVIOCSABS returns EINVAL, no absinfo struct ever touched (already ledgered); 74683 n/a — no EVIOCGMASK/EVIOCSMASK ioctls, no mask array (already ledger… |
| CVE-2026-74698 | ports-dql | verbatim POSDIFF/AFTER_EQ signed-diff idioms, u32 wrapping arithmetic, jiffies modeled as u64, 4-word stall-history ring, C-order clamp (min(max(v,lo),hi)) and cast-first max_t fi… |
| CVE-2026-77763 | openat2+process_mrelease rung (437/448): sys_openat2 reads the 24B open_how {flags,mode,r… | kernel/src/user.rs (canon_beneath + fd_openat2 + fd_process_mrelease), kernel/src/syscall.rs (NR 437/448 + sys_openat2), kernel/user/oa2test.c, Makefile, lstest.S floor 60->61 |
| CVE-2026-77763 | openat2+process_mrelease rung (437/448): sys_openat2 reads the 24B open_how {flags,mode,r… | kernel/src/user.rs (canon_beneath + fd_openat2 + fd_process_mrelease), kernel/src/syscall.rs (NR 437/448 + sys_openat2), kernel/user/oa2test.c, Makefile, lstest.S floor 60->61 |
| CVE-2026-78118 | run-542 | fixed in-tree — smp.rs INIT-SIPI-SIPI bring-up: MADT proc ids -> acpi::madt().procs (bounded 8), xAPIC/x2APIC ICR senders in apic.rs, 16->32->64 trampoline blob in .smptram DATA s… |
| CVE-2026-78409 | Detached-mount API (open_tree 428 / move_mount 429 / fspick 433 / mount_setattr 442): FdK… |  |
| CVE-2026-78409 | Detached-mount API (open_tree 428 / move_mount 429 / fspick 433 / mount_setattr 442): FdK… |  |
| CVE-2026-78422 | unix credential passing — SO_PEERCRED(17) / SO_PASSCRED(16) / SCM_CREDENTIALS(2). UCred{p… |  |
| CVE-2026-79918 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-79918 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-80556 | run-558 | fixed in-tree — Task.cpu_mask (cpus_allowed) + pick_held guard, real sched_set/getaffinity with ESRCH->EPERM->EINVAL ordering + uid/ruid perm check + lazy migration + masked-AP ki… |
| CVE-2026-80556 | run-558 | fixed in-tree — Task.cpu_mask (cpus_allowed) + pick_held guard, real sched_set/getaffinity with ESRCH->EPERM->EINVAL ordering + uid/ruid perm check + lazy migration + masked-AP ki… |
| CVE-2026-80560 | SA_RESTART syscall-restart semantics (depth rung — flag was stored but never honored): bl… |  |
| CVE-2026-80560 | SA_RESTART syscall-restart semantics (depth rung — flag was stored but never honored): bl… |  |
| CVE-2026-80560 | busybox real-binary rootfs rung: signal-restorer sigframe (SIGTRAMP user-RX page + [resto… | RUN-TIME BUG CAUGHT BY REAL BINARY: the old [signo][UCtx] frame made a normal-returning C handler ret into signo=17 (SIGCHLD) -> rip=0x11 crash in every busybox pipeline child — g… |
| CVE-2026-80560 | signal-delivery regression + installed-boot chain rung: 9c167cc (ia32 pipe2) accidentally… |  |
| CVE-2026-80560 | signals: rt_sigaction/rt_sigreturn/kill + EINTR | frame = [signo][UCtx] pushed onto the task's own stack through its own tables; sigreturn treats it as hostile: cs=0x33/ss=0x2b pinned not restored, TF/NT/IOPL cleared, rip canonic… |
| CVE-2026-80590 | `net` (IPv4/ICMP) | **design-bound** — no reassembly queue at all; `parse_ipv4` drops MF/offset fragments. Reassembly = its own future audit. Only consumer-side ICMP hits (Smack DOI) — n/a |
| CVE-2026-80620 | NVMe-MSI-X rung: I/O CQ interrupt delivery — msix_cap 64-bit BAR fix (type bits 0b100 rec… |  |
| CVE-2026-80620 | NVMe-MSI-X rung: I/O CQ interrupt delivery — msix_cap 64-bit BAR fix (type bits 0b100 rec… |  |
| CVE-2026-80734 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2026-80734 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2026-80758 | futex(202): FUTEX_WAIT/WAKE + real CHILD_CLEARTID (exit zeroes *ctid + futex-wakes = pthr… | all hits are requeue-PI and private-hash-pivot races — structurally absent: no PI/requeue ops (ENOSYS), no hash table to pivot (waiters live as WaitOn::Futex in TASKS), synchronou… |
| CVE-2026-80775 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-80776 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-80776 | real Debian apt-get install end-to-end: aptprobe run() children now execve with PATH envp… |  |
| CVE-2026-80777 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-80808 | ext-family + virtio-blk rung: ext3/ext4 read support in ext2.rs — incompat whitelist (JOU… |  |
| CVE-2026-80824 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-80824 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-80824 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-80824 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-80824 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-80824 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-80895 | run-543 | fixed in-tree — stub_irq_ipi gate at 0xf6 + IRQ_IPI dispatch arm + apic::ipi_vec fixed-vector sender; cpu::load_ap_tables() lgdt/data/CS-return/lidt on AP before any IRQ can land… |
| CVE-2026-80901 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-80901 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-80919 | ports-mutex | distilled single-threaded interleaving documented: blocking instantaneous, harness delivers wake iterations; stripped ww/spin/proxy layers explicit; 447/447 corpus, gate passed, s… |
| CVE-2026-80946 | run-520 | fixed in-tree — 13 new opcode arms in uring_run with upstream-verified layouts (addr2@8/off alias, flags@28 union, file_index@44, addr_len u16@44+pad3); all route to the audited f… |
| CVE-2026-80982 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2026-80982 | splice+tee+vmsplice+pv2 rung (275/276/278/327/328): sys_splice — flags ⊆ {MOVE,NONBLOCK,M… | dirty-pipe class (CVE-2022-0847 KEV — n/a by construction: no pipe_buffer.flags / page-cache aliasing; rings own zeroed private frames, file->pipe is a byte copy, dst write goes t… |
| CVE-2026-82474 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-82474 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-86086 | run-671 | fixed in-tree — v6 send payload staged at syscall boundary (raw-VA no-translate shape was worse than pre-670 v4); wake_tcp6_recv cross-task copy converted to write_task_bytes on t… |
| CVE-2026-86086 | run-671 | fixed in-tree — v6 send payload staged at syscall boundary (raw-VA no-translate shape was worse than pre-670 v4); wake_tcp6_recv cross-task copy converted to write_task_bytes on t… |
| CVE-2026-86086 | run-673 | fixed in-tree — both UnixSend arm sites stage at syscall boundary; waker copies staged memory; exactly-once across waker/sweep/timeout/pend_one; seqpacket atomicity now structural |
| CVE-2026-86086 | run-673 | fixed in-tree — both UnixSend arm sites stage at syscall boundary; waker copies staged memory; exactly-once across waker/sweep/timeout/pend_one; seqpacket atomicity now structural |
| CVE-2026-87043 | virtio-rng entropy rung: DEV_RNG 0x1005 transitional probe through probe_io/handshake/Vq:… |  |
| CVE-2026-87043 | virtio-rng entropy rung: DEV_RNG 0x1005 transitional probe through probe_io/handshake/Vq:… |  |
| CVE-2026-89499 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-89499 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-89515 | SG_IO rung (sg(4) generic pass-through): /dev/sgN char nodes (major 21, minor=sdisk index… |  |
| CVE-2026-89545 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-89545 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-89560 | char devices + real /dev: VFile.fmt/rdev + FdKind::Dev + mknod/mknodat + dev_init boot no… |  |
| CVE-2026-89560 | run-500 | fixed in-tree — VERSION→2, LL_FS_KNOWN bits 0..=13; REFER cross-parent gate; EACCES checks precede EXDEV; no-gain ceiling runs for every link/rename because flat path-string rules… |
| CVE-2026-89560 | run-502 | fixed in-tree — VERSION→4; handled_access_net accepts TCP BIND/CONNECT only; NET_PORT rule type 2 (16B attr, ENOMSG empty, EINVAL unhandled/port>65535, EBUSY frozen, OR-merge same… |
| CVE-2026-89560 | run-503 | fixed in-tree — VERSION→5, LL_FS_KNOWN bits 0..=15, IOCTL_DEV in LL_FILE_RIGHTS/out of LL_DIR_ONLY; sys_ioctl hook_file_ioctl equivalent (ofd_is_device: Stdin/Console/Tun/Dev-S_IF… |
| CVE-2026-89560 | run-504 | fixed in-tree — VERSION→6, ruleset attr size 24 + scoped u64 (MASK_SCOPE=3, ENOMSG all-zero); LlLayer{rs,node} per-push hierarchy ids; ll_domain_scoped port; gates on unix stream/… |
| CVE-2026-89560 | run-507 | fixed in-tree — VERSION→9, LL_FS_KNOWN bits 0..=16; RESOLVE_UNIX file-right classification; ll_resolve_unix_denied ports unmask_scoped_access (outermost-aligned hierarchy-node equ… |
| CVE-2026-89560 | run-508 | fixed in-tree — VERSION→10, LL_NET_KNOWN widened to bits 0..=4 (BIND_UDP bit2, CONNECT_SEND_UDP bit3); udp connect arm gates CONNECT_SEND_UDP post-parse + BIND_UDP-0 at autobind;… |
| CVE-2026-89560 | run-509 | fixed in-tree — VERSION→11 (v10 quiet masks + v11 NNP flag both complete); create_ruleset: flags require NULL attr/size, size 8..=4096 (E2BIG >PAGE, EINVAL <8), word-wise zero-tai… |
| CVE-2026-89560 | run-510 | fixed in-tree — VERSION→12 (CAPABILITY_USE deliberately EINVAL: no capable() model exists); attr 56B with handled_permissions@48 + tail>56; NAMESPACE_USE=bit0 only known permissio… |
| CVE-2026-89560 | run-566 | fixed in-tree — VERSION→13, CAPABILITY_USE=bit1, RULE_CAPABILITY type 4 (24B attr, upstream validation order ENOMSG/EINVAL, CAP_LAST_CAP=40 mask, bits above ignored), LandlockRs.c… |
| CVE-2026-89560 | run-627 | CVE-2026-99514 N/A by construction — no release_inode/sb_delete/inode_refs/landlock_superblock in kernel/src (flat ruleset store, no superblock refcount model, single-CPU IF-maske… |
| CVE-2026-89564 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-89564 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-89564 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-89564 | af-inet6-restored (rung 01 verdicts restored run-658) | CVE-2026-89564 (multicast skb->sk UAF via bpf_sk_assign/early demux): class absent — no multicast routing, no BPF, no skb->sk prefetch; UDP6 demux copies payload by value into a o… |
| CVE-2026-89595 | fanotify_init(300)/fanotify_mark(301): bounded FAN_CLASS_NOTIF\ | permission-event lifetime classes (CVE-2026-89600 stack file_range UAF, CVE-2026-46150 cross-group mark bypass — absent: no permission classes exist, EOPNOTSUPP); mark-namespace d… |
| CVE-2026-89595 | inotify: init/init1/add_watch/rm_watch + path-keyed watch table, dir vs self event routin… |  |
| CVE-2026-89596 | `pci` | **n/a to mechanism** — our CF8/CFC access has no save/restore arrays; reminder: all config ops must stay IRQ-safe (they are — port I/O only) |
| CVE-2026-89600 | fanotify_init(300)/fanotify_mark(301): bounded FAN_CLASS_NOTIF\ | permission-event lifetime classes (CVE-2026-89600 stack file_range UAF, CVE-2026-46150 cross-group mark bypass — absent: no permission classes exist, EOPNOTSUPP); mark-namespace d… |
| CVE-2026-89601 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-89601 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-89603 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-89603 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-89603 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-89635 | File handles (name_to_handle_at 303 / open_by_handle_at 304): struct file_handle ABI {byt… |  |
| CVE-2026-89638 | run-410 | fixed in-tree — `Task` gains `ruid`/`suid` with fork/clone inheritance and exec `suid = euid` snapshot, root `setuid` rewrites r/e/s while non-root may only reach its own r/e/s va… |
| CVE-2026-89638 | run-515 | fixed in-tree — 17 uid16/gid16 arms via shared 32-bit impls + u16 get/setgroups16 + getres*16 triple-validate; misc reuses on audited impls (fchmodat2-era dispatch); setgroups/set… |
| CVE-2026-89651 | File handles (name_to_handle_at 303 / open_by_handle_at 304): struct file_handle ABI {byt… |  |
| CVE-2026-89682 | run-559 | fixed in-tree — reap_all s.take() before t.reap() (visibility removed before fd release fires wake_pollers); run_over Poll/Pselect/Epoll waits checked via wait_revives_externally… |
| CVE-2026-89682 | run-559 | fixed in-tree — reap_all s.take() before t.reap() (visibility removed before fd release fires wake_pollers); run_over Poll/Pselect/Epoll waits checked via wait_revives_externally… |
| CVE-2026-89704 | ports-errseq | verbatim bit arithmetic (SHIFT=12, SEEN=0x1000, MASK=0xfff, CTR_INC=0x2000); selftest covers set-clears-SEEN, ctr increments only when prior value was SEEN, WARN rejection (err=0,… |
| CVE-2026-89720 | ports-asn1 | verbatim VM (op-length table, CONS-bit tag matching, short/long/indefinite lengths, cons/jump stacks, END_* repetition, action callbacks via C-ABI fn pointers); machines are REAL… |
| CVE-2026-89736 | run-559 | fixed in-tree — reap_all s.take() before t.reap() (visibility removed before fd release fires wake_pollers); run_over Poll/Pselect/Epoll waits checked via wait_revives_externally… |
| CVE-2026-89736 | run-559 | fixed in-tree — reap_all s.take() before t.reap() (visibility removed before fd release fires wake_pollers); run_over Poll/Pselect/Epoll waits checked via wait_revives_externally… |
| CVE-2026-89747 | run-672 | fixed in-tree — both PipeWrite arm sites (fd_write pipe path, pty_write) stage at syscall boundary; waker copies staged kernel memory, never the sleeper's pages; exactly-once life… |
| CVE-2026-89747 | run-672 | fixed in-tree — both PipeWrite arm sites (fd_write pipe path, pty_write) stage at syscall boundary; waker copies staged kernel memory, never the sleeper's pages; exactly-once life… |
| CVE-2026-89747 | run-673 | fixed in-tree — both UnixSend arm sites stage at syscall boundary; waker copies staged memory; exactly-once across waker/sweep/timeout/pend_one; seqpacket atomicity now structural |
| CVE-2026-89747 | run-673 | fixed in-tree — both UnixSend arm sites stage at syscall boundary; waker copies staged memory; exactly-once across waker/sweep/timeout/pend_one; seqpacket atomicity now structural |
| CVE-2026-89757 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2026-89757 | process_madvise+mlock rung (440/149-152/325): fd_process_madvise — flags/advice outside {… |  |
| CVE-2026-89766 | pidfd rung (process-handle fds): pidfd_open NR 434 -> FdKind::Pidfd(pid) anon-fd (next_pi… | fd-confusion class (fixed in-run: Option<u8> OFD index would truncate >=256 -> aliased OFD 0 — every task past the cap got bogus std streams; u16 widen); abi-number class (fixed i… |
| CVE-2026-89766 | pidfd rung (process-handle fds): pidfd_open NR 434 -> FdKind::Pidfd(pid) anon-fd (next_pi… | fd-confusion class (fixed in-run: Option<u8> OFD index would truncate >=256 -> aliased OFD 0 — every task past the cap got bogus std streams; u16 widen); abi-number class (fixed i… |
| CVE-2026-89766 | run-395 | fixed in-tree — handle-capability-gated `nt_terminate_process` (`NULL` sibling drain, `-1`/self group exit, foreign `NTH_PROCESS` two-phase teardown + `NT_PROCS`/`NT_THREADS` sign… |
| CVE-2026-89766 | run-408 | my_uid == target.uid`) checks (allowing `uid != 0` to read/write root memory or clone root fds), `pidfd_open` and `pidfd_getfd` omitted mandatory `FD_CLOEXEC`, `process_vm` lacked… |
| CVE-2026-89766 | run-416 | fixed in-tree — `proc_task_access` (the run-408 ptrace_may_access simplification: uid 0 or same effective uid) gates sensitive rendered-leaf opens (`environ`/`io`/`wchan`/`exe`) i… |
| CVE-2026-89768 | open(2)/openat(2) O_TMPFILE: unnamed-inode creates in the naming dir — O_TMPFILE_BIT=0o20… | tmpfile link-back / name-leak classes (CVE-2015-5706 path_openat UAF — absent: no dentry/inode split, unlinked vfiles are invisible to every lookup/getdents/link op and reclaimed… |
| CVE-2026-89768 | open(2)/openat(2) O_TMPFILE: unnamed-inode creates in the naming dir — O_TMPFILE_BIT=0o20… | tmpfile link-back / name-leak classes (CVE-2015-5706 path_openat UAF — absent: no dentry/inode split, unlinked vfiles are invisible to every lookup/getdents/link op and reclaimed… |
| CVE-2026-89771 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-89771 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-89791 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-89791 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-89791 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-89791 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-89791 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-89791 | run-679 | fixed/protected in-tree — CVE-2026-52923 n/a (no checkpoint/restore next_id or IDR; bounded slots plus generation-checked ids), CVE-2022-49080 n/a (no mempolicy/mbind/shared_polic… |
| CVE-2026-89831 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2026-89831 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2026-89835 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2026-89835 | sched+ioprio+numa gate rung (142-148/187/200/237-239/251/252): sched_{set,get}param — par… | kernel/src/user.rs (sched_* + ioprio_* + readahead + tkill + mbind + mempolicy trio), kernel/src/syscall.rs (dispatch 142-148/187/200/237-239/251/252), Makefile (ESP 96->128MiB —… |
| CVE-2026-89852 | statx(2) syscall NR 332: sys_statx (flags EINVAL on unknown AT_* bits incl AT_SYMLINK_FOL… |  |
| CVE-2026-89903 | run-554 | fixed in-tree — CUR_I per-cpu array via cpu::cpu_slot() TSC_AUX resolver, Task.cpu hard-pin affinity field, pick_next Runnable filter by affinity; behaviorally no-op v1 (all cpu 0… |
| CVE-2026-89903 | run-554 | fixed in-tree — CUR_I per-cpu array via cpu::cpu_slot() TSC_AUX resolver, Task.cpu hard-pin affinity field, pick_next Runnable filter by affinity; behaviorally no-op v1 (all cpu 0… |
| CVE-2026-89903 | run-563 | fixed in-tree — one FIFO RunQueue per cpu slot (runq.rs), Task.home_cpu + on_runq dedupe, least-loaded placement at spawn, reconcile repair pass, work stealing only from len>=2 vi… |
| CVE-2026-89903 | run-563 | fixed in-tree — one FIFO RunQueue per cpu slot (runq.rs), Task.home_cpu + on_runq dedupe, least-loaded placement at spawn, reconcile repair pass, work stealing only from len>=2 vi… |
| CVE-2026-89971 | multi-namespace NVMe rung: identify-ctrl NN now .min(MAXNS=4) clamps a per-ns identify lo… |  |
| CVE-2026-89971 | multi-namespace NVMe rung: identify-ctrl NN now .min(MAXNS=4) clamps a per-ns identify lo… |  |
| CVE-2026-89972 | NVMe storage rung: nvme.rs — PCI MMIO probe (1b36:0010, QEMU's newer id; 0004 fallback),… |  |
| CVE-2026-90002 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-90002 | run-636 | all N/A by construction — no tracefs/trace buffers/trace_array/ftrace_ops/trace_parser/ring-buffer readers/per-CPU subbuf machinery in Rustux; the upstream livepatch/ftrace text-p… |
| CVE-2026-90003 | futex(202): FUTEX_WAIT/WAKE + real CHILD_CLEARTID (exit zeroes *ctid + futex-wakes = pthr… | all hits are requeue-PI and private-hash-pivot races — structurally absent: no PI/requeue ops (ENOSYS), no hash table to pivot (waiters live as WaitOn::Futex in TASKS), synchronou… |
| CVE-2026-90003 | futex_waitv+fchmodat2 rung (449/452): sys_futex_waitv validates the {val,uaddr,flags,res}… | stale-sleeper-read class (documented: waiters re-read under sleeper pml4 at wake via translate_r — a mid-wait unmap makes the wake miss, deny-side; Linux copies kernel-side); user… |
| CVE-2026-90044 | Linux AIO (io_setup 206 / io_destroy 207 / io_submit 208 / io_cancel 209 / io_getevents 2… |  |
| CVE-2026-90057 | vhangup(153) + console ctty re-acquire: the last unwired classic NR. uid!=0 EPERM (CAP_SY… |  |
| CVE-2026-90082 | run-386 | fixed in-tree — `mm::pmap(pa)` + `checked_add` in `msix_set`/`msix_cap`, header-type `bar_max` + 64-bit BAR bound + 256-bit `seen` bus bitmap in `pci::scan_bus`, `sectors_d(d)` +… |
| CVE-2026-90138 | TCP sockets: socket/bind/listen/connect/accept + stream send/recv over loopback | ISN = siphash(4-tuple,rdtsc,boot-key) per isn_key; accept mints a DISTINCT conn slot (no listener-clone UAF, 99116 class); listener keeps no stale conn errors (90138); data-offset… |
| CVE-2026-90138 | run-397 | fixed in-tree — `err: i32` on `TcpSock` with `tcp_reset()`'s three-way errno split + `Closed` skip; `ETIMEDOUT` latch at both SYN bounds (`poll_expire` internal + `tcp_retx` `MAX_… |
| CVE-2026-90289 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2026-90289 | run-577 | fixed in-tree — all user arrays range-validated, checked arithmetic in fb/mode math, VERSION string copies capped at min(len, strlen), no uninitialized padding copied out (structs… |
| CVE-2026-90305 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2026-90347 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-90347 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-90347 | run-568 | N/A by construction — CVE-2026-46333 needs pidfd_getfd/dumpable-gated cred access (none in Rustux; attach is same-uid/tracer-only); CVE-2026-90347 is arm64-only (Rustux is x86_64)… |
| CVE-2026-92499 | run-377 | fixed in-tree — `checked_add`/`checked_mul` across `PartIo`/`DiskIo`/`MemIo` and all block offsets; power-of-2 `inode_size <= bs` & `desc_size`, `first_data_block < blocks`, `g <… |
| CVE-2026-92499 | run-597 | in-tree — see scope column; `freeable` pre-check (simple map + size within single-indirect capacity) before any `dir_remove` in unlink (last link), rmdir and truncate-shrink, so a… |
| CVE-2026-92499 | run-597 | in-tree — see scope column; `freeable` pre-check (simple map + size within single-indirect capacity) before any `dir_remove` in unlink (last link), rmdir and truncate-shrink, so a… |
| CVE-2026-92499 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2026-92499 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2026-92499 | run-604 | fixed in-tree — sys_ioctl TCGETS/TCSETS arms fail closed with ENOTTY on a destroyed pty pair instead of falling back to the shared console TERMIOS cell (stale end unconstructible… |
| CVE-2026-92499 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-92499 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-92522 | run-383 | fixed in-tree — `checked_add` + `<= u16::MAX` ceiling across all 5 packet builders and `u16::try_from` in `csum4` with boot-time `net::wire_bounds_selftest()`; RSDP v2 `Length >=… |
| CVE-2026-92522 | run-542 | fixed in-tree — smp.rs INIT-SIPI-SIPI bring-up: MADT proc ids -> acpi::madt().procs (bounded 8), xAPIC/x2APIC ICR senders in apic.rs, 16->32->64 trampoline blob in .smptram DATA s… |
| CVE-2026-93134 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-93134 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-93191 | SysV message queues (msgget 68 / msgsnd 69 / msgrcv 70 / msgctl 71): gen<<16\ | ), E2BIG consumes like Linux, MSG_NOERROR truncates, ENOMSG NOWAIT, buffer range_ok_w'd up-front. msgctl — IPC_STAT writes msqid_ds fields into range_ok_w'd buf, IPC_SET accepts m… |
| CVE-2026-93191 | SysV message queues (msgget 68 / msgsnd 69 / msgrcv 70 / msgctl 71): gen<<16\ | ), E2BIG consumes like Linux, MSG_NOERROR truncates, ENOMSG NOWAIT, buffer range_ok_w'd up-front. msgctl — IPC_STAT writes msqid_ds fields into range_ok_w'd buf, IPC_SET accepts m… |
| CVE-2026-93241 | signal-restart semantics CORRECTION — runs 350/351's remainder-resume premise was wrong:… |  |
| CVE-2026-93243 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2026-93243 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2026-93246 | nvdriver-m2-msixint | validate_msix_layout single-sourced into pci.rs, nvdriver delegates; msix_cap hardened: PBA decode + split-BIR reject + authoritative size_bar (mem64 sizing added, run-504 quiet/r… |
| CVE-2026-9494 | run-430 |  |
| CVE-2026-9494 | run-430 |  |
| CVE-2026-97594 | run-500 | fixed in-tree — VERSION→2, LL_FS_KNOWN bits 0..=13; REFER cross-parent gate; EACCES checks precede EXDEV; no-gain ceiling runs for every link/rename because flat path-string rules… |
| CVE-2026-97594 | run-503 | fixed in-tree — VERSION→5, LL_FS_KNOWN bits 0..=15, IOCTL_DEV in LL_FILE_RIGHTS/out of LL_DIR_ONLY; sys_ioctl hook_file_ioctl equivalent (ofd_is_device: Stdin/Console/Tun/Dev-S_IF… |
| CVE-2026-97594 | run-566 | fixed in-tree — VERSION→13, CAPABILITY_USE=bit1, RULE_CAPABILITY type 4 (24B attr, upstream validation order ENOMSG/EINVAL, CAP_LAST_CAP=40 mask, bits above ignored), LandlockRs.c… |
| CVE-2026-97594 | run-627 | CVE-2026-99514 N/A by construction — no release_inode/sb_delete/inode_refs/landlock_superblock in kernel/src (flat ruleset store, no superblock refcount model, single-CPU IF-maske… |
| CVE-2026-97617 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-97617 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-97903 | run-524 | fixed in-tree — ProcEnt::NetDir/NetFile + PROC_NFILES{arp,dev,route}; DEV_STATS per-ifindex counters at driver choke points (rx drains, tx_once/net_tx, LO_Q+lo_drain); route mirro… |
| CVE-2026-97906 | ports-bootconfig | verbatim node tree (u16 next/child/parent/data, VALUE flag bit packing, XBC_NODE_MAX=8192), in-place parser (NUL-terminating tokens, strim trailing+leading, skip_comment stops at… |
| CVE-2026-97938 | run-683 | fixed/protected in-tree — smp/IPI race class: callers BKL-serialized single-sender, early validation fixes wrong-target/self-IPI; livepatch/text-patching concurrency class: byte-a… |
| CVE-2026-97938 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2026-97938 | run-685 | fixed/protected in-tree — CVE-2018-18955 class (nested userns idmap privesc): exact-bit capability gate plus upstream make_kuid-translated writer comparison; lifetime class: owner… |
| CVE-2026-97942 | run-373 | fixed in-tree — `cpu::init` arms `EFER.NXE` + `CR0.WP` (`0x10000`) pre-CR3; `PHYSMAP` 2 MiB leaves gain `NX`; `surgeon::enforce_wx` + `mm::set_kernel_range_prot` split PE sections… |
| CVE-2026-97942 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2026-97984 | run-383 | fixed in-tree — `checked_add` + `<= u16::MAX` ceiling across all 5 packet builders and `u16::try_from` in `csum4` with boot-time `net::wire_bounds_selftest()`; RSDP v2 `Length >=… |
| CVE-2026-97986 | run-591 | 98205 n/a by construction — EVIOCSABS returns EINVAL, no absinfo struct ever touched (already ledgered); 74683 n/a — no EVIOCGMASK/EVIOCSMASK ioctls, no mask array (already ledger… |
| CVE-2026-97986 | run-620 | N/A or immune by construction — records marshalled from a zeroed 24-byte struct with every byte written (the CVE-2026-74673 shape); device-supplied sizes/ids bounded at each use;… |
| CVE-2026-97986 | virtio-input rung (/dev/input/event0 device events): virtio.rs gains virtio-input — DEV_V… |  |
| CVE-2026-97986 | virtio-input rung (/dev/input/event0 device events): virtio.rs gains virtio-input — DEV_V… |  |
| CVE-2026-97987 | run-591 | 98205 n/a by construction — EVIOCSABS returns EINVAL, no absinfo struct ever touched (already ledgered); 74683 n/a — no EVIOCGMASK/EVIOCSMASK ioctls, no mask array (already ledger… |
| CVE-2026-97987 | virtio-input rung (/dev/input/event0 device events): virtio.rs gains virtio-input — DEV_V… |  |
| CVE-2026-97988 | run-384 | fixed in-tree — single-post `poll_once(0)` in `net_ctrl`, `qsz.is_power_of_two()` + `(phys >> 12) <= u32::MAX`, `slot < 4` ctrl gate, posted-descriptor bitmasks + bounded drains a… |
| CVE-2026-98059 | real Debian dynamic userspace: dash 0.5.12 under bin/dash (dynamic PT_INTERP consumer) dr… | REAL-BINARY-CAUGHT ABI BUG: glibc wait wrappers zero-extend mov edi,-1 to 0xffffffff in rdi; dispatching it raw made wait4(-1) search pid 4294967295 -> ECHILD -> dash exited 255 o… |
| CVE-2026-98059 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-98059 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-98087 | run-554 | fixed in-tree — CUR_I per-cpu array via cpu::cpu_slot() TSC_AUX resolver, Task.cpu hard-pin affinity field, pick_next Runnable filter by affinity; behaviorally no-op v1 (all cpu 0… |
| CVE-2026-98087 | run-554 | fixed in-tree — CUR_I per-cpu array via cpu::cpu_slot() TSC_AUX resolver, Task.cpu hard-pin affinity field, pick_next Runnable filter by affinity; behaviorally no-op v1 (all cpu 0… |
| CVE-2026-98087 | run-563 | fixed in-tree — one FIFO RunQueue per cpu slot (runq.rs), Task.home_cpu + on_runq dedupe, least-loaded placement at spawn, reconcile repair pass, work stealing only from len>=2 vi… |
| CVE-2026-98087 | run-563 | fixed in-tree — one FIFO RunQueue per cpu slot (runq.rs), Task.home_cpu + on_runq dedupe, least-loaded placement at spawn, reconcile repair pass, work stealing only from len>=2 vi… |
| CVE-2026-98087 | run-674 | liveness not memory-safety: no UAF — the pin itself exists to prevent one, and the audit verified the CPL3-provably-past-the-switch-window clear cannot reopen the reap race (INTR_… |
| CVE-2026-98087 | run-674 | liveness not memory-safety: no UAF — the pin itself exists to prevent one, and the audit verified the CPL3-provably-past-the-switch-window clear cannot reopen the reap race (INTR_… |
| CVE-2026-98099 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-98099 | run-590 | fixed in-tree — udp6_tx (TX_F + build_udp6, hop-limit byte patch outside the pseudo-header, LO_Q loopback), ip6_demux UDP arm (unicast-to-us + ff02::/16, mandatory checksum, zero-… |
| CVE-2026-98116 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2026-98116 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2026-98124 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-98124 | fallocate+pvec+priority+uts rung (285/295/296/140/141/170/171): fd_pxvec — shared positio… | kernel/src/user.rs (UTS statics + uts_set + sys_sethostname/setdomainname + sys_uname rewrite + fd_pxvec + fd_preadv/pwritev + sys_fallocate + pri_check + get/setpriority), kernel… |
| CVE-2026-98127 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2026-98127 | Small-classics trio: getdents(78) + setrlimit(160) + syslog(103). getdents: fd_getdents g… |  |
| CVE-2026-98156 | nvdriver-m2-dma | implemented in-tree — dma::Backend/CpuAccessBackend/SystemMemoryBackend over buddy frames; Backend token generation checked, mapped backing refuses release, CPU copies bounds-chec… |
| CVE-2026-98163 | CLONE_SIGHAND+CLONE_THREAD: SIGTABS shared-disposition ledger (users refcount, sighand_st… | cgroup dying-task iteration UAF class — structurally absent: no cgroups, no resurrect-able task refs, slot free is synchronous under the IF-masked sweep; DEAD_THREADS flag + cur-g… |
| CVE-2026-98163 | run-369 |  |
| CVE-2026-98205 | /dev/input/event0 evdev + DOOM keyboard input: PS/2 decoder now emits Linux keycode press… |  |
| CVE-2026-98205 | run-591 | 98205 n/a by construction — EVIOCSABS returns EINVAL, no absinfo struct ever touched (already ledgered); 74683 n/a — no EVIOCGMASK/EVIOCSMASK ioctls, no mask array (already ledger… |
| CVE-2026-98232 | run-478 | fixed in-tree — ~30 int80 arms; compat params on fd_pxvec/fd_pxvec2/process_vm/sys_clock_nanosleep/sig_wait/sys_io_getevents/pgetevents/sys_timer_*; pos64() reassembles i386 split… |
| CVE-2026-98256 | POSIX per-process timers (timer_create 222 / timer_settime 223 / timer_gettime 224 / time… |  |
| CVE-2026-98256 | REALTIME deadline rebasing on clock_settime + TFD_TIMER_CANCEL_ON_SET — the run-348 docum… |  |
| CVE-2026-98256 | run-378 | fixed in-tree — upfront ELF/PE/`PT_INTERP` validation + pre-allocated `fdtab_dup`/`sigtab_dup`/`pml4`, `de_thread` PID/VPID exchange + leader parentage adoption + `zap_group_threa… |
| CVE-2026-98258 | REALTIME deadline rebasing on clock_settime + TFD_TIMER_CANCEL_ON_SET — the run-348 docum… |  |
| CVE-2026-98260 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2026-98260 | process_vm+cfr+clock+affinity rung (310/311/326/227/221/203): process_vm — shared engine… | kernel/src/user.rs (process_vm + sys_process_vm_readv/writev + CfrSrc + sys_copy_file_range + sys_clock_settime + sys_fadvise64 + sys_sched_setaffinity), kernel/src/rtc.rs (set_wa… |
| CVE-2026-98260 | run-378 | fixed in-tree — upfront ELF/PE/`PT_INTERP` validation + pre-allocated `fdtab_dup`/`sigtab_dup`/`pml4`, `de_thread` PID/VPID exchange + leader parentage adoption + `zap_group_threa… |
| CVE-2026-98262 | AHCI command-header/PRDTL hardening — Command Header DW0 OR'd 1<<31 (a PRDT-DW3 bit) inst… |  |
| CVE-2026-98262 | run-587 | fixed in-tree — best-effort GHC.HR reset + BOHC handoff (OOS, wait BOS clear) before programming ports; CAP.SSS sets PxCMD.SUD + bounded link-up wait; DISK_SECTORS u64 + saturatin… |
| CVE-2026-98266 | run-541 | fixed in-tree — sound.rs card/PCM registry + static minor scheme; virtio-snd modern probe (PCM_INFO stream fold per HDA nid); dev_init mints controlC/pcmC nodes for probed streams… |
| CVE-2026-98266 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2026-98266 | run-588 | fixed in-tree — klib/src/snd_pcm.rs pure model (refine with first-value channel/rate choice, sw defaults, state machine, saturating delay/avail, 10 unit tests) + sound.rs ring eng… |
| CVE-2026-98271 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2026-98273 | run-396 | fixed in-tree — extended `touches_rsp_dest` across all 2-byte `0x0F` `RSP`-writing opcodes (`-> InsnClass::Stack`), classified `CLD`/`STD` and `WRFSBASE`/`WRGSBASE` as `Privileged… |
| CVE-2026-98300 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-98300 | rung-12 | fixed in-tree — build_tcp6 (checked_add lens, >u16 reject, zeroed checksum field before csum6 per CVE-2025-38432 discipline, zero->0xffff per RFC 8200 s8.1), ip6_demux (csum6 befo… |
| CVE-2026-98545 | run-386 | fixed in-tree — `mm::pmap(pa)` + `checked_add` in `msix_set`/`msix_cap`, header-type `bar_max` + 64-bit BAR bound + 256-bit `seen` bus bitmap in `pci::scan_bus`, `sectors_d(d)` +… |
| CVE-2026-98556 | run-384 | fixed in-tree — single-post `poll_once(0)` in `net_ctrl`, `qsz.is_power_of_two()` + `(phys >> 12) <= u32::MAX`, `slot < 4` ctrl gate, posted-descriptor bitmasks + bounded drains a… |
| CVE-2026-98558 | run-683 | fixed/protected in-tree — smp/IPI race class: callers BKL-serialized single-sender, early validation fixes wrong-target/self-IPI; livepatch/text-patching concurrency class: byte-a… |
| CVE-2026-98558 | run-683 | fixed/protected in-tree — smp/IPI race class: callers BKL-serialized single-sender, early validation fixes wrong-target/self-IPI; livepatch/text-patching concurrency class: byte-a… |
| CVE-2026-98595 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2026-98595 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2026-98621 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2026-98640 | nvdriver-m1 | implemented in-tree — scan selects only vendor 0x10de base-class 0x03 display functions; probe rejects I/O/64-bit/zero BAR0, requires memory decode, checked-adds [base,base+0xa04)… |
| CVE-2026-98640 | nvdriver-m1 | implemented in-tree — scan selects only vendor 0x10de base-class 0x03 display functions; probe rejects I/O/64-bit/zero BAR0, requires memory decode, checked-adds [base,base+0xa04)… |
| CVE-2026-98640 | nvdriver-m2-bar0 | implemented in-tree — type-00 BAR32 sizing with quiet command verification, fail-closed BAR/command restoration, power-of-two/natural-alignment/checked-end validation, full-apertu… |
| CVE-2026-98640 | nvdriver-m2-regio | implemented in-tree — Bar0Io requires the validated sized NVIDIA BAR0 type, enforces dword alignment and end bounds before volatile physmap access, uses checked base arithmetic, C… |
| CVE-2026-98640 | nvdriver-m2-timer | implemented in-tree — HostClock calibrated TSC monotonic_ns + round-up div_ceil delay_us busywait (degenerate <1MHz calibration rejected); GspSequencerIo implements nv_rs_core Seq… |
| CVE-2026-98655 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2026-98655 | run-373 | fixed in-tree — `cpu::init` arms `EFER.NXE` + `CR0.WP` (`0x10000`) pre-CR3; `PHYSMAP` 2 MiB leaves gain `NX`; `surgeon::enforce_wx` + `mm::set_kernel_range_prot` split PE sections… |
| CVE-2026-98726 | legacy BIOS boot rung: Multiboot2 front end — kernel also builds for x86_64-unknown-none… |  |
| CVE-2026-98726 | multi-namespace NVMe rung: identify-ctrl NN now .min(MAXNS=4) clamps a per-ns identify lo… |  |
| CVE-2026-98726 | multi-namespace NVMe rung: identify-ctrl NN now .min(MAXNS=4) clamps a per-ns identify lo… |  |
| CVE-2026-98727 | multi-namespace NVMe rung: identify-ctrl NN now .min(MAXNS=4) clamps a per-ns identify lo… |  |
| CVE-2026-98752 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98752 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98752 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98752 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98752 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98752 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98752 | vhangup(153) + console ctty re-acquire: the last unwired classic NR. uid!=0 EPERM (CAP_SY… |  |
| CVE-2026-98773 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98773 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98773 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98773 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98773 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98773 | run-678 | fixed/protected in-tree — CVE-2014-0196 n/a (no n_tty write/LECHO race machinery); CVE-2026-98752 and CVE-2026-98773 n/a (no tty_port shutdown or cdc-acm URB lifecycle); CVE-2023-… |
| CVE-2026-98788 | futex(202): FUTEX_WAIT/WAKE + real CHILD_CLEARTID (exit zeroes *ctid + futex-wakes = pthr… | all hits are requeue-PI and private-hash-pivot races — structurally absent: no PI/requeue ops (ENOSYS), no hash table to pivot (waiters live as WaitOn::Futex in TASKS), synchronou… |
| CVE-2026-98788 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-98788 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-98801 | run-393 | fixed in-tree — `SockO` option blob on all five sock structs with `sock_o_get`/`sock_o_mut` family dispatch; rewritten get/set tails matching Linux validation order (optlen<need E… |
| CVE-2026-98814 | nvme-passthrough rung (nvme-cli ABI): /dev/nvme0 controller char node (major 243, minted… |  |
| CVE-2026-98814 | run-385 | fixed in-tree — forced `PSDT = 0` and zeroed `MPTR` + `PRP2` in `nvme::passthrough`, gated `BAR1` on `bar & 6 == 4` in `nvme` & `e1000`, added checked/saturating NVMe sector math,… |
| CVE-2026-98814 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-98838 | run-387 | fixed in-tree — `checked_mul` `stride >= width` & `size >= stride * 4 * height` in `from_desc` + `fb_byte_len`, `scroll_rows` `self.size` bound, full `GRID.fill(BLANK)` on `alt_sc… |
| CVE-2026-98839 | tty stdin: IRQ1->scancode ring->line discipline->read(0)/poll(0)/FIONREAD, WaitOn::Stdin,… | bounded queues throughout: 256B canonical edit buffer + 4KiB ready queue, drop-on-full = Linux input discard; feed runs from the timer tick (printk is irq_save-safe, kill marks pe… |
| CVE-2026-98852 | ports-checksum | verbatim alignment ladder (odd-byte high position, u16 step, 4-byte word loop with deferred carry, OR-trick fold, odd-start byte swap), little-endian byte loads model C unaligned… |
| CVE-2026-98856 | run-396 | fixed in-tree — extended `touches_rsp_dest` across all 2-byte `0x0F` `RSP`-writing opcodes (`-> InsnClass::Stack`), classified `CLD`/`STD` and `WRFSBASE`/`WRGSBASE` as `Privileged… |
| CVE-2026-98861 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-98861 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-98861 | run-580 | addressed by construction for future wirings — the grace-period primitive now exists (callbacks fire only after all pre-existing readers exit; queue fixed at 32, -ENOMEM past full… |
| CVE-2026-98866 | CLONE_VM threads: shared address space via MM_REFS (pml4,users) ledger, exec_mmap-style d… | SELF-REVIEW CAUGHT two refcount-safety bugs pre-commit: mm_share silently dropped the ref when the (provably-unreachable) table was full — a shared pml4 would have freed under a l… |
| CVE-2026-98937 | perf_event_open(298): counting-mode subset — PERFS[8] objects behind FdKind::Perf; attr i… |  |
| CVE-2026-98983 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-98983 | credentials block + execveat (102/104-108/113-120/125/126/322): Task gains a real uid — s… |  |
| CVE-2026-98985 | pivot_root(155) + fsopen(430)/fsconfig(431)/fsmount(432) + quotactl_fd(443): pivot_root r… |  |
| CVE-2026-98985 | pivot_root(155) + fsopen(430)/fsconfig(431)/fsmount(432) + quotactl_fd(443): pivot_root r… |  |
| CVE-2026-98985 | run-371 | CVE-2026-43472 (`unshare(CLONE_NEWNS)` `unshare_fs()` transactional `fs_struct` handling), CVE-2026-99170 & CVE-2026-98988 (mount-namespace copy cover invariants — unpriv vector b… |
| CVE-2026-98985 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2026-98985 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2026-98987 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2026-98987 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2026-98988 | run-371 | CVE-2026-43472 (`unshare(CLONE_NEWNS)` `unshare_fs()` transactional `fs_struct` handling), CVE-2026-99170 & CVE-2026-98988 (mount-namespace copy cover invariants — unpriv vector b… |
| CVE-2026-98989 | pidfd rung (process-handle fds): pidfd_open NR 434 -> FdKind::Pidfd(pid) anon-fd (next_pi… | fd-confusion class (fixed in-run: Option<u8> OFD index would truncate >=256 -> aliased OFD 0 — every task past the cap got bogus std streams; u16 widen); abi-number class (fixed i… |
| CVE-2026-98992 | pidfd rung (process-handle fds): pidfd_open NR 434 -> FdKind::Pidfd(pid) anon-fd (next_pi… | fd-confusion class (fixed in-run: Option<u8> OFD index would truncate >=256 -> aliased OFD 0 — every task past the cap got bogus std streams; u16 widen); abi-number class (fixed i… |
| CVE-2026-98992 | pidfd rung (process-handle fds): pidfd_open NR 434 -> FdKind::Pidfd(pid) anon-fd (next_pi… | fd-confusion class (fixed in-run: Option<u8> OFD index would truncate >=256 -> aliased OFD 0 — every task past the cap got bogus std streams; u16 widen); abi-number class (fixed i… |
| CVE-2026-98992 | run-408 | my_uid == target.uid`) checks (allowing `uid != 0` to read/write root memory or clone root fds), `pidfd_open` and `pidfd_getfd` omitted mandatory `FD_CLOEXEC`, `process_vm` lacked… |
| CVE-2026-98994 | run-371 | CVE-2026-43472 (`unshare(CLONE_NEWNS)` `unshare_fs()` transactional `fs_struct` handling), CVE-2026-99170 & CVE-2026-98988 (mount-namespace copy cover invariants — unpriv vector b… |
| CVE-2026-98996 | Detached-mount API (open_tree 428 / move_mount 429 / fspick 433 / mount_setattr 442): FdK… |  |
| CVE-2026-98996 | Detached-mount API (open_tree 428 / move_mount 429 / fspick 433 / mount_setattr 442): FdK… |  |
| CVE-2026-98999 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-98999 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-98999 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-98999 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-98999 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-98999 | run-677 | fixed/protected in-tree — CVE-2026-63910 n/a/protected (no dma-buf tracepoint; fds publish only after the dma-buf OFD exists), CVE-2026-46215 n/a (no GEM_CHANGE_HANDLE), CVE-2026-… |
| CVE-2026-99016 | run-380 | fixed in-tree — `load_data_sels` restores `wrmsr(MSR_GS_BASE, t.gs_base)` after `cpu::load_gs(...)` whenever `t.gs_sel == 0` (fixing all ~20 Windows PE32+ `.exe` tests while prese… |
| CVE-2026-99053 | run-684 | fixed/protected in-tree — TCP retx/timer classes validated by controlled-wire proof (passive SYN-ACK retx ~1.01s, duplicate active final ACK verified); capacity/orphan classes bou… |
| CVE-2026-99077 | run-616 | checked N/A by construction — CVE-2026-99077 needs a route-exception cache (none in Rustux), CVE-2024-57974 needs a rehash window (linear scan under BKL), LKML socketless PMTU nee… |
| CVE-2026-99077 | run-616 | checked N/A by construction — CVE-2026-99077 needs a route-exception cache (none in Rustux), CVE-2024-57974 needs a rehash window (linear scan under BKL), LKML socketless PMTU nee… |
| CVE-2026-99077 | run-616 | checked N/A by construction — CVE-2026-99077 needs a route-exception cache (none in Rustux), CVE-2024-57974 needs a rehash window (linear scan under BKL), LKML socketless PMTU nee… |
| CVE-2026-99088 | ipv6/ndp/icmpv6 | no direct CVEs; frag-header CVEs reinforce the no-extension-headers/no-fragments design; hop==255 + solicited-dst + target==us enforced; pseudo-header csum validated (neg-zero res… |
| CVE-2026-99096 | run-520 | fixed in-tree — 13 new opcode arms in uring_run with upstream-verified layouts (addr2@8/off alias, flags@28 union, file_index@44, addr_len u16@44+pad3); all route to the audited f… |
| CVE-2026-99116 | TCP sockets: socket/bind/listen/connect/accept + stream send/recv over loopback | ISN = siphash(4-tuple,rdtsc,boot-key) per isn_key; accept mints a DISTINCT conn slot (no listener-clone UAF, 99116 class); listener keeps no stale conn errors (90138); data-offset… |
| CVE-2026-99137 | File handles (name_to_handle_at 303 / open_by_handle_at 304): struct file_handle ABI {byt… |  |
| CVE-2026-99139 | run-393 | fixed in-tree — `SockO` option blob on all five sock structs with `sock_o_get`/`sock_o_mut` family dispatch; rewritten get/set tails matching Linux validation order (optlen<need E… |
| CVE-2026-99170 | run-371 | CVE-2026-43472 (`unshare(CLONE_NEWNS)` `unshare_fs()` transactional `fs_struct` handling), CVE-2026-99170 & CVE-2026-98988 (mount-namespace copy cover invariants — unpriv vector b… |
| CVE-2026-99170 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2026-99170 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2026-99172 | POSIX message queues (mq_open 240 / mq_unlink 241 / mq_timedsend 242 / mq_timedreceive 24… |  |
| CVE-2026-99172 | POSIX message queues (mq_open 240 / mq_unlink 241 / mq_timedsend 242 / mq_timedreceive 24… |  |
| CVE-2026-99172 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-99172 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-99172 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-99172 | run-611 | fixed in-tree — IPC_INFO/MSG_INFO (msginfo, Rustux limits), MSG_STAT/ANY, SEM_INFO/STAT/ANY (seminfo), SHM_INFO/SHM_STAT/ANY (shminfo 5x longs 40B + shm_info usage), all ns-filter… |
| CVE-2026-99186 | run-374 | fixed in-tree — `cpu::init` probes `CPUID.(EAX=7,ECX=0)` (`max_leaf >= 7`) and arms `CR4.SMEP` (bit 20) + `CR4.UMIP` (bit 11); `+smep,+umip` enabled across `Makefile` QEMU targets… |
| CVE-2026-99201 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2026-99201 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2026-99201 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2026-99201 | run-565 | new leaves render only initialized counters/socket rows (no pointers, no hash-table order, no kernel addresses); parse_icmp requires len>=8 + valid checksum (CVE-2016-8399 class c… |
| CVE-2026-99201 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-99201 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-99201 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-99205 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2026-99205 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2026-99205 | run-561 | fixed/mitigated in-tree — Task.home_cpu + spawn placement to least-loaded allowed CPU + periodic 100 ms balance pass (one migration per pass, single bounded 224-slot scan, no-op w… |
| CVE-2026-99211 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2026-99211 | netlink rung (NETLINK_ROUTE): socket(AF_NETLINK=16, SOCK_RAW\ | user-oob-write class (fixed in-run: getsockname wrote 8B into a 4B socklen_t* — kernel->user stack overwrite); portid-stamp class (fixed in-run: reply nlmsg_pid = destination pid,… |
| CVE-2026-99223 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2026-99223 | keyctl trio (add_key 248 / request_key 249 / keyctl 250): a real keys/keyrings subsystem… |  |
| CVE-2026-99223 | run-407 | fixed in-tree — `ring_writable` + full `POS\ |
| CVE-2026-99227 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-99227 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-99231 | io_uring (io_uring_setup 425 / io_uring_enter 426 / io_uring_register 427): synchronous-c… |  |
| CVE-2026-99231 | run-562 | fixed in-tree — no heap request objects (fixed 8-slot pend table, SQE copied once at park), OFD-index + pipe-id guards on retry, slot cleared before -ECANCELED post, CQ full bumps… |
| CVE-2026-99231 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-99231 | waitid (247): the siginfo-reporting wait — idtype P_ALL/P_PID/P_PGID/P_PIDFD maps to wait… | kernel/src/user.rs (WaitId* WaitOn + WEXITED/WNOWAIT + waitid_report/collect/waitid + wake arms in child_change/exit_bookkeeping/setpgid), kernel/src/syscall.rs (dispatch 247, u32… |
| CVE-2026-99249 | run-382 | fixed in-tree — deferred `release_pidns()` to `Task::reap()` (matching Linux `release_task -> put_pid`); offloaded `PGRP_CONTS` (IRQ-masked), `KILL_CONTS`, `SIGQ_CONTS`, and `PROC… |
| CVE-2026-99249 | run-609 | fixed in-tree — getpgrp/getpgid/getsid via pid_val_in_viewer (0 for outside leaders), setsid returns caller-visible id, setpgid/kill(-pgid)/wait4(-pgid)/waitid translate via vpid_… |
| CVE-2026-99249 | run-609 | fixed in-tree — getpgrp/getpgid/getsid via pid_val_in_viewer (0 for outside leaders), setsid returns caller-visible id, setpgid/kill(-pgid)/wait4(-pgid)/waitid translate via vpid_… |
| CVE-2026-99249 | run-657 | zap_pid_ns freezable-wait and cgroup-freezer exiting-task stalls — N/A by construction: no freezer, no zap wait; init waitpid(-1)-reaps adopted orphans promptly, kernel change onl… |
| CVE-2026-99249 | run-657 | zap_pid_ns freezable-wait and cgroup-freezer exiting-task stalls — N/A by construction: no freezer, no zap wait; init waitpid(-1)-reaps adopted orphans promptly, kernel change onl… |
| CVE-2026-99250 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-99250 | run-638 | all N/A by construction — no NBCON console kthreads (synchronous polled UART/fbcon under BKL/irqsave), no console list/handover/SRCU (single static Console fan-out), no ftrace/tra… |
| CVE-2026-99281 | run-688 | not-applicable by architecture + protected in-tree — CVE-2026-143711 class (tun NAPI receive queue unbounded growth to memory-exhaustion DoS): the rustux tun queue is a fixed-cap… |
| CVE-2026-99336 | memfd rung (anon files + sealing): memfd_create NR 319 mints an O_RDWR Ram-backed VFile b… | kernel/src/user.rs (VFile fields + mint + fcntl arms + 3 write gates + link suffix), kernel/src/syscall.rs (NR 319), kernel/user/memfdtest.c, Makefile |
| CVE-2026-99370 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2026-99370 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2026-99414 | run-624 | N/A by construction — the diff only changes which permission bits the packager records in the cpio archive; no kernel code, no filename handling, no new mode surface (0644/0755/06… |
| CVE-2026-99463 | brk/mmap/munmap/mprotect: per-task VMA table + eager zeroed pages | VMA == ranges[] entry: gate, first-fit, and teardown share one truth, so a mapped page can never escape the syscall pointer gate; first-fit scans holes between entries (freed VA i… |
| CVE-2026-99463 | physmap rung: supervisor mirror of all phys RAM at PML4 slot 256 (0xFFFF_8000_0000_0000)… | PRESENT\ |
| CVE-2026-99473 | memfd rung (anon files + sealing): memfd_create NR 319 mints an O_RDWR Ram-backed VFile b… | kernel/src/user.rs (VFile fields + mint + fcntl arms + 3 write gates + link suffix), kernel/src/syscall.rs (NR 319), kernel/user/memfdtest.c, Makefile |
| CVE-2026-99498 | run-396 | fixed in-tree — extended `touches_rsp_dest` across all 2-byte `0x0F` `RSP`-writing opcodes (`-> InsnClass::Stack`), classified `CLD`/`STD` and `WRFSBASE`/`WRGSBASE` as `Privileged… |
| CVE-2026-99507 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2026-99507 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2026-99507 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2026-99514 | run-503 | fixed in-tree — VERSION→5, LL_FS_KNOWN bits 0..=15, IOCTL_DEV in LL_FILE_RIGHTS/out of LL_DIR_ONLY; sys_ioctl hook_file_ioctl equivalent (ofd_is_device: Stdin/Console/Tun/Dev-S_IF… |
| CVE-2026-99514 | run-627 | CVE-2026-99514 N/A by construction — no release_inode/sb_delete/inode_refs/landlock_superblock in kernel/src (flat ruleset store, no superblock refcount model, single-CPU IF-maske… |
| CVE-2026-99514 | run-627 | CVE-2026-99514 N/A by construction — no release_inode/sb_delete/inode_refs/landlock_superblock in kernel/src (flat ruleset store, no superblock refcount model, single-CPU IF-maske… |
| CVE-2026-99514 | run-627 | CVE-2026-99514 N/A by construction — no release_inode/sb_delete/inode_refs/landlock_superblock in kernel/src (flat ruleset store, no superblock refcount model, single-CPU IF-maske… |
| CVE-2026-99528 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-99528 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-99528 | run-610 | all N/A by construction — CVE-2026-99201: no rhashtable, no hashed net pointers; /proc/net/netlink exposes only synthetic slot ids (i+1), never a kernel address, now additionally… |
| CVE-2026-99563 | run-372 | fixed in-tree — broadcast-while-possible in both wakers (dead/fin resolve ALL, rxl drains per-task disjoint ranges), `wait_deadline` clear parity with unix_wake_accept, `len==0→0`… |
| CVE-2026-99566 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2026-99566 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2026-99566 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2026-99567 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2026-99567 | ports-assoc-array | both fixes verified present: extraction byte-identical to torvalds/master (post-revert final form); v7.4-rc3 refactor reintroduces CVE-2026-99566 window — correctly NOT tracked |
| CVE-2026-99568 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2026-99568 | run-575 | ported in-tree — ports/lib-bitmap-str (record→diff→gate, 1782/1782 exact, gate passed size 2.9x) + klib::bitmap_str adopted (zero unsafe, PrintWindow sink, caller scratch, -ENOMEM… |
| CVE-2026-99571 | NVMe storage rung: nvme.rs — PCI MMIO probe (1b36:0010, QEMU's newer id; 0004 fallback),… |  |
| CVE-2026-99579 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-99579 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-99579 | run-573 | NOEXEC_SEAL EINVAL); NOEXEC_SEAL births seals 0x20 alone + mode 0666 (plain 0777); F_ADD_SEALS(EXEC) lands 0x3e (drags SHRINK\ |
| CVE-2026-99580 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2026-99580 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2026-99580 | run-570 | cve.now MCP unavailable in this subagent — needs_validation for the MCP check itself; web sweep: CVE-2021-47461 class closed by single-CPU serialized syscalls under the BKL (no co… |
| CVE-2026-99595 | ports-sched-eevdf | distilled flat model documented: single cfs_rq, no groups/PELT/migration/bandwidth/delayed-dequeue/buddies/protect-slice; timeline = (deadline, insertion-seq) order, rbtree in-ord… |
| CVE-2026-99596 | nvme-passthrough rung (nvme-cli ABI): /dev/nvme0 controller char node (major 243, minted… |  |
| CVE-2026-99596 | nvme-passthrough rung (nvme-cli ABI): /dev/nvme0 controller char node (major 243, minted… |  |
| CVE-2026-99596 | run-385 | fixed in-tree — forced `PSDT = 0` and zeroed `MPTR` + `PRP2` in `nvme::passthrough`, gated `BAR1` on `bar & 6 == 4` in `nvme` & `e1000`, added checked/saturating NVMe sector math,… |
| CVE-2026-99596 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-99596 | run-586 | reset-failure class (CVE-2026-143288 nvme-loop reset-fail UAF — n/a, fabrics/loop target; the local lesson still applies: reset() returns false on a refused step and never frees q… |
| CVE-2026-99603 | run-368 | fixed in-tree — wake_tcp_recv+epoll_edge+wake_pollers on shutdown RD arm (ENOTCONN-proof placement), parent cleared at accept-mint, listener close sweeps whole accept queue parent… |
| CVE-2026-99607 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-99607 | run-605 | fixed in-tree — real sync family + writeback policy (bg 4 / throttle 7 blocks, expire 500 ticks @100Hz, deferred flush from timer tick), engine flush per transport, partial-sector… |
| CVE-2026-99616 | File handles (name_to_handle_at 303 / open_by_handle_at 304): struct file_handle ABI {byt… |  |
| CVE-2026-99616 | File handles (name_to_handle_at 303 / open_by_handle_at 304): struct file_handle ABI {byt… |  |
| CVE-2026-99645 | nvdriver-m2-dma | implemented in-tree — dma::Backend/CpuAccessBackend/SystemMemoryBackend over buddy frames; Backend token generation checked, mapped backing refuses release, CPU copies bounds-chec… |
| CVE-2026-99645 | ports-buddy | merge/split/type-accounting faithful to master 28a23309c incl. the buddy_pfn-written-even-when-invalid subtlety; harness scope documented: no rmqueue_fallback, single zone, pagebl… |
| CVE-2026-99652 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2026-99652 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2026-99658 | openat2+process_mrelease rung (437/448): sys_openat2 reads the 24B open_how {flags,mode,r… | kernel/src/user.rs (canon_beneath + fd_openat2 + fd_process_mrelease), kernel/src/syscall.rs (NR 437/448 + sys_openat2), kernel/user/oa2test.c, Makefile, lstest.S floor 60->61 |
| CVE-2026-99658 | openat2+process_mrelease rung (437/448): sys_openat2 reads the 24B open_how {flags,mode,r… | kernel/src/user.rs (canon_beneath + fd_openat2 + fd_process_mrelease), kernel/src/syscall.rs (NR 437/448 + sys_openat2), kernel/user/oa2test.c, Makefile, lstest.S floor 60->61 |
| CVE-2026-99682 | ext-family + virtio-blk rung: ext3/ext4 read support in ext2.rs — incompat whitelist (JOU… |  |
| CVE-2026-99682 | ext-family + virtio-blk rung: ext3/ext4 read support in ext2.rs — incompat whitelist (JOU… |  |
| CVE-2026-99695 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2026-99695 | xattr-family rung (188-199): XATTRS[48] global name->value table keyed by vfile slot — {n… | stale-attr inheritance class (xattr_purge on slot death — proven by unlink->recreate->ENODATA); metadata OOB classes (CVE-2018-12233 JFS ea_get, CVE-2023-54125 ntfs3, CVE-2026-996… |
| CVE-2026-99699 | ports-buddy | merge/split/type-accounting faithful to master 28a23309c incl. the buddy_pfn-written-even-when-invalid subtlety; harness scope documented: no rmqueue_fallback, single zone, pagebl… |
| CVE-2026-99699 | run-399 | fixed in-tree — clamped `map_gib` to `[4, 131_072]` GiB, rounded `reserved` spans outward to `PAGE` across `32` segments, added `BUDDY_FREE_MAGIC ^ order` free-canaries + `+0`/`+8… |
| CVE-2026-99703 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2026-99703 | mremap+madvise+mincore rung (25/28/27): sys_mremap — MAYMOVE/FIXED EINVAL ladder, uncommi… |  |
| CVE-2026-99725 | run-393 | fixed in-tree — `SockO` option blob on all five sock structs with `sock_o_get`/`sock_o_mut` family dispatch; rewritten get/set tails matching Linux validation order (optlen<need E… |
| CVE-2026-99739 | `tmpfs`/`ramfs` | **fixed in-tree (99741 class)** — remount is an overlay over the mount's current ceilings (`parse_opts_from`), a flag-only remount keeps them; **n/a to mechanism** for the rest —… |
| CVE-2026-99739 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2026-99739 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2026-99741 | `tmpfs`/`ramfs` | **fixed in-tree (99741 class)** — remount is an overlay over the mount's current ceilings (`parse_opts_from`), a flag-only remount keeps them; **n/a to mechanism** for the rest —… |
| CVE-2026-99741 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2026-99741 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2026-99742 | `tmpfs`/`ramfs` | **fixed in-tree (99741 class)** — remount is an overlay over the mount's current ceilings (`parse_opts_from`), a flag-only remount keeps them; **n/a to mechanism** for the rest —… |
| CVE-2026-99742 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2026-99742 | tmpfs-ramfs rung (team, issue 82) | fixed in-tree (99741 class) — first remount impl re-parsed empty data to defaults, so a flag-only remount silently reset a small tmpfs to half-of-RAM; remount is now an overlay ov… |
| CVE-2026-99798 | run-596 | fixed in-tree — 16 new uring_run arms with Linux field validation (host io_uring.h 6.8 + in-tree 6.9+ numbers); TIMEOUT -ETIME / TIMEOUT_REMOVE -ENOENT / LINK_TIMEOUT -ECANCELED s… |
| CVE-2026-99798 | run-596 | fixed in-tree — 16 new uring_run arms with Linux field validation (host io_uring.h 6.8 + in-tree 6.9+ numbers); TIMEOUT -ETIME / TIMEOUT_REMOVE -ENOENT / LINK_TIMEOUT -ECANCELED s… |
| CVE-2026-99800 | run-596 | fixed in-tree — 16 new uring_run arms with Linux field validation (host io_uring.h 6.8 + in-tree 6.9+ numbers); TIMEOUT -ETIME / TIMEOUT_REMOVE -ENOENT / LINK_TIMEOUT -ECANCELED s… |
| CVE-2026-99800 | run-596 | fixed in-tree — 16 new uring_run arms with Linux field validation (host io_uring.h 6.8 + in-tree 6.9+ numbers); TIMEOUT -ETIME / TIMEOUT_REMOVE -ENOENT / LINK_TIMEOUT -ECANCELED s… |
| CVE-2026-99843 | run-613 | fixed in-tree — real capability model (K1): five sets + securebits/keep-caps, capget/capset with versioned header, exec recalculation recorded on host (root exec keeps P masked by… |
| CVE-2026-99843 | run-613 | fixed in-tree — real capability model (K1): five sets + securebits/keep-caps, capget/capset with versioned header, exec recalculation recorded on host (root exec keeps P masked by… |
| CVE-2026-99843 | run-613 follow-up | fixed in-tree — upstream security/commoncap.c root_uid = make_kuid(old->user_ns, 0); fs/proc/array.c render_cap_t seq_put_hex_ll width 16 (linux-ref v7.4-rc3) |
| CVE-2026-99843 | run-613 follow-up | fixed in-tree — upstream security/commoncap.c root_uid = make_kuid(old->user_ns, 0); fs/proc/array.c render_cap_t seq_put_hex_ll width 16 (linux-ref v7.4-rc3) |
| CVE-2026-99844 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2026-99844 | run-606 | CVE-2026-98985 / CVE-2026-99170 / CVE-2026-98987 / CVE-2026-99844 (mount-ns family — N/A or already closed in the reviewed base; no matching live shape in the diff) + CVE-2024-216… |
| CVE-2026-99850 | run-499 | fixed in-tree — ABI v1 surface both ABIs (nr445 collision: surgeon test hook moved to nr400); LANDLOCKS[16] ruleset table {handled_fs ABI-v1 bits only, rules[16] PATH_BENEATH, ref… |
| CVE-2026-99924 | nvdriver-m1 | implemented in-tree — scan selects only vendor 0x10de base-class 0x03 display functions; probe rejects I/O/64-bit/zero BAR0, requires memory decode, checked-adds [base,base+0xa04)… |
| CVE-2026-99924 | nvdriver-m2-bar0 | implemented in-tree — type-00 BAR32 sizing with quiet command verification, fail-closed BAR/command restoration, power-of-two/natural-alignment/checked-end validation, full-apertu… |
| CVE-2026-99924 | nvdriver-m2-regio | implemented in-tree — Bar0Io requires the validated sized NVIDIA BAR0 type, enforces dword alignment and end bounds before volatile physmap access, uses checked base arithmetic, C… |
| CVE-2026-99924 | nvdriver-m2-timer | implemented in-tree — HostClock calibrated TSC monotonic_ns + round-up div_ceil delay_us busywait (degenerate <1MHz calibration rejected); GspSequencerIo implements nv_rs_core Seq… |
| CVE-2026-99959 | run-521 | fixed in-tree — 5 new opcode arms in uring_run with upstream-verified layouts (addr2@8 value ptr, xattr_flags@28==rwf with GET-variant zero requirement, addr3@48 path resolved AT_… |
