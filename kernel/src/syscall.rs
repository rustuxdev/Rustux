//! SYSCALL/SYSRET path: the ring-3 <-> ring-0 boundary.
//!
//! SYSCALL itself does NOT save or switch rsp, so the entry stub's
//! first act is swapping to a dedicated kernel stack. It then
//! marshals the Linux syscall ABI (nr=rax, args rdi/rsi/rdx) into a
//! Rust call, restores the user registers sysretq needs (rcx=rip,
//! r11=rflags), and returns.
//!
//! user_enter drops to ring 3 via iretq after saving a kernel frame;
//! sys_exit unwinds that frame (user_terminate) so control returns to
//! the caller of user::run — a one-shot process model until a real
//! task scheduler exists.

use crate::{elf, log, user};
use core::arch::global_asm;

/// Kernel stack top for the CURRENT task's syscall entries, per cpu.
/// SYSCALL doesn't touch TSS.rsp0, so the entry stub loads this
/// explicitly — and since SYSCALL provides no scratch register at
/// all, the cpu discrimination happens in the LSTAR MSR itself: each
/// cpu's init_syscall points it at a per-cpu stub that hardcodes its
/// own slot index (the asm below). Two cpus in syscall entries
/// concurrently MUST NOT share these statics — that is the whole
/// point of the AP-dispatch program. TSS.rsp0 separately serves
/// interrupts arriving while CPL=3.
#[no_mangle]
static mut CUR_KSTACK: [u64; 9] = [0; 9];

/// Where the stub stashes the user rsp for the return leg, per cpu.
#[no_mangle]
static mut USER_RSP: [u64; 9] = [0; 9];
/// Kernel rsp/cr3 saved by user_enter, restored by user_terminate —
/// per cpu: each cpu's scheduler saves/unwinds its own continuation.
#[no_mangle]
static mut KSP: [u64; 9] = [0; 9];
#[no_mangle]
static mut KCR3: [u64; 9] = [0; 9];

// The asm indexes these arrays with hardcoded slot constants —
// the count must match smp's cpu slots exactly.
const _: () = assert!(crate::smp::WORK_SLOTS == 9);

/// Point the entry stub at `top` — the current task's private kernel
/// stack, on THIS cpu. Called by user::run immediately before each
/// ring-3 entry; the per-cpu array makes concurrent entries on
/// different cpus sound.
pub fn set_kstack(top: u64) {
    // SAFETY: written only by the cpu's own scheduler context before
    // that cpu's ring-3 entries; slot is clamped in-range.
    unsafe { (*core::ptr::addr_of_mut!(CUR_KSTACK))[crate::cpu::cpu_slot()] = top };
}

global_asm!(
    "
    // Per-cpu entry stubs: SYSCALL hands control with rsp still on
    // the user stack and no register free — the ONLY race-free cpu
    // discrimination available is the entry address itself, so each
    // cpu's LSTAR points at its own stub (slot hardcoded in the
    // byte offsets), which stashes user-rsp, loads this cpu's kstack,
    // and starts the iret frame's ss/rsp pushes before joining the
    // shared body.
    .globl syscall_entry_0
syscall_entry_0:
    mov qword ptr [rip + USER_RSP + 0], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 0]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 0]
    jmp syscall_entry_body

    .globl syscall_entry_1
syscall_entry_1:
    mov qword ptr [rip + USER_RSP + 8], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 8]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 8]
    jmp syscall_entry_body

    .globl syscall_entry_2
syscall_entry_2:
    mov qword ptr [rip + USER_RSP + 16], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 16]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 16]
    jmp syscall_entry_body

    .globl syscall_entry_3
syscall_entry_3:
    mov qword ptr [rip + USER_RSP + 24], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 24]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 24]
    jmp syscall_entry_body

    .globl syscall_entry_4
syscall_entry_4:
    mov qword ptr [rip + USER_RSP + 32], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 32]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 32]
    jmp syscall_entry_body

    .globl syscall_entry_5
syscall_entry_5:
    mov qword ptr [rip + USER_RSP + 40], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 40]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 40]
    jmp syscall_entry_body

    .globl syscall_entry_6
syscall_entry_6:
    mov qword ptr [rip + USER_RSP + 48], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 48]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 48]
    jmp syscall_entry_body

    .globl syscall_entry_7
syscall_entry_7:
    mov qword ptr [rip + USER_RSP + 56], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 56]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 56]
    jmp syscall_entry_body

    .globl syscall_entry_8
syscall_entry_8:
    mov qword ptr [rip + USER_RSP + 64], rsp
    mov rsp, qword ptr [rip + CUR_KSTACK + 64]
    and rsp, -16               // kstack top is 16-aligned; belt&braces
    push 0x2b                  // ss
    push qword ptr [rip + USER_RSP + 64]
    jmp syscall_entry_body

syscall_entry_body:
    push r11                   // rflags
    push 0x33                  // cs
    push rcx                   // rip
    push rax                   // ctx.rax = nr (handler overwrites w/ ret)
    push rcx                   // ctx.rcx = cpu-saved rip (user rcx = rip)
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11                   // ctx.r11 = user rflags value
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov rcx, rsp               // arg: &mut UCtx (Windows x64 ABI)
    cld
    call handle_syscall
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    // Guard `sysretq` against non-canonical/kernel RIP (`CVE-2012-0217` /
    // `CVE-2014-4699`), non-64-bit CS (compat `execve`), or `RFLAGS.TF`:
    // `[rsp + 0]` is `ctx.rax` (not yet popped), `[rsp + 8..+48]` is the
    // 5-qword iret frame `[rip][cs][rflags][rsp][ss]`.
    mov rax, qword ptr [rsp + 8]
    shr rax, 47
    jnz .Lsyscall_iret
    cmp qword ptr [rsp + 16], 0x33
    jne .Lsyscall_iret
    test qword ptr [rsp + 24], 0x100
    jnz .Lsyscall_iret
    pop rax                    // ctx.rax = the return value
    pop rcx                    // frame rip — canonical lower-half proven
    add rsp, 8                 // skip cs slot
    pop r11                    // frame rflags
    pop rsp                    // back to the user stack
    sysretq
.Lsyscall_iret:
    or qword ptr [rsp + 16], 3 // force RPL=3 on CS
    or qword ptr [rsp + 40], 3 // force RPL=3 on SS
    pop rax                    // ctx.rax = return value; rcx & r11 intact
    iretq

    .globl int80_entry
int80_entry:
    // ia32 compat syscall vector. The CPU pushed the privilege frame
    // [eip][cs][eflags][esp][ss] onto TSS.rsp0's stack (INTR_STACK,
    // not the task kstack); nr is in eax. Rebuild the full UCtx on
    // the task's kstack — same shape syscall_entry makes — copying
    // the frame down with push [rax+n] so NO user GPR is clobbered
    // (ia32 code may hold live state in r8-r15 via REX). iretq to
    // return — never sysretq, which cannot load a compat CS.
    push rax                     // save user eax (nr) below the frame
    // Per-cpu CUR_KSTACK: the cpu switched us onto ITS INTR_STACK
    // already, so rcx/rdx are saveable here and rdmsr TSC_AUX gives
    // the slot. The pops restore the exact pre-indexing stack layout,
    // so every frame offset below matches the UP original.
    push rcx
    push rdx
    mov ecx, 0xc0000103          // IA32_TSC_AUX
    rdmsr                        // eax = cpu slot (zero-extended)
    lea rdx, [rip + CUR_KSTACK]
    mov rdx, [rdx + rax*8]
    mov rax, rdx
    pop rdx
    pop rcx
    and rax, -16                 // kstack top is 16-aligned; belt&braces
    xchg rax, rsp                // rsp=kstack, rax=&saved-eax/frame
    push qword ptr [rax + 40]    // user ss
    push qword ptr [rax + 32]    // user esp
    push qword ptr [rax + 24]    // user eflags
    push qword ptr [rax + 16]    // user cs (the compat CS)
    push qword ptr [rax + 8]     // user eip
    push qword ptr [rax]         // ctx.rax = user eax = nr
    push rcx                     // ctx.rcx = ia32 a2
    push rdx                     // a3
    push rsi                     // a4
    push rdi                     // a5
    push r8
    push r9
    push r10
    push r11
    push rbx                     // ctx.rbx = ia32 a1
    push rbp                     // a6
    push r12
    push r13
    push r14
    push r15
    mov rcx, rsp                 // arg: &mut UCtx (Windows x64 ABI)
    cld
    call handle_int80
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax                      // ctx.rax = the return value
    iretq                        // frame cs restores compat mode

    .globl sched_launch
sched_launch:
    // First scheduler entry. Windows x64 args: rcx = &UCtx,
    // rdx = pml4. Saves the kernel context the last task's exit
    // unwinds to — Windows callee-saves rbx,rbp,rdi,rsi,r12-r15 and
    // the caller may hold live pointers in rdi/rsi across this call.
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    // Per-cpu KSP/KCR3: each cpu's scheduler saves its own unwind
    // continuation. rcx/rdx carry the sched_iret args, so the TSC_AUX
    // read is bracketed and r8/r9 (caller-saved, dead here) index.
    push rcx
    push rdx
    mov ecx, 0xc0000103          // IA32_TSC_AUX
    rdmsr                        // eax = cpu slot
    mov r8, rax
    pop rdx
    pop rcx
    mov rax, cr3
    lea r9, [rip + KCR3]
    mov [r9 + r8*8], rax
    lea r9, [rip + KSP]
    mov [r9 + r8*8], rsp
    // Diverge into the picked task — NOT a fall-through into
    // kframe_yield: that tail reads the KF_NEXT transit (never
    // seeded here) and would launch whatever TASKS[0] happens to
    // be, panicking once slot 0 is reaped.
    jmp sched_iret
    .globl kframe_yield
kframe_yield:
    // WINDOWS x64 ABI (uefi target): rcx = &mut cur.kf_sp,
    // rdx = pre-picked next task index. Push callee-saved; the
    // image + return chain stay on this kstack untouched
    // (everything below executes deeper). The initial direction
    // calls kf_post_yield and never comes back; the resumed
    // direction is entered by kframe_restore popping the image
    // and ret-ing into the caller of this fn.
    push rbp
    push rbx
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    // Per-cpu KF_KFP: kframe_yield is entered with no live argument
    // registers (the ABI comment above is aspirational — the transit
    // statics exist precisely because rcx/rdx carry nothing), so the
    // TSC_AUX read is free after the callee-saved pushes.
    mov ecx, 0xc0000103          // IA32_TSC_AUX
    rdmsr                        // eax = cpu slot
    lea rdx, [rip + KF_KFP]
    mov rdx, [rdx + rax*8]       // this cpu's transit pointer
    mov qword ptr [rdx], rsp
    sub rsp, 8               // 16-align for the call (8 pushes kept parity)
    call kf_post_yield
    // unreachable in both directions (see the Rust side).
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbx
    pop rbp
    ret

    .globl kframe_restore
kframe_restore:
    // rcx = a suspended task's kf_sp — adopt its kernel frame.
    mov rsp, rcx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbx
    pop rbp
    ret

    // Fall into sched_iret — rcx/rdx still carry the arguments.
    .globl sched_iret
sched_iret:
    // The single resume path for every switch: adopt the target
    // task's page table, pop its saved GPRs, iretq into its frame.
    mov cr3, rdx
    mov rsp, rcx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    or qword ptr [rsp + 8], 3  // force RPL=3 on CS (iret #GP guard)
    or qword ptr [rsp + 32], 3 // force RPL=3 on SS
    iretq

    .globl user_terminate
user_terminate:
    // Called from sys_exit while on the syscall stack. Unwind to the
    // frame user_enter saved: kernel page table, kernel stack, the
    // callee-saved set, then return to user::run's caller.
    // Per-cpu KSP/KCR3: this path never returns to its caller, so
    // rcx/rdx are dead and rdmsr indexing is free.
    mov ecx, 0xc0000103          // IA32_TSC_AUX
    rdmsr                        // eax = cpu slot
    lea rdx, [rip + KCR3]
    mov rcx, [rdx + rax*8]
    lea rdx, [rip + KSP]
    mov rdx, [rdx + rax*8]
    mov cr3, rcx
    mov rsp, rdx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret
"
);

unsafe extern "win64" {
    fn user_terminate() -> !;
    fn syscall_entry_0();
    fn syscall_entry_1();
    fn syscall_entry_2();
    fn syscall_entry_3();
    fn syscall_entry_4();
    fn syscall_entry_5();
    fn syscall_entry_6();
    fn syscall_entry_7();
    fn syscall_entry_8();
    fn kframe_yield();
    fn kframe_restore(sp: u64) -> !;
    fn int80_entry();
    /// Resume a task ctx: cr3 = pml4, rsp = ctx, pop GPRs, iretq.
    /// Never returns — the caller's stack is abandoned.
    pub fn sched_iret(ctx: *const user::UCtx, pml4: u64) -> !;
    /// First scheduler entry — saves the kernel continuation the
    /// final exit unwinds to. Returns only via user_terminate.
    pub fn sched_launch(ctx: *const user::UCtx, pml4: u64);
}

/// Address the LSTAR MSR should point at — the PER-CPU stub for the
/// calling cpu. SYSCALL gives no scratch register, so the cpu
/// discrimination must be the entry address itself: stub N hardcodes
/// slot N's CUR_KSTACK/USER_RSP indexing before joining the shared
/// body. Callers invoke this on their own cpu (BSP launch, each AP's
/// ap_entry), so cpu_slot() picks correctly.
pub fn entry_addr() -> u64 {
    entry_tbl()[crate::cpu::cpu_slot()]
}

/// Boot-proof accessor: the stub address cpu `slot`'s LSTAR should
/// hold — the per-slot table entry without the cpu_slot() indirection.
pub fn stub_addr(slot: usize) -> u64 {
    entry_tbl()[slot]
}

fn entry_tbl() -> [u64; 9] {
    [
        syscall_entry_0 as *const () as u64,
        syscall_entry_1 as *const () as u64,
        syscall_entry_2 as *const () as u64,
        syscall_entry_3 as *const () as u64,
        syscall_entry_4 as *const () as u64,
        syscall_entry_5 as *const () as u64,
        syscall_entry_6 as *const () as u64,
        syscall_entry_7 as *const () as u64,
        syscall_entry_8 as *const () as u64,
    ]
}

/// Address the IDT's int 0x80 gate should point at.
pub fn int80_addr() -> u64 {
    int80_entry as *const () as u64
}

/// Unwind to the kernel frame sched_launch saved — the last task's
/// exit path back to main. Never returns to its caller's frame.
pub fn terminate() -> ! {
    unsafe { user_terminate() }
}

// Linux syscall numbers.
const NR_READ: u64 = 0;
const NR_WRITE: u64 = 1;
const NR_OPEN: u64 = 2;
const NR_CLOSE: u64 = 3;
const NR_SIGACTION: u64 = 13;
const NR_SIGRETURN: u64 = 15;
const NR_PIPE: u64 = 22;
const NR_MMAP: u64 = 9;
const NR_MPROTECT: u64 = 10;
const NR_MUNMAP: u64 = 11;
const NR_MREMAP: u64 = 25;
const NR_MADVISE: u64 = 28;
const NR_MINCORE: u64 = 27;
const NR_SWAPON: u64 = 167;
const NR_SWAPOFF: u64 = 168;
const NR_BRK: u64 = 12;
const NR_RT_SIGPROCMASK: u64 = 14;
const NR_LSEEK: u64 = 8;
const NR_DUP: u64 = 32;
const NR_DUP2: u64 = 33;
const NR_GETPID: u64 = 39;
const NR_FORK: u64 = 57;
const NR_EXECVE: u64 = 59;
const NR_EXIT: u64 = 60;
const NR_WAIT4: u64 = 61;
const NR_KILL: u64 = 62;
const NR_GETPPID: u64 = 110;
const NR_PIPE2: u64 = 293;
const NR_GETDENTS: u64 = 217;
const NR_NEWFSTATAT: u64 = 262;
const NR_STATX: u64 = 332;
const NR_POLL: u64 = 7;
const NR_SOCKET: u64 = 41;
const NR_CONNECT: u64 = 42;
const NR_ACCEPT: u64 = 43;
const NR_SENDTO: u64 = 44;
const NR_RECVFROM: u64 = 45;
const NR_SENDMSG: u64 = 46;
const NR_RECVMSG: u64 = 47;
const NR_SOCKETPAIR: u64 = 53;
const NR_SETSOCKOPT: u64 = 54;
const NR_SENDMMSG: u64 = 307;
const NR_RECVMMSG: u64 = 299;
const NR_SHUTDOWN: u64 = 48;
const NR_BIND: u64 = 49;
const NR_LISTEN: u64 = 50;
const NR_GETSOCKNAME: u64 = 51;
const NR_GETPEERNAME: u64 = 52;
const NR_READV: u64 = 19;
const NR_WRITEV: u64 = 20;
const NR_IOCTL: u64 = 16;
const NR_NANOSLEEP: u64 = 35;
const NR_UNAME: u64 = 63;
const NR_GETTIMEOFDAY: u64 = 96;
const NR_GETUID: u64 = 102;
const NR_GETGID: u64 = 104;
const NR_GETEUID: u64 = 107;
const NR_GETEGID: u64 = 108;
const NR_ARCH_PRCTL: u64 = 158;
const NR_GETTID: u64 = 186;
const NR_FUTEX: u64 = 202;
const NR_SET_TID_ADDRESS: u64 = 218;
const NR_CLOCK_GETTIME: u64 = 228;
const NR_CLOCK_NANOSLEEP: u64 = 230;
const NR_EXIT_GROUP: u64 = 231;
const NR_SET_ROBUST_LIST: u64 = 273;
const NR_PRLIMIT64: u64 = 302;
const NR_GETRANDOM: u64 = 318;
const NR_MEMFD_CREATE: u64 = 319;
const NR_PIDFD_OPEN: u64 = 434;
const NR_PIDFD_SEND_SIGNAL: u64 = 424;
const NR_PIDFD_GETFD: u64 = 438;
const NR_CLONE3: u64 = 435;
const NR_CLOSE_RANGE: u64 = 436;
const NR_EPOLL_PWAIT2: u64 = 441;
const NR_OPENAT2: u64 = 437;
const NR_PROCESS_MRELEASE: u64 = 448;
const NR_FUTEX_WAITV: u64 = 449;
const NR_FCHMODAT2: u64 = 452;
const NR_FUTEX_WAKE: u64 = 454;
const NR_FUTEX_WAIT: u64 = 455;
const NR_FUTEX_REQUEUE: u64 = 456;
const NR_MEMBARRIER: u64 = 324;
const NR_MLOCK: u64 = 149;
const NR_MUNLOCK: u64 = 150;
const NR_MLOCKALL: u64 = 151;
const NR_MUNLOCKALL: u64 = 152;
const NR_MLOCK2: u64 = 325;
const NR_PROCESS_MADVISE: u64 = 440;
const NR_CACHESTAT: u64 = 451;
const NR_MSEAL: u64 = 462;
const NR_RSEQ: u64 = 334;
const NR_SENDFILE: u64 = 40;
const NR_STAT: u64 = 4;
const NR_FSTAT: u64 = 5;
const NR_LSTAT: u64 = 6;
const NR_ACCESS: u64 = 21;
const NR_SCHED_YIELD: u64 = 24;
const NR_UMASK: u64 = 95;
const NR_SYSINFO: u64 = 99;
const NR_TIMES: u64 = 100;
const NR_TIME: u64 = 201;
const NR_GETRUSAGE: u64 = 98;
const NR_STATFS: u64 = 137;
const NR_FSTATFS: u64 = 138;
const NR_PRCTL: u64 = 157;
const NR_VFORK: u64 = 58;
const NR_GETGROUPS: u64 = 115;
const NR_SCHED_GETAFFINITY: u64 = 204;
const NR_SYNC: u64 = 162;
const NR_REBOOT: u64 = 169;
const NR_CHDIR: u64 = 80;
const NR_FCHDIR: u64 = 81;
const NR_MKDIR: u64 = 83;
const NR_RMDIR: u64 = 84;
const NR_MKNOD: u64 = 133;
const NR_MKDIRAT: u64 = 258;
const NR_MKNODAT: u64 = 259;
const NR_CLONE: u64 = 56;
const NR_GETCWD: u64 = 79;
const NR_SYMLINK: u64 = 88;
const NR_READLINK: u64 = 89;
const NR_GETRLIMIT: u64 = 97;
const NR_SETPGID: u64 = 109;
const NR_GETPGRP: u64 = 111;
const NR_SETSID: u64 = 112;
const NR_GETPGID: u64 = 121;
const NR_GETSID: u64 = 124;
const NR_GETPRIORITY: u64 = 140;
const NR_SETPRIORITY: u64 = 141;
const NR_CLOCK_GETRES: u64 = 229;
const NR_TGKILL: u64 = 234;
const NR_SYMLINKAT: u64 = 266;
const NR_READLINKAT: u64 = 267;
const NR_FACCESSAT: u64 = 269;
const NR_PREAD64: u64 = 17;
const NR_PWRITE64: u64 = 18;
const NR_FCNTL: u64 = 72;
const NR_FLOCK: u64 = 73;
const NR_LINK: u64 = 86;
const NR_LINKAT: u64 = 265;
const NR_OPENAT: u64 = 257;
const NR_DUP3: u64 = 292;
const NR_ACCEPT4: u64 = 288;
const NR_FSYNC: u64 = 74;
const NR_SYNC_FILE_RANGE: u64 = 277;
const NR_FDATASYNC: u64 = 75;
const NR_TRUNCATE: u64 = 76;
const NR_FTRUNCATE: u64 = 77;
const NR_RENAME: u64 = 82;
const NR_CREAT: u64 = 85;
const NR_UNLINK: u64 = 87;
const NR_UNLINKAT: u64 = 263;
const NR_RENAMEAT: u64 = 264;
const NR_RENAMEAT2: u64 = 316;
const NR_CHMOD: u64 = 90;
const NR_FCHMOD: u64 = 91;
const NR_CHOWN: u64 = 92;
const NR_FCHOWN: u64 = 93;
const NR_LCHOWN: u64 = 94;
const NR_UTIME: u64 = 132;
const NR_UTIMES: u64 = 235;
const NR_FCHOWNAT: u64 = 260;
const NR_FUTIMESAT: u64 = 261;
const NR_FCHMODAT: u64 = 268;
const NR_UTIMENSAT: u64 = 280;

// errno values (negative returns per the kernel ABI).
const ENOENT: u64 = (-2i64) as u64;
const EFAULT: u64 = (-14i64) as u64;
const EINVAL: u64 = (-22i64) as u64;
const ENAMETOOLONG: u64 = (-36i64) as u64;
const ENOEXEC: u64 = (-8i64) as u64;
const ENOSYS: u64 = (-38i64) as u64;

/// Longest single copy from user space — a hostile len can't stall
/// the kernel or exhaust memory.
const MAX_COPY: u64 = 4096;

/// Longest single read result — separate from MAX_COPY because big
/// reads are just a bounded memcpy in every fd_read arm (each arm
/// already min()s against what the source holds). Linux caps at
/// MAX_RW_COUNT and returns short; 1 MiB keeps the same honest
/// shape without forcing 4 KiB-per-syscall file copies.
const MAX_READ: u64 = 1 << 20;

/// ctx=rcx — the asm stub pushed a full UCtx and hands us &mut to it
/// (Windows x64 call convention). Args live in ctx.{rdi,rsi,rdx}; the
/// return value goes back through ctx.rax. Handlers may also copy the
/// whole ctx (fork), rewrite it (exec), block on it (wait4), or
/// diverge entirely (exit).
#[no_mangle]
extern "win64" fn handle_syscall(c: *mut user::UCtx) {
    // Ring-3 -> 0 entry: own the BKL for the whole handler. Paths
    // that diverge (block_switch, task_exit) hand the hold to the
    // resume boundary — a kernel-frame resume keeps it, a user-ctx
    // resume drops it — so depth can't leak across the switch.
    crate::smp::bkl_lock();
    handle_syscall_body(c);
    crate::smp::bkl_unlock();
}

extern "win64" fn handle_syscall_body(c: *mut user::UCtx) {
    // SAFETY: the stub built this UCtx on the current task's kstack.
    let ctx = unsafe { &mut *c };
    // Publish the live frame for in-syscall parks that must save the
    // resume image before their kernel frame is abandoned (fifo
    // rendezvous open) — syscalls are non-preemptive, so the pointer
    // is valid for the whole handler.
    unsafe { *core::ptr::addr_of_mut!(user::SYSCALL_CTX) = c };

    // NT-personality tasks share this stub but speak the Windows
    // convention (r10=arg1, stack args, NTSTATUS in rax) — route
    // before the Linux number table reads rdi-args that aren't set.
    if user::task_is_nt() {
        ctx.rax = crate::nt::dispatch(ctx, ctx.rax as u32);
        return;
    }
    if user::task_is_compat() {
        // A compat-mode `syscall` insn reaching the x86_64 LSTAR
        // (AMD executes it from compat mode; Intel #UDs first):
        // there is no x86_64 ABI contract here to honor — the
        // task's args aren't even in the right registers.
        ctx.rax = ENOSYS;
        return;
    }
    let (nr, a1, a2, a3) = (ctx.rax, ctx.rdi, ctx.rsi, ctx.rdx);
    // First-syscall marker per task slot: on firmware where a task
    // goes silent after spawn (the VMware stall) this separates
    // "never reached ring-3" from "runs but produces nothing".
    static mut SYS_SEEN: [u64; 2] = [0; 2];
    let ci = user::cur_index();
    if ci < 128 {
        // SAFETY: syscall entry masks IF — single accessor.
        let (w, b) = (ci / 64, ci % 64);
        if unsafe { SYS_SEEN[w] } & (1 << b) == 0 {
            unsafe { SYS_SEEN[w] |= 1 << b };
            crate::log::printk(format_args!(
                "rustux: sched: first syscall nr={} from slot {}",
                nr, ci
            ));
            crate::log::drain_task();
        }
    }
    // Args 4-6 ride r10/r8/r9 per the syscall ABI (arg4 is r10,
    // never rcx — that's the CPU-clobbered return address).
    let (a4, a5, a6) = (ctx.r10, ctx.r8, ctx.r9);
    if let Some(r) = user::seccomp_gate(ctx, nr, a1, a2, a3, a4, a5, a6, 0xc000_003e) {
        ctx.rax = r;
        user::deliver_current(ctx);
        return;
    }
    user::ptrace_gate_entry(ctx);
    // run-440 stretch measurement: kernel frames never preempt, so
    // the tick delta across the dispatch IS the continuous kernel
    // hold time. Blocking syscalls diverge mid-arm (waker
    // completion) and simply never measure — correct, since they
    // are not the CPU-hog population.
    let t0 = if STRETCH_MEASURE {
        unsafe { core::arch::x86_64::_rdtsc() }
    } else {
        0
    };
    ctx.rax = match nr {
        // fd_read validates the write-target range itself because only
        // it knows how many bytes the source will actually produce.
        // Linux clamps count to MAX_RW_COUNT and returns what it can —
        // never EINVAL on a big buffer (a 128KiB stdio read must not
        // fail). Our cap is the same copy budget sys_write uses; every
        // fd_read arm already min()s against available data.
        NR_READ => user::fd_read(ctx, a1, a2, a3.min(MAX_READ)),
        NR_WRITE => sys_write(ctx, a1, a2, a3),
        NR_PIPE => user::fd_pipe(a1, 0),
        NR_PIPE2 => user::fd_pipe(a1, a2),
        NR_MMAP => user::sys_mmap(a1, a2, a3, a4, a5, a6),
        NR_MPROTECT => user::sys_mprotect(a1, a2, a3),
        NR_MUNMAP => user::sys_munmap(a1, a2),
        NR_MREMAP => user::sys_mremap(a1, a2, a3, a4, a5),
        NR_MADVISE => user::sys_madvise(a1, a2, a3),
        NR_MINCORE => user::sys_mincore(a1, a2, a3),
        NR_SWAPON => user::sys_swapon(a1, a2),
        NR_SWAPOFF => user::sys_swapoff(a1),
        NR_BRK => user::sys_brk(a1),
        NR_RT_SIGPROCMASK => user::sys_rt_sigprocmask(a1, a2, a3, a4),
        NR_POLL => user::fd_poll(ctx, a1, a2, a3 as i64),
        34 => user::sys_pause(ctx),
        36 => user::sys_getitimer(a1, a2, false),
        37 => user::sys_alarm(a1),
        38 => user::sys_setitimer(a1, a2, a3, false),
        127 => user::sys_sigpending(a1, a2),
        130 => user::sys_sigsuspend(ctx, a1, a2),
        // rt_sigtimedwait(set,info,ts,sigsize): glibc sigwaitinfo
        // reaches it with ts=NULL — there is no nr-129 sigwaitinfo.
        129 => user::rt_sigqueueinfo(a1 as i64, a2, a3, false),
        297 => user::rt_tgsigqueueinfo(a1, a2 as i64, a3, a4, false),
        128 => user::sys_rt_sigtimedwait(ctx, a1, a2, a3, a4, false),
        270 => user::fd_pselect(ctx, a1, a2, a3, a4, a5, a6),
        271 => user::fd_ppoll(ctx, a1, a2, a3, a4, a5),
        // epoll: create(213) is legacy-size, create1(291) is flags.
        213 => user::fd_epoll_create(a1, true),
        291 => user::fd_epoll_create(a1, false),
        233 => user::fd_epoll_ctl(a1, a2, a3, a4),
        232 => user::fd_epoll_wait(ctx, a1, a2, a3, a4 as i64, 0, 0, false),
        281 => user::fd_epoll_wait(ctx, a1, a2, a3, a4 as i64, a5, a6, false),
        // anon-inode semaphores + tick timers.
        284 => user::fd_eventfd(a1, 0),  // eventfd: no flags
        290 => user::fd_eventfd(a1, a2), // eventfd2
        // signalfd(fd,mask,sizemask) / signalfd4 +flags arg —
        // fd<0 creates a new instance, fd>=0 updates the mask.
        282 => user::fd_signalfd(a1, a2, a3, false),
        289 => user::fd_signalfd4(a1, a2, a3, a4, false),
        // inotify: init/init1 create; add_watch needs a canon path
        // like the open family; rm_watch is wd-by-number.
        253 => user::fd_inotify_init1(0),
        294 => user::fd_inotify_init1(a1),
        254 => sys_inotify_add(a1, a2, a3),
        255 => user::inotify_rm_watch(a1, a2),
        // fanotify: NOTIF|FID groups — init is all flags, mark
        // resolves dirfd+path like openat (FAN_NOFD = cwd).
        300 => user::fd_fanotify_init(a1, a2),
        301 => sys_fanotify_mark(a1, a2, a3, a4, a5),
        283 => user::fd_timerfd_create(a1, a2),
        286 => user::fd_timerfd_settime(a1, a2, a3, a4, false),
        287 => user::fd_timerfd_gettime(a1, a2, false),
        NR_SOCKET => user::fd_socket(a1, a2, a3),
        NR_CONNECT => user::fd_connect(ctx, a1, a2, a3),
        NR_ACCEPT => user::fd_accept(ctx, a1, a2, a3, 0),
        NR_ACCEPT4 => user::fd_accept(ctx, a1, a2, a3, a4),
        NR_BIND => user::fd_bind(a1, a2, a3),
        NR_LISTEN => user::fd_listen(a1, a2),
        NR_GETSOCKNAME => user::fd_getsockname(a1, a2, a3),
        NR_GETPEERNAME => user::fd_getpeername(a1, a2, a3),
        NR_SHUTDOWN => user::fd_shutdown(a1, a2),
        NR_SENDTO => user::fd_sendto(ctx, a1, a2, a3, a4, a5, a6),
        NR_RECVFROM => user::fd_recvfrom(ctx, a1, a2, a3, a4, a5, a6),
        NR_SENDMSG => user::fd_sendmsg(ctx, a1, a2, a3),
        NR_RECVMSG => user::fd_recvmsg(ctx, a1, a2, a3),
        NR_SOCKETPAIR => user::fd_socketpair(a1, a2, a3, a4),
        NR_SETSOCKOPT => user::fd_setsockopt(a1, a2, a3, a4, a5),
        55 => user::fd_getsockopt(a1, a2, a3, a4, a5),
        NR_SENDMMSG => user::fd_sendmmsg(ctx, a1, a2, a3, a4),
        NR_RECVMMSG => user::fd_recvmmsg(ctx, a1, a2, a3, a4, a5, true),
        NR_OPEN => sys_open(a1, a2, a3),
        NR_OPENAT => sys_openat(a1, a2, a3, a4),
        NR_PREAD64 => user::fd_pread(a1, a2, a3, a4 as i64),
        NR_PWRITE64 => user::fd_pwrite(a1, a2, a3, a4 as i64),
        NR_FCNTL => user::sys_fcntl(ctx, a1, a2, a3),
        NR_FLOCK => user::sys_flock(ctx, a1, a2),
        NR_LINK => sys_linkat(u64::MAX, a1, u64::MAX, a2, 0),
        NR_LINKAT => sys_linkat(a1, a2, a3, a4, a5),
        NR_DUP3 => user::fd_dup3(a1, a2, a3),
        NR_CLOSE => user::fd_close(a1),
        // off arrives as u64; the fd layer interprets it as i64 —
        // negative seeks are how SEEK_CUR/END move backwards.
        NR_LSEEK => user::fd_lseek(a1, a2 as i64, a3),
        NR_SIGACTION => user::sigaction(a1, a2, a3, a4),
        NR_SIGRETURN => user::sigreturn(ctx),
        NR_DUP => user::fd_dup(a1),
        NR_DUP2 => user::fd_dup2(a1, a2),
        NR_GETPID => user::getpid(),
        NR_FORK => user::sys_fork_entry(ctx),
        // wait4's first arg is pid_t (i32) on the ABI: glibc's wait
        // wrappers zero-extend `mov edi,-1` to 0xffffffff — Linux's
        // SYSCALL_DEFINE truncates pid args to 32 bits and
        // sign-extends. Without the i32 cast, wait4(-1) becomes a
        // search for pid 4294967295 -> ECHILD (found by real dash).
        NR_WAIT4 => user::wait4(ctx, a1 as i32 as i64, a2, a3),
        // waitid(idtype, id, infop, options): id is uid_t/fd-sized —
        // truncate to u32 like the pid args so a stray high bit can't
        // fabricate a selector the caller didn't pass.
        247 => user::waitid(ctx, a1 as u32 as u64, a2 as u32 as u64, a3, a4, false),
        NR_KILL => user::kill(a1 as i32 as i64, a2),
        NR_GETPPID => user::getppid(),
        NR_GETDENTS => user::fd_getdents(a1, a2, a3, 0),
        // getdents (legacy 78): linux_dirent — same header but the
        // name starts at 18 and d_type rides the record's last byte.
        78 => user::fd_getdents(a1, a2, a3, 1),
        // syslog/klogctl: the kernel-log-ring reader.
        103 => user::sys_syslog(ctx, a1, a2, a3),
        // setrlimit is prlimit64's pid-0/no-old subset.
        160 => user::sys_setrlimit(a1, a2),
        // newfstatat(dirfd, path, buf, flags): dirfd is ABI-shape
        // only; flags carry AT_SYMLINK_NOFOLLOW (0x100).
        NR_NEWFSTATAT => sys_newfstatat(a1, a2, a3, a4),
        NR_STATX => sys_statx(a1, a2, a3, a4, a5),
        NR_EXECVE => sys_execve(ctx, a1, a2, a3),
        NR_READV => user::fd_readv(ctx, a1, a2, a3),
        NR_WRITEV => sys_writev(ctx, a1, a2, a3),
        NR_IOCTL => user::sys_ioctl(a1, a2, a3),
        NR_NANOSLEEP => user::sys_nanosleep(ctx, a1, a2),
        NR_UNAME => user::sys_uname(a1, false),
        NR_GETTIMEOFDAY => user::sys_gettimeofday(a1, a2),
        NR_GETUID => user::sys_getuid(),
        // Ring 0 Surgeon fault-injection hook (test interface, no Linux
        // number): uid-0 + double magic only. Deliberately faults the
        // kernel mid-syscall so the surgeon's KILL_TASK recovery can be
        // exercised end to end — the death is always self-directed.
        // landlock trio (x86-64 444-446): ABI v4 fs/net rulesets.
        444 => user::sys_landlock_create_ruleset(a1, a2, a3),
        445 => user::sys_landlock_add_rule(a1, a2, a3, a4),
        446 => user::sys_landlock_restrict_self(a1, a2),
        // nr 400 sits in the x86-64 gap (i386-only numbers 337-423
        // are never assigned common nrs) — the Rustux-private
        // surgeon fault-injector moved here from 445, which is
        // upstream landlock_add_rule.
        400 => sys_surgeon_inject(a1, a2, a3, a4),
        NR_GETGID => user::sys_getgid(),
        NR_GETEUID => user::sys_geteuid(),
        NR_GETEGID => user::sys_getegid(),
        NR_ARCH_PRCTL => user::sys_arch_prctl(a1, a2, false),
        NR_GETTID => user::sys_gettid(),
        NR_FUTEX => user::sys_futex(ctx, a1, a2, a3, a4, a5, a6),
        NR_SET_TID_ADDRESS => user::sys_set_tid_address(),
        NR_CLOCK_GETTIME => user::sys_clock_gettime(a1, a2),
        NR_CLOCK_NANOSLEEP => user::sys_clock_nanosleep(ctx, a1, a2, a3, a4, false),
        NR_EXIT_GROUP => {
            user::zap_group_threads();
            sys_exit(a1)
        }
        NR_SET_ROBUST_LIST => user::sys_set_robust_list(a1, a2),
        NR_PRLIMIT64 => user::sys_prlimit64(a1, a2, a3, a4),
        NR_GETRANDOM => user::sys_getrandom(a1, a2, a3),
        // lsm_*: the LSM userspace API — no LSM hooks registered, so
        // the framework defaults answer after full arg validation.
        459 => user::sys_lsm_get_self_attr(a1, a2, a3, a4),
        460 => user::sys_lsm_set_self_attr(a1, a2, a3, a4),
        461 => user::sys_lsm_list_modules(a1, a2, a3),
        NR_MEMFD_CREATE => user::fd_memfd_create(a1, a2),
        NR_PIDFD_OPEN => user::fd_pidfd_open(a1 as u32 as i32 as i64, a2),
        NR_PIDFD_SEND_SIGNAL => user::fd_pidfd_send_signal(a1, a2, a3, a4),
        NR_PIDFD_GETFD => user::fd_pidfd_getfd(a1, a2, a3),
        NR_CLONE3 => user::sys_clone3(ctx, a1, a2),
        NR_CLOSE_RANGE => user::fd_close_range(a1, a2, a3),
        NR_EPOLL_PWAIT2 => user::fd_epoll_pwait2(ctx, a1, a2, a3, a4, a5, a6, false),
        NR_OPENAT2 => sys_openat2(a1, a2, a3, a4),
        NR_PROCESS_MRELEASE => user::fd_process_mrelease(a1, a2),
        NR_FUTEX_WAITV => user::sys_futex_waitv(ctx, a1, a2, a3, a4, a5),
        NR_FCHMODAT2 => sys_fchmodat2(a1, a2, a3, a4),
        // xattr family: path (follow final link), l* (no follow),
        // f* (by fd); core logic lives in user.rs's XATTRS table.
        188 => sys_setxattr(a1, a2, a3, a4, a5),
        189 => sys_lsetxattr(a1, a2, a3, a4, a5),
        190 => sys_fsetxattr(a1, a2, a3, a4, a5),
        191 => sys_getxattr(a1, a2, a3, a4),
        192 => sys_lgetxattr(a1, a2, a3, a4),
        193 => sys_fgetxattr(a1, a2, a3, a4),
        194 => sys_listxattr(a1, a2, a3),
        195 => sys_llistxattr(a1, a2, a3),
        196 => sys_flistxattr(a1, a2, a3),
        197 => sys_removexattr(a1, a2),
        198 => sys_lremovexattr(a1, a2),
        199 => sys_fremovexattr(a1, a2),
        // xattrat family: dfd-relative with AT_SYMLINK_NOFOLLOW +
        // AT_EMPTY_PATH; set/get pack the tail args in xattr_args.
        463 => sys_setxattrat(a1, a2, a3, a4, a5, a6),
        464 => sys_getxattrat(a1, a2, a3, a4, a5, a6),
        465 => sys_listxattrat(a1, a2, a3, a4, a5),
        466 => sys_removexattrat(a1, a2, a3, a4),
        // v6.19 tail: open_tree+mount_attr, the fileattr pair
        // (EOPNOTSUPP — no fs fileattr state), and listns.
        467 => sys_open_tree_attr(a1, a2, a3, a4, a5),
        468 => sys_file_getattr(a1, a2, a3, a4, a5),
        469 => sys_file_setattr(a1, a2, a3, a4, a5),
        470 => user::sys_listns(a1, a2, a3, a4),
        // v6.19/7.x tail: rseq slice yield (no slice grants exist →
        // 0) and fchroot.
        471 => user::sys_rseq_slice_yield(),
        472 => user::sys_fchroot(a1, a2),
        447 => user::fd_memfd_secret(a1),
        // small classics: select is pselect with a timeval
        // converted in place; msync validates then no-ops (eager
        // private copies); getcpu/getattr/setattr report the fixed
        // single-CPU normal-class scheduler.
        23 => user::fd_select(ctx, a1, a2, a3, a4, a5),
        26 => user::sys_msync(a1, a2, a3),
        309 => user::sys_getcpu(a1, a2, a3),
        314 => user::sys_sched_setattr(a1, a2, a3, a4),
        315 => user::sys_sched_getattr(a1, a2, a3, a4),
        // SysV SHM over the SHMSEGS machinery — shmid encodes
        // (gen << 16) | slot so stale ids EINVAL.
        29 => user::sys_shmget(a1, a2, a3),
        30 => user::sys_shmat(a1, a2, a3),
        31 => user::sys_shmctl(a1, a2, a3, false),
        67 => user::sys_shmdt(a1),
        // small classics II: cross-mm iovec copy, kernel-side file
        // copy, wall clock write, inert hints + affinity gate.
        310 => user::sys_process_vm_readv(a1, a2, a3, a4, a5, a6, false),
        311 => user::sys_process_vm_writev(a1, a2, a3, a4, a5, a6, false),
        326 => user::sys_copy_file_range(a1, a2, a3, a4, a5, a6),
        // Linux AIO — synchronous engine over the fd layer,
        // kernel-side completion rings (see user.rs AIOCTXS).
        206 => user::sys_io_setup(a1, a2, false),
        207 => user::sys_io_destroy(a1),
        208 => user::sys_io_submit(a1, a2, a3, false),
        209 => user::sys_io_cancel(a1, a2, a3),
        210 => user::sys_io_getevents(ctx, a1, a2, a3, a4, a5, 0, false),
        333 => user::sys_io_pgetevents(ctx, a1, a2, a3, a4, a5, a6, false),
        227 => user::sys_clock_settime(a1, a2, false),
        221 => user::sys_fadvise64(a1, a2, a3, a4),
        203 => user::sys_sched_setaffinity(a1, a2, a3),
        // small classics III: alt stack + robust-list peer read +
        // wall clock write + inert fsync-all.
        131 => user::sys_sigaltstack(a1, a2, ctx, false),
        164 => user::sys_settimeofday(a1, a2, false),
        274 => user::sys_get_robust_list(a1, a2, a3, false),
        306 => user::sys_syncfs(a1),
        170 => user::sys_sethostname(a1, a2),
        171 => user::sys_setdomainname(a1, a2),
        172 => user::sys_iopl(ctx, a1),
        173 => user::sys_ioperm(a1, a2, a3),
        285 => user::sys_fallocate(a1, a2, a3 as i64, a4 as i64),
        295 => user::fd_preadv(a1, a2, a3, a4 as i64, false),
        296 => user::fd_pwritev(a1, a2, a3, a4 as i64, false),
        275 => user::sys_splice(a1, a2, a3, a4, a5, a6),
        276 => user::sys_tee(a1, a2, a3, a4),
        278 => user::sys_vmsplice(a1, a2, a3, a4, false),
        327 => user::fd_preadv2(a1, a2, a3, a4 as i64, a5, false),
        328 => user::fd_pwritev2(a1, a2, a3, a4 as i64, a5, false),
        142 => user::sys_sched_setparam(a1, a2),
        143 => user::sys_sched_getparam(a1, a2),
        144 => user::sys_sched_setscheduler(a1, a2 as i64, a3),
        145 => user::sys_sched_getscheduler(a1),
        146 => user::sys_sched_get_priority_max(a1 as i64),
        147 => user::sys_sched_get_priority_min(a1 as i64),
        148 => user::sys_sched_rr_get_interval(a1, a2, false),
        101 => user::sys_ptrace(a1, a2, a3, a4),
        425 => user::sys_io_uring_setup(a1, a2),
        426 => user::sys_io_uring_enter(ctx, a1, a2, a3, a4, a5, a6),
        427 => user::sys_io_uring_register(a1, a2, a3, a4),
        187 => user::sys_readahead(a1, a2 as i64, a3),
        200 => user::sys_tkill(a1, a2),
        205 => user::sys_set_thread_area(a1),
        211 => user::sys_get_thread_area(a1),
        237 => user::sys_mbind(a1, a2, a3, a4, a5, a6),
        238 => user::sys_set_mempolicy(a1, a2, a3),
        239 => user::sys_get_mempolicy(a1, a2, a3, a4, a5),
        // set_mempolicy_home_node: args are page-aligned VAs and a
        // node number — identical widths on both ABIs, direct wire.
        450 => user::sys_set_mempolicy_home_node(a1, a2, a3, a4),
        256 => user::sys_migrate_pages(a1, a2, a3, a4),
        279 => user::sys_move_pages(a1, a2, a3, a4, a5, a6, false),
        251 => user::sys_ioprio_set(a1, a2, a3),
        252 => user::sys_ioprio_get(a1, a2),
        // The credentials block — uid stores to t.uid, gid and
        // groups collapse to the single-user root model.
        105 => user::sys_setuid(a1),
        106 => user::sys_setgid(a1),
        113 => user::sys_setreuid(a1, a2),
        114 => user::sys_setregid(a1, a2),
        116 => user::sys_setgroups(a1, a2),
        117 => user::sys_setresuid(a1, a2, a3),
        118 => user::sys_getresuid(a1, a2, a3),
        119 => user::sys_setresgid(a1, a2, a3),
        120 => user::sys_getresgid(a1, a2, a3),
        125 => user::sys_capget(a1, a2),
        126 => user::sys_capset(a1, a2),
        322 => sys_execveat(ctx, a1, a2, a3, a4, a5),
        // SysV message queues — same gen<<16|slot id model as SHM.
        // SysV semaphore family — the third sibling of 29-31/68-71.
        64 => user::sys_semget(a1, a2, a3),
        65 => user::sys_semop(ctx, a1, a2, a3),
        66 => user::sys_semctl(a1, a2, a3, a4, false),
        220 => user::sys_semtimedop(ctx, a1, a2, a3, a4, false),
        // POSIX per-process timers.
        222 => user::sys_timer_create(a1, a2, a3, false),
        223 => user::sys_timer_settime(a1, a2, a3, a4, false),
        224 => user::sys_timer_gettime(a1, a2, false),
        225 => user::sys_timer_getoverrun(a1),
        226 => user::sys_timer_delete(a1),
        // POSIX message queues.
        240 => user::sys_mq_open(a1, a2, a3, a4, false),
        241 => user::sys_mq_unlink(a1),
        242 => user::sys_mq_timedsend(ctx, a1, a2, a3, a4, a5, false),
        243 => user::sys_mq_timedreceive(ctx, a1, a2, a3, a4, a5, false),
        244 => user::sys_mq_notify(a1, a2, false),
        245 => user::sys_mq_getsetattr(a1, a2, a3, false),
        68 => user::sys_msgget(a1, a2),
        69 => user::sys_msgsnd(ctx, a1, a2, a3, a4),
        70 => user::sys_msgrcv(ctx, a1, a2, a3, a4, a5),
        71 => user::sys_msgctl(a1, a2, a3, false),

        NR_FUTEX_WAKE => user::sys_futex_wake(a1, a2, a3, a4),
        NR_FUTEX_WAIT => user::sys_futex_wait(ctx, a1, a2, a3, a4, a5, a6),
        NR_FUTEX_REQUEUE => user::sys_futex_requeue(a1, a2, a3, a4),
        NR_MEMBARRIER => user::sys_membarrier(a1, a2, a3),
        323 => user::sys_userfaultfd(a1),
        298 => user::sys_perf_event_open(a1, a2, a3, a4, a5),
        NR_MLOCK | NR_MUNLOCK => user::sys_mlock(a1, a2),
        NR_MLOCKALL => user::sys_mlockall(a1),
        NR_MUNLOCKALL => 0, // no args — rdi is user garbage
        NR_MLOCK2 => user::sys_mlock2(a1, a2, a3),
        NR_PROCESS_MADVISE => user::fd_process_madvise(a1, a2, a3, a4, a5, false),
        NR_CACHESTAT => user::sys_cachestat(a1, a2, a3, a4),
        NR_MSEAL => user::sys_mseal(a1, a2, a3),
        NR_CLONE => user::sys_clone(ctx, a1, a2, a3, a4, a5),
        NR_TGKILL => user::sys_tgkill(a1, a2, a3),
        NR_GETCWD => user::sys_getcwd(a1, a2),
        // stat follows; lstat is nofollow — proc links exist now.
        NR_STAT => sys_stat_path(a1, a2, false),
        NR_LSTAT => sys_stat_path(a1, a2, true),
        NR_FSTAT => user::sys_fstat(a1, a2),
        NR_ACCESS => sys_access(u64::MAX, a1, a2),
        NR_FACCESSAT => sys_access(a1, a2, a3),
        // faccessat2's extra flags arg: AT_EACCESS is inert in a
        // single-user world; AT_SYMLINK_NOFOLLOW is the same edge
        // faccessat already documents. Same answer either way.
        439 => sys_access(a1, a2, a3),
        NR_SYMLINK => sys_symlink(a1, a2),
        NR_SYMLINKAT => sys_symlinkat(a1, a2, a3),
        NR_READLINK => sys_readlink(a1, a2, a3),
        NR_READLINKAT => sys_readlinkat(a1, a2, a3, a4),
        NR_FSYNC => user::fd_fsync(a1, false),
        NR_FDATASYNC => user::fd_fsync(a1, true),
        // sync_file_range(277): offset/nbytes are native i64s;
        // flags is the fourth slot. Linux order: EBADF first,
        // then range validation (fd_sync_range does both).
        NR_SYNC_FILE_RANGE => user::fd_sync_range(a1, a2 as i64, a3 as i64, a4 as u32),
        NR_TRUNCATE => sys_truncate(a1, a2),
        NR_FTRUNCATE => user::fd_ftruncate(a1, a2),
        NR_RENAME => sys_renameat2(u64::MAX, a1, u64::MAX, a2, 0),
        NR_RENAMEAT => sys_renameat2(a1, a2, a3, a4, 0),
        NR_RENAMEAT2 => sys_renameat2(a1, a2, a3, a4, a5),
        // creat(path, mode) = open(path, O_CREAT|O_WRONLY|O_TRUNC).
        NR_CREAT => sys_openat(u64::MAX, a1, 0o1101, a2),
        NR_UNLINK => sys_unlinkat(u64::MAX, a1, 0),
        NR_UNLINKAT => sys_unlinkat(a1, a2, a3),
        NR_GETRLIMIT => user::sys_prlimit64(0, a1, 0, a2),
        NR_CLOCK_GETRES => user::sys_clock_getres(a1, a2, false),
        NR_SCHED_YIELD => user::sys_sched_yield(ctx),
        NR_GETPGRP => user::sys_getpgrp(),
        NR_GETPGID => user::sys_getpgid(a1),
        NR_GETSID => user::sys_getsid(a1),
        NR_SETSID => user::sys_setsid(),
        NR_SETPGID => user::sys_setpgid(a1, a2),
        NR_SETPRIORITY => user::sys_setpriority(a1, a2, a3 as i64),
        NR_GETPRIORITY => user::sys_getpriority(a1, a2),
        NR_UMASK => user::sys_umask(a1),
        NR_SYSINFO => user::sys_sysinfo(a1),
        NR_TIMES => user::sys_times(a1),
        NR_TIME => user::sys_time(a1),
        NR_GETRUSAGE => user::sys_getrusage(a1, a2),
        NR_STATFS => sys_statfs(a1, a2, 0),
        NR_FSTATFS => user::sys_fstatfs(a1, a2, 0),
        NR_PRCTL => user::sys_prctl(a1, a2, a3),
        NR_GETGROUPS => user::sys_getgroups(a1, a2),
        NR_SCHED_GETAFFINITY => user::sys_sched_getaffinity(a1, a2, a3),
        // Real vfork: shared mm + uninterruptible parent wait until
        // the child execs or exits (sys_vfork in user.rs).
        NR_VFORK => user::sys_vfork(ctx),
        NR_RSEQ => user::sys_rseq(a1, a2, a3, a4),
        NR_SENDFILE => user::sys_sendfile(a1, a2, a3, a4, false),
        NR_SYNC => user::sys_sync(),
        NR_REBOOT => user::sys_reboot(a1, a2, a3),
        NR_CHDIR => sys_chdir(a1),
        NR_FCHDIR => user::sys_fchdir(a1),
        161 => sys_chroot(a1),
        163 => sys_acct(a1),
        155 => sys_pivot_root(a1, a2),
        139 => sys_sysfs(a1, a2, a3),
        248 => sys_add_key(a1, a2, a3, a4, a5),
        249 => sys_request_key(a1, a2, a3, a4),
        250 => sys_keyctl(a1, a2, a3, a4, a5),
        317 => user::sys_seccomp(a1, a2, a3, false),
        165 => sys_mount(a1, a2, a3, a4, a5),
        430 => sys_fsopen(a1, a2),
        431 => sys_fsconfig(a1, a2, a3, a4, a5),
        432 => user::sys_fsmount(a1, a2, a3),
        443 => user::sys_quotactl_fd(a1, a2, a3, a4),
        428 => sys_open_tree(a1, a2, a3),
        429 => sys_move_mount(a1, a2, a3, a4, a5),
        433 => sys_fspick(a1, a2, a3),
        442 => sys_mount_setattr(a1, a2, a3, a4, a5),
        179 => sys_quotactl(a1, a2, a3, a4),
        166 => sys_umount2(a1, a2),
        457 => user::sys_statmount(a1, a2, a3, a4),
        458 => user::sys_listmount(a1, a2, a3, a4),
        272 => user::sys_unshare(a1),
        154 => user::sys_modify_ldt(a1, a2, a3),
        153 => user::sys_vhangup(),
        329..=331 => user::sys_pkey(a1, a2, a3, a4),
        135 => user::sys_personality(a1),
        159 => user::sys_adjtimex(a1),
        305 => user::sys_clock_adjtime(a1, a2, false),
        303 => sys_name_to_handle_at(a1, a2, a3, a4, a5),
        304 => user::sys_open_by_handle_at(a1, a2, a3),
        312 => user::sys_kcmp(a1, a2, a3, a4, a5),
        308 => user::sys_setns(a1, a2),
        NR_CHMOD => sys_chmod(a1, a2),
        NR_FCHMOD => user::fd_chmod(a1, a2),
        NR_FCHMODAT => sys_fchmodat(a1, a2, a3),
        NR_CHOWN => sys_chown_path(u64::MAX, a1, a2, a3, false),
        NR_FCHOWN => user::fd_chown(a1, a2, a3),
        NR_LCHOWN => sys_chown_path(u64::MAX, a1, a2, a3, true),
        NR_FCHOWNAT => sys_fchownat(a1, a2, a3, a4, a5),
        NR_UTIME => sys_utime(a1, a2, false),
        NR_UTIMES => sys_utimes_path(u64::MAX, a1, a2, false),
        NR_FUTIMESAT => sys_utimes_path(a1, a2, a3, false),
        NR_UTIMENSAT => sys_utimensat(a1, a2, a3, a4, false),
        NR_MKDIR => sys_mkdirat(u64::MAX, a1, a2),
        NR_MKDIRAT => sys_mkdirat(a1, a2, a3),
        NR_MKNOD => sys_mknodat(u64::MAX, a1, a2, a3),
        NR_MKNODAT => sys_mknodat(a1, a2, a3, a4),
        NR_RMDIR => sys_rmdir(a1),
        NR_EXIT => sys_exit(a1),
        // setfsuid/setfsgid: single-uid kernel — the fs credentials
        // are 0 and stay 0; the ABI returns the previous value.
        122 | 123 => 0,
        _ => {
            // Bring-up aid: real binaries probe ABI surface. Linux
            // returns ENOSYS the same way; we just name the number.
            log::printk(format_args!("rustux: enosys: nr {nr}"));
            ENOSYS
        }
    };
    let dt = if STRETCH_MEASURE {
        unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0)
    } else {
        0
    };
    if STRETCH_MEASURE && (nr as usize) < 512 {
        let st = unsafe { &mut *core::ptr::addr_of_mut!(SYSC_STRETCH) };
        if dt > st[nr as usize] {
            st[nr as usize] = dt;
        }
        let ct = unsafe { &mut *core::ptr::addr_of_mut!(SYSC_CALLS) };
        ct[nr as usize] += 1;
    }
    user::ptrace_gate_exit(ctx);
    // Signals deliver on the way back to user mode — a handler
    // redirects this ctx; a default-fatal signal never returns.
    user::deliver_current(ctx);
}

/// int 0x80 — the ia32 compat syscall table. nr in eax, args
/// ebx/ecx/edx/esi/edi/ebp; -errno in eax like the 64-bit ABI.
/// Every wired number shares its argument shapes with the 64-bit
/// impl, or carries a compat shim where the ABI structs differ
/// (timeval32/timespec32, iovec32, stat64, linux_dirent, old
/// rlimit, itimerspec32, compat_aio_sigset).
/// fork/clone/exec are out of scope for compat tasks this rung;
/// the signal tail (rt_sigpending/sigsuspend/sigqueueinfo/
/// sigaltstack) is wired with compat siginfo32/stack_t layouts.
/// i386 passes 64-bit args as two consecutive 32-bit slots — the
/// loff_t offset of pread64/pwrite64/preadv/pwritev arrives as
/// (low in esi-slot, high in edi-slot); reassemble the i64.
fn pos64(lo: u64, hi: u64) -> i64 {
    ((lo as u32 as u64) | ((hi as u32 as u64) << 32)) as i64
}

#[no_mangle]
extern "win64" fn handle_int80(c: *mut user::UCtx) {
    crate::smp::bkl_lock();
    handle_int80_body(c);
    crate::smp::bkl_unlock();
}

extern "win64" fn handle_int80_body(c: *mut user::UCtx) {
    // SAFETY: int80_entry built this UCtx on the current kstack.
    let ctx = unsafe { &mut *c };
    // Linux's compat entry loads the arg registers as 32-bit values —
    // high halves a REX-literate compat task could have set never
    // reach the ABI. nr likewise (eax's write already zero-extends,
    // this is belt-and-braces).
    let (nr, a1, a2, a3, a4, a5, a6) = (
        ctx.rax as u32 as u64,
        ctx.rbx as u32 as u64,
        ctx.rcx as u32 as u64,
        ctx.rdx as u32 as u64,
        ctx.rsi as u32 as u64,
        ctx.rdi as u32 as u64,
        ctx.rbp as u32 as u64,
    );
    if let Some(r) = user::seccomp_gate(ctx, nr, a1, a2, a3, a4, a5, a6, 0x4000_0003) {
        ctx.rax = r;
        user::deliver_current(ctx);
        return;
    }
    user::ptrace_gate_entry(ctx);
    ctx.rax = match nr {
        1 => sys_exit(a1), // exit
        252 => {
            user::zap_group_threads();
            sys_exit(a1)
        }
        3 => user::fd_read(ctx, a1, a2, a3.min(MAX_READ)),
        4 => sys_write(ctx, a1, a2, a3),
        5 => sys_open(a1, a2, a3),
        6 => user::fd_close(a1),
        10 => sys_unlinkat(u64::MAX, a1, 0),
        15 => sys_chmod(a1, a2),
        // lseek's off is i32 — sign-extend like the wait4 pid fix.
        19 => user::fd_lseek(a1, a2 as u32 as i32 as i64, a3),
        20 => user::getpid(),
        // {g,u,eu,eg}id16 (24/47/49/50) wired with the uid16 family below.
        33 => sys_access(u64::MAX, a1, a2),
        37 => user::kill(a1 as u32 as i32 as i64, a2),
        39 => sys_mkdirat(u64::MAX, a1, a2),
        40 => sys_rmdir(a1),
        41 => user::fd_dup(a1),
        42 => user::fd_pipe(a1, 0),
        45 => user::sys_brk(a1),
        54 => user::sys_ioctl(a1, a2, a3),
        55 => user::sys_fcntl(ctx, a1, a2, a3),
        60 => user::sys_umask(a1),
        63 => user::fd_dup2(a1, a2),
        64 => user::getppid(),
        85 => sys_readlink(a1, a2, a3),
        91 => user::sys_munmap(a1, a2),
        93 => user::fd_ftruncate(a1, a2),
        118 => user::fd_fsync(a1, false),
        122 => user::sys_uname(a1, false),
        // olduname(109)/_uname(59): struct old_utsname — 5 fields,
        // no domainname (325B vs 390B).
        109 => user::sys_uname(a1, true),
        59 => user::sys_uname(a1, true),
        125 => user::sys_mprotect(a1, a2, a3),
        158 => user::sys_sched_yield(ctx),
        183 => user::sys_getcwd(a1, a2),
        // mmap2's offset is in 4KiB units — byte offset shifts 12.
        192 => match a6.checked_shl(12) {
            Some(off) => user::sys_mmap(a1, a2, a3, a4, a5, off),
            None => (-12i64) as u64, // ENOMEM
        },
        // getdents64: linux_dirent64 keeps u64 fields on both ABIs.
        220 => user::fd_getdents(a1, a2, a3, 0),
        // getdents(141): the third layout — i386 dirent with u32
        // ino/off, d_type@10 before the name, 4-byte alignment.
        141 => user::fd_getdents(a1, a2, a3, 2),
        // ipc(117): the SysV de-multiplexer — call's high 16 bits
        // are the version tag, low 16 the op (SEMOP..SHMCTL).
        117 => user::sys_ipc(ctx, a1, a2, a3, a4, a5, a6),
        // i386 signal surface: sigaction(67), sigprocmask(126),
        // sigreturn(119), rt_sigaction(174), rt_sigprocmask(175),
        // rt_sigreturn(173). Struct sigaction is 16 bytes and the
        // sigset is 4 bytes under this ABI. rt_sigaction carries a
        // sigsetsize arg the old form lacks.
        67 => user::sigaction32(a1, a2, a3),
        174 => user::sigaction32_rt(a1, a2, a3, a4),
        // Pre-POSIX signal tail (upstream kernel/signal.c compat):
        // signal(48) BSD install, sgetmask/ssetmask(68/69) by-value
        // u32 masks, sigsuspend(72) mask-by-value, sigpending(73)
        // 4-byte write — same SigTab/sigmask machinery, old widths.
        48 => user::sys_signal32(a1, a2),
        68 => user::sys_sgetmask32(),
        69 => user::sys_ssetmask32(a1),
        72 => user::sys_sigsuspend_old32(ctx, a3),
        73 => user::sys_sigpending32(a1),
        // stime(25)/nice(34): the pre-settimeofday clock setter and
        // the pre-POSIX priority bump (clamped nice return).
        25 => user::sys_stime32(a1),
        34 => user::sys_nice32(a1),
        // compat struct shims: timeval32/timespec32 are two i32,
        // iovec32 is 8 bytes, and struct pollfd is ABI-identical.
        78 => user::sys_gettimeofday32(a1, a2),
        145 => user::fd_readv32(ctx, a1, a2, a3),
        146 => sys_writev32(ctx, a1, a2, a3),
        162 => user::sys_nanosleep32(ctx, a1, a2),
        168 => user::fd_poll(ctx, a1, a2, a3 as i32 as i64),
        // fcntl64: modern i386 (glibc/busybox) uses it for
        // F_DUPFD_CLOEXEC, which the old 32-bit fcntl cannot express.
        221 => user::sys_fcntl(ctx, a1, a2, a3),
        // pipe2: modern i386 (glibc/busybox) creates pipeline pairs
        // with it; flags carry O_CLOEXEC/O_NONBLOCK.
        331 => user::fd_pipe(a1, a2),
        119 | 173 => user::rt_sigreturn32(ctx),
        126 | 175 => user::rt_sigprocmask32(a1, a2, a3, if nr == 175 { a4 } else { 4 }),
        // Signal tail: sigpending/sigsuspend take the 8-byte kernel
        // sigset on both ABIs (i386 sigset_t is wider in userspace
        // but only the first word matters); sigaltstack is the 12B
        // stack_t; sigqueueinfo reads the shifted siginfo32 fields.
        176 => user::sys_sigpending(a1, a2),
        178 => user::rt_sigqueueinfo(a1 as u32 as i32 as i64, a2, a3, true),
        179 => user::sys_sigsuspend(ctx, a1, a2),
        186 => user::sys_sigaltstack(a1, a2, ctx, true),
        // i386 process creation: fork(2), waitpid(7), execve(11).
        2 => user::sys_fork_entry(ctx),
        7 => user::wait4(ctx, a1 as u32 as i32 as i64, a2, a3),
        // wait4: the 4-arg form busybox ash uses to reap a pipeline.
        114 => user::wait4(ctx, a1 as u32 as i32 as i64, a2, a3),
        11 => sys_execve(ctx, a1, a2, a3),
        // clone(flags, stack, ptid, tls, ctid) — i386 passes TLS in
        // esi and ctid in edi, the reverse of the x86_64 order.
        120 => user::sys_clone(ctx, a1, a2, a3, a5, a4),
        // vfork: busybox ash and glibc's i386 spawn path use it.
        190 => user::sys_vfork(ctx),
        172 => user::sys_prctl(a1, a2, a3),
        // ugetrlimit(resource, rlim) — the i386 form takes TWO args;
        // passing the resource as the pointer made every probe EFAULT.
        191 => user::sys_ugetrlimit(a2),
        // i386 stat64 family — glibc's stat/lstat/fstat land on 195/
        // 196/197 (and fstatat64 300); struct stat64 is the packed
        // 96-byte i386 layout, not the 144-byte x86_64 one.
        195 => sys_fstatat64(u64::MAX, a1, a2, 0),
        196 => sys_fstatat64(u64::MAX, a1, a2, 0x100),
        197 => match user::fill_fstat(a1) {
            Ok(st) => user::emit_stat64(&st, a2),
            Err(e) => e,
        },
        // i386 stat family — 64-byte compat_stat (106-108) and the
        // 32-byte __old_kernel_stat (18/28/84, seconds-only times).
        106 => sys_stat32_path(a1, a2, false),
        107 => sys_stat32_path(a1, a2, true),
        108 => match user::fill_fstat(a1) {
            Ok(st) => user::emit_stat32(&st, a2),
            Err(e) => e,
        },
        18 => sys_oldstat32_path(a1, a2, false),
        84 => sys_oldstat32_path(a1, a2, true),
        28 => match user::fill_fstat(a1) {
            Ok(st) => user::emit_oldstat32(&st, a2),
            Err(e) => e,
        },
        265 => user::sys_clock_gettime32(a1, a2),
        295 => sys_openat(a1, a2, a3, a4),
        300 => sys_fstatat64(a1, a2, a3, a4),
        // statx: same 256-byte struct on both ABIs.
        383 => sys_statx(a1, a2, a3, a4, a5),
        // clock_gettime64 — timespec64 is the x86_64 layout.
        403 => user::sys_clock_gettime(a1, a2),
        224 => user::sys_gettid(),
        // i386 TLS install — glibc's startup calls this before it
        // touches %gs-based errno/TCB.
        243 => user::sys_set_thread_area(a1),
        211 => user::sys_getresgid(a1, a2, a3), // i386: getresgid32
        // i386 robust-futex list head is 12 bytes (3 x u32).
        311 => user::sys_set_robust_list32(a1, a2),
        // i386 readlinkat — same dirfd/path/buf/len shape.
        305 => sys_readlinkat(a1, a2, a3, a4),
        // i386 *at family — same dirfd/path arg shapes as x86_64;
        // dirfd arrives zero-extended and the shared impls already
        // read it as i32.
        296 => sys_mkdirat(a1, a2, a3),
        297 => sys_mknodat(a1, a2, a3, a4),
        298 => sys_fchownat(a1, a2, a3, a4, a5),
        301 => sys_unlinkat(a1, a2, a3),
        302 => sys_renameat2(a1, a2, a3, a4, 0),
        303 => sys_linkat(a1, a2, a3, a4, a5),
        304 => sys_symlinkat(a1, a2, a3),
        306 => sys_fchmodat(a1, a2, a3),
        307 => sys_access(a1, a2, a3),
        // futex(240): same op/val/uaddr shape; only the timeout
        // timespec is 32-bit ({i32 sec, i32 nsec}).
        240 => user::sys_futex32(ctx, a1, a2, a3, a4, a5, a6),
        // i386 time family: utime(30) carries a two-i32 utimbuf,
        // utimes(271)/futimesat(299) carry timeval32 pairs,
        // utimensat(320) carries timespec32 pairs — all read via
        // the compat flag. utimensat_time64(412) and fchmodat2(452)
        // are layout-identical to their x86_64 forms.
        30 => sys_utime(a1, a2, true),
        271 => sys_utimes_path(u64::MAX, a1, a2, true),
        299 => sys_utimes_path(a1, a2, a3, true),
        320 => sys_utimensat(a1, a2, a3, a4, true),
        412 => sys_utimensat(a1, a2, a3, a4, false),
        452 => sys_fchmodat2(a1, a2, a3, a4),
        // i386 poll family: pselect6(308)/ppoll(309) carry
        // timespec32 and pselect6's {ss,ss_len} container is two
        // u32s; the _time64 variants (413/414) widen only the
        // timespec — pointers stay 32-bit.
        308 => user::fd_pselect32(ctx, a1, a2, a3, a4, a5, a6, false),
        309 => user::fd_ppoll32(ctx, a1, a2, a3, a4, a5, false),
        413 => user::fd_pselect32(ctx, a1, a2, a3, a4, a5, a6, true),
        414 => user::fd_ppoll32(ctx, a1, a2, a3, a4, a5, true),
        // Legacy select pair: select(82) is timeval32 with no
        // sigmask; _newselect(142) adds a RAW sigset_t* (no
        // {ss,ss_len} container). fd_set bits are endian-identical
        // to the u64-word eval, so the shared path is exact.
        82 => user::fd_select32(ctx, a1, a2, a3, a4, a5),
        142 => user::fd_newselect32(ctx, a1, a2, a3, a4, a5, a6),
        // rseq: the 32-byte struct rseq layout is ABI-identical.
        386 => user::sys_rseq(a1, a2, a3, a4),
        // lsm_* share the x86_64 numbers on i386; lsm_ctx's u64
        // fields and zero-extended compat pointers need no variant.
        459 => user::sys_lsm_get_self_attr(a1, a2, a3, a4),
        460 => user::sys_lsm_set_self_attr(a1, a2, a3, a4),
        461 => user::sys_lsm_list_modules(a1, a2, a3),
        258 => user::sys_set_tid_address(),
        340 => user::sys_prlimit64(a1, a2, a3, a4),
        355 => user::sys_getrandom(a1, a2, a3),
        // socketcall(call, args): the multiplexed i386 socket ABI —
        // ebx=call, ecx=&int args[6].
        102 => user::fd_socketcall32(ctx, a1, a2),
        // Direct socket nrs (kernel >= 4.3 also exposes these on
        // i386); sendmsg/recvmsg/sendmmsg/recvmmsg parse
        // iovec32/msghdr32 via the compat UMsg path.
        359 => user::fd_socket(a1, a2, a3),
        360 => user::fd_socketpair(a1, a2, a3, a4),
        361 => user::fd_bind(a1, a2, a3),
        362 => user::fd_connect(ctx, a1, a2, a3),
        363 => user::fd_listen(a1, a2),
        364 => user::fd_accept(ctx, a1, a2, a3, a4),
        365 => user::fd_getsockopt(a1, a2, a3, a4, a5),
        366 => user::fd_setsockopt(a1, a2, a3, a4, a5),
        367 => user::fd_getsockname(a1, a2, a3),
        368 => user::fd_getpeername(a1, a2, a3),
        369 => user::fd_sendto(ctx, a1, a2, a3, a4, a5, a6),
        371 => user::fd_recvfrom(ctx, a1, a2, a3, a4, a5, a6),
        373 => user::fd_shutdown(a1, a2),
        // Classic pre-*at syscall family — same arg shapes as the
        // x86_64 arms they alias (u64::MAX dirfd = cwd sentinel).
        8 => sys_openat(u64::MAX, a1, 0o1101, a2), // creat
        9 => sys_linkat(u64::MAX, a1, u64::MAX, a2, 0),
        12 => sys_chdir(a1),
        14 => sys_mknodat(u64::MAX, a1, a2, a3),
        16 => sys_chown_path(u64::MAX, a1, a2, a3, true), // lchown
        36 => user::sys_sync(),                           // sync
        38 => sys_renameat2(u64::MAX, a1, u64::MAX, a2, 0),
        57 => user::sys_setpgid(a1, a2),
        65 => user::sys_getpgrp(),
        74 => user::sys_sethostname(a1, a2),
        75 => user::sys_rlimit32(a1, a2, true), // setrlimit: rlimit{u32,u32}
        76 => user::sys_rlimit32(a1, a2, false), // getrlimit
        92 => sys_truncate(a1, a2),
        121 => user::sys_setdomainname(a1, a2),
        131 => sys_quotactl(a1, a2, a3, a4),
        132 => user::sys_getpgid(a1),
        135 => sys_sysfs(a1, a2, a3),
        136 => user::sys_personality(a1),
        193 => sys_truncate(a1, a2), // truncate64: same shape
        225 => user::sys_readahead(a1, a2 as i64, a3),
        238 => user::sys_tkill(a1, a2),
        239 => user::sys_sendfile(a1, a2, a3, a4, false), // sendfile64: loff_t*
        // fadvise64(250): off_t is 32-bit on i386 — (fd,off,len,advice)
        // in a1..a4. fadvise64_64(272) packs loff_t offset across
        // ecx:edx and len in esi, advice in edi — pos64 reassembly.
        250 => user::sys_fadvise64(a1, a2, a3, a4),
        272 => user::sys_fadvise64(a1, pos64(a2, a3) as u64, a4, a5),
        184 => user::sys_capget(a1, a2),
        185 => user::sys_capset(a1, a2),
        // Compat-width time/offset shims.
        13 => user::sys_time32(a1),                    // time: u32 time_t
        35 => user::sys_ftime32(a1),                   // ftime: struct timeb
        43 => user::sys_times32(a1),                   // times: tms = 4×i32
        140 => user::sys_llseek32(a1, a2, a3, a4, a5), // _llseek
        // i386 anon-fd + readiness family. epoll_wait/pwait take an
        // int-ms timeout on every ABI (only pwait2 has a timespec);
        // the timeout arg arrives zero-extended so it must be
        // sign-extended back or -1 becomes ~49 days. signalfd and
        // timerfd take 4-byte sigsets and 16-byte itimerspecs; the
        // _time64 variants are layout-identical to native.
        254 => user::fd_epoll_create(a1, true),
        255 => user::fd_epoll_ctl(a1, a2, a3, a4),
        256 => user::fd_epoll_wait(ctx, a1, a2, a3, a4 as u32 as i32 as i64, 0, 0, false),
        319 => user::fd_epoll_wait(ctx, a1, a2, a3, a4 as u32 as i32 as i64, a5, a6, true),
        329 => user::fd_epoll_create(a1, false),
        441 => user::fd_epoll_pwait2_32(ctx, a1, a2, a3, a4, a5, a6),
        321 => user::fd_signalfd(a1, a2, a3, true),
        327 => user::fd_signalfd4(a1, a2, a3, a4, true),
        322 => user::fd_timerfd_create(a1, a2),
        325 => user::fd_timerfd_settime(a1, a2, a3, a4, true),
        326 => user::fd_timerfd_gettime(a1, a2, true),
        410 => user::fd_timerfd_gettime(a1, a2, false),
        411 => user::fd_timerfd_settime(a1, a2, a3, a4, false),
        323 => user::fd_eventfd(a1, 0),
        328 => user::fd_eventfd(a1, a2),
        291 => user::fd_inotify_init1(0),
        332 => user::fd_inotify_init1(a1),
        292 => sys_inotify_add(a1, a2, a3),
        293 => user::inotify_rm_watch(a1, a2),
        338 => user::fd_fanotify_init(a1, a2),
        339 => sys_fanotify_mark(a1, a2, a3, a4, a5),
        // mq compat batch: mq_attr is 16B {i32 x4} on i386 (vs 32B
        // i64s), the abstime is timespec32, and sigevent's post-value
        // fields shift down one word (sigval union is 4B).
        277 => user::sys_mq_open(a1, a2, a3, a4, true),
        278 => user::sys_mq_unlink(a1),
        279 => user::sys_mq_timedsend(ctx, a1, a2, a3, a4, a5, true),
        280 => user::sys_mq_timedreceive(ctx, a1, a2, a3, a4, a5, true),
        281 => user::sys_mq_notify(a1, a2, true),
        282 => user::sys_mq_getsetattr(a1, a2, a3, true),
        418 => user::sys_mq_timedsend(ctx, a1, a2, a3, a4, a5, false),
        419 => user::sys_mq_timedreceive(ctx, a1, a2, a3, a4, a5, false),
        // Old-ABI compat batch: narrower pointer/struct widths than
        // the native layouts (off_t* is i32 on sendfile, statfs/
        // sysinfo/rusage have 4-byte long fields).
        22 => sys_umount2(a1, 0), // umount: flags-less umount2
        77 => user::sys_getrusage32(a1, a2),
        99 => sys_statfs(a1, a2, 1),
        100 => user::sys_fstatfs(a1, a2, 1),
        103 => user::sys_syslog(ctx, a1, a2, a3),
        116 => user::sys_sysinfo32(a1),
        187 => user::sys_sendfile(a1, a2, a3, a4, true), // off_t* i32
        217 => sys_pivot_root(a1, a2),
        241 => user::sys_sched_setaffinity32(a1 as u32 as i32 as i64 as u64, a2, a3),
        242 => user::sys_sched_getaffinity32(a1, a2, a3),
        // msg family: msghdr32/iovec32/msghdr-cmsg32 layouts ride
        // t.is_compat inside the shared impls; recvmmsg(337) takes a
        // timespec32 timeout, recvmmsg_time64(417) a timespec64.
        337 => user::fd_recvmmsg(ctx, a1, a2, a3, a4, a5, false),
        345 => user::fd_sendmmsg(ctx, a1, a2, a3, a4),
        370 => user::fd_sendmsg(ctx, a1, a2, a3),
        372 => user::fd_recvmsg(ctx, a1, a2, a3),
        417 => user::fd_recvmmsg(ctx, a1, a2, a3, a4, a5, true),
        // iovec32 positioned-I/O + process_vm batch: iovec32 is
        // {u32 base, u32 len} = 8B (native 16B). i386 splits the
        // loff_t offset across two arg slots — pos = esi:edi low:hi
        // for the *v forms, and pread64/pwrite64 likewise put
        // pos_lo in esi, pos_hi in edi.
        180 => user::fd_pread(a1, a2, a3, pos64(a4, a5)),
        181 => user::fd_pwrite(a1, a2, a3, pos64(a4, a5)),
        333 => user::fd_preadv(a1, a2, a3, pos64(a4, a5), true),
        334 => user::fd_pwritev(a1, a2, a3, pos64(a4, a5), true),
        378 => user::fd_preadv2(a1, a2, a3, pos64(a4, a5), a6, true),
        379 => user::fd_pwritev2(a1, a2, a3, pos64(a4, a5), a6, true),
        347 => user::sys_process_vm_readv(a1, a2, a3, a4, a5, a6, true),
        348 => user::sys_process_vm_writev(a1, a2, a3, a4, a5, a6, true),
        // POSIX timers: itimerspec32 is 16B {i32 sec,nsec}x2 and
        // sigevent32 shifts the post-sigval fields one word down;
        // the _time64 variants (408/409) keep the 64-bit layout.
        259 => user::sys_timer_create(a1, a2, a3, true),
        260 => user::sys_timer_settime(a1, a2, a3, a4, true),
        261 => user::sys_timer_gettime(a1, a2, true),
        408 => user::sys_timer_gettime(a1, a2, false),
        409 => user::sys_timer_settime(a1, a2, a3, a4, false),
        262 => user::sys_timer_getoverrun(a1),
        263 => user::sys_timer_delete(a1),
        // clock_nanosleep(267)/rt_sigtimedwait(177) carry
        // timespec32 {i32,i32} = 8B; the _time64 variants
        // (407/421) carry timespec64. sigset stays 8B on i386.
        267 => user::sys_clock_nanosleep(ctx, a1, a2, a3, a4, true),
        407 => user::sys_clock_nanosleep(ctx, a1, a2, a3, a4, false),
        177 => user::sys_rt_sigtimedwait(ctx, a1, a2, a3, a4, true),
        421 => user::sys_rt_sigtimedwait(ctx, a1, a2, a3, a4, false),
        // io_getevents(247)/io_pgetevents(385) timeouts are
        // timespec32; _time64(416) is timespec64. The aio_sigset
        // container follows the task ABI (8B {u32,u32} on i386).
        247 => user::sys_io_getevents(ctx, a1, a2, a3, a4, a5, 0, true),
        385 => user::sys_io_pgetevents(ctx, a1, a2, a3, a4, a5, a6, true),
        416 => user::sys_io_pgetevents(ctx, a1, a2, a3, a4, a5, a6, false),
        // futex_waitv(449): no compat_sys_futex_waitv upstream —
        // the 24B waiter layout and timespec64 timeout are shared.
        449 => user::sys_futex_waitv(ctx, a1, a2, a3, a4, a5),
        // Memory-management classics: every arg is a VA or flag —
        // compat VAs sit below 4GiB so the shared impls are exact.
        // munlock shares sys_mlock's inert validate like x86_64.
        // swapon(87)/swapoff(115) are the i386 numbers.
        87 => user::sys_swapon(a1, a2),
        115 => user::sys_swapoff(a1),
        144 => user::sys_msync(a1, a2, a3),
        150 | 151 => user::sys_mlock(a1, a2),
        152 => user::sys_mlockall(a1),
        153 => 0, // munlockall: no args — rdi is user garbage
        163 => user::sys_mremap(a1, a2, a3, a4, a5),
        218 => user::sys_mincore(a1, a2, a3),
        219 => user::sys_madvise(a1, a2, a3),
        376 => user::sys_mlock2(a1, a2, a3),
        // Scheduler/priority + ioprio + tgkill: sched_param is a
        // lone i32 on both ABIs; pid args are plain u32s.
        154 => user::sys_sched_setparam(a1, a2),
        155 => user::sys_sched_getparam(a1, a2),
        156 => user::sys_sched_setscheduler(a1, a2 as i64, a3),
        157 => user::sys_sched_getscheduler(a1),
        159 => user::sys_sched_get_priority_max(a1 as i64),
        160 => user::sys_sched_get_priority_min(a1 as i64),
        // sched_rr_get_interval: 161 carries timespec32 {i32,i32},
        // the _time64 variant 423 keeps timespec64.
        161 => user::sys_sched_rr_get_interval(a1, a2, true),
        423 => user::sys_sched_rr_get_interval(a1, a2, false),
        270 => user::sys_tgkill(a1, a2, a3),
        289 => user::sys_ioprio_set(a1, a2, a3),
        290 => user::sys_ioprio_get(a1, a2),
        // Wall-clock + interval timers: i386 timeval/itimerval are
        // {i32 sec, i32 frac} pairs — 8B and 16B vs the native 16B/32B.
        79 => user::sys_settimeofday(a1, a2, true),
        104 => user::sys_setitimer(a1, a2, a3, true),
        105 => user::sys_getitimer(a1, a2, true),
        // Filesystem/session classics — same arg shapes as x86_64.
        21 => sys_mount(a1, a2, a3, a4, a5),
        52 => sys_umount2(a1, a2),
        61 => sys_chroot(a1),
        51 => sys_acct(a1),
        66 => user::sys_setsid(),
        133 => user::sys_fchdir(a1),
        143 => user::sys_flock(ctx, a1, a2),
        147 => user::sys_getsid(a1),
        148 => user::fd_fsync(a1, true), // fdatasync
        123 => user::sys_modify_ldt(a1, a2, a3),
        // i386 TLS: user_desc is 16B on both ABIs — set_thread_area
        // was already wired at 243 above.
        244 => user::sys_get_thread_area(a1),
        // futex_time64(422): 16B timespec — identical to native.
        422 => user::sys_futex(ctx, a1, a2, a3, a4, a5, a6),
        341 => sys_name_to_handle_at(a1, a2, a3, a4, a5),
        342 => user::sys_open_by_handle_at(a1, a2, a3),
        344 => user::sys_syncfs(a1),
        // Extended attributes: name/value are VAs, sizes are u64 —
        // identical arg shapes on both ABIs.
        226 => sys_setxattr(a1, a2, a3, a4, a5),
        227 => sys_lsetxattr(a1, a2, a3, a4, a5),
        228 => sys_fsetxattr(a1, a2, a3, a4, a5),
        229 => sys_getxattr(a1, a2, a3, a4),
        230 => sys_lgetxattr(a1, a2, a3, a4),
        231 => sys_fgetxattr(a1, a2, a3, a4),
        232 => sys_listxattr(a1, a2, a3),
        233 => sys_llistxattr(a1, a2, a3),
        234 => sys_flistxattr(a1, a2, a3),
        235 => sys_removexattr(a1, a2),
        236 => sys_lremovexattr(a1, a2),
        237 => sys_fremovexattr(a1, a2),
        // uid/gid 32-variant tail: uid_t is u32 on both ABIs and
        // every impl already uses u32::MAX keep-sentinels, so the
        // zero-extended int80 args are exact. setfsuid/setfsgid
        // collapse like x86_64 (fs creds stay 0 -> return 0).
        95 => user::fd_chown(a1, a2, a3), // fchown16 (uid16 -> u32 store)
        182 => sys_chown_path(u64::MAX, a1, a2, a3, false), // chown16
        198 => sys_chown_path(u64::MAX, a1, a2, a3, true), // lchown32
        199 => user::sys_getuid(),
        200 => user::sys_getgid(),
        201 => user::sys_geteuid(),
        202 => user::sys_getegid(),
        203 => user::sys_setreuid(a1, a2),
        204 => user::sys_setregid(a1, a2),
        205 => user::sys_getgroups(a1, a2), // gid list is u32 both ABIs
        206 => user::sys_setgroups(a1, a2),
        207 => user::fd_chown(a1, a2, a3), // fchown32
        208 => user::sys_setresuid(a1, a2, a3),
        209 => user::sys_getresuid(a1, a2, a3),
        210 => user::sys_setresgid(a1, a2, a3),
        212 => sys_chown_path(u64::MAX, a1, a2, a3, false), // chown32
        213 => user::sys_setuid(a1),
        214 => user::sys_setgid(a1),
        215 => 0, // setfsuid32: fs creds stay 0
        216 => 0, // setfsgid32
        // uid16/gid16 legacy family (upstream kernel/uid16.c):
        // wire values are u16 — 0xffff maps to the -1 sentinel via
        // uid16_in/gid16_in, outputs via uid16_out/gid16_out
        // (bits above 16 -> overflowuid/gid 65534). getres*/
        // getgroups16 write u16 elements; setgroups16 reads them.
        // 24/47/49/50 upgrade from the literal-0 stub to the real
        // 16-bit getters (199..=202 remain the 32-bit forms).
        23 => user::sys_setuid16(a1),
        24 => user::sys_getuid16(),
        46 => user::sys_setgid16(a1),
        47 => user::sys_getgid16(),
        49 => user::sys_geteuid16(),
        50 => user::sys_getegid16(),
        70 => user::sys_setreuid16(a1, a2),
        71 => user::sys_setregid16(a1, a2),
        80 => user::sys_getgroups16(a1, a2),
        81 => user::sys_setgroups16(a1, a2),
        138 => 0, // setfsuid16: fs creds stay 0 (like 215)
        139 => 0, // setfsgid16
        164 => user::sys_setresuid16(a1, a2, a3),
        165 => user::sys_getresuid16(a1, a2, a3),
        170 => user::sys_setresgid16(a1, a2, a3),
        171 => user::sys_getresgid16(a1, a2, a3),
        // Misc legacy nrs sharing audited impls: symlink(83) is
        // the two-path form of symlinkat; fchmod(94) fd_chmod;
        // get/setpriority(96/97) identical arg shapes (prio's
        // i32 truncation survives the zero-extended u32);
        // alarm(27)/pause(29) scalar+ctx; ftruncate64(194) takes
        // a split loff_t in a2:a3 like pread64's pos64 pair.
        83 => sys_symlink(a1, a2),
        94 => user::fd_chmod(a1, a2),
        96 => user::sys_getpriority(a1, a2),
        97 => user::sys_setpriority(a1, a2, a3 as i32 as i64),
        27 => user::sys_alarm(a1),
        29 => user::sys_pause(ctx),
        194 => user::fd_ftruncate(a1, pos64(a2, a3) as u64),
        // SysV IPC direct nrs: scalar-arg calls share the impls
        // exactly; msgsnd/msgrcv derive the 4B-mtype msgbuf layout
        // from t.is_compat inside (wake re-delivers too); msgrcv's
        // mtype is an i386 long — sign-extend the zero-extended arg.
        // semtimedop_time64's timeout is timespec64 on both ABIs.
        // The ctl trio shares the native impls — compat=true makes
        // them speak the ipc_perm/*_ds layouts: IPC_64 (0x100)
        // selects the compat_*64_perm variants, cleared selects
        // the old ipc_perm ones.
        393 => user::sys_semget(a1, a2, a3),
        394 => user::sys_semctl(a1, a2, a3, a4, true),
        395 => user::sys_shmget(a1, a2, a3),
        396 => user::sys_shmctl(a1, a2, a3, true),
        397 => user::sys_shmat(a1, a2, a3),
        398 => user::sys_shmdt(a1),
        399 => user::sys_msgget(a1, a2),
        // msgsz is compat_ssize_t (signed i32) — sign-extend like
        // mtype; Linux's do_msgsnd/do_msgrcv reject (long)<0.
        400 => user::sys_msgsnd(ctx, a1, a2, a3 as u32 as i32 as i64 as u64, a4),
        401 => user::sys_msgrcv(
            ctx,
            a1,
            a2,
            a3 as u32 as i32 as i64 as u64,
            a4 as u32 as i32 as i64 as u64,
            a5,
        ),
        402 => user::sys_msgctl(a1, a2, a3, true),
        420 => user::sys_semtimedop(ctx, a1, a2, a3, a4, false),
        // AIO family: aio_context_t is u32 on i386 (io_setup
        // ctxp), iocbpp elements are 4B (io_submit); the iocb
        // struct itself is fixed-width on both ABIs. io_getevents
        // (247) already wired above with the compat timespec.
        245 => user::sys_io_setup(a1, a2, true),
        246 => user::sys_io_destroy(a1),
        248 => user::sys_io_submit(a1, a2, a3, true),
        249 => user::sys_io_cancel(a1, a2, a3),
        // waitid(284): idtype/id are int-width on i386; the report
        // record is the 32-bit siginfo_t layout (compat flag).
        284 => user::waitid(ctx, a1 as u32 as u64, a2 as u32 as u64, a3, a4, true),
        // Modern syscall batch (run-492): all scalar/64-bit-width
        // args only; compat-sensitive impls take an explicit flag.
        // clone3(435)/open_how(437) use fixed-width structs shared
        // by both ABIs (clone_args u64 fields, open_how u64 fields).
        435 => user::sys_clone3(ctx, a1, a2),
        437 => sys_openat2(a1, a2, a3, a4),
        436 => user::fd_close_range(a1, a2, a3),
        330 => user::fd_dup3(a1, a2, a3),
        318 => user::sys_getcpu(a1, a2, a3),
        375 => user::sys_membarrier(a1, a2, a3),
        310 => user::sys_unshare(a1),
        346 => user::sys_setns(a1, a2),
        349 => user::sys_kcmp(a1, a2, a3, a4, a5),
        374 => user::sys_userfaultfd(a1),
        443 => user::sys_quotactl_fd(a1, a2, a3, a4),
        351 => user::sys_sched_setattr(a1, a2, a3, a4),
        352 => user::sys_sched_getattr(a1, a2, a3, a4),
        // io_uring: fixed-width params/registers structs on both
        // ABIs; enter needs ctx for the sq_va/cq_va pml4 check.
        425 => user::sys_io_uring_setup(a1, a2),
        426 => user::sys_io_uring_enter(ctx, a1, a2, a3, a4, a5, a6),
        427 => user::sys_io_uring_register(a1, a2, a3, a4),
        // pidfd family: pid is int-width (sign-extend); all other
        // args are fd/int scalars.
        434 => user::fd_pidfd_open(a1 as u32 as i32 as i64, a2),
        438 => user::fd_pidfd_getfd(a1, a2, a3),
        424 => user::fd_pidfd_send_signal(a1, a2, a3, a4),
        // splice(313)/tee(315)/copy_file_range(377): loff_t offsets
        // are kernel-managed 8B pointers — same width both ABIs.
        313 => user::sys_splice(a1, a2, a3, a4, a5, a6),
        315 => user::sys_tee(a1, a2, a3, a4),
        377 => user::sys_copy_file_range(a1, a2, a3, a4, a5, a6),
        358 => sys_execveat(ctx, a1, a2, a3, a4, a5),
        // faccessat2(439): flags ignored — same documented
        // divergence as the native arm (AT_* flags inert here).
        439 => sys_access(a1, a2, a3),
        // fallocate(324): i386 packs loff_t offset/len across
        // register pairs — (edx:esi) and (edi:ebp) — same
        // lo/hi-first order as pos64().
        324 => user::sys_fallocate(a1, a2, pos64(a3, a4), pos64(a5, a6)),
        // fadvise64_64(272) is wired above with the split-loff_t
        // packing; 250 keeps its 32-bit off_t layout.
        // run-493: remaining direct wires — every arg is a scalar,
        // pointer, or fixed-width struct identical on both ABIs.
        // statfs64(268)/fstatfs64(269) emit the packed 84B
        // compat_statfs64 (fmt=2); the mount-API nrs are unified
        // across ABIs and reuse the same path-copying wrappers.
        268 => sys_statfs(a1, a2, 2),
        269 => user::sys_fstatfs(a1, a2, 2),
        288 => sys_keyctl(a1, a2, a3, a4, a5),
        294 => user::sys_migrate_pages(a1, a2, a3, a4),
        336 => user::sys_perf_event_open(a1, a2, a3, a4, a5),
        353 => sys_renameat2(a1, a2, a3, a4, a5),
        356 => user::fd_memfd_create(a1, a2),
        447 => user::fd_memfd_secret(a1),
        448 => user::fd_process_mrelease(a1, a2),
        428 => sys_open_tree(a1, a2, a3),
        429 => sys_move_mount(a1, a2, a3, a4, a5),
        430 => sys_fsopen(a1, a2),
        431 => sys_fsconfig(a1, a2, a3, a4, a5),
        432 => user::sys_fsmount(a1, a2, a3),
        433 => sys_fspick(a1, a2, a3),
        442 => sys_mount_setattr(a1, a2, a3, a4, a5),
        // v6.19 tail — i386 numbers coincide with x86-64 here.
        // run-514: the post-fchmodat2 batch the int80 table shares
        // with the native one — every struct is arch-neutral
        // (cachestat_range/cachestat, futex waiter entries,
        // mnt_id_req/mount_attr, mseal scalars, xattrat pointers)
        // so the native impls serve both ABIs. 453
        // map_shadow_stack stays ENOSYS — no CET substrate.
        NR_CACHESTAT => user::sys_cachestat(a1, a2, a3, a4),
        NR_FUTEX_WAKE => user::sys_futex_wake(a1, a2, a3, a4),
        NR_FUTEX_WAIT => user::sys_futex_wait(ctx, a1, a2, a3, a4, a5, a6),
        NR_FUTEX_REQUEUE => user::sys_futex_requeue(a1, a2, a3, a4),
        457 => user::sys_statmount(a1, a2, a3, a4),
        458 => user::sys_listmount(a1, a2, a3, a4),
        NR_MSEAL => user::sys_mseal(a1, a2, a3),
        463 => sys_setxattrat(a1, a2, a3, a4, a5, a6),
        464 => sys_getxattrat(a1, a2, a3, a4, a5, a6),
        465 => sys_listxattrat(a1, a2, a3, a4, a5),
        466 => sys_removexattrat(a1, a2, a3, a4),
        467 => sys_open_tree_attr(a1, a2, a3, a4, a5),
        468 => sys_file_getattr(a1, a2, a3, a4, a5),
        469 => sys_file_setattr(a1, a2, a3, a4, a5),
        470 => user::sys_listns(a1, a2, a3, a4),
        471 => user::sys_rseq_slice_yield(),
        472 => user::sys_fchroot(a1, a2),
        // run-517: the last implementable int80 reuses — numbers
        // differ from x86-64 here (i386 ioperm/iopl are 101/110,
        // vhangup 111, reboot 88). old_mmap(90) unpacks the 24B
        // mmap_arg_struct; ustat(62) stays ENOSYS — it needs a
        // dev_t->superblock lookup our flat fs model lacks.
        88 => user::sys_reboot(a1, a2, a3),
        90 => user::sys_old_mmap32(a1),
        101 => user::sys_ioperm(a1, a2, a3),
        110 => user::sys_iopl(ctx, a1),
        111 => user::sys_vhangup(),
        // run-494: clock/timex family. adjtimex(124) and
        // clock_adjtime(343) take old_timex32 (all s32 fields,
        // 120B); the _time64 nrs share the fixed-width
        // __kernel_timex/timespec64 layouts with the native ABI.
        124 => user::sys_adjtimex32(a1),
        264 => user::sys_clock_settime(a1, a2, true),
        266 => user::sys_clock_getres(a1, a2, true),
        343 => user::sys_clock_adjtime(a1, a2, true),
        404 => user::sys_clock_settime(a1, a2, false),
        405 => user::sys_clock_adjtime(a1, a2, false),
        406 => user::sys_clock_getres(a1, a2, false),
        // run-495: pointer-array/struct-width compat batch.
        // vmsplice(316) iovec stride 8B; move_pages(317) pages is
        // void** (4B ptrs; nodes/status are int* — 4B both ABIs);
        // get_robust_list(312) head/len are 4B pointer/size_t;
        // rt_tgsigqueueinfo(335) pid is i32 (sign-extend) and the
        // siginfo record is the 32-bit layout; arch_prctl(384)
        // GET_* writes unsigned long (4B) and SET_* validates
        // against the compat VA window; seccomp(354) sock_fprog
        // is {u16,u32*} 8B; pkey family is the EINVAL stub on
        // both ABIs (no PKU).
        316 => user::sys_vmsplice(a1, a2, a3, a4, true),
        317 => user::sys_move_pages(a1, a2, a3, a4, a5, a6, true),
        312 => user::sys_get_robust_list(a1, a2, a3, true),
        335 => user::rt_tgsigqueueinfo(
            a1 as u32 as i32 as i64 as u64,
            a2 as u32 as i32 as i64,
            a3,
            a4,
            true,
        ),
        384 => user::sys_arch_prctl(a1, a2, true),
        354 => user::sys_seccomp(a1, a2, a3, true),
        380 => user::sys_pkey(a1, a2, a3, a4),
        381 => user::sys_pkey(a1, a2, a3, a4),
        382 => user::sys_pkey(a1, a2, a3, a4),
        // run-496: mempolicy family — all args scalar or a byte-mask
        // pointer; nodemask byte count is ceil(maxnode/8) on both
        // ABIs (BITS_TO_LONGS*long == same bits), so no compat param.
        274 => user::sys_mbind(a1, a2, a3, a4, a5, a6),
        275 => user::sys_get_mempolicy(a1, a2, a3, a4, a5),
        276 => user::sys_set_mempolicy(a1, a2, a3),
        // set_mempolicy_home_node(450): page-aligned VA + node
        // scalar args — same widths on i386, direct wire.
        450 => user::sys_set_mempolicy_home_node(a1, a2, a3, a4),
        // keyctl's siblings: type/desc strings + payload buffer —
        // copy_user_path reads via range_ok, ABI-agnostic. The ring
        // args are KEY_SPEC serials, not pointers — sign-extend like
        // sys_keyctl's run-493 fix (int80 zero-extends 0xfffffffd).
        286 => sys_add_key(a1, a2, a3, a4, a5 as u32 as i32 as i64 as u64),
        287 => sys_request_key(a1, a2, a3, a4 as u32 as i32 as i64 as u64),
        // sync_file_range(314): offset/nbytes arrive as split u32
        // loff_t pairs (a2:a3, a4:a5) — low half first, like every
        // 32-bit ABI; flags is the sixth slot.
        314 => {
            let off = ((a2 as u32 as u64) | ((a3 as u32 as u64) << 32)) as i64;
            let nby = ((a4 as u32 as u64) | ((a5 as u32 as u64) << 32)) as i64;
            user::fd_sync_range(a1, off, nby, a6 as u32)
        }
        // process_madvise(440): pidfd + iovec — iovec32 8B stride.
        440 => user::fd_process_madvise(a1, a2, a3, a4, a5, true),
        // landlock trio (i386 444-446): ruleset_attr is u64 fields
        // and path_beneath_attr is packed 12B — byte-identical
        // layout on both ABIs, direct wires.
        444 => user::sys_landlock_create_ruleset(a1, a2, a3),
        445 => user::sys_landlock_add_rule(a1, a2, a3, a4),
        446 => user::sys_landlock_restrict_self(a1, a2),
        _ => {
            log::printk(format_args!("rustux: enosys: ia32 nr {nr}"));
            ENOSYS
        }
    };
    user::ptrace_gate_exit(ctx);

    user::deliver_current(ctx);
}

/// Copy a NUL-terminated user pathname into `name` under the pointer
/// gate — the getname discipline (CVE-2025-68814 class): byte-wise
/// validation, bounded, EFAULT on unmapped bytes, ENAMETOOLONG past
/// the cap. Returns the name length (excluding the NUL) or an errno.
fn copy_user_path(path: u64, name: &mut [u8; 257]) -> Result<usize, u64> {
    let mut n = 0usize;
    loop {
        if n == 256 {
            return Err(ENAMETOOLONG);
        }
        if !user::range_ok(path + n as u64, 1) {
            return Err(EFAULT);
        }
        // SAFETY: range_ok proved this byte is inside a mapped range.
        let b = unsafe { *((path + n as u64) as *const u8) };
        if b == 0 {
            break;
        }
        name[n] = b;
        n += 1;
    }
    Ok(n)
}

/// newfstatat(dirfd, path, statbuf, flags): same getname discipline
/// as open, then a fixed 144-byte stat write into user space.
fn sys_newfstatat(dirfd: u64, path: u64, statbuf: u64, flags: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if n == 0 {
        // AT_EMPTY_PATH (0x1000) stats the dirfd itself through the
        // same route statx uses — FDCWD -> cwd, else fstat. An
        // empty path without the flag is ENOENT like Linux.
        if flags & 0x1000 == 0 {
            return ENOENT;
        }
        return match user::statx_dirfd_stat(dirfd, flags & 0x100 != 0) {
            Ok(st) => user::emit_stat(&st, statbuf),
            Err(e) => e,
        };
    }
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::newfstatat(&cb[..cn], statbuf, flags & 0x100 != 0)
}

/// fstatat64(dirfd, path, statbuf, flags) for i386 — getname+canon
/// then the stat64 shim. A NULL path is legal only with AT_EMPTY_PATH
/// (glibc's fstat reaches here that way).
fn sys_fstatat64(dirfd: u64, path: u64, statbuf: u64, flags: u64) -> u64 {
    if path == 0 {
        if flags & 0x1000 == 0 {
            return EFAULT;
        }
        return user::newfstatat32(dirfd, &[], statbuf, flags);
    }
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if n == 0 {
        return user::newfstatat32(dirfd, &[], statbuf, flags);
    }
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::newfstatat32(dirfd, &cb[..cn], statbuf, flags)
}

/// statx(dirfd, path, flags, mask, statxbuf): the modern stat ABI —
/// 256-byte struct statx. Shares newfstatat's getname+canon
/// discipline and its metadata pipeline (fill_stat); AT_EMPTY_PATH
/// resolves through statx_dirfd_stat (FDCWD -> cwd, fd -> fstat).
/// Unknown AT_* flag bits are EINVAL like Linux; the STATX sync and
/// automount/removedir bits are accepted but inert on a flat VFS.
pub(crate) fn sys_statx(dirfd: u64, path: u64, flags: u64, mask: u64, statxbuf: u64) -> u64 {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_REMOVEDIR: u64 = 0x200;
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    const AT_NO_AUTOMOUNT: u64 = 0x800;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_STATX_SYNC: u64 = 0x6000;
    const KNOWN: u64 = AT_SYMLINK_NOFOLLOW
        | AT_REMOVEDIR
        | AT_SYMLINK_FOLLOW
        | AT_NO_AUTOMOUNT
        | AT_EMPTY_PATH
        | AT_STATX_SYNC;
    if flags & !KNOWN != 0 {
        return EINVAL;
    }
    let nofollow = flags & AT_SYMLINK_NOFOLLOW != 0;
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let st = if n == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return ENOENT;
        }
        match user::statx_dirfd_stat(dirfd, nofollow) {
            Ok(s) => s,
            Err(e) => return e,
        }
    } else {
        let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
            Ok(x) => x,
            Err(e) => return e,
        };
        match user::fill_stat(&cb[..cn], nofollow) {
            Ok(s) => s,
            Err(e) => return e,
        }
    };
    user::statx_emit(&st, mask, statxbuf)
}

/// inotify_add_watch(fd, path, mask): canon like open's getname.
fn sys_inotify_add(fd: u64, path: u64, mask: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::inotify_add_watch(fd, &cb[..cn], mask as u32)
}

/// fanotify_mark(fd, flags, mask, dirfd, pathname): the path
/// resolves like openat — dirfd-relative, FAN_NOFD(-1) = cwd, an
/// empty pathname marks the dirfd's own object like AT_EMPTY_PATH.
fn sys_fanotify_mark(fd: u64, mflags: u64, mask: u64, dfd: u64, path: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    // FAN_NOFD arrives sign-extended (-1) or u32-truncated from a
    // compat table — both mean cwd-relative.
    let dfd = if dfd == u64::MAX || dfd as u32 as i32 == -1 {
        u64::MAX
    } else {
        dfd
    };
    if n == 0 {
        // Empty pathname: the dirfd itself is the marked object.
        if dfd == u64::MAX {
            return EINVAL;
        }
        let (b, bn) = match user::ofd_flat_path(dfd) {
            Ok(x) => x,
            Err(e) => return e,
        };
        return user::fano_mark(fd, mflags, mask, &b[..bn]);
    }
    let (cb, cn) = match user::canon_path(dfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fano_mark(fd, mflags, mask, &cb[..cn])
}

fn sys_open(path: u64, flags: u64, mode: u64) -> u64 {
    sys_openat(u64::MAX, path, flags, mode)
}

/// openat(dirfd, path, flags, mode): AT_FDCWD(-100) or an absolute
/// path resolves in the flat archive; any other dirfd must name a
/// Dir OFD — since there is exactly one directory, a valid dirfd
/// resolves the same way, and a non-dir dirfd is ENOTDIR like Linux.
/// openat(dirfd, path, flags, mode): dirfd validation + cwd join
/// happen inside canon_path — AT_FDCWD or absolute resolve against
/// cwd/root, a real dirfd against the dir it names (EBADF bad fd,
/// ENOTDIR non-dir). The canonical flat name feeds fd_open.
pub(crate) fn sys_openat(dirfd: u64, path: u64, flags: u64, mode: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fd_open(&cb[..cn], flags, mode)
}

/// openat2(dirfd, path, how, size): read the 24-byte open_how
/// {flags, mode, resolve}; size < 24 EINVALs, > PAGE_SIZE E2BIGs,
/// and a longer struct must carry an all-zero tail (the same
/// forward-compat rule clone3 applies). Everything after the
/// struct read is fd_openat2's resolve-scoped walk in user.rs.
pub(crate) fn sys_openat2(dirfd: u64, path: u64, how: u64, size: u64) -> u64 {
    const E2BIG_: u64 = (-7i64) as u64;
    const EFAULT_: u64 = (-14i64) as u64;
    if size < 24 {
        return EINVAL;
    }
    if size > 4096 {
        return E2BIG_;
    }
    if !user::range_ok(how, size) {
        return EFAULT_;
    }
    for i in 24..size {
        if unsafe { ((how + i) as *const u8).read_unaligned() } != 0 {
            return E2BIG_;
        }
    }
    // SAFETY: how range validated readable above.
    let (flags, mode, resolve) = unsafe {
        (
            (how as *const u64).read_unaligned(),
            ((how + 8) as *const u64).read_unaligned(),
            ((how + 16) as *const u64).read_unaligned(),
        )
    };
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::fd_openat2(dirfd, &name[..n], flags, mode, resolve)
}

/// execve(path, argv, envp): resolve the name in the initrd, verify it
/// is a loadable ELF BEFORE touching the address space, then let
/// user::exec rebuild it — including the real initial stack
/// (argc/argv/envp/auxv) that ELF entry code reads at [rsp]
/// (CVE-2022-49264's argv==NULL discipline: argc=0 gets the binary
/// name as argv0, matching what glibc launchers always produce).
fn sys_execve(ctx: &mut user::UCtx, path: u64, argv: u64, envp: u64) -> u64 {
    sys_execveat(ctx, u64::MAX, path, argv, envp, 0)
}

/// execveat(dirfd, path, argv, envp, flags): dirfd resolves a
/// relative path exactly like openat (canon_path's Dir-OFD base).
/// AT_EMPTY_PATH + an empty path execs the file dirfd names —
/// resolved through the fd's /proc link target (real path for
/// file OFDs, anonymous names → ENOENT). AT_SYMLINK_NOFOLLOW skips the
/// link-follow step — a flat-VFS link body then fails ELF parse
/// and reports ENOEXEC, matching Linux's refuse-to-follow.
fn sys_execveat(
    ctx: &mut user::UCtx,
    dirfd: u64,
    path: u64,
    argv: u64,
    envp: u64,
    flags: u64,
) -> u64 {
    const EINVAL_: u64 = (-22i64) as u64;
    const EBADF_: u64 = (-9i64) as u64;
    const ENOENT_: u64 = (-2i64) as u64;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return EINVAL_;
    }
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut fdname = [0u8; 160];
    let (cb, cn) = if n == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return ENOENT_;
        }
        let d = dirfd as u32 as i32;
        if d < 0 || !user::fd_is_open(d as u64) {
            return EBADF_;
        }
        // The fd's own link target — the real path for File/Ram
        // OFDs (stats with the real mode, so the EACCES exec-bit
        // check below sees the file's own bits); anonymous kinds
        // ("pipe:[0]") miss at fs_lookup → ENOENT.
        let Some(pl) = user::fd_link_target(d, &mut fdname) else {
            return EBADF_;
        };
        match user::canon_path(u64::MAX, &fdname[..pl]) {
            Ok(x) => x,
            Err(e) => return e,
        }
    } else {
        match user::canon_path(dirfd, &name[..n]) {
            Ok(x) => x,
            Err(e) => return e,
        }
    };
    // execve follows links — the image under the resolved name is
    // what runs; an unresolvable chain reports its error (ELOOP/...).
    // AT_SYMLINK_NOFOLLOW takes the literal canonical name.
    let (rb, rn, _) = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        (cb, cn, false)
    } else {
        match user::resolve_links(&cb[..cn], true) {
            Ok(x) => x,
            Err(e) => return e,
        }
    };
    let name = &rb[..rn];
    // Landlock EXECUTE on the resolved image path.
    let lle = user::ll_fs_check(name, 1u64 << 0);
    if lle != 0 {
        return lle;
    }
    // A regular file with no exec bit is EACCES even for root —
    // this is the check dpkg's helper probe actually reads.
    if let Ok(st) = user::fill_stat(name, false) {
        if st[3] & 0o170000 == 0o100000 && st[3] & 0o111 == 0 {
            return (-13i64) as u64; // EACCES
        }
    }
    // Class-correct exec DAC on vfile inodes — a non-owner non-root
    // task needs ITS class x bit, not just any x bit.
    if !user::exec_x_allow(name) {
        return (-13i64) as u64; // EACCES
    }
    // #! scripts: exec the interpreter and hand it the script path as
    // its first argument. Without this an installed init cannot run
    // /etc/rcS (busybox reports "can't run ... No such file").
    let mut had_shebang = false;
    let mut script = [0u8; 128];
    let mut script_len = 0usize;
    let mut interp = [0u8; 128];
    let mut interp_len = 0usize;
    let mut lname = [0u8; 128];
    let mut lname_len = name.len().min(127);
    lname[..lname_len].copy_from_slice(&name[..lname_len]);
    {
        let mut cur = &lname[..lname_len];
        for _ in 0..4 {
            let Some(body) = user::fs_lookup(cur) else {
                return ENOENT;
            };
            if body.starts_with(b"#!") {
                // Interpreter path: everything after "#!" up to space or
                // newline.
                let mut i = 2usize;
                while i < body.len() && (body[i] == b' ') {
                    i += 1;
                }
                let start = i;
                while i < body.len() && body[i] != b' ' && body[i] != b'\n' && i - start < 127 {
                    i += 1;
                }
                if i == start {
                    return ENOEXEC;
                }
                interp[..i - start].copy_from_slice(&body[start..i]);
                interp_len = i - start;
                had_shebang = true;
                if script_len == 0 {
                    let n2 = cur.len().min(127);
                    script[..n2].copy_from_slice(&cur[..n2]);
                    script_len = n2;
                }
                // The interpreter may itself be a link ("bin/sh" ->
                // /bin/busybox), so follow it before looking for an
                // ELF; reading the link's target text as an image is
                // what made exec report ENOENT. A shebang names an
                // absolute path ("/bin/sh"), but the namespace is
                // canonical slashless — strip it first or every
                // component lookup misses and the script exec fails.
                if interp_len > 0 && interp[0] == b'/' {
                    interp.copy_within(1..interp_len, 0);
                    interp_len -= 1;
                }
                let resolved = match user::resolve_links(&interp[..interp_len], true) {
                    Ok((b2, n2, _)) => {
                        lname_len = n2.min(127);
                        lname[..lname_len].copy_from_slice(&b2[..lname_len]);
                        true
                    }
                    Err(_) => {
                        lname_len = interp_len.min(127);
                        lname[..lname_len].copy_from_slice(&interp[..lname_len]);
                        false
                    }
                };
                let _ = resolved;
                // Landlock EXECUTE applies to every interpreter the
                // shebang chain resolves to — the script's own check
                // above doesn't cover them.
                let lle = user::ll_fs_check(&lname[..lname_len], 1u64 << 0);
                if lle != 0 {
                    return lle;
                }
                cur = &lname[..lname_len];
                continue;
            }
            break;
        }
        if elf::parse(user::fs_lookup(&lname[..lname_len]).unwrap_or(&[])).is_none() {
            return ENOEXEC;
        }
    }
    let name = &lname[..lname_len];
    let Some(img) = user::fs_lookup(name) else {
        return ENOENT;
    };
    // Parse before reset: a bad image must not cost the task its
    // address space — Linux returns ENOEXEC and the process lives.
    if elf::parse(img).is_none() {
        return ENOEXEC;
    }
    // Copy argv/envp out of the OLD address space before exec tears
    // it down — collect_exec_args gate-checks every slot and string.
    // Heap-staged: exec() now yields mid-build (teardown/execwin
    // windows) and a second execve must not clobber a shared slot.
    let args_p = user::exec_args_alloc();
    if args_p.is_null() {
        return (-12i64) as u64; // ENOMEM
    }
    let args = unsafe { &mut *args_p };
    let r = user::collect_exec_args(argv, envp, args);
    if r != 0 {
        unsafe { user::exec_args_free(args_p) };
        return r;
    }
    if args.argc == 0 {
        let n = name.len().min(user::EXEC_STR_CAP - 1);
        args.argv[0][..n].copy_from_slice(&name[..n]);
        args.argv_len[0] = n + 1;
        args.argc = 1;
    }
    if had_shebang && script_len > 0 {
        // Linux rewrites argv to [interp, script, original argv[1..]]:
        // the interpreter is argv[0] (busybox picks its applet from it)
        // and the script is argv[1].
        let max = user::MAX_EXEC_ARGS.min(args.argc + 1);
        let mut i = max;
        while i > 1 {
            i -= 1;
            args.argv[i] = args.argv[i - 1];
            args.argv_len[i] = args.argv_len[i - 1];
        }
        // argv[0] is the shebang's interpreter name, not the resolved
        // image — busybox picks its applet from it ("sh" here; the
        // resolved "bin/busybox" would dispatch on the script path).
        let base = interp[..interp_len]
            .iter()
            .rposition(|&c| c == b'/')
            .map(|p| p + 1)
            .unwrap_or(0);
        let bn = (interp_len - base).min(user::EXEC_STR_CAP - 2);
        args.argv[0][..bn].copy_from_slice(&interp[base..base + bn]);
        args.argv[0][bn] = 0; // shorter name over a longer old arg —
                              // the tail byte is not NUL by accident
        args.argv_len[0] = bn + 1;
        let sn = script_len.min(user::EXEC_STR_CAP - 2);
        args.argv[1][..sn].copy_from_slice(&script[..sn]);
        args.argv[1][sn] = 0;
        args.argv_len[1] = sn + 1;
        args.argc = max;
    }
    let ok = user::exec(img, ctx, args, name);
    // exec() yields mid-build — the staged args must be private to
    // this call before the buffer is released.
    unsafe { user::exec_args_free(args_p) };
    if !ok {
        // The address space is already torn down; the task cannot
        // safely resume. Kill it — the run() loop reaps as usual.
        sys_exit(127);
    }
    // A traced task stops at the new image's entry — the classic
    // exec-stop a debugger's TRACEME/attach relies on.
    user::ptrace_exec_stop(ctx);
    0 // unreachable on success — sysret lands in the new image
}

/// stat/lstat(path, statbuf): same lookup and writer as newfstatat;
/// `nofollow` makes lstat report links themselves where they exist
/// (the proc link family — the flat archive has none).
fn sys_stat_path(path: u64, statbuf: u64, nofollow: bool) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::newfstatat(&cb[..cn], statbuf, nofollow)
}

/// i386 stat(106)/lstat(107)/fstat(108): path resolved like
/// sys_stat_path, metadata reshaped to the 64-byte compat stat.
fn sys_stat32_path(path: u64, statbuf: u64, nofollow: bool) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    match user::fill_stat(&cb[..cn], nofollow) {
        Ok(st) => user::emit_stat32(&st, statbuf),
        Err(e) => e,
    }
}

/// i386 oldstat(18)/oldlstat(84): same path resolution, reshaped to
/// the 32-byte __old_kernel_stat (seconds-only times).
fn sys_oldstat32_path(path: u64, statbuf: u64, nofollow: bool) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    match user::fill_stat(&cb[..cn], nofollow) {
        Ok(st) => user::emit_oldstat32(&st, statbuf),
        Err(e) => e,
    }
}

/// statfs(path, buf): canon the path, ENOENT on a miss, then the
/// per-fs fill — /proc reports procfs, everything else ramfs.
fn sys_statfs(path: u64, buf: u64, fmt: u8) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::statfs_path(&cb[..cn], buf, fmt)
}

/// access/faccessat(path, mode): real-mode permission evaluation —
/// Linux answers with the REAL credentials (ruid), never the
/// effective ones. dac_check implements the class semantics for
/// every file type: R_OK/W_OK/X_OK are rwx-positioned, root
/// (CAP_DAC_OVERRIDE) bypasses read/write but X_OK still demands
/// an exec bit somewhere on regular files (directories always pass
/// for root). faccessat's flags arg is ignored — AT_SYMLINK_NOFOLLOW
/// is the only defined bit and our resolution follows links anyway.
fn sys_access(dirfd: u64, path: u64, mode: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    // access follows links — the question is about the target.
    let (rb, rn, _) = match user::resolve_links(&cb[..cn], true) {
        Ok(x) => x,
        Err(e) => return e,
    };
    const EACCES_: u64 = (-13i64) as u64;
    let st = match user::fill_stat(&rb[..rn], false) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if mode & !7 != 0 {
        return (-22i64) as u64; // EINVAL — only R_OK|W_OK|X_OK|F_OK
    }
    if mode == 0 {
        return 0; // F_OK — existence only (traversal already gated)
    }
    // Landlock mediates inode_permission, which access(2) walks —
    // a denied path must answer EACCES even to a probing task.
    // Dir search/execute has no v1 right; W_OK on a dir is DAC's
    // problem, not ours.
    let m0 = st[3];
    let is_dir0 = m0 & 0o170000 == 0o040000;
    let mut lneed = 0u64;
    if mode & 4 != 0 {
        lneed |= if is_dir0 { 1u64 << 3 } else { 1u64 << 2 };
    }
    if !is_dir0 {
        if mode & 2 != 0 {
            lneed |= 1u64 << 1;
        }
        if mode & 1 != 0 {
            lneed |= 1u64 << 0;
        }
    }
    let le = user::ll_fs_check(&rb[..rn], lneed);
    if le != 0 {
        return le;
    }
    let m = st[3];
    let fmode = (m & 0o7777) as u16;
    let ouid = (m >> 32) as u32;
    let ogid = st[4] as u32;
    let ruid = user::cur_ruid();
    // W_OK on the read-only archive namespace is EROFS like Linux's
    // MAY_WRITE on an ro mount — checked before the mode bits.
    if mode & 2 != 0 && user::fs_is_archive(&rb[..rn]) {
        return (-30i64) as u64; // EROFS
    }
    // R_OK=4, W_OK=2, X_OK=1 — already rwx-positioned for dac_check.
    let is_dir = m & 0o170000 == 0o040000;
    if !user::dac_access_path(&rb[..rn], ruid, ouid, ogid, fmode, mode as u16, is_dir) {
        return EACCES_;
    }
    0
}

/// unlink/unlinkat(dirfd, path, flags): one flat directory, so dirfd
/// is ABI-shape (FDCWD or a dir fd — same resolution either way).
/// flags with AT_REMOVEDIR → EISDIR here; rmdir doesn't exist yet.
/// unlink/unlinkat(dirfd, path, flags): AT_REMOVEDIR routes to
/// fs_rmdir; anything else nonzero EINVALs. canon_path does the
/// dirfd validation and cwd join.
/// linkat(olddirfd, old, newdirfd, new, flags): each side
/// canonicalizes against its own dirfd like renameat2; flags pass
/// through for AT_SYMLINK_FOLLOW validation in the fs layer.
pub(crate) fn sys_linkat(odfd: u64, old: u64, ndfd: u64, new: u64, flags: u64) -> u64 {
    let mut op = [0u8; 257];
    let on = match copy_user_path(old, &mut op) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut np = [0u8; 257];
    let nn = match copy_user_path(new, &mut np) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (ob, ocn) = match user::canon_path(odfd, &op[..on]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (nb, ncn) = match user::canon_path(ndfd, &np[..nn]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_linkat(&ob[..ocn], &nb[..ncn], flags)
}

pub(crate) fn sys_unlinkat(dirfd: u64, path: u64, flags: u64) -> u64 {
    const AT_REMOVEDIR: u64 = 0x200;
    if flags & !(AT_REMOVEDIR) != 0 {
        return EINVAL;
    }
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if flags & AT_REMOVEDIR != 0 {
        return user::fs_rmdir(dirfd, &name[..n]);
    }
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_unlink(&cb[..cn])
}

/// renameat2(olddirfd, old, newdirfd, new, flags): flat namespace —
/// both dirfds only gate on dir-ness like openat's; nonzero flags
/// (RENAME_EXCHANGE/NOREPLACE/WHITEOUT) are EINVAL, renameat passes 0.
/// renameat2(olddirfd, old, newdirfd, new, flags): each path
/// canonicalizes against its own dirfd; nonzero flags EINVAL.
pub(crate) fn sys_renameat2(odfd: u64, old: u64, ndfd: u64, new: u64, flags: u64) -> u64 {
    // RENAME_NOREPLACE(1) is honored; EXCHANGE/WHITEOUT need fs
    // machinery that doesn't exist — honest EINVAL like Linux's
    // unsupported-flag answer.
    if flags & !1 != 0 {
        return EINVAL;
    }
    let mut oname = [0u8; 257];
    let on = match copy_user_path(old, &mut oname) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut nname = [0u8; 257];
    let nn = match copy_user_path(new, &mut nname) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (ob, oc) = match user::canon_path(odfd, &oname[..on]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (nb, nc) = match user::canon_path(ndfd, &nname[..nn]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_rename(&ob[..oc], &nb[..nc], flags == 1)
}

/// truncate(path, len): getname then the shared VFile truncate.
fn sys_truncate(path: u64, len: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_truncate(&cb[..cn], len)
}

/// chdir(path): user string then the shared-table update.
fn sys_chdir(path: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_chdir(&name[..n])
}

/// chroot(path): user string then the shared-table root update.
fn sys_chroot(path: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_chroot(&name[..n])
}

/// acct(path): NULL disables — the empty slice is the kernel's
/// off-signal; otherwise the same copy-then-delegate flow.
fn sys_acct(path: u64) -> u64 {
    if path == 0 {
        return user::sys_acct(&[]);
    }
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_acct(&name[..n])
}

/// mount(165): three user strings (source, target, fstype), the
/// flags word, then the option string — NULL data means "no
/// options"; the tmpfs/ramfs parsers consume it.
fn sys_mount(src: u64, tgt: u64, fstype: u64, flags: u64, data: u64) -> u64 {
    let mut sb = [0u8; 257];
    let mut tb = [0u8; 257];
    let mut fb = [0u8; 257];
    let mut db = [0u8; 257];
    let sn = match copy_user_path(src, &mut sb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let tn = match copy_user_path(tgt, &mut tb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let fn_ = match copy_user_path(fstype, &mut fb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let dn = if data == 0 {
        0
    } else {
        match copy_user_path(data, &mut db) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    user::sys_mount(&sb[..sn], &tb[..tn], &fb[..fn_], flags, &db[..dn])
}

/// quotactl(179): user `special` path string; id/addr are opaque
/// to the quota-less surface (ESRCH after resolution anyway).
fn sys_quotactl(cmd: u64, special: u64, id: u64, addr: u64) -> u64 {
    let mut sb = [0u8; 257];
    let sn = match copy_user_path(special, &mut sb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_quotactl(cmd, &sb[..sn], id, addr)
}

/// umount2(166): user target string + flags word.
fn sys_umount2(tgt: u64, flags: u64) -> u64 {
    let mut tb = [0u8; 257];
    let tn = match copy_user_path(tgt, &mut tb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_umount2(&tb[..tn], flags)
}

/// add_key(248): type + desc strings, payload is a raw user
/// buffer (copied under range_ok inside), ring is a KEY_SPEC_
/// serial constant.
fn sys_add_key(typ: u64, desc: u64, payload: u64, plen: u64, ring: u64) -> u64 {
    let mut tb = [0u8; 257];
    let mut db = [0u8; 257];
    let tn = match copy_user_path(typ, &mut tb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let dn = match copy_user_path(desc, &mut db) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_add_key(&tb[..tn], &db[..dn], payload, plen, ring)
}

/// request_key(249): type + desc strings; callout info is read
/// only on the instantiate path which doesn't exist.
fn sys_request_key(typ: u64, desc: u64, info: u64, dest: u64) -> u64 {
    let mut tb = [0u8; 257];
    let mut db = [0u8; 257];
    let tn = match copy_user_path(typ, &mut tb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let dn = match copy_user_path(desc, &mut db) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_request_key(&tb[..tn], &db[..dn], info, dest)
}

/// sysfs(139): option 1's arg is a name string; 2/3 use the
/// pointer/index slots raw.
fn sys_sysfs(option: u64, a2: u64, a3: u64) -> u64 {
    let mut nb = [0u8; 257];
    let name = if option == 1 && a2 != 0 {
        match copy_user_path(a2, &mut nb) {
            Ok(n) => Some(&nb[..n]),
            Err(e) => return e,
        }
    } else {
        None
    };
    user::sys_sysfs(option, a2, a3, name)
}

/// keyctl(250): string args are positional — cmd 1 name is a2,
/// cmd 10 type/desc are a3/a4. Strings are copied only for the
/// cmds that carry them; NULL stays None.
fn sys_keyctl(cmd: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {
    let mut n2 = [0u8; 257];
    let mut n3 = [0u8; 257];
    let mut n4 = [0u8; 257];
    let cpy = |p: u64, b: &mut [u8; 257]| -> Result<Option<usize>, u64> {
        if p == 0 {
            return Ok(None);
        }
        match copy_user_path(p, b) {
            Ok(n) => Ok(Some(n)),
            Err(e) => Err(e),
        }
    };
    let (s2n, s3n, s4n) = match cmd {
        1 => (
            match cpy(a2, &mut n2) {
                Ok(x) => x,
                Err(e) => return e,
            },
            None,
            None,
        ),
        10 => (
            None,
            match cpy(a3, &mut n3) {
                Ok(x) => x,
                Err(e) => return e,
            },
            match cpy(a4, &mut n4) {
                Ok(x) => x,
                Err(e) => return e,
            },
        ),
        _ => (None, None, None),
    };
    user::sys_keyctl(
        cmd,
        a2,
        a3,
        a4,
        a5,
        s2n.map(|n| &n2[..n]),
        s3n.map(|n| &n3[..n]),
        s4n.map(|n| &n4[..n]),
    )
}

/// pivot_root(155): two canonicalized user path strings./// pivot_root(155): two canonicalized user path strings.
fn sys_pivot_root(new_root: u64, put_old: u64) -> u64 {
    let mut nb = [0u8; 257];
    let mut ob = [0u8; 257];
    let nn = match copy_user_path(new_root, &mut nb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let on = match copy_user_path(put_old, &mut ob) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_pivot_root(&nb[..nn], &ob[..on])
}

/// fsopen(430): fstype name string + flags.
fn sys_fsopen(name: u64, flags: u64) -> u64 {
    let mut nb = [0u8; 257];
    let n = match copy_user_path(name, &mut nb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_fsopen(&nb[..n], flags)
}

/// fsconfig(431): key/value strings — NULL maps to empty (SET_FLAG
/// passes key only; SET_EMPTY has no value).
fn sys_fsconfig(fd: u64, cmd: u64, key: u64, value: u64, aux: u64) -> u64 {
    let mut kb = [0u8; 257];
    let mut vb = [0u8; 257];
    let kn = if key == 0 {
        0
    } else {
        match copy_user_path(key, &mut kb) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    let vn = if value == 0 {
        0
    } else {
        match copy_user_path(value, &mut vb) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    user::sys_fsconfig(fd, cmd, &kb[..kn], &vb[..vn], aux)
}

/// open_tree(428): dirfd + possibly-NULL path (EMPTY_PATH) + flags.
fn sys_open_tree(dfd: u64, path: u64, flags: u64) -> u64 {
    let mut name = [0u8; 257];
    if path == 0 {
        return user::sys_open_tree(dfd, &name[..0], flags);
    }
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_open_tree(dfd, &name[..n], flags)
}

/// open_tree_attr(467): open_tree plus a trailing mount_attr —
/// path is NULL-tolerant like open_tree's.
fn sys_open_tree_attr(dfd: u64, path: u64, flags: u64, uattr: u64, usize_: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = if path == 0 {
        0
    } else {
        match copy_user_path(path, &mut name) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    user::sys_open_tree_attr(dfd, &name[..n], flags, uattr, usize_)
}

/// file_getattr(468)/file_setattr(469): dfd-relative path lookup
/// feeding a struct file_attr; the path pointer may be NULL (the
/// fd's own path answers under AT_EMPTY_PATH).
fn sys_file_getattr(dfd: u64, path: u64, ufattr: u64, usize_: u64, at_flags: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = if path == 0 {
        0
    } else {
        match copy_user_path(path, &mut name) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    user::sys_file_getattr(dfd, &name[..n], ufattr, usize_, at_flags)
}

fn sys_file_setattr(dfd: u64, path: u64, ufattr: u64, usize_: u64, at_flags: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = if path == 0 {
        0
    } else {
        match copy_user_path(path, &mut name) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    user::sys_file_setattr(dfd, &name[..n], ufattr, usize_, at_flags)
}

/// move_mount(429): two dirfd+path pairs, both NULL-tolerant under
/// their own *_EMPTY_PATH flag, plus the flag word.
fn sys_move_mount(fdfd: u64, fpath: u64, tdfd: u64, tpath: u64, flags: u64) -> u64 {
    let mut fb = [0u8; 257];
    let mut tb = [0u8; 257];
    let fn_ = if fpath == 0 {
        0
    } else {
        match copy_user_path(fpath, &mut fb) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    let tn = if tpath == 0 {
        0
    } else {
        match copy_user_path(tpath, &mut tb) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    user::sys_move_mount(fdfd, &fb[..fn_], tdfd, &tb[..tn], flags)
}

/// fspick(433): dirfd + possibly-NULL path (EMPTY_PATH) + flags.
fn sys_fspick(dfd: u64, path: u64, flags: u64) -> u64 {
    let mut name = [0u8; 257];
    if path == 0 {
        return user::sys_fspick(dfd, &name[..0], flags);
    }
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_fspick(dfd, &name[..n], flags)
}

/// mount_setattr(442): path + mount_attr user ptr + struct size.
fn sys_mount_setattr(dfd: u64, path: u64, flags: u64, attr: u64, size: u64) -> u64 {
    let mut name = [0u8; 257];
    if path == 0 {
        return user::sys_mount_setattr(dfd, &name[..0], flags, attr, size);
    }
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_mount_setattr(dfd, &name[..n], flags, attr, size)
}

/// name_to_handle_at(303): copy the path then delegate — the
/// handle/mount_id pointers stay userspace-side.
fn sys_name_to_handle_at(dirfd: u64, path: u64, handle: u64, mount_id: u64, flags: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::sys_name_to_handle_at(dirfd, &name[..n], handle, mount_id, flags)
}

/// mkdir/mkdirat(dirfd, path, mode): mode is the new dir's stored
/// permission bits after the caller's umask.
pub(crate) fn sys_mkdirat(dirfd: u64, path: u64, mode: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::fs_mkdir(dirfd, &name[..n], mode)
}

/// mknodat(dirfd, path, mode, dev): canon inside fs_mknod.
fn sys_mknodat(dirfd: u64, path: u64, mode: u64, dev: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::fs_mknod(dirfd, &name[..n], mode, dev)
}

/// rmdir(path): cwd-relative — canon inside fs_rmdir.
fn sys_rmdir(path: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::fs_rmdir(u64::MAX, &name[..n])
}

/// readlink(path, buf, len): canon then the shared link core —
/// VFile links report their stored target, proc magic links theirs,
/// a non-link EINVALs and a miss ENOENTs like Linux.
fn sys_readlink(path: u64, buf: u64, len: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_readlink(&cb[..cn], buf, len)
}

/// readlinkat(dirfd, path, buf, len): canon resolves dirfd/cwd, then
/// the same link core answers.
fn sys_readlinkat(dirfd: u64, path: u64, buf: u64, len: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_readlink(&cb[..cn], buf, len)
}

/// symlink(target, linkpath): cwd-relative — canon inside fs_symlink.
fn sys_symlink(target: u64, linkpath: u64) -> u64 {
    let mut tp = [0u8; 257];
    let tn = match copy_user_path(target, &mut tp) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut lp = [0u8; 257];
    let ln = match copy_user_path(linkpath, &mut lp) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::fs_symlink(u64::MAX, &tp[..tn], &lp[..ln])
}

/// symlinkat(target, dirfd, linkpath): dirfd canon inside fs_symlink.
pub(crate) fn sys_symlinkat(target: u64, dirfd: u64, linkpath: u64) -> u64 {
    let mut tp = [0u8; 257];
    let tn = match copy_user_path(target, &mut tp) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut lp = [0u8; 257];
    let ln = match copy_user_path(linkpath, &mut lp) {
        Ok(n) => n,
        Err(e) => return e,
    };
    user::fs_symlink(dirfd, &tp[..tn], &lp[..ln])
}

/// chmod(path, mode): canon then the resolved-name chmod — the
/// final link follows like Linux (no lchmod exists).
fn sys_chmod(path: u64, mode: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_chmod(&cb[..cn], mode, false)
}

/// fchmodat(dirfd, path, mode): the x86_64 ABI takes no flags arg —
/// fchmodat2's AT_SYMLINK_NOFOLLOW isn't in this number.
fn sys_fchmodat(dirfd: u64, path: u64, mode: u64) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_chmod(&cb[..cn], mode, false)
}

/// fchmodat2(dirfd, path, mode, flags): fchmodat plus flag
/// support — AT_SYMLINK_NOFOLLOW acts on the link itself (the
/// lchmod shape), AT_EMPTY_PATH with an empty path acts on the
/// dirfd's own inode like fchmod. Unknown bits EINVAL.
fn sys_fchmodat2(dirfd: u64, path: u64, mode: u64, flags: u64) -> u64 {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return EINVAL;
    }
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if n == 0 {
        return if flags & AT_EMPTY_PATH != 0 {
            user::fd_chmod(dirfd, mode)
        } else {
            ENOENT
        };
    }
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_chmod(&cb[..cn], mode, flags & AT_SYMLINK_NOFOLLOW != 0)
}

/// copy_user_name: an xattr name is a bounded C string, not a path —
/// >255 bytes ERANGEs like Linux instead of ENAMETOOLONG.
fn copy_user_name(p: u64, name: &mut [u8; 256]) -> Result<usize, u64> {
    const ERANGE_: u64 = (-34i64) as u64;
    const EFAULT_: u64 = (-14i64) as u64;
    let mut n = 0usize;
    loop {
        if n == 256 {
            return Err(ERANGE_);
        }
        if !user::range_ok(p + n as u64, 1) {
            return Err(EFAULT_);
        }
        // SAFETY: range_ok proved this byte is inside a mapped range.
        let b = unsafe { *((p + n as u64) as *const u8) };
        if b == 0 {
            return Ok(n);
        }
        name[n] = b;
        n += 1;
    }
}

/// Shared path+name resolve for the path-form xattr calls:
/// `follow` splits setxattr from lsetxattr (final link kept).
fn xattr_path(path: u64, name: u64, follow: bool) -> Result<(usize, [u8; 256], usize), u64> {
    let mut pbuf = [0u8; 257];
    let pn = copy_user_path(path, &mut pbuf)?;
    let vfi = user::xattr_vfi(u64::MAX, &pbuf[..pn], follow)?;
    let mut nb = [0u8; 256];
    let nn = copy_user_name(name, &mut nb)?;
    Ok((vfi, nb, nn))
}

pub(crate) fn sys_setxattr(path: u64, name: u64, value: u64, size: u64, flags: u64) -> u64 {
    match xattr_path(path, name, true) {
        Ok((vfi, nb, nn)) => user::fs_setxattr(vfi, &nb[..nn], value, size, flags),
        Err(e) => e,
    }
}

fn sys_lsetxattr(path: u64, name: u64, value: u64, size: u64, flags: u64) -> u64 {
    match xattr_path(path, name, false) {
        Ok((vfi, nb, nn)) => user::fs_setxattr(vfi, &nb[..nn], value, size, flags),
        Err(e) => e,
    }
}

pub(crate) fn sys_fsetxattr(fd: u64, name: u64, value: u64, size: u64, flags: u64) -> u64 {
    let mut nb = [0u8; 256];
    let nn = match copy_user_name(name, &mut nb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match user::fd_xattr_vfi(fd) {
        Ok(vfi) => user::fs_setxattr(vfi, &nb[..nn], value, size, flags),
        Err(e) => e,
    }
}

pub(crate) fn sys_getxattr(path: u64, name: u64, value: u64, size: u64) -> u64 {
    match xattr_path(path, name, true) {
        Ok((vfi, nb, nn)) => user::fs_getxattr(vfi, &nb[..nn], value, size),
        Err(e) => e,
    }
}

fn sys_lgetxattr(path: u64, name: u64, value: u64, size: u64) -> u64 {
    match xattr_path(path, name, false) {
        Ok((vfi, nb, nn)) => user::fs_getxattr(vfi, &nb[..nn], value, size),
        Err(e) => e,
    }
}

pub(crate) fn sys_fgetxattr(fd: u64, name: u64, value: u64, size: u64) -> u64 {
    let mut nb = [0u8; 256];
    let nn = match copy_user_name(name, &mut nb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match user::fd_xattr_vfi(fd) {
        Ok(vfi) => user::fs_getxattr(vfi, &nb[..nn], value, size),
        Err(e) => e,
    }
}

fn sys_listxattr(path: u64, list: u64, size: u64) -> u64 {
    let mut pbuf = [0u8; 257];
    let pn = match copy_user_path(path, &mut pbuf) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match user::xattr_vfi(u64::MAX, &pbuf[..pn], true) {
        Ok(vfi) => user::fs_listxattr(vfi, list, size),
        Err(e) => e,
    }
}

fn sys_llistxattr(path: u64, list: u64, size: u64) -> u64 {
    let mut pbuf = [0u8; 257];
    let pn = match copy_user_path(path, &mut pbuf) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match user::xattr_vfi(u64::MAX, &pbuf[..pn], false) {
        Ok(vfi) => user::fs_listxattr(vfi, list, size),
        Err(e) => e,
    }
}

fn sys_flistxattr(fd: u64, list: u64, size: u64) -> u64 {
    match user::fd_xattr_vfi(fd) {
        Ok(vfi) => user::fs_listxattr(vfi, list, size),
        Err(e) => e,
    }
}

fn sys_removexattr(path: u64, name: u64) -> u64 {
    match xattr_path(path, name, true) {
        Ok((vfi, nb, nn)) => user::fs_removexattr(vfi, &nb[..nn]),
        Err(e) => e,
    }
}

fn sys_lremovexattr(path: u64, name: u64) -> u64 {
    match xattr_path(path, name, false) {
        Ok((vfi, nb, nn)) => user::fs_removexattr(vfi, &nb[..nn]),
        Err(e) => e,
    }
}

fn sys_fremovexattr(fd: u64, name: u64) -> u64 {
    let mut nb = [0u8; 256];
    let nn = match copy_user_name(name, &mut nb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match user::fd_xattr_vfi(fd) {
        Ok(vfi) => user::fs_removexattr(vfi, &nb[..nn]),
        Err(e) => e,
    }
}

/// struct xattr_args { u64 value; u32 size; u32 flags } — the
/// extensible packer setxattrat/getxattrat use for arg 5+6.
/// copy_struct_from_user discipline: usize below VER0 (16) EINVAL,
/// past a page E2BIG, and any nonzero tail past our 16 is E2BIG.
fn copy_xattr_args(uargs: u64, usize_: u64) -> Result<(u64, u32, u32), u64> {
    const E2BIG_: u64 = (-7i64) as u64;
    if usize_ < 16 {
        return Err(EINVAL);
    }
    if usize_ > 4096 {
        return Err(E2BIG_);
    }
    if !user::range_ok(uargs, usize_) {
        return Err(EFAULT);
    }
    // SAFETY: range_ok proved the window under the caller's cr3.
    let (value, size, flags) = unsafe {
        (
            *(uargs as *const u64),
            *((uargs + 8) as *const u32),
            *((uargs + 12) as *const u32),
        )
    };
    for i in 16..usize_ {
        // SAFETY: same validated window.
        if unsafe { *((uargs + i) as *const u8) } != 0 {
            return Err(E2BIG_);
        }
    }
    Ok((value, size, flags))
}

/// Shared dfd/path/at_flags resolution for the xattrat family:
/// EMPTY_PATH on an empty-or-NULL path operates on dfd's own file;
/// NOFOLLOW keeps the final link like the l* forms.
fn xattrat_vfi(dfd: u64, path: u64, at_flags: u64) -> Result<usize, u64> {
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const EFAULT_: u64 = (-14i64) as u64;
    if at_flags & AT_EMPTY_PATH != 0 {
        let empty = if path == 0 {
            true
        } else {
            if !user::range_ok(path, 1) {
                return Err(EFAULT_);
            }
            // SAFETY: range_ok proved the byte.
            unsafe { *(path as *const u8) == 0 }
        };
        if empty {
            return user::fd_xattr_vfi(dfd);
        }
    }
    let mut pbuf = [0u8; 257];
    let pn = copy_user_path(path, &mut pbuf)?;
    user::xattr_vfi(dfd, &pbuf[..pn], at_flags & AT_SYMLINK_NOFOLLOW == 0)
}

fn xattrat_flags_ok(at_flags: u64) -> bool {
    at_flags & !(0x100 | 0x1000) == 0 // NOFOLLOW | EMPTY_PATH only
}

fn sys_setxattrat(dfd: u64, path: u64, at_flags: u64, name: u64, uargs: u64, usize_: u64) -> u64 {
    if !xattrat_flags_ok(at_flags) {
        return EINVAL;
    }
    let (value, size, flags) = match copy_xattr_args(uargs, usize_) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut nb = [0u8; 256];
    let nn = match copy_user_name(name, &mut nb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match xattrat_vfi(dfd, path, at_flags) {
        Ok(vfi) => user::fs_setxattr(vfi, &nb[..nn], value, size as u64, flags as u64),
        Err(e) => e,
    }
}

fn sys_getxattrat(dfd: u64, path: u64, at_flags: u64, name: u64, uargs: u64, usize_: u64) -> u64 {
    if !xattrat_flags_ok(at_flags) {
        return EINVAL;
    }
    let (value, size, flags) = match copy_xattr_args(uargs, usize_) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if flags != 0 {
        return EINVAL;
    }
    let mut nb = [0u8; 256];
    let nn = match copy_user_name(name, &mut nb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match xattrat_vfi(dfd, path, at_flags) {
        Ok(vfi) => user::fs_getxattr(vfi, &nb[..nn], value, size as u64),
        Err(e) => e,
    }
}

fn sys_listxattrat(dfd: u64, path: u64, at_flags: u64, list: u64, size: u64) -> u64 {
    if !xattrat_flags_ok(at_flags) {
        return EINVAL;
    }
    match xattrat_vfi(dfd, path, at_flags) {
        Ok(vfi) => user::fs_listxattr(vfi, list, size),
        Err(e) => e,
    }
}

fn sys_removexattrat(dfd: u64, path: u64, at_flags: u64, name: u64) -> u64 {
    if !xattrat_flags_ok(at_flags) {
        return EINVAL;
    }
    let mut nb = [0u8; 256];
    let nn = match copy_user_name(name, &mut nb) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match xattrat_vfi(dfd, path, at_flags) {
        Ok(vfi) => user::fs_removexattr(vfi, &nb[..nn]),
        Err(e) => e,
    }
}

/// chown/lchown(dirfd-less and dirfd variants share this): canon
/// then fs_chown — `nofollow` is the lchown/AT_SYMLINK_NOFOLLOW
/// split, acting on the link itself.
fn sys_chown_path(dirfd: u64, path: u64, uid: u64, gid: u64, nofollow: bool) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_chown(&cb[..cn], uid, gid, nofollow)
}

/// fchownat(dirfd, path, uid, gid, flags): AT_SYMLINK_NOFOLLOW and
/// AT_EMPTY_PATH only — an empty path with EMPTY_PATH operates on
/// the dirfd's own inode like Linux.
fn sys_fchownat(dirfd: u64, path: u64, uid: u64, gid: u64, flags: u64) -> u64 {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return EINVAL;
    }
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if n == 0 && flags & AT_EMPTY_PATH != 0 {
        return user::fd_chown(dirfd, uid, gid);
    }
    sys_chown_path(dirfd, path, uid, gid, flags & AT_SYMLINK_NOFOLLOW != 0)
}

/// utime(path, times): utimbuf {actime,modtime} seconds pairs;
/// NULL means "now" like utimensat's NULL times. i386's utimbuf is
/// two i32 seconds (old_time_t) — compat halves the read width.
fn sys_utime(path: u64, times: u64, compat: bool) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(u64::MAX, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let ts = if times == 0 {
        None
    } else {
        let bad = if compat {
            !user::range_ok(times, 8)
        } else {
            !user::range_ok(times, 16)
        };
        if bad {
            return EFAULT;
        }
        let (a, m) = if compat {
            // SAFETY: [times, times+8) validated readable user memory.
            (
                unsafe { (times as *const i32).read_unaligned() } as i64 as u64,
                unsafe { (times as *const i32).add(1).read_unaligned() } as i64 as u64,
            )
        } else {
            // SAFETY: [times, times+16) validated readable user memory.
            (unsafe { (times as *const u64).read_unaligned() }, unsafe {
                (times as *const u64).add(1).read_unaligned()
            })
        };
        Some([[a, 0], [m, 0]])
    };
    user::fs_utimens(&cb[..cn], ts, false)
}

/// utimes/futimesat(dirfd, path, timeval[2]): each spec is
/// {sec, usec} — usec must be <1e6 like Linux, NULL means now.
/// compat reads timeval32 ({i32 sec, i32 usec} pairs, 16 bytes).
fn sys_utimes_path(dirfd: u64, path: u64, times: u64, compat: bool) -> u64 {
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let ts = if times == 0 {
        None
    } else {
        let bad = if compat {
            !user::range_ok(times, 16)
        } else {
            !user::range_ok(times, 32)
        };
        if bad {
            return EFAULT;
        }
        let mut t = [[0u64; 2]; 2];
        if compat {
            for (i, e) in t.iter_mut().enumerate() {
                // SAFETY: [times, times+16) validated readable.
                let s = unsafe { (times as *const i32).add(i * 2).read_unaligned() } as i64 as u64;
                let u = unsafe { (times as *const i32).add(i * 2 + 1).read_unaligned() } as i64;
                if !(0..1_000_000).contains(&u) {
                    return EINVAL;
                }
                *e = [s, u as u64 * 1000];
            }
        } else {
            for (i, e) in t.iter_mut().enumerate() {
                // SAFETY: [times, times+32) validated readable.
                let s = unsafe { (times as *const u64).add(i * 2).read_unaligned() };
                let u = unsafe { (times as *const u64).add(i * 2 + 1).read_unaligned() };
                if u >= 1_000_000 {
                    return EINVAL;
                }
                *e = [s, u * 1000];
            }
        }
        Some(t)
    };
    user::fs_utimens(&cb[..cn], ts, false)
}

/// Copy a utimensat-style timespec[2] out of user memory — raw
/// sec/nsec pairs; fs_utimens validates the NOW/OMIT sentinels.
/// NULL means both-NOW.
fn utimens_read(times: u64, compat: bool) -> Result<Option<[[u64; 2]; 2]>, u64> {
    if times == 0 {
        return Ok(None);
    }
    // timespec64 is 32 bytes on both ABIs; timespec32 is two
    // {i32 sec, i32 nsec} pairs — sign-extended like Linux's
    // compat get_timespec64, and fs_utimens validates the range.
    if !user::range_ok(times, if compat { 16 } else { 32 }) {
        return Err(EFAULT);
    }
    let mut t = [[0u64; 2]; 2];
    for (i, e) in t.iter_mut().enumerate() {
        if compat {
            // SAFETY: [times, times+16) validated readable.
            *e = [
                unsafe { (times as *const i32).add(i * 2).read_unaligned() } as i64 as u64,
                unsafe { (times as *const i32).add(i * 2 + 1).read_unaligned() } as i64 as u64,
            ];
        } else {
            // SAFETY: [times, times+32) validated readable.
            *e = [
                unsafe { (times as *const u64).add(i * 2).read_unaligned() },
                unsafe { (times as *const u64).add(i * 2 + 1).read_unaligned() },
            ];
        }
    }
    Ok(Some(t))
}

/// utimensat(dirfd, path, timespec[2], flags): AT_SYMLINK_NOFOLLOW +
/// AT_EMPTY_PATH; NULL times is both-NOW. A NULL path is futimens:
/// the dirfd itself is the target (tar stamps extracted files it
/// still holds open) — NOFOLLOW is EINVAL there like Linux since
/// there's no link to not follow, and NULL at AT_FDCWD is EFAULT.
fn sys_utimensat(dirfd: u64, path: u64, times: u64, flags: u64, compat: bool) -> u64 {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return EINVAL;
    }
    if path == 0 {
        if flags & AT_SYMLINK_NOFOLLOW != 0 {
            return EINVAL;
        }
        if dirfd as i32 == -100 {
            return EFAULT;
        }
        return user::fd_utimens(
            dirfd,
            match utimens_read(times, compat) {
                Ok(t) => t,
                Err(e) => return e,
            },
        );
    }
    let mut name = [0u8; 257];
    let n = match copy_user_path(path, &mut name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    // Path copied before the times pointer is touched — a bad path
    // outranks a bad times pointer like Linux's getname ordering.
    let ts = match utimens_read(times, compat) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if n == 0 && flags & AT_EMPTY_PATH != 0 {
        return user::fd_utimens(dirfd, ts);
    }
    let (cb, cn) = match user::canon_path(dirfd, &name[..n]) {
        Ok(x) => x,
        Err(e) => return e,
    };
    user::fs_utimens(&cb[..cn], ts, flags & AT_SYMLINK_NOFOLLOW != 0)
}

/// write(fd, buf, len): console fds only, buffer fully validated
/// against the process's mapped user ranges before a single byte is
/// read — this is the trust boundary, not a convenience check.
fn sys_write(ctx: &mut user::UCtx, fd: u64, buf: u64, len: u64) -> u64 {
    if !user::fd_is_console(fd) {
        return user::fd_write(ctx, fd, buf, len);
    }
    // Job control: with TOSTOP set, a background pgrp writing the
    // tty is SIGTTOU'd (or EIO when orphaned) before a byte moves.
    let gate = user::tty_tostop_gate();
    if gate != 0 {
        return gate;
    }
    if len == 0 {
        return 0;
    }
    if len > MAX_COPY {
        return EINVAL;
    }
    if !user::range_ok(buf, len) {
        return EFAULT;
    }
    // SAFETY: range_ok proved [buf, buf+len) lies inside a mapped
    // user range under the current (process) page table.
    let s = unsafe { core::slice::from_raw_parts(buf as *const u8, len as usize) };
    match core::str::from_utf8(s) {
        // tty semantics: user bytes reach the console verbatim — no
        // kernel-log record framing (the timestamp prefix would corrupt
        // cursor-addressed full-screen apps).
        Ok(t) => log::user_out(t),
        Err(_) => log::printk(format_args!("rustux: user write: {len}B non-utf8")),
    }
    // Flush now — main is parked in sched_launch for the whole task
    // phase, so without a syscall-side drain the small ring wraps and
    // user output is lost before it reaches the console.
    log::drain_task();
    len
}

/// writev for i386: struct iovec32 is {base: u32, len: u32}.
fn sys_writev32(ctx: &mut user::UCtx, fd: u64, iov: u64, cnt: u64) -> u64 {
    if cnt == 0 {
        return 0;
    }
    if cnt > 32 || !user::range_ok(iov, cnt * 8) {
        return EINVAL;
    }
    let mut done = 0u64;
    let sp0 = user::sigpipe_pending();
    for i in 0..cnt {
        let (base, len) = unsafe {
            (
                ((iov + i * 8) as *const u32).read_unaligned() as u64,
                ((iov + i * 8 + 4) as *const u32).read_unaligned() as u64,
            )
        };
        if len == 0 {
            continue;
        }
        let n = sys_write(ctx, fd, base, len);
        if (n as i64) < 0 {
            // Positive progress suppresses the SIGPIPE a failed
            // segment raised — Linux's stream sendmsg answers the
            // copied count without reaching sk_stream_error.
            return if done > 0 {
                user::sigpipe_restore(sp0);
                done
            } else {
                n
            };
        }
        done += n;
        if n < len {
            break;
        }
    }
    done
}

/// writev(fd, iov, cnt): gather-write each iovec through sys_write —
/// the console-fanout and pipe paths stay identical to write(). The
/// vector itself is gate-checked; each element re-validates its own
/// buffer inside sys_write. (readv lives in user.rs with fd_read.)
fn sys_writev(ctx: &mut user::UCtx, fd: u64, iov: u64, cnt: u64) -> u64 {
    if cnt == 0 {
        return 0;
    }
    if cnt > 32 || !user::range_ok(iov, cnt * 16) {
        return EINVAL;
    }
    let mut done = 0u64;
    let sp0 = user::sigpipe_pending();
    for i in 0..cnt {
        // SAFETY: range_ok proved the iovec array readable user memory.
        let (base, len) = unsafe {
            (
                ((iov + i * 16) as *const u64).read_unaligned(),
                ((iov + i * 16 + 8) as *const u64).read_unaligned(),
            )
        };
        if len == 0 {
            continue;
        }
        let n = sys_write(ctx, fd, base, len);
        if (n as i64) < 0 {
            // Positive progress suppresses the SIGPIPE a failed
            // segment raised — same rule as the sendmsg arm.
            return if done > 0 {
                user::sigpipe_restore(sp0);
                done
            } else {
                n
            };
        }
        done += n;
        if n < len {
            break;
        }
    }
    done
}

/// exit(code): hand off to the scheduler — resume the next Runnable
/// task's ctx, or unwind to the saved kernel frame when none remain.
/// Ring 0 Surgeon test hook: fault the kernel on purpose while
/// servicing this syscall. Triple-gated: caller uid 0, rdi magic,
/// rsi magic — anything else is a plain EINVAL/EPERM. The write target
/// 0x0000_dead_beef_0000 is a canonical low-half address no test task
/// ever maps, so this is a guaranteed not-present #PF in kernel mode
/// (CPL0) — exactly the surgeon's Phase A input. Never returns on a
/// correct kernel: the surgeon kills the task mid-fault.
#[inline(never)]
fn wx_text_anchor() -> u64 {
    0x5396
}

static mut WX_DATA_RET: [u8; 4] = [0xc3, 0x90, 0x90, 0x90];

fn sys_surgeon_inject(magic1: u64, magic2: u64, mode: u64, arg: u64) -> u64 {
    const EPERM: u64 = (-1i64) as u64;
    const EINVAL: u64 = (-22i64) as u64;
    if user::sys_getuid() != 0 {
        return EPERM;
    }
    if magic1 != 0x5075_e0e0 || magic2 != 0xdead_beef {
        return EINVAL;
    }
    // rdx: low byte mode (0 KILL default, 1 arm one-shot SKIP, 2 arm
    // one-shot PATCH), second byte fault type. Undefined values are
    // EINVAL — the surgeon must never take an undefined action even
    // under test.
    let ftype = (mode >> 8) & 0xff;
    match mode & 0xff {
        0 => crate::surgeon::arm_mode(0),
        1 => crate::surgeon::arm_mode(1),
        2 => crate::surgeon::arm_mode(2),
        _ => return EINVAL,
    }
    if ftype > 6 {
        return EINVAL;
    }
    if ftype == 6 && !(crate::elf::USER_VA_LO..crate::elf::USER_VA_HI).contains(&arg) {
        return EINVAL;
    }
    log::printk(format_args!(
        "rustux: surgeon: injecting kernel fault on behalf of task"
    ));
    match ftype {
        // type 0: plain store to unmapped memory — SKIP/PATCH eligible.
        0 => unsafe {
            // SAFETY: deliberately dereferencing an unmapped address IS
            // the test — this instruction is supposed to fault.
            core::ptr::write_volatile(0x0000_dead_beef_0000usize as *mut u32, 0xdead_beef);
        },
        // type 1: LOAD from unmapped memory — a correct surgeon REFUSES
        // skip/patch (stale destination register = corruption) and
        // kills the task. Control must never reach the return.
        1 => unsafe {
            // SAFETY: same deliberate-fault contract as type 0.
            let v = core::ptr::read_volatile(0x0000_dead_beef_0000usize as *const u32);
            // Survival means the policy is broken — make it visible.
            return 0x5397 + v as u64;
        },
        // type 2: LOCK-prefixed RMW store to unmapped memory — the
        // has_lock gate must force KILL_TASK regardless of store class.
        2 => unsafe {
            // SAFETY: deliberate fault; asm keeps the lock prefix exact.
            core::arch::asm!(
                "lock add dword ptr [{a}], 1",
                a = in(reg) 0x0000_dead_beef_0000usize,
                options(nostack)
            );
        },
        // type 3: instruction-fetch fault — call into unmapped memory.
        // decode_at refuses ifetch faults (the rip page may not exist),
        // so even an armed mode must fall back to KILL_TASK.
        3 => unsafe {
            // SAFETY: deliberately calling unmapped memory IS the test.
            let f: extern "C" fn() = core::mem::transmute(0x0000_dead_beef_0000usize);
            f();
        },
        // type 4: W^X proof — Ring-0 store directly to read-only kernel .text.
        // Under CR0.WP + R-X .text, `mov byte ptr [rax], 0x90` raises #PF(P|W);
        // mode 0 kills the task, mode 1 skips the store leaving .text intact.
        4 => unsafe {
            let p = wx_text_anchor as *const () as usize;
            let before = core::ptr::read_volatile(p as *const u8);
            core::arch::asm!(
                "mov byte ptr [{a}], {v}",
                a = in(reg) p,
                v = const 0x90u8,
                options(nostack)
            );
            let after = core::ptr::read_volatile(p as *const u8);
            if after != before {
                return 0xbad0_0001; // W^X broken: .text write succeeded!
            }
            return wx_text_anchor();
        },
        // type 5: W^X proof — Ring-0 instruction fetch from writable .data (`NX`).
        // Without NX on .data, the `0xc3` (`ret`) byte returns cleanly (0xbad0_0002);
        // with NX, calling into .data raises an ifetch #PF that refuses SKIP/PATCH.
        5 => unsafe {
            let p = core::ptr::addr_of!(WX_DATA_RET) as usize;
            let f: extern "C" fn() = core::mem::transmute(p);
            f();
            return 0xbad0_0002; // W^X broken: executed from .data!
        },
        // type 6: SMEP proof — Ring-0 instruction fetch from a mapped Ring-3
        // `PROT_READ | PROT_EXEC` user page (`arg`, validated in `[USER_VA_LO, USER_VA_HI)`).
        // Under CR4.SMEP, calling into `PTE.USER` memory from CPL0 raises an
        // ifetch #PF (`err & 0x10 != 0`) that refuses SKIP/PATCH -> SIGKILL.
        _ => unsafe {
            let f: extern "C" fn() = core::mem::transmute(arg as usize);
            f();
            return 0xbad0_0003; // SMEP broken: ret2usr executed in Ring 0!
        },
    }
    // A correct surgeon never lets control reach here (except type 0
    // skip/patch, which resumes past the patched or skipped store).
    0x5396
}

fn sys_exit(code: u64) -> ! {
    let (ou, tu, slots, refs, tcps) = user::fd_telemetry();
    log::printk(format_args!(
        "rustux: user: pid {} {} exit({code}) ofds {ou} tabs {tu} slots {slots} refs {refs} tcps {tcps}",
        user::getpid(),
        user::cur_exe()
    ));
    log::drain_task();
    user::task_exit(code)
}

/// run-440: per-nr maximum in-syscall tick stretch (continuous kernel
/// hold time — kernel frames never preempt) and call counts.
/// Compile-time gate: the per-syscall rdtsc pair measurably shifts
/// timing margins in async-sensitive tests (pkttest capture/SIGIO
/// lines flaked under measurement). Flip to true for measurement
/// boots — the report still prints unconditionally (all-zero when off).
pub const STRETCH_MEASURE: bool = false;
static mut SYSC_STRETCH: [u64; 512] = [0; 512];
static mut SYSC_CALLS: [u64; 512] = [0; 512];

/// Dump the worst kernel-stretch offenders at boot end — the
/// preemption-window design input. max is in 10ms ticks.
pub fn stretch_report() {
    let st = unsafe { &*core::ptr::addr_of!(SYSC_STRETCH) };
    let ct = unsafe { &*core::ptr::addr_of!(SYSC_CALLS) };
    let total: u64 = ct.iter().sum();
    crate::log::printk(format_args!("rustux: stretch: {} measured syscalls", total));
    // top-12 by repeated max scan — no allocation.
    let mut printed = [false; 512];
    for _ in 0..12 {
        let mut best: Option<usize> = None;
        for i in 0..512 {
            if st[i] > 0 && !printed[i] && best.map_or(true, |j| st[i] > st[j]) {
                best = Some(i);
            }
        }
        match best {
            Some(i) => {
                printed[i] = true;
                let hz = crate::rtc::tsc_hz();
                let us = if hz > 0 { st[i] * 1_000_000 / hz } else { 0 };
                crate::log::printk(format_args!(
                    "rustux: stretch: nr {} max {}us ({}cyc) calls {}",
                    i, us, st[i], ct[i]
                ));
            }
            None => break,
        }
    }
}

/// ABI-proof transit for the yield asm (per-cpu: each cpu writes
/// only its own slot, IF masked — inherently atomic): avoids every
/// register-convention question.
#[no_mangle]
pub static mut KF_KFP: [u64; 9] = [0; 9];
#[no_mangle]
pub static mut KF_NEXT: [usize; 9] = [0; 9];

/// Cond-resched primitives — implemented in the entry asm above.
pub unsafe fn kf_yield(kfp: *mut u64, next: usize) {
    unsafe {
        let c = crate::cpu::cpu_slot();
        (*core::ptr::addr_of_mut!(KF_KFP))[c] = kfp as u64;
        (*core::ptr::addr_of_mut!(KF_NEXT))[c] = next;
        kframe_yield();
    }
}
pub unsafe fn kf_restore(sp: u64) -> ! {
    unsafe { kframe_restore(sp) }
}
