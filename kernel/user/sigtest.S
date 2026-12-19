# Rustux userspace: signals selftest.
# rt_sigaction=13 rt_sigreturn=15 pipe=22 kill=62 fork=57 wait4=61.
# Proves: handler install, EINVAL paths, ESRCH, a blocked read
# interrupted by SIGUSR1 (handler runs, sigreturn -> -EINTR), and
# signal-death wstatus (bare signo) via wait4.
# Parent exit code = failed checks; child dies to SIGTERM.
# Entry-sync: the child waits on a second pipe until the parent is
# about to enter read() -- an unsynchronized kill can land before
# the parent blocks (handler runs, then read() sleeps forever on
# the empty pipe), which under KVM/real parallelism hung the whole
# boot suite (CI tabs=2, sigtest never exiting). Entry-sync alone
# still leaves a window: the parent can be preempted between the
# ready-byte write returning and read() entry, the kill lands and
# the handler runs there, and read() then blocks forever (same
# tabs=2 signature, fork CI 2026-12-18). Backstop: SIGALRM with
# the same handler armed before the ready byte -- if SIGUSR1 was
# consumed early, the alarm interrupts the blocked read instead;
# either way read() returns -EINTR with the marker set. Cancelled
# right after read() returns so it cannot disturb wait4.
    .section .text
    .globl _start
_start:
    xor %r15d, %r15d            # failures

    # sigaction(SIGUSR1=10, {handler}) -> 0
    mov $13, %eax
    mov $10, %edi
    lea act(%rip), %rsi
    xor %edx, %edx
    syscall
    test %rax, %rax
    je 1f
    inc %r15d
1:
    # sigaction(SIGALRM=14, {handler}) -> 0 (backstop, see header)
    mov $13, %eax
    mov $14, %edi
    lea act(%rip), %rsi
    xor %edx, %edx
    syscall
    test %rax, %rax
    je 11f
    inc %r15d
11:
    # sigaction(32, ...) -> EINVAL
    mov $13, %eax
    mov $32, %edi
    lea act(%rip), %rsi
    xor %edx, %edx
    syscall
    cmp $-22, %rax
    je 2f
    inc %r15d
2:
    # sigaction(SIGKILL=9, handler) -> EINVAL: uncatchable
    mov $13, %eax
    mov $9, %edi
    lea act(%rip), %rsi
    xor %edx, %edx
    syscall
    cmp $-22, %rax
    je 3f
    inc %r15d
3:
    # kill(999999, 1) -> ESRCH
    mov $62, %eax
    mov $999999, %edi
    mov $1, %esi
    syscall
    cmp $-3, %rax
    je 4f
    inc %r15d
4:
    # kill(0-bad-sig): kill(1, 32) -> EINVAL
    mov $62, %eax
    mov $1, %edi
    mov $32, %esi
    syscall
    cmp $-22, %rax
    je 5f
    inc %r15d
5:
    # pipe -> rfd=3 wfd=4 (read stays empty: blocks)
    mov $22, %eax
    lea -256(%rsp), %rdi
    xor %esi, %esi
    syscall
    test %rax, %rax
    je 6f
    inc %r15d
6:
    mov -256(%rsp), %r14d       # rfd
    # sync pipe -> srfd/swfd at -272(%rsp): entry-sync (see header)
    mov $22, %eax
    lea -272(%rsp), %rdi
    xor %esi, %esi
    syscall
    test %rax, %rax
    je 62f
    inc %r15d
62:
    mov -268(%rsp), %r13d       # swfd (parent signals ready)
    # fork — child signals, parent blocks on the empty pipe
    mov $57, %eax
    syscall
    test %rax, %rax
    js 61f
    jz child
    jmp parent
61: inc %r15d
    jmp report

parent:
    mov %rax, %r12              # child pid
    # alarm(3): backstop interrupt for the blocked read below
    mov $37, %eax
    mov $3, %edi
    syscall
    # signal ready, then immediately block in read: the child
    # cannot kill before this byte, and its wake latency dwarfs
    # the few instructions to the blocking read
    movb $0x52, -512(%rsp)      # 'R'
    mov %r13, %rdi
    lea -512(%rsp), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
    # read(rfd, buf, 1): blocks; child's kill -> handler ->
    # sigreturn -> -EINTR
    mov %r14, %rdi
    lea -512(%rsp), %rsi
    mov $1, %edx
    xor %eax, %eax
    syscall
    mov %rax, %r13              # save read result
    # alarm(0): cancel backstop before wait4
    mov $37, %eax
    xor %edi, %edi
    syscall
    cmp $-4, %r13               # -EINTR
    je 7f
    inc %r15d
7:
    # the handler ran before the EINTR return — marker == 'H'
    cmpb $0x48, marker(%rip)
    je 8f
    inc %r15d
8:
    # wait4 -> child died to SIGTERM: status = bare signo 15
    mov $-1, %rdi
    lea -512(%rsp), %rsi
    xor %edx, %edx
    mov $61, %eax
    syscall
    cmp %r12, %rax
    je 9f
    inc %r15d
9:
    mov -512(%rsp), %eax
    cmp $15, %eax
    je report
    inc %r15d

report:
    mov $1, %eax
    mov $1, %edi
    lea msg(%rip), %rsi
    mov $(msg_end - msg), %edx
    syscall
    mov $60, %eax
    mov %r15d, %edi
    syscall
    ud2

child:
    # wait for the parent's ready byte before signalling
    mov -272(%rsp), %edi        # srfd
    lea -512(%rsp), %rsi
    mov $1, %edx
    xor %eax, %eax
    syscall
    # kill(ppid, SIGUSR1) -- interrupts the parent's blocked read
    mov $110, %eax
    syscall                     # getppid
    mov %rax, %r14
    mov %r14, %rdi
    mov $10, %esi
    mov $62, %eax
    syscall
    test %rax, %rax
    js cfail
    # kill(self, SIGTERM) — default action: death, status = 15
    mov $39, %eax
    syscall                     # getpid
    mov %rax, %rdi
    mov $15, %esi
    mov $62, %eax
    syscall
    # unreachable — the signal delivers at this syscall's return
    mov $60, %eax
    mov $9, %edi
    syscall
cfail:
    mov $60, %eax
    mov $99, %edi
    syscall
    ud2

handler:
    movb $0x48, marker(%rip)    # 'H'
    ret                         # restorer stub -> rt_sigreturn

    .section .data
act:
    .quad handler               # sa_handler — we read word 0 only
    .quad 0, 0, 0
marker:
    .byte 0

    .section .text
msg:
    .ascii "sigtest: signal checks done\n"
msg_end:
