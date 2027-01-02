// pidnstest — PID namespace proofs (run-99):
//  1. unshare(CLONE_NEWPID) doesn't migrate the caller; the NEXT
//     child is vpid 1 in the fresh ns (getpid()==1, getppid()==0)
//  2. the parent still sees the child by its global pid; wait4 in
//     the parent reaps it
//  3. fork-share: inside the ns a grandchild is vpid 2, and the
//     ns-init sees it via getpid-translated wait/kill
//  4. clone(CLONE_NEWPID) proof — isolated at birth
//  5. nesting refusal: unshare(CLONE_NEWPID) inside a non-root ns EINVALs
//  6. NS_GET_PARENT (run-702): root pid ns EPERM from root, own
//     non-root pid ns EPERM from inside, child pid ns parent fd
//     from root (and EPERM on that root fd)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("pidnstest: FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; \
} } while (0)

#define CLONE_NEWPID 0x20000000
#define NS_GET_PARENT 0xb702

static int xunshare(int f) { return syscall(272, f); }
static long xclone(unsigned long flags, unsigned long stack) {
    return syscall(56, flags, stack, 0, 0, 0);
}

int main(void) {
    errno = 0;
    // 6a: NS_GET_PARENT on the root pid ns is EPERM (no parent),
    // and on a kind with no get_parent (mnt) EINVAL — host oracle.
    int self_p = open("/proc/self/ns/pid", O_RDONLY);
    check(self_p >= 0);
    if (self_p >= 0) {
        errno = 0;
        int rp = ioctl(self_p, NS_GET_PARENT);
        check(rp < 0 && errno == EPERM);
        if (rp >= 0) close(rp);
        close(self_p);
    }
    int self_m = open("/proc/self/ns/mnt", O_RDONLY);
    check(self_m >= 0);
    if (self_m >= 0) {
        errno = 0;
        int mp = ioctl(self_m, NS_GET_PARENT);
        check(mp < 0 && errno == EINVAL);
        if (mp >= 0) close(mp);
        close(self_m);
    }
    // 1+2: unshare then fork — child is pid 1 in the new ns
    check(xunshare(CLONE_NEWPID) == 0);
    long self_before = getpid();
    printf("pidnstest: self=%ld\n", self_before);
    pid_t c = fork();
    if (c != 0) {
        printf("pidnstest: fork-child-as-seen-by-parent=%d\n", (int)c);
        check(c > 1); // parent sees the GLOBAL pid
    }
    if (c == 0) {
        // in the child: we are the namespace init
        printf("pidnstest: ns-init getpid=%d getppid=%d\n", (int)getpid(), (int)getppid());
        check(getpid() == 1);
        check(getppid() == 0);
        // 6b: from inside, NS_GET_PARENT on our own pid ns is
        // EPERM — pidns_get_parent only hands the parent out to
        // a caller whose active pid ns is the parent or above.
        int own_p = open("/proc/self/ns/pid", O_RDONLY);
        check(own_p >= 0);
        if (own_p >= 0) {
            errno = 0;
            int op = ioctl(own_p, NS_GET_PARENT);
            check(op < 0 && errno == EPERM);
            if (op >= 0) close(op);
            close(own_p);
        }
        // 3: a grandchild shares our ns and mints the next vpid
        pid_t g = fork();
        if (g != 0) {
            printf("pidnstest: grandchild-as-seen-by-nsinit=%d\n", (int)g);
            check(g == 2); // parent (ns-init) sees vpid 2
        }
        if (g == 0) {
            check(getpid() == 2);
            check(getppid() == 1);
            // nesting refusal: unshare inside non-root ns EINVALs
            errno = 0;
            check(xunshare(CLONE_NEWPID) == -1 && errno == EINVAL);
            // kill by vpid: signal self-group member 1 (the init) with sig 0
            errno = 0;
            check(syscall(62, 1, 0) == 0); // kill(1,0) — visible, permitted
            // invisible: the outer boot init (global pid 1) — vpid 1 here
            // maps to OUR init; probe a vpid nobody holds
            errno = 0;
            check(syscall(62, 99, 0) == -1 && errno == ESRCH);
            _exit(0);
        }
        // ns-init waits using the vpid
        int st = 0;
        pid_t w = wait(&st);
        printf("pidnstest: nsinit wait got=%d\n", (int)w);
        check(w == 2);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        _exit(fails ? 1 : 0);
    }
    int st = 0;
    pid_t w = waitpid(c, &st, 0);
    check(w == c); // root parent reaps by global pid
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // 4: clone(CLONE_NEWPID) — child isolated at birth. The pipe
    // keeps it alive while the root parent probes NS_GET_PARENT
    // on its pid ns (6c): parent fd from root, EPERM on root.
    int pfd[2];
    check(pipe(pfd) == 0);
    long cc = xclone(CLONE_NEWPID | 17, 0); // SIGCHLD exit signal
    if (cc != 0) {
        printf("pidnstest: clone-child-as-seen-by-parent=%ld\n", cc);
        check(cc > 1); // parent sees global pid
        close(pfd[0]);
        char pp[64];
        snprintf(pp, sizeof pp, "/proc/%ld/ns/pid", cc);
        int cpfd = open(pp, O_RDONLY);
        check(cpfd >= 0);
        if (cpfd >= 0) {
            int par = ioctl(cpfd, NS_GET_PARENT);
            check(par >= 0);
            if (par >= 0) {
                errno = 0;
                int gp = ioctl(par, NS_GET_PARENT);
                check(gp < 0 && errno == EPERM);
                if (gp >= 0) close(gp);
                close(par);
            }
            close(cpfd);
        }
        check(write(pfd[1], "x", 1) == 1);
        close(pfd[1]);
    }
    if (cc == 0) {
        close(pfd[1]);
        check(getpid() == 1);
        check(getppid() == 0);
        char b;
        check(read(pfd[0], &b, 1) == 1);
        close(pfd[0]);
        _exit(fails ? 1 : 0);
    }
    st = 0;
    w = waitpid(cc, &st, 0);
    check(w == cc);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // sanity: parent getpid unchanged by everything above
    check(getpid() == self_before);

    if (fails == 0) {
        printf("pidnstest: 0 failures, done\n");
    } else {
        printf("pidnstest: %d failures\n", fails);
    }
    return fails;
}
