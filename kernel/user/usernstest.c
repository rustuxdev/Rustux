// userns test — user namespaces (run-608, U1):
//   unshare/clone CLONE_NEWUSER unprivileged, parent-written
//   uid_map/gid_map/setgroups, caps-by-creator (capget), nested
//   creation (R12), parse/permission EINVAL/EPERM, ns/user +
//   NS_GET_* ioctls, setns(USER), R11 EACCES. Forked sections
//   report via exit status; exit = failures. Map writes always
//   target CLONE-born children (parent-write to an unshare-born
//   child EPERMs on the host, R14 — Rustux does not reproduce it).
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <stdint.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)
#define CCHK(c, w) do { if (!(c)) { printf("FAIL(child): %s\n", w); cf++; } } while (0)

#define CLONE_NEWUSER 0x10000000
#define CLONE_NEWUTS  0x04000000
#define CLONE_NEWNS   0x00020000
#define NS_GET_USERNS    0xb701
#define NS_GET_PARENT    0xb702
#define NS_GET_NSTYPE    0xb703
#define NS_GET_OWNER_UID 0xb704

static long sys_unshare(long fl) { return syscall(272, fl); }
static long sys_setns(long fd, long fl) { return syscall(308, fd, fl); }

struct cap_hdr { uint32_t ver; int pid; };
struct cap_dat { uint32_t eff, prm, inh; };

// capget self: returns eff/prm word pairs (v2 layout).
static int capget_self(uint32_t *eff_lo, uint32_t *eff_hi,
                       uint32_t *prm_lo, uint32_t *prm_hi) {
    struct cap_hdr h = { 0x20080522, 0 };
    struct cap_dat d[2];
    memset(d, 0, sizeof d);
    if (syscall(SYS_capget, &h, d) != 0) return -1;
    *eff_lo = d[0].eff; *eff_hi = d[1].eff;
    *prm_lo = d[0].prm; *prm_hi = d[1].prm;
    return 0;
}

static int read_all(const char *path, char *buf, size_t n) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t r = fread(buf, 1, n - 1, f);
    buf[r] = 0;
    fclose(f);
    return (int)r;
}

// Write `data` to `path` (O_WRONLY, fresh open); returns the
// write(2) result and the errno in *err.
static long write_path(const char *path, const char *data, int *err) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) { *err = errno; return -1; }
    errno = 0;
    ssize_t w = write(fd, data, strlen(data));
    *err = errno;
    close(fd);
    return (long)w;
}

static void map_path(char *out, size_t n, pid_t pid, const char *leaf) {
    snprintf(out, n, "/proc/%d/%s", (int)pid, leaf);
}

static int status_uids(const char *st, unsigned *r, unsigned *e,
                       unsigned *s, unsigned *f) {
    const char *p = strstr(st, "Uid:\t");
    if (!p) return 0;
    return sscanf(p + 5, "%u %u %u %u", r, e, s, f) == 4;
}

// A clone-born child that blocks on `rd` until the parent has
// written its maps, then runs `body(cf)` and exits with cf.
// The parent drives it with: write(go, "x", 1) then waitpid.
static volatile int spin_go;
struct child_ctx {
    int rd;      // parent->child go pipe (read end)
    int wr;      // child->parent report pipe (write end)
    int (*body)(int *cf);
    pid_t pid;
};
static int clone_child_fn(void *arg) {
    struct child_ctx *c = arg;
    int cf = 0;
    char b = 0;
    if (read(c->rd, &b, 1) != 1) cf++;
    else if (c->body) cf += c->body(&cf);
    (void)!write(c->wr, &cf, 1);
    close(c->rd);
    close(c->wr);
    return cf;
}

static pid_t spawn_mapped_child_stk(struct child_ctx *c, int (*body)(int *cf), char *stk, size_t stk_n) {
    int go[2], rep[2];
    if (pipe(go) != 0 || pipe(rep) != 0) return -1;
    c->rd = go[0];
    c->wr = rep[1];
    c->body = body;
    pid_t p = clone(clone_child_fn, stk + stk_n,
                    CLONE_NEWUSER | SIGCHLD, c, 0, 0, 0);
    if (p < 0) {
        close(go[0]); close(go[1]); close(rep[0]); close(rep[1]);
        return -1;
    }
    c->pid = p;
    close(go[0]);
    close(rep[1]);
    c->rd = go[1]; // parent's write end (go)
    c->wr = rep[0]; // parent's read end (report)
    return p;
}

static pid_t spawn_mapped_child(struct child_ctx *c, int (*body)(int *cf)) {
    static char stk[65536];
    return spawn_mapped_child_stk(c, body, stk, sizeof stk);
}

// Parent side: write uid_map/gid_map/setgroups for `pid` with the
// standard single-extent own-id maps (lower = `lower`).
static int write_maps(pid_t pid, unsigned lower, int with_deny) {
    char p[64], m[64];
    int e;
    long w;
    map_path(p, sizeof p, pid, "uid_map");
    snprintf(m, sizeof m, "0 %u 1", lower);
    w = write_path(p, m, &e);
    if (w != (long)strlen(m) || e != 0) {
        printf("write_maps diag: pid=%d uid_map w=%ld e=%d\n", (int)pid, w, e);
        return -1;
    }
    if (with_deny) {
        map_path(p, sizeof p, pid, "setgroups");
        w = write_path(p, "deny", &e);
        if (w != 4 || e != 0) {
            printf("write_maps diag: pid=%d setgroups w=%ld e=%d\n", (int)pid, w, e);
            return -1;
        }
    }
    map_path(p, sizeof p, pid, "gid_map");
    snprintf(m, sizeof m, "0 %u 1", lower);
    w = write_path(p, m, &e);
    if (w != (long)strlen(m) || e != 0) {
        printf("write_maps diag: pid=%d gid_map w=%ld e=%d\n", (int)pid, w, e);
        return -1;
    }
    return 0;
}

static int release_child(struct child_ctx *c, int *cf_out) {
    char b = 'x';
    (void)!write(c->rd, &b, 1);
    close(c->rd);
    int got = -1;
    unsigned char rb = 0;
    if (read(c->wr, &rb, 1) != 1) got = -1;
    else got = rb;
    close(c->wr);
    int st;
    if (waitpid(c->pid, &st, 0) != c->pid) return -1;
    if (cf_out) *cf_out = got;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0 && got == 0) ? 0 : -1;
}

// ---- bodies: run inside the mapped child -------------------------

// Root-parent's child: euid 0 in-ns, full caps, host uts EPERM
// until it unshares UTS, then sethostname works on its own uts.
static int body_rootchild(int *cf) {
    (void)cf;
    int f = 0;
    if (getuid() != 0) f++;
    if (geteuid() != 0) f++;
    if (getgid() != 0) f++;
    if (getegid() != 0) f++;
    uint32_t el, eh, pl, ph;
    if (capget_self(&el, &eh, &pl, &ph) != 0) f++;
    else if (el != 0xffffffffu || eh != 0x1ff || pl != 0xffffffffu || ph != 0x1ff) f++;
    char st[2048];
    if (read_all("/proc/self/status", st, sizeof st) <= 0) f++;
    else {
        unsigned r, e, s, fu;
        if (!status_uids(st, &r, &e, &s, &fu)) f++;
        else if (r != 0 || e != 0 || s != 0 || fu != 0) f++;
    }
    // sethostname on the HOST uts ns EPERMs (walk-up rule).
    errno = 0;
    if (sethostname("x", 1) == 0 || errno != EPERM) f++;
    // Unshare UTS, then the name is ours to set.
    if (sys_unshare(CLONE_NEWUTS) != 0) f++;
    else if (sethostname("uchild", 6) != 0) f++;
    // Nested NEWUSER creation succeeds (both ids mapped, R12);
    // the nested ns starts unmapped.
    if (sys_unshare(CLONE_NEWUSER) != 0) f++;
    else if (getuid() != 65534) f++;
    // setgroups(2) is EPERM after the gid map (deny written).
    errno = 0;
    if (syscall(SYS_setgroups, 0L, NULL) == 0 || errno != EPERM) f++;
    return f;
}

// Nobody-parent's child: euid 0 in-ns, ZERO caps, host uts EPERM,
// unshare(NEWUTS) EPERM. Nested NEWUSER creation SUCCEEDS here —
// both euid and egid are mapped (R12) — and the nested ns starts
// unmapped (getuid 65534).
static int body_nobodychild(int *cf) {
    (void)cf;
    int f = 0;
    if (getuid() != 0) f++;
    if (getgid() != 0) f++;
    uint32_t el, eh, pl, ph;
    if (capget_self(&el, &eh, &pl, &ph) != 0) f++;
    else if (el != 0 || eh != 0 || pl != 0 || ph != 0) f++;
    errno = 0;
    if (sethostname("x", 1) == 0 || errno != EPERM) f++;
    errno = 0;
    if (sys_unshare(CLONE_NEWUTS) == 0 || errno != EPERM) f++;
    // Nested creation is allowed (both ids mapped); the nested ns
    // starts empty, so the child reads overflow there.
    if (sys_unshare(CLONE_NEWUSER) != 0) f++;
    else if (getuid() != 65534) f++;
    // setgroups(2) EPERM after the gid map (deny written).
    errno = 0;
    if (syscall(SYS_setgroups, 0L, NULL) == 0 || errno != EPERM) f++;
    return f;
}

// Mapped child for the R11 EACCES probe: a 0600 file owned by uid
// 0 outside must EACCES; one owned by 65534 (created here) opens.
static int body_r11(int *cf) {
    (void)cf;
    int f = 0;
    errno = 0;
    int fd = open("/t_u0600", O_RDONLY);
    if (fd >= 0 || errno != EACCES) f++;
    if (fd >= 0) close(fd);
    fd = open("/t_n0600", O_CREAT | O_WRONLY, 0600);
    if (fd < 0) f++;
    else {
        close(fd);
        fd = open("/t_n0600", O_RDONLY);
        if (fd < 0) f++;
        else close(fd);
    }
    return f;
}

// Mapped child for the ns/user + ioctl probes.
static int body_nsioctl(int *cf) {
    (void)cf;
    int f = 0;
    int ufd = open("/proc/self/ns/user", O_RDONLY);
    if (ufd < 0) f++;
    else {
        unsigned int nt = 0;
        if (ioctl(ufd, NS_GET_NSTYPE, &nt) != 0 || nt != CLONE_NEWUSER) f++;
        // NS_GET_USERNS on a USER fd names the PARENT userns
        // (userns_owner), and ns_get_owner only hands it out when
        // the caller's userns is the owner or an ancestor of it.
        // From inside the child the owner (init) is neither, so
        // upstream answers EPERM — never a fd to ourselves.
        errno = 0;
        int u2 = ioctl(ufd, NS_GET_USERNS);
        if (u2 >= 0 || errno != EPERM) f++;
        if (u2 >= 0) close(u2);
        // NS_GET_PARENT on a USER fd is the same ns_get_owner
        // upstream (userns_operations.get_parent = ns_get_owner),
        // so from inside the child the parent (init) is EPERM
        // too — the ancestry walk never reaches the child's own
        // userns (run-702; host oracle pinned, this used to
        // expect a parent fd here).
        errno = 0;
        int par = ioctl(ufd, NS_GET_PARENT);
        if (par >= 0 || errno != EPERM) f++;
        if (par >= 0) close(par);
        uint32_t owner = 0xffffffffu;
        if (ioctl(ufd, NS_GET_OWNER_UID, &owner) != 0 || owner != 0) f++;
        close(ufd);
    }
    // setns into our OWN userns is EINVAL.
    int uf2 = open("/proc/self/ns/user", O_RDONLY);
    if (uf2 < 0) f++;
    else {
        errno = 0;
        if (sys_setns(uf2, 0) == 0 || errno != EINVAL) f++;
        close(uf2);
    }
    return f;
}

// Mapped child with a TWO-extent parent map: spawns B itself and
// writes B's maps — a lower range crossing both extents EPERMs
// (single-extent containment), a range inside one extent lands.
// Nested-namespace parent-lifetime probe: the child enters B and
// then waits while the root parent writes B's map. `nest_pipe` is
// opened before the clone so both sides inherit the same OFDs.
static int nest_pipe[2] = { -1, -1 };
static int body_nested_parent_pin(int *cf) {
    (void)cf;
    int f = 0;
    if (sys_unshare(CLONE_NEWUSER) != 0) return f + 1;
    char b = 0;
    if (read(nest_pipe[0], &b, 1) != 1) return f + 1;
    close(nest_pipe[0]);
    return f;
}

static int body_two_extent(int *cf) {
    (void)cf;
    int f = 0, e = 0;
    if (getuid() != 0) f++;
    // Nested spawn MUST use its own stack: this body itself runs
    // on spawn_mapped_child's static stk, so handing the same
    // buffer to the grandchild as its stack lets the grandchild
    // clobber the parent's live frames — the parent segfaulted
    // deterministically on return (run-608 gate, rip in .bss).
    static char stk_nested[65536];
    struct child_ctx cb;
    pid_t b = spawn_mapped_child_stk(&cb, NULL, stk_nested, sizeof stk_nested);
    if (b <= 0) return f + 1;
    char bp[64];
    map_path(bp, sizeof bp, b, "uid_map");
    // Lower [0,2) crosses our two extents -> EPERM.
    if (write_path(bp, "0 0 2", &e) != -1 || e != EPERM) f++;
    // Single-extent inside the first -> OK.
    if (write_path(bp, "0 0 1", &e) != 5) f++;
    int bcf = -1;
    if (release_child(&cb, &bcf) != 0) f++;
    return f;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char buf[256];
    int e;

    // ---- A: unshare(CLONE_NEWUSER) as root, in a forked child ----
    {
        pid_t c = fork();
        check(c >= 0);
        if (c == 0) {
            int cf = 0;
            if (sys_unshare(CLONE_NEWUSER) != 0) cf++;
            else {
                if (getuid() != 65534) cf++;
                if (geteuid() != 65534) cf++;
                if (read_all("/proc/self/uid_map", buf, sizeof buf) != 0) cf++;
                if (read_all("/proc/self/gid_map", buf, sizeof buf) != 0) cf++;
                if (read_all("/proc/self/setgroups", buf, sizeof buf) <= 0
                    || strcmp(buf, "allow\n") != 0) cf++;
                char st[2048];
                if (read_all("/proc/self/status", st, sizeof st) <= 0) cf++;
                else {
                    unsigned r, ee, s, fu;
                    if (!status_uids(st, &r, &ee, &s, &fu)) cf++;
                    else if (r != 65534 || ee != 65534 || s != 65534 || fu != 65534) cf++;
                }
                // Caps survive unshare (root's bools are kept).
                uint32_t el, eh, pl, ph;
                if (capget_self(&el, &eh, &pl, &ph) != 0) cf++;
                else if (el != 0xffffffffu || eh != 0x1ff) cf++;
                // sethostname on the host uts ns EPERMs.
                errno = 0;
                if (sethostname("x", 1) == 0 || errno != EPERM) cf++;
                // Nested creation from an UNMAPPED ns EPERMs (R12:
                // euid 65534 has no mapping in the fresh ns).
                errno = 0;
                if (sys_unshare(CLONE_NEWUSER) == 0 || errno != EPERM) cf++;
            }
            _exit(cf);
        }
        int st;
        check(waitpid(c, &st, 0) == c);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }

    // ---- B: root parent writes maps for a clone-born child -------
    {
        struct child_ctx cx;
        pid_t p = spawn_mapped_child(&cx, body_rootchild);
        check(p > 0);
        if (p > 0) {
            check(write_maps(p, 0, 1) == 0);
            // Double write EPERMs.
            char mp[64];
            map_path(mp, sizeof mp, p, "uid_map");
            check(write_path(mp, "0 0 1", &e) == -1 && e == EPERM);
            int cf = -1;
            check(release_child(&cx, &cf) == 0);
        }
    }

    // ---- C: parse EINVALs on one fresh child, then a valid write --
    {
        struct child_ctx cx;
        pid_t p = spawn_mapped_child(&cx, body_rootchild);
        check(p > 0);
        if (p > 0) {
            char mp[64];
            map_path(mp, sizeof mp, p, "uid_map");
            check(write_path(mp, "4294967295 0 1", &e) == -1 && e == EINVAL);
            check(write_path(mp, "0 4294967295 1", &e) == -1 && e == EINVAL);
            check(write_path(mp, "1 0 4294967295", &e) == -1 && e == EINVAL);
            check(write_path(mp, "0 0 1 2", &e) == -1 && e == EINVAL);
            check(write_path(mp, "\n", &e) == -1 && e == EINVAL);
            // Failed parses install nothing — a valid write lands.
            check(write_maps(p, 0, 1) == 0);
            int cf = -1;
            check(release_child(&cx, &cf) == 0);
        }
    }

    // ---- D: nobody parent: unshare OK, maps, zero caps -----------
    {
        int fd = open("/t_u0600", O_CREAT | O_WRONLY, 0600);
        if (fd >= 0) close(fd);
        pid_t n = fork();
        check(n >= 0);
        if (n == 0) {
            int cf = 0;
            // setgid BEFORE setuid: setuid drops the caps.
            if (setgid(65534) != 0) cf++;
            if (setuid(65534) != 0) cf++;
            if (getuid() != 65534) cf++;
            // Unprivileged unshare (R1) in a plain forked child.
            pid_t u = fork();
            if (u == 0) {
                int uf = 0;
                if (sys_unshare(CLONE_NEWUSER) != 0) uf++;
                else if (getuid() != 65534) uf++;
                _exit(uf);
            }
            int ust;
            if (waitpid(u, &ust, 0) != u
                || !WIFEXITED(ust) || WEXITSTATUS(ust) != 0) cf++;
            // Clone-born grandchild, parent-written maps.
            struct child_ctx cx;
            pid_t p = spawn_mapped_child(&cx, body_nobodychild);
            if (p <= 0) cf++;
            else {
                // gid_map without deny EPERMs for the unprivileged.
                char gp[64];
                map_path(gp, sizeof gp, p, "gid_map");
                if (write_path(gp, "0 65534 1", &e) != -1 || e != EPERM) cf++;
                if (write_maps(p, 65534, 1) != 0) cf++;
                int gcf = -1;
                if (release_child(&cx, &gcf) != 0) cf++;
            }
            // R11: the nobody child itself EACCESes the root file.
            errno = 0;
            int rfd = open("/t_u0600", O_RDONLY);
            if (rfd >= 0 || errno != EACCES) cf++;
            if (rfd >= 0) close(rfd);
            _exit(cf);
        }
        int st;
        check(waitpid(n, &st, 0) == n);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }

    // ---- E: R11 — mapped nobody-child vs root-owned 0600 ---------
    {
        struct child_ctx cx;
        // The grandchild is created by a nobody parent, so reuse
        // the D pattern inline: fork a nobody, it spawns the child.
        pid_t n = fork();
        check(n >= 0);
        if (n == 0) {
            int cf = 0;
            if (setgid(65534) != 0) cf++;
            if (setuid(65534) != 0) cf++;
            pid_t p = spawn_mapped_child(&cx, body_r11);
            if (p <= 0) cf++;
            else {
                if (write_maps(p, 65534, 1) != 0) cf++;
                int gcf = -1;
                if (release_child(&cx, &gcf) != 0) cf++;
            }
            unlink("/t_n0600");
            _exit(cf);
        }
        int st;
        check(waitpid(n, &st, 0) == n);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        unlink("/t_u0600");
    }

    // ---- F: ns/user + ioctls + setns-own EINVAL -------------------
    {
        struct child_ctx cx;
        pid_t p = spawn_mapped_child(&cx, body_nsioctl);
        check(p > 0);
        if (p > 0) {
            check(write_maps(p, 0, 1) == 0);
            // From the parent (init ns): OWNER_UID is the creator's
            // kuid — 0 for this root-created child.
            char up[64];
            snprintf(up, sizeof up, "/proc/%d/ns/user", (int)p);
            int ufd = open(up, O_RDONLY);
            check(ufd >= 0);
            if (ufd >= 0) {
                uint32_t owner = 0xffffffffu;
                check(ioctl(ufd, NS_GET_OWNER_UID, &owner) == 0
                      && owner == 0);
                unsigned int nt = 0;
                check(ioctl(ufd, NS_GET_NSTYPE, &nt) == 0
                      && nt == CLONE_NEWUSER);
                int par = ioctl(ufd, NS_GET_PARENT);
                check(par >= 0);
                if (par >= 0) {
                    // Parent is the init ns: OWNER_UID 0 there too.
                    uint32_t powner = 0xffffffffu;
                    check(ioctl(par, NS_GET_OWNER_UID, &powner) == 0
                          && powner == 0);
                    close(par);
                }
                // From the parent, NS_GET_USERNS on the child's
                // USER fd returns the owner — the init ns, not
                // the child itself: the returned fd has no parent
                // of its own, and NS_GET_PARENT on init is EPERM
                // upstream (owner is NULL), never EINVAL (run-702).
                int own = ioctl(ufd, NS_GET_USERNS);
                check(own >= 0);
                if (own >= 0) {
                    errno = 0;
                    int gp = ioctl(own, NS_GET_PARENT);
                    check(gp < 0 && errno == EPERM);
                    if (gp >= 0) close(gp);
                    close(own);
                }
                close(ufd);
            }
            // Our own (init) USER fd: NS_GET_USERNS and
            // NS_GET_PARENT are both EPERM.
            int self_u = open("/proc/self/ns/user", O_RDONLY);
            check(self_u >= 0);
            if (self_u >= 0) {
                errno = 0;
                int su = ioctl(self_u, NS_GET_USERNS);
                check(su < 0 && errno == EPERM);
                if (su >= 0) close(su);
                errno = 0;
                int sp = ioctl(self_u, NS_GET_PARENT);
                check(sp < 0 && errno == EPERM);
                if (sp >= 0) close(sp);
                close(self_u);
            }
            // A non-USER/PID ns has no get_parent upstream:
            // NS_GET_PARENT on mnt is EINVAL, while NS_GET_USERNS
            // from init returns init (no parent of its own, so
            // NS_GET_PARENT on that fd is EPERM).
            int self_m = open("/proc/self/ns/mnt", O_RDONLY);
            check(self_m >= 0);
            if (self_m >= 0) {
                errno = 0;
                int mpar = ioctl(self_m, NS_GET_PARENT);
                check(mpar < 0 && errno == EINVAL);
                if (mpar >= 0) close(mpar);
                int mo = ioctl(self_m, NS_GET_USERNS);
                check(mo >= 0);
                if (mo >= 0) {
                    errno = 0;
                    int mp = ioctl(mo, NS_GET_PARENT);
                    check(mp < 0 && errno == EPERM);
                    if (mp >= 0) close(mp);
                    close(mo);
                }
                close(self_m);
            }
            int cf = -1;
            check(release_child(&cx, &cf) == 0);
        }
    }

    // ---- G: two-extent parent map — crossing lower EPERMs --------
    // A is a mapped child (two-extent uid/gid maps, written by the
    // root parent); its body spawns B and writes B's maps itself.
    {
        struct child_ctx ca;
        pid_t a = spawn_mapped_child(&ca, body_two_extent);
        check(a > 0);
        if (a > 0) {
            char mp[64];
            map_path(mp, sizeof mp, a, "uid_map");
            check(write_path(mp, "0 0 1\n1 1000 1", &e)
                      == (long)strlen("0 0 1\n1 1000 1"));
            map_path(mp, sizeof mp, a, "setgroups");
            check(write_path(mp, "deny", &e) == 4);
            map_path(mp, sizeof mp, a, "gid_map");
            check(write_path(mp, "0 0 1\n1 1000 1", &e)
                      == (long)strlen("0 0 1\n1 1000 1"));
            int cf = -1;
            check(release_child(&ca, &cf) == 0);
        }
    }

    // ---- H: setns(USER) into a live child ns ----------------------
    {
        struct child_ctx cx;
        pid_t p = spawn_mapped_child(&cx, body_rootchild);
        check(p > 0);
        if (p > 0) {
            check(write_maps(p, 0, 1) == 0);
            pid_t j = fork();
            check(j >= 0);
            if (j == 0) {
                int cf = 0;
                char up[64];
                snprintf(up, sizeof up, "/proc/%d/ns/user", (int)p);
                int ufd = open(up, O_RDONLY);
                if (ufd < 0) cf++;
                else {
                    if (sys_setns(ufd, 0) != 0) cf++;
                    else if (getuid() != 0) cf++;
                    close(ufd);
                }
                _exit(cf);
            }
            int jst;
            check(waitpid(j, &jst, 0) == j);
            check(WIFEXITED(jst) && WEXITSTATUS(jst) == 0);
            int cf = -1;
            check(release_child(&cx, &cf) == 0);
        }
    }

    // ---- I: setgroups write rules on a fresh child ----------------
    {
        struct child_ctx cx;
        pid_t p = spawn_mapped_child(&cx, body_rootchild);
        check(p > 0);
        if (p > 0) {
            char sp[64], gp[64];
            map_path(sp, sizeof sp, p, "setgroups");
            // "allow" while the flag is set is a no-op OK.
            check(write_path(sp, "allow", &e) == 5);
            // Junk EINVALs.
            check(write_path(sp, "maybe", &e) == -1 && e == EINVAL);
            // "deny" clears the flag; "allow" after deny EPERMs.
            check(write_path(sp, "deny", &e) == 4);
            check(write_path(sp, "allow", &e) == -1 && e == EPERM);
            // gid_map now installs (flag cleared, own-egid single).
            map_path(gp, sizeof gp, p, "gid_map");
            check(write_path(gp, "0 0 1", &e) == 5);
            // "deny" after the gid map EPERMs.
            check(write_path(sp, "deny", &e) == -1 && e == EPERM);
            // uid_map still installs (it was never written).
            char mp[64];
            map_path(mp, sizeof mp, p, "uid_map");
            check(write_path(mp, "0 0 1", &e) == 5);
            int cf = -1;
            check(release_child(&cx, &cf) == 0);
        }
    }

    // ---- J: ioctl-created nsfds are independent pins --------------
    // NS_GET_PARENT/NS_GET_USERNS hand out a new fd while the source
    // fd remains open. Each such fd must take its own namespace ref;
    // otherwise every close releases a reference it never took. Enough
    // of those unbalanced closes depress the pinned init-userns count
    // until later ordinary task exits reset the identity map, making
    // even root's getuid() read overflowuid 65534.
    {
        struct child_ctx cx;
        pid_t p = spawn_mapped_child(&cx, body_rootchild);
        check(p > 0);
        if (p > 0) {
            check(write_maps(p, 0, 1) == 0);
            char up[64];
            snprintf(up, sizeof up, "/proc/%d/ns/user", (int)p);
            int bad = 0;
            for (int n = 0; n < 300; n++) {
                int ufd = open(up, O_RDONLY);
                if (ufd < 0) { bad = 1; break; }
                int par = ioctl(ufd, NS_GET_PARENT);
                if (par < 0) {
                    close(ufd);
                    bad = 1;
                    break;
                }
                close(par);
                close(ufd);
            }
            check(!bad);
            check(getuid() == 0 && geteuid() == 0);
            int mf = open("/proc/self/uid_map", O_RDONLY);
            check(mf >= 0);
            if (mf >= 0) {
                char um[64];
                int un = read(mf, um, sizeof(um) - 1);
                check(un > 0);
                close(mf);
            }
            int cf = -1;
            check(release_child(&cx, &cf) == 0);
        }
    }

    // ---- K: a child namespace pins its parent for its lifetime ---
    // A is mapped with outer uids 0 and 1. Its child unshares B and
    // thereby drops the only task reference to A. Linux's seq_ns rule
    // validly refuses a grandparent's uid_map write to B, so the pin
    // oracle is the namespace chain itself: while only B's nsfd keeps
    // B alive after the child exits, NS_GET_PARENT must still reach A,
    // and A must still reach the init namespace. If B does not pin A,
    // A is cleared (or reused) and that chain breaks.
    {
        check(pipe(nest_pipe) == 0);
        if (nest_pipe[0] >= 0) {
            struct child_ctx cx;
            pid_t p = spawn_mapped_child(&cx, body_nested_parent_pin);
            check(p > 0);
            if (p > 0) {
                char mp[64];
                const char *two = "0 0 1\n1 1 1";
                map_path(mp, sizeof mp, p, "uid_map");
                check(write_path(mp, two, &e) == (long)strlen(two));
                map_path(mp, sizeof mp, p, "setgroups");
                check(write_path(mp, "deny", &e) == 4);
                map_path(mp, sizeof mp, p, "gid_map");
                check(write_path(mp, two, &e) == (long)strlen(two));
                char go = 'x';
                check(write(cx.rd, &go, 1) == 1);
                close(cx.rd);

                /* Wait until the child's live user namespace has depth
                   two: B -> A -> init. Keep only the B fd; the temporary
                   parent fds are closed before the child exits so they
                   cannot be what keeps A alive. */
                int bfd = -1;
                for (int n = 0; n < 400 && bfd < 0; n++) {
                    char up[64];
                    snprintf(up, sizeof up, "/proc/%d/ns/user", (int)p);
                    int uf = open(up, O_RDONLY);
                    if (uf >= 0) {
                        int pa = ioctl(uf, NS_GET_PARENT);
                        if (pa >= 0) {
                            int root = ioctl(pa, NS_GET_PARENT);
                            if (root >= 0) {
                                close(root);
                                bfd = uf;
                            }
                            close(pa);
                        }
                        if (bfd != uf) close(uf);
                    }
                    if (bfd < 0) usleep(5000);
                }
                if (bfd < 0)
                    printf("nested pin diag: B -> A -> init chain never appeared\n");
                check(bfd >= 0);

                check(write(nest_pipe[1], "y", 1) == 1);
                close(nest_pipe[1]);
                int got = -1;
                unsigned char rb = 0;
                if (read(cx.wr, &rb, 1) == 1) got = rb;
                close(cx.wr);
                int st;
                check(waitpid(p, &st, 0) == p);
                if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0 && got == 0))
                    printf("nested pin diag: child st=%x exit=%d got=%d\n",
                           st, WIFEXITED(st) ? WEXITSTATUS(st) : -1, got);
                check(WIFEXITED(st) && WEXITSTATUS(st) == 0 && got == 0);

                /* The task is gone. bfd alone pins B; B must still pin A,
                   and A must still chain to init. */
                if (bfd >= 0) {
                    int pa = ioctl(bfd, NS_GET_PARENT);
                    if (pa < 0)
                        printf("nested pin diag: parent after child exit errno=%d\n", errno);
                    check(pa >= 0);
                    if (pa >= 0) {
                        int root = ioctl(pa, NS_GET_PARENT);
                        if (root < 0)
                            printf("nested pin diag: grandparent after child exit errno=%d\n", errno);
                        check(root >= 0);
                        if (root >= 0) close(root);
                        close(pa);
                    }
                    close(bfd);
                }
            } else {
                close(nest_pipe[1]);
            }
            close(nest_pipe[0]);
            nest_pipe[0] = nest_pipe[1] = -1;
        }
    }

    printf("usernstest: %d failures, done\n", fails);
    return fails;
}
