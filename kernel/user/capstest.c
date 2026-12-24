// capstest — capabilities, rung 26 / K1 (run-613).
// capget/capset (125/126) with the real per-task sets, bounding set,
// ambient, securebits/keepcaps, the setuid fixup, the execve
// transformation, /proc/<pid>/status Cap*, and the mount gate
// migrated to capable(CAP_SYS_ADMIN). Every expectation was recorded
// first on host Linux 7.0.0-56-generic
// (~/workspace/rustux-team/capabilities-record-host.log: 15 cases,
// 96 checks, all PASS); Rustux's bounding set is the full
// 0x1ffffffffff, so expectations here use FULL, not the host's
// container-trimmed 0x1ffffb7cfff. Mutating cases run in forked
// children so the parent keeps full caps; exec cases re-exec this
// binary with --execd <mode>.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#define CAP_V1 0x19980330u
#define CAP_V3 0x20080522u
#define FULL_LO 0xffffffffu
#define FULL_HI 0x1ffu
#define FULL64 0x1ffffffffffULL

#define CAP_CHOWN 0
#define CAP_SETUID 7
#define CAP_NET_ADMIN 12
#define CAP_SYS_ADMIN 21
#define CAP_SYS_TIME 25
#define CAP_SETPCAP 8

#define PR_GET_KEEPCAPS 7
#define PR_SET_KEEPCAPS 8
#define PR_CAPBSET_READ 23
#define PR_CAPBSET_DROP 24
#define PR_GET_SECUREBITS 27
#define PR_SET_SECUREBITS 28
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_IS_SET 1
#define PR_CAP_AMBIENT_RAISE 2
#define PR_CAP_AMBIENT_LOWER 3
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#define PR_SET_NO_NEW_PRIVS 38
#define PR_GET_NO_NEW_PRIVS 39

#define SECBIT_NOROOT 0x1
#define SECBIT_NO_SETUID_FIXUP 0x4
#define SECBIT_KEEP_CAPS 0x10
#define SECBIT_KEEP_CAPS_LOCKED 0x20
#define SECBIT_NO_CAP_AMBIENT_RAISE 0x40

static int fails;
#define check(c, msg) do { \
    if (c) printf("capstest: %-42s ok\n", msg); \
    else { printf("capstest: %-42s FAIL\n", msg); fails++; } \
} while (0)

struct cap_hdr { uint32_t version; int32_t pid; };
struct cap_dat { uint32_t eff, prm, inh; };
static uint64_t dat_u64(uint32_t *d, int which) {
    return ((uint64_t)d[which + 3] << 32) | d[which];
}
static void get3(uint32_t *d) {
    struct cap_hdr h = { CAP_V3, 0 };
    if (syscall(SYS_capget, &h, d) != 0) {
        printf("capstest: capget failed errno=%d\n", errno);
        fails++;
    }
}
static int set3(uint32_t *d) {
    struct cap_hdr h = { CAP_V3, 0 };
    return syscall(SYS_capset, &h, d);
}
static uint64_t status_cap(const char *key) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0xffffffffffffffffULL;
    char line[256];
    uint64_t v = 0xffffffffffffffffULL;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, key, strlen(key)) == 0) {
            unsigned long long x = 0;
            sscanf(line + strlen(key), "%llx", &x);
            v = x;
            break;
        }
    }
    fclose(f);
    return v;
}

// ---- forked-child runner: fn runs in the child, parent checks exit 0
static void run_child(const char *name, void (*fn)(void)) {
    pid_t c = fork();
    if (c == 0) {
        fails = 0;
        fn();
        fflush(stdout);
        _exit(fails);
    }
    int st;
    waitpid(c, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        printf("capstest: [%s] PASS\n", name);
    else {
        printf("capstest: [%s] FAIL (exit=%d)\n", name,
               WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        fails++;
    }
}

static void child_capset_rules(void) {
    uint32_t d[6] = {0};
    get3(d);
    // eff-only drop + re-add from prm.
    d[0] &= ~(1u << CAP_SYS_ADMIN);
    check(set3(d) == 0, "capset drop eff bit21 only");
    d[0] |= (1u << CAP_SYS_ADMIN);
    check(set3(d) == 0, "capset re-add eff bit21 from prm");
    get3(d);
    check(d[0] & (1u << CAP_SYS_ADMIN), "eff bit21 back");
    // eff outside prm -> EPERM.
    d[1] &= ~(1u << CAP_SYS_ADMIN);
    d[0] |= (1u << CAP_SYS_ADMIN);
    errno = 0;
    check(set3(d) == -1 && errno == EPERM, "eff outside prm EPERM");
    // prm drop: re-adding it fails (bounding does not feed capset).
    get3(d);
    d[0] &= ~(1u << CAP_SYS_ADMIN);
    d[1] &= ~(1u << CAP_SYS_ADMIN);
    check(set3(d) == 0, "capset drop prm bit21");
    d[1] |= (1u << CAP_SYS_ADMIN);
    errno = 0;
    check(set3(d) == -1 && errno == EPERM, "re-add dropped prm EPERM");
    // inh: bit25 is out of prm now (dropped above? no — only bit21
    // was dropped; drop bit25 from prm first, then inh |= bit25).
    get3(d);
    d[1] &= ~(1u << CAP_SYS_TIME);
    d[0] &= ~(1u << CAP_SYS_TIME);
    check(set3(d) == 0, "capset drop prm bit25");
    d[2] |= (1u << CAP_SYS_TIME);
    errno = 0;
    check(set3(d) == -1 && errno == EPERM, "inh beyond prm|inh EPERM");
    d[2] &= ~(1u << CAP_SYS_TIME);
    d[2] |= (1u << CAP_CHOWN);
    check(set3(d) == 0, "inh subset of prm ok");
    get3(d);
    check(d[2] & (1u << CAP_CHOWN), "inh bit0 set");
    // bounding limits ADDED inheritable bits: bset drop bit21, then
    // inh |= bit21 (still in prm) -> EPERM.
    check(syscall(SYS_prctl, PR_CAPBSET_DROP, CAP_SYS_ADMIN) == 0,
          "bset drop bit21 for inh test");
    d[2] |= (1u << CAP_SYS_ADMIN);
    errno = 0;
    check(set3(d) == -1 && errno == EPERM, "inh add outside bset EPERM");
    // ...but a bit already in inh survives the bset drop: put bit21
    // in inh first is impossible now (bset lost it), so use bit0:
    // drop bset bit0 after inh has it, then a no-op capset still ok.
    get3(d);
    check(syscall(SYS_prctl, PR_CAPBSET_DROP, CAP_CHOWN) == 0,
          "bset drop bit0 with inh bit0");
    check(set3(d) == 0, "no-op capset with inh outside bset ok");
    d[2] &= ~(1u << CAP_CHOWN);
    check(set3(d) == 0, "capset drop inh bit0 ok");
}

static void child_bset(void) {
    check(syscall(SYS_prctl, PR_CAPBSET_READ, CAP_SYS_ADMIN) == 1,
          "bset read bit21 == 1");
    check(syscall(SYS_prctl, PR_CAPBSET_READ, 40) == 1,
          "bset read bit40 == 1");
    errno = 0;
    check(syscall(SYS_prctl, PR_CAPBSET_READ, 41) == -1 && errno == EINVAL,
          "bset read bit41 EINVAL");
    errno = 0;
    check(syscall(SYS_prctl, PR_CAPBSET_READ, 64) == -1 && errno == EINVAL,
          "bset read bit64 EINVAL");
    check(syscall(SYS_prctl, PR_CAPBSET_DROP, CAP_SYS_ADMIN) == 0,
          "bset drop bit21");
    check(syscall(SYS_prctl, PR_CAPBSET_READ, CAP_SYS_ADMIN) == 0,
          "bset read bit21 == 0 after drop");
    check(status_cap("CapBnd:") == (FULL64 & ~(1ULL << 21)),
          "status CapBnd bit21 clear");
    check(syscall(SYS_prctl, PR_CAPBSET_DROP, CAP_SYS_ADMIN) == 0,
          "bset drop twice ok");
    errno = 0;
    check(syscall(SYS_prctl, PR_CAPBSET_DROP, 41) == -1 && errno == EINVAL,
          "bset drop bit41 EINVAL");
}

static void child_ambient(void) {
    uint32_t d[6] = {0};
    errno = 0;
    check(syscall(SYS_prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE,
                  CAP_CHOWN) == -1 && errno == EPERM,
          "ambient raise w/o prm+inh EPERM");
    get3(d);
    d[2] |= (1u << CAP_CHOWN);
    check(set3(d) == 0, "inh bit0 for ambient");
    check(syscall(SYS_prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE,
                  CAP_CHOWN) == 0, "ambient raise bit0");
    check(syscall(SYS_prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET,
                  CAP_CHOWN) == 1, "ambient is-set bit0");
    check(status_cap("CapAmb:") == 1, "status CapAmb == 1");
    get3(d);
    d[1] &= ~(1u << CAP_CHOWN);
    d[0] &= ~(1u << CAP_CHOWN);
    check(set3(d) == 0, "capset drop prm bit0");
    check(syscall(SYS_prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET,
                  CAP_CHOWN) == 0, "ambient pruned with prm");
    check(status_cap("CapAmb:") == 0, "status CapAmb == 0 after prune");
    errno = 0;
    check(syscall(SYS_prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE,
                  64) == -1 && errno == EINVAL,
          "ambient raise bit64 EINVAL");
    errno = 0;
    check(syscall(SYS_prctl, PR_CAP_AMBIENT, 99, CAP_CHOWN) == -1 &&
          errno == EINVAL, "ambient bad op EINVAL");
    check(syscall(SYS_prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL,
                  0) == 0, "ambient clear-all ok");
}

static void child_securebits(void) {
    check(syscall(SYS_prctl, PR_GET_SECUREBITS) == 0,
          "securebits initial 0");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, SECBIT_KEEP_CAPS) == 0,
          "set KEEP_CAPS");
    check(syscall(SYS_prctl, PR_GET_SECUREBITS) == (int)SECBIT_KEEP_CAPS,
          "securebits == KEEP_CAPS");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0) == 0,
          "securebits clear ok");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0x100) == 0,
          "securebits 0x100 stored");
    check(syscall(SYS_prctl, PR_GET_SECUREBITS) == 0x100,
          "securebits get == 0x100");
    errno = 0;
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0x1000) == -1 &&
          errno == EPERM, "securebits 0x1000 EPERM");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0) == 0,
          "securebits clear after 0x100");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS,
                  SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED) == 0,
          "set KEEP_CAPS|LOCKED");
    errno = 0;
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0) == -1 &&
          errno == EPERM, "clear locked KEEP_CAPS EPERM");
    errno = 0;
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, SECBIT_KEEP_CAPS) == -1 &&
          errno == EPERM, "clear LOCKED bit alone EPERM");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS,
                  SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED |
                  SECBIT_NO_SETUID_FIXUP) == 0,
          "set unrelated bit while locked ok");
}

// run-694: without CAP_SETPCAP, PR_CAPBSET_DROP is EPERM (even
// for an invalid cap — cap_prctl_drop checks privilege before
// cap_valid) and PR_SET_SECUREBITS only allows changing the
// unprivileged exec bits/locks; a no-change set is EPERM too.
// Recorded on host Linux before the fix.
static void child_setpcap(void) {
    uint32_t d[6] = {0};
    get3(d);
    d[0] &= ~(1u << CAP_SETPCAP);
    d[1] &= ~(1u << CAP_SETPCAP);
    check(set3(d) == 0, "drop CAP_SETPCAP eff+prm");
    errno = 0;
    check(syscall(SYS_prctl, PR_CAPBSET_DROP, CAP_SYS_ADMIN) == -1 &&
          errno == EPERM, "bset drop w/o SETPCAP EPERM");
    errno = 0;
    check(syscall(SYS_prctl, PR_CAPBSET_DROP, 41) == -1 &&
          errno == EPERM, "bset drop invalid w/o SETPCAP EPERM");
    check(syscall(SYS_prctl, PR_CAPBSET_READ, CAP_SYS_ADMIN) == 1,
          "bset read still ok w/o SETPCAP");
    errno = 0;
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, SECBIT_KEEP_CAPS) == -1 &&
          errno == EPERM, "securebits privileged w/o SETPCAP EPERM");
    errno = 0;
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0) == -1 &&
          errno == EPERM, "securebits no-change w/o SETPCAP EPERM");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0x100) == 0,
          "securebits exec-restrict unprivileged ok");
    check(syscall(SYS_prctl, PR_GET_SECUREBITS) == 0x100,
          "securebits == 0x100");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0x300) == 0,
          "securebits exec-restrict+lock ok");
    errno = 0;
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0) == -1 &&
          errno == EPERM, "securebits clear locked exec EPERM");
    check(syscall(SYS_prctl, PR_SET_SECUREBITS, 0x700) == 0,
          "securebits deny-interactive unprivileged ok");
}

static void child_keepcaps(void) {
    uint32_t d[6] = {0};
    check(syscall(SYS_prctl, PR_GET_KEEPCAPS) == 0, "keepcaps initial 0");
    check(syscall(SYS_prctl, PR_SET_KEEPCAPS, 1) == 0, "set keepcaps");
    check(syscall(SYS_prctl, PR_GET_KEEPCAPS) == 1, "keepcaps == 1");
    check(syscall(SYS_prctl, PR_GET_SECUREBITS) == (int)SECBIT_KEEP_CAPS,
          "keepcaps shows as SECBIT_KEEP_CAPS");
    errno = 0;
    check(syscall(SYS_prctl, PR_SET_KEEPCAPS, 2) == -1 && errno == EINVAL,
          "set keepcaps 2 EINVAL");
    check(setuid(1000) == 0, "setuid(1000) with keepcaps");
    get3(d);
    check(dat_u64(d, 1) == FULL64, "prm preserved with keepcaps");
    check(dat_u64(d, 0) == 0, "eff cleared with keepcaps");
}

static void child_setuid_drop(void) {
    uint32_t d[6] = {0};
    check(setuid(1000) == 0, "setuid(1000)");
    get3(d);
    check(dat_u64(d, 0) == 0, "eff cleared by setuid away from root");
    check(dat_u64(d, 1) == 0, "prm cleared by setuid away from root");
    check(dat_u64(d, 2) == 0, "inh unchanged (0)");
}

static void child_setuid_partial(void) {
    uint32_t d[6] = {0};
    check(setresuid(-1, 1000, -1) == 0, "setresuid(-1,1000,-1)");
    get3(d);
    check(dat_u64(d, 0) == 0, "eff cleared when euid leaves 0");
    check(dat_u64(d, 1) == FULL64, "prm kept while ruid/suid still 0");
    check(setresuid(1000, 1000, 1000) == 0, "setresuid completes drop");
    get3(d);
    check(dat_u64(d, 1) == 0, "prm cleared once all three nonzero");
}

static void child_setuid_nofixup(void) {
    uint32_t d[6] = {0};
    check(syscall(SYS_prctl, PR_SET_SECUREBITS,
                  SECBIT_NO_SETUID_FIXUP) == 0, "set NO_SETUID_FIXUP");
    check(setuid(1000) == 0, "setuid(1000) with NO_SETUID_FIXUP");
    get3(d);
    check(dat_u64(d, 1) == FULL64, "prm preserved with NO_SETUID_FIXUP");
    check(dat_u64(d, 0) == FULL64, "eff preserved with NO_SETUID_FIXUP");
}

static void child_setuid_gain(void) {
    uint32_t d[6] = {0};
    // Full-P gain: keepcaps -> 1000 -> eff CAP_SETUID -> setuid(0).
    check(syscall(SYS_prctl, PR_SET_KEEPCAPS, 1) == 0, "gain: keepcaps");
    check(setuid(1000) == 0, "gain: setuid(1000)");
    get3(d);
    d[0] |= (1u << CAP_SETUID);
    check(set3(d) == 0, "gain: eff CAP_SETUID");
    check(setuid(0) == 0, "gain: setuid(0) with CAP_SETUID");
    get3(d);
    check(dat_u64(d, 1) == FULL64, "gain: prm full again");
    check(dat_u64(d, 0) == FULL64, "gain: eff = prm");
}

static void child_setuid_gain_small(void) {
    uint32_t d[6] = {0};
    // Small-P gain: P is NOT reset to the bounding set on gain.
    check(syscall(SYS_prctl, PR_SET_KEEPCAPS, 1) == 0, "small: keepcaps");
    check(setuid(1000) == 0, "small: setuid(1000)");
    get3(d);
    d[0] = (1u << CAP_SETUID) | (1u << CAP_CHOWN);
    d[1] = (1u << CAP_SETUID) | (1u << CAP_CHOWN);
    d[2] = 0;
    d[3] = d[4] = d[5] = 0;
    check(set3(d) == 0, "small: capset P=0x81 eff=0x80");
    check(setuid(0) == 0, "small: setuid(0) with CAP_SETUID");
    get3(d);
    check(dat_u64(d, 1) == 0x81, "small: prm stays 0x81 on gain");
    check(dat_u64(d, 0) == 0x81, "small: eff = prm on gain");
}

static void child_mount_gate(void) {
    uint32_t d[6] = {0};
    check(mkdir("/t_cap", 0755) == 0, "mkdir /t_cap");
    get3(d);
    d[0] &= ~(1u << CAP_SYS_ADMIN);
    d[1] &= ~(1u << CAP_SYS_ADMIN);
    check(set3(d) == 0, "drop CAP_SYS_ADMIN for mount gate");
    errno = 0;
    check(mount("tmpfs", "/t_cap", "tmpfs", 0, 0) < 0 && errno == EPERM,
          "mount without CAP_SYS_ADMIN EPERM");
    check(status_cap("CapEff:") == (FULL64 & ~(1ULL << 21)),
          "status CapEff bit21 clear");
}

static void child_capget_other(void) {
    uint32_t d[6] = {0};
    // The parent (not pid 1): Rustux's init exits right after
    // spawning the queue (log: pid 1 init exit(0) at boot), so
    // capget(1) is ESRCH by correct Linux behaviour — a dead pid
    // is ESRCH. The live parent has the full sets.
    struct cap_hdr h = { CAP_V3, (int32_t)getppid() };
    check(syscall(SYS_capget, &h, d) == 0, "capget parent ok");
    check(dat_u64(d, 1) == FULL64, "capget parent prm full");
    h.pid = 99999;
    errno = 0;
    check(syscall(SYS_capget, &h, d) == -1 && errno == ESRCH,
          "capget dead pid ESRCH");
    h.pid = 1;
    errno = 0;
    check(syscall(SYS_capset, &h, d) == -1 && errno == EPERM,
          "capset other pid EPERM");
}

static void child_version(void) {
    uint32_t d[6] = {0};
    struct cap_hdr h = { 0xdeadbeef, 0 };
    errno = 0;
    check(syscall(SYS_capset, &h, d) == -1 && errno == EINVAL,
          "capset bad version EINVAL");
    check(h.version == CAP_V3, "capset rewrites version");
    // Fresh bad-version header for capget: capset already rewrote
    // h.version to CAP_V3 (as the host oracle's case_capset_version
    // does with its h2), so reusing h would make capget succeed.
    struct cap_hdr h2 = { 0xdeadbeef, 0 };
    errno = 0;
    check(syscall(SYS_capget, &h2, d) == -1 && errno == EINVAL,
          "capget bad version EINVAL");
    check(h2.version == CAP_V3, "capget rewrites version");
}

static void child_v1(void) {
    uint32_t d[3] = {0};
    struct cap_hdr h = { CAP_V1, 0 };
    check(syscall(SYS_capget, &h, d) == 0, "capget v1 ok");
    check(d[0] == FULL_LO && d[1] == FULL_LO && d[2] == 0,
          "v1 full eff/prm, inh 0");
    uint32_t s[3] = { d[0] & ~(1u << CAP_SYS_ADMIN), d[1], d[2] };
    check(syscall(SYS_capset, &h, s) == 0, "capset v1 ok");
    uint32_t g[6] = {0};
    get3(g);
    check(!(g[0] & (1u << CAP_SYS_ADMIN)), "v1 capset dropped eff bit21");
    check(g[1] & (1u << CAP_SYS_ADMIN), "v1 capset left prm bit21");
}

// ---- exec cases: re-exec self, --execd <mode> checks the new image
static int execd(const char *mode) {
    uint32_t d[6] = {0};
    get3(d);
    uint64_t eff = dat_u64(d, 0), prm = dat_u64(d, 1), inh = dat_u64(d, 2);
    uint64_t seff = status_cap("CapEff:"), sprm = status_cap("CapPrm:"),
             sinh = status_cap("CapInh:"), sbnd = status_cap("CapBnd:"),
             samb = status_cap("CapAmb:");
    check(seff == eff && sprm == prm && sinh == inh,
          "execd: status Cap* == capget");
    if (!strcmp(mode, "root")) {
        check(prm == FULL64 && eff == FULL64, "exec root: full prm/eff");
        check(sbnd == FULL64, "exec root: bnd full");
    } else if (!strcmp(mode, "nnp")) {
        check(prm == FULL64 && eff == FULL64, "exec nnp-root: full prm/eff");
    } else if (!strcmp(mode, "noroot")) {
        check(prm == 0 && eff == 0, "exec noroot-root: prm/eff 0");
    } else if (!strcmp(mode, "inh")) {
        check(prm == 1 && eff == 1 && inh == 1, "exec inh: P'=E'=I'=bit0");
    } else if (!strcmp(mode, "inh-noperm")) {
        check(prm == 0 && eff == 0 && inh == 1, "exec inh-noperm: P'=E'=0 I'=bit0");
    } else if (!strcmp(mode, "amb")) {
        check(prm == 1 && eff == 1 && samb == 1, "exec amb: P'=E'=A'=bit0");
    } else if (!strcmp(mode, "nonroot")) {
        check(prm == 0 && eff == 0, "exec nonroot: prm/eff 0");
    } else if (!strcmp(mode, "keepcaps")) {
        check(prm == FULL64 && eff == FULL64, "exec keepcaps: full prm/eff");
        check(syscall(SYS_prctl, PR_GET_KEEPCAPS) == 0,
              "exec keepcaps: keepcaps cleared");
        check(syscall(SYS_prctl, PR_GET_SECUREBITS) == 0,
              "exec keepcaps: securebits cleared");
    } else {
        printf("capstest: unknown execd mode %s\n", mode);
        fails++;
    }
    fflush(stdout);
    return fails;
}

static void run_exec_case(const char *mode, void (*setup)(void)) {
    pid_t c = fork();
    if (c == 0) {
        setup();
        execl("/capstest", "capstest", "--execd", mode, (char *)0);
        printf("capstest: execl failed errno=%d\n", errno);
        fflush(stdout);
        _exit(127);
    }
    int st;
    waitpid(c, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        printf("capstest: [exec-%s] PASS\n", mode);
    else {
        printf("capstest: [exec-%s] FAIL (exit=%d)\n", mode,
               WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        fails++;
    }
}

static void setup_none(void) {}
static void setup_nnp(void) {
    syscall(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1);
}
static void setup_noroot(void) {
    syscall(SYS_prctl, PR_SET_SECUREBITS, SECBIT_NOROOT);
}
static void setup_inh(void) {
    uint32_t d[6] = {0};
    get3(d);
    d[2] |= (1u << CAP_CHOWN);
    d[1] = (1u << CAP_CHOWN);
    d[0] = 0;
    d[3] = d[4] = d[5] = 0;
    if (set3(d) != 0) { printf("capstest: setup_inh capset fail\n"); _exit(125); }
}
static void setup_inh_noperm(void) {
    uint32_t d[6] = {0};
    get3(d);
    d[2] |= (1u << CAP_CHOWN);
    d[1] = 0;
    d[0] = 0;
    d[3] = d[4] = d[5] = 0;
    if (set3(d) != 0) { printf("capstest: setup_inh_noperm capset fail\n"); _exit(125); }
}
static void setup_amb(void) {
    setup_inh();
    if (syscall(SYS_prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE,
                CAP_CHOWN) != 0) {
        printf("capstest: setup_amb raise fail\n");
        _exit(125);
    }
}
static void setup_nonroot(void) {
    if (setuid(1000) != 0) { printf("capstest: setup_nonroot setuid fail\n"); _exit(125); }
}
static void setup_keepcaps(void) {
    if (syscall(SYS_prctl, PR_SET_KEEPCAPS, 1) != 0) {
        printf("capstest: setup_keepcaps fail\n");
        _exit(125);
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "--execd"))
        return execd(argv[2]);
    printf("capstest: capabilities K1 (capget/capset/bset/ambient/securebits/setuid/exec/status/mount)\n");

    // Read-only checks in the parent (full caps throughout).
    uint32_t d[6] = {0};
    get3(d);
    check(d[0] == FULL_LO && d[3] == FULL_HI, "capget initial eff full");
    check(d[1] == FULL_LO && d[4] == FULL_HI, "capget initial prm full");
    check(d[2] == 0 && d[5] == 0, "capget initial inh 0");
    check(status_cap("CapEff:") == FULL64, "status CapEff full");
    check(status_cap("CapPrm:") == FULL64, "status CapPrm full");
    check(status_cap("CapBnd:") == FULL64, "status CapBnd full");
    check(status_cap("CapInh:") == 0, "status CapInh 0");
    check(status_cap("CapAmb:") == 0, "status CapAmb 0");
    check(status_cap("Uid:") == 0, "status Uid ruid 0");
    // capset self with the current sets is a no-op success.
    check(set3(d) == 0, "capset self no-op");

    run_child("capset-rules", child_capset_rules);
    run_child("bset", child_bset);
    run_child("ambient", child_ambient);
    run_child("securebits", child_securebits);
    run_child("setpcap", child_setpcap);
    run_child("keepcaps", child_keepcaps);
    run_child("setuid-drop", child_setuid_drop);
    run_child("setuid-partial", child_setuid_partial);
    run_child("setuid-nofixup", child_setuid_nofixup);
    run_child("setuid-gain", child_setuid_gain);
    run_child("setuid-gain-small", child_setuid_gain_small);
    run_child("mount-gate", child_mount_gate);
    run_child("capget-other", child_capget_other);
    run_child("version", child_version);
    run_child("v1", child_v1);

    run_exec_case("root", setup_none);
    run_exec_case("nnp", setup_nnp);
    run_exec_case("noroot", setup_noroot);
    run_exec_case("inh", setup_inh);
    run_exec_case("inh-noperm", setup_inh_noperm);
    run_exec_case("amb", setup_amb);
    run_exec_case("nonroot", setup_nonroot);
    run_exec_case("keepcaps", setup_keepcaps);

    printf("capstest: %d failure(s)\n", fails);
    return fails;
}
