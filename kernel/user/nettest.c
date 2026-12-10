// nettest — QEMU slirp end-to-end proof: DNS resolution through the
// built-in 10.0.2.3 resolver, then a real TCP connect + HTTP GET to
// the resolved address. Boots with no NIC report "skip" cleanly so
// the plain `make run` suite stays hermetic; `make run-net` attaches
// -netdev user + e1000e and exercises the full wire path.
// Exit status = failure count (0 also when skipped).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/un.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/timerfd.h>
#include <sys/time.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <mqueue.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

#ifndef SYS_fanotify_init
#define SYS_fanotify_init 300
#endif
#define FAN_REPORT_FID    0x200

static int fails;

/* Shared-close stranding probe (run-365): a thread parked in
   recv/accept/connect on a fd whose table entry dies through
   the shared CLONE_FILES table must resolve EBADF — never
   strand, never meet a reused slot. */
static volatile int sfd, sop, sdone, sarm, srevents;
static volatile int sp_hits;
static void onpipe(int s) { (void)s; sp_hits++; }
static volatile int io_hits;
static volatile int io_hits2;
static void onio(int s) { (void)s; io_hits++; }
static void onio2(int s) { (void)s; io_hits2++; }
static volatile long sres;
static struct sockaddr_in saddr;
static char sdata[16];
static void say(const char *s);
static int strand_thr(void *p) {
    (void)p;
    long r;
    sarm = 1; /* at the syscall boundary — parent may act */
    if (sop == 4) {
        r = connect(sfd, (struct sockaddr *)&saddr, sizeof(saddr));
    } else if (sop == 5) {
        r = accept(sfd, NULL, NULL);
    } else if (sop == 11) {
        struct epoll_event ev;
        r = epoll_wait(sfd, &ev, 1, -1);
    } else if (sop == 10) {
        struct pollfd p = { sfd, POLLIN, 0 };
        r = poll(&p, 1, -1);
        srevents = p.revents;
    } else if (sop == 16) {
        r = flock(sfd, LOCK_EX);
    } else if (sop == 17) {
        char one;
        r = read(sfd, &one, 1);
    } else if (sop == 18) {
        static char wbuf[4096];
        r = write(sfd, wbuf, 1);
    } else if (sop == 15) {
        static char mbuf[8192];
        r = mq_receive((mqd_t)sfd, mbuf, sizeof mbuf, NULL);
    } else if (sop == 14) {
        r = mq_send((mqd_t)sfd, "x", 1, 0);
    } else if (sop == 13) {
        uint64_t v = 1;
        r = write(sfd, &v, 8);
    } else if (sop == 12) {
        static char rbuf[8192];
        r = read(sfd, rbuf, sizeof rbuf);
    } else if (sop == 19) {
        r = recv(sfd, sdata, sizeof sdata, MSG_PEEK);
    } else if (sop == 20) {
        r = recv(sfd, sdata, 8, MSG_WAITALL);
    } else if (sop == 21) {
        /* WAITALL with an EMPTY rxb: the first call itself must
           park, and partial arrivals must not release it. */
        r = recv(sfd, sdata, 8, MSG_WAITALL);
    } else if (sop == 23) {
        /* Blocking unix-stream send parked on a FULL ring — the
           parent's peer close must wake it EPIPE *and* pend
           SIGPIPE (the nosig stash rides wait_ptr2). */
        static char sbuf[512];
        r = send(sfd, sbuf, sizeof sbuf, 0);
    } else if (sop == 22) {
        /* WAITALL recvmsg scatter: two iovecs {3,5} parked on an
           empty rxb — the wake must fill BOTH, not just the
           current entry. */
        static struct iovec iov2[2];
        static struct msghdr mh2;
        memset(sdata, 0, sizeof sdata);
        iov2[0].iov_base = sdata;
        iov2[0].iov_len = 3;
        iov2[1].iov_base = sdata + 3;
        iov2[1].iov_len = 5;
        memset(&mh2, 0, sizeof mh2);
        mh2.msg_iov = iov2;
        mh2.msg_iovlen = 2;
        r = recvmsg(sfd, &mh2, MSG_WAITALL);
    } else if (sop == 9) {
        char one;
        struct iovec iov = { &one, 1 };
        struct msghdr mh = { 0 };
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        r = recvmsg(sfd, &mh, 0);
    } else if (sop >= 6) {
        char one;
        r = recvfrom(sfd, &one, 1, 0, NULL, NULL);
    } else {
        char one;
        r = recv(sfd, &one, 1, 0);
    }
    sres = r < 0 ? errno : r;
    sdone = 1;
    return 0;
}

/* run-369 broadcast probe: two CLONE_FILES siblings parked in
   recv on the SAME conn fd — one segment must feed both while
   rxl lasts (single-wake strands the second). */
struct r2 { int fd; volatile int armed, done; volatile long res; };
static int recv2_thr(void *p) {
    struct r2 *r = p;
    char buf[8];
    r->armed = 1;
    long v = recv(r->fd, buf, 4, 0);
    r->res = v < 0 ? -errno : v;
    r->done = 1;
    return 0;
}

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    snprintf(buf, sizeof(buf), "nettest: %-34s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

/* Encode "a.b.c" labels into a DNS qname. Returns length or -1. */
static int put_qname(uint8_t *out, const char *name) {
    int n = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        int len = dot ? (int)(dot - p) : (int)strlen(p);
        if (len == 0 || len > 63 || n + len + 2 > 250) return -1;
        out[n++] = (uint8_t)len;
        memcpy(out + n, p, len);
        n += len;
        if (!dot) break;
        p = dot + 1;
    }
    out[n++] = 0;
    return n;
}

/* Skip a DNS name (labels or compression pointer). */
static int skip_name(const uint8_t *p, int len, int at) {
    while (at < len) {
        int c = p[at];
        if (c == 0) return at + 1;
        if ((c & 0xc0) == 0xc0) return at + 2;
        at += c + 1;
    }
    return -1;
}

static int wait_fd(int fd, short events, int ms) {
    struct pollfd p = { .fd = fd, .events = events };
    return poll(&p, 1, ms);
}

int main(void) {
    say("nettest: slirp end-to-end\n");
    /* EPIPE-expecting checks below must not die on the SIGPIPE
       they now correctly raise — real programs ignore it. */
    signal(SIGPIPE, SIG_IGN);

    /* /proc/net/{tcp,udp} rows for live bound sockets — loopback
       only, runs even when the wire NIC is absent (make run). */
    {
        static char pbuf[8192];
        struct sockaddr_in pa, pu;
        memset(&pa, 0, sizeof pa);
        pa.sin_family = AF_INET;
        pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        pa.sin_port = htons(4499);
        memset(&pu, 0, sizeof pu);
        pu.sin_family = AF_INET;
        pu.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        pu.sin_port = htons(4498);
        int lp = socket(AF_INET, SOCK_STREAM, 0);
        int ul3 = socket(AF_INET, SOCK_DGRAM, 0);
        if (lp >= 0 && bind(lp, (struct sockaddr *)&pa, sizeof pa) == 0 &&
            listen(lp, 1) == 0) {
            int fd = open("/proc/net/tcp", O_RDONLY);
            long n = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
            if (fd >= 0) close(fd);
            check(n > 0, "proc net tcp read");
            if (n > 0) {
                pbuf[n] = 0;
                check(strstr(pbuf, "local_address") != NULL &&
                      strstr(pbuf, "00000000:1193") != NULL &&
                      strstr(pbuf, "00000000:1193 00000000:0000 0A ") !=
                          NULL,
                      "proc net tcp listener row");
            }
        }
        if (ul3 >= 0 && bind(ul3, (struct sockaddr *)&pu, sizeof pu) == 0) {
            int fd = open("/proc/net/udp", O_RDONLY);
            long n = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
            if (fd >= 0) close(fd);
            check(n > 0, "proc net udp read");
            if (n > 0) {
                pbuf[n] = 0;
                check(strstr(pbuf, "local_address") != NULL &&
                      strstr(pbuf, "00000000:1192") != NULL,
                      "proc net udp bound row");
            }
        }
        if (lp >= 0) close(lp);
        if (ul3 >= 0) close(ul3);
    }

    /* DNS query for deb.debian.org -> slirp's resolver 10.0.2.3. */
    const char *qname = "deb.debian.org";
    uint8_t q[256];
    memset(q, 0, sizeof(q));
    q[2] = 0x01; /* RD */
    q[5] = 0x01; /* QDCOUNT=1 */
    int ql = put_qname(q + 12, qname);
    check(ql > 0, "dns query encode");
    q[12 + ql + 1] = 0x01; /* QTYPE=A */
    q[12 + ql + 3] = 0x01; /* QCLASS=IN */
    int qlen = 12 + ql + 4;

    int u = socket(AF_INET, SOCK_DGRAM, 0);
    check(u >= 0, "udp socket");
    struct sockaddr_in dns = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = htonl(0x0a000203), /* 10.0.2.3 */
    };
    ssize_t s = sendto(u, q, qlen, 0,
                       (struct sockaddr *)&dns, sizeof(dns));
    if (s < 0 && errno == EHOSTUNREACH) {
        say("nettest: no nic — skip (run-net attaches e1000e)\n");
        return 0;
    }
    check(s == qlen, "dns query sendto");

    uint8_t r[512];
    /* A failed poll must end the DNS leg here: recvfrom() below has
       no timeout, so reaching it with no reply parks this task
       forever (sock_deadline(0) = infinite) and the suite never
       reaches exit 33 -- the CI boot job hung exactly this way
       (run-560, run 48132676706) when slirp's DNS reply never came.
       Same guard shape as the TCP leg below (wait_fd ... break). */
    int pr = wait_fd(u, POLLIN, 5000);
    check(pr > 0, "dns reply poll");
    if (pr <= 0) { say("nettest: done\n"); return fails; }
    ssize_t rl = recvfrom(u, r, sizeof(r), 0, NULL, NULL);
    check(rl > 12, "dns reply recvfrom");
    if (rl <= 12) { say("nettest: done\n"); return fails; }

    int an = (r[6] << 8) | r[7];
    check((r[3] & 0x0f) == 0 && an > 0, "dns rcode=0 ancount>0");

    /* Walk answers for the first A record. */
    uint32_t ip = 0;
    int at = 12 + ql + 4;
    for (int i = 0; i < an && at > 0 && at < rl; i++) {
        at = skip_name(r, (int)rl, at);
        if (at < 0 || at + 10 > rl) break;
        int type = (r[at] << 8) | r[at + 1];
        int rdlen = (r[at + 8] << 8) | r[at + 9];
        at += 10;
        if (type == 1 && rdlen == 4 && at + 4 <= rl) {
            memcpy(&ip, r + at, 4);
            break;
        }
        at += rdlen;
    }
    check(ip != 0, "dns A record");
    char ipb[64];
    struct in_addr ia = { .s_addr = ip };
    snprintf(ipb, sizeof(ipb), "nettest: %s -> %s\n", qname, inet_ntoa(ia));
    say(ipb);

    /* TCP connect to the resolved address on :80 + HTTP GET. */
    int c = socket(AF_INET, SOCK_STREAM, 0);
    check(c >= 0, "tcp socket");
    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(80),
        .sin_addr.s_addr = ip,
    };
    int cr = connect(c, (struct sockaddr *)&dst, sizeof(dst));
    check(cr == 0, "tcp connect :80");

    char req[160];
    int reql = snprintf(req, sizeof(req),
                        "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", qname);
    check(send(c, req, reql, 0) == reql, "http GET send");

    char resp[1024];
    int got = 0, total = 0;
    while (total < (int)sizeof(resp) - 1) {
        if (wait_fd(c, POLLIN, 5000) <= 0) break;
        ssize_t n = recv(c, resp + total, sizeof(resp) - 1 - total, 0);
        if (n <= 0) break;
        total += (int)n;
    }
    resp[total] = 0;
    got = total;
    check(got > 0, "http reply recv");
    check(got > 4 && memcmp(resp, "HTTP/", 5) == 0, "http status line");
    char lb[80];
    char *eol = strchr(resp, '\r');
    if (eol) *eol = 0;
    snprintf(lb, sizeof(lb), "nettest: %.60s\n", resp);
    say(lb);

    /* --- TCP wait-key sweep (run-365): a parked waiter whose
       sock dies under a shared CLONE_FILES table resolves
       EBADF instead of stranding or meeting a reused slot. */
    static char sstk[9][8192] __attribute__((aligned(16)));
    /* parked connect on a blackholed SYN: the close sweeps
       the TcpConn waiter with EBADF (ECONNREFUSED accepted —
       slirp may RST the SYN before the close lands). */
    int bc = socket(AF_INET, SOCK_STREAM, 0);
    check(bc >= 0, "strand conn sock");
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(9);
    saddr.sin_addr.s_addr = htonl(0x0affff01); /* 10.255.255.1 */
    sfd = bc; sop = 4; sres = -7; sdone = 0; sarm = 0;
    int tc = clone(strand_thr, sstk[0] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand conn clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(bc) == 0, "strand conn close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && (sres == EBADF || sres == ECONNREFUSED),
              "parked connect EBADF");
    }
    /* parked accept on a loopback listener: Listen close is
       A::Free — the sweep resolves the waiter the same way. */
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in la = {
        .sin_family = AF_INET,
        .sin_port = htons(4321),
        .sin_addr.s_addr = htonl(0x7f000001),
    };
    check(ls >= 0 &&
          bind(ls, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls, 4) == 0,
          "strand accept listener");
    sfd = ls; sop = 5; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[1] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand accept clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(ls) == 0, "strand accept close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && (sres == EBADF || sres == EOPNOTSUPP),
              "parked accept EBADF");
    }
    /* parked recv on an established loopback conn: the close
       orphans the sock — the waiter resolves when the FIN
       teardown frees the slot (EBADF/reset/EOF all prove
       no-strand). */
    int ls2 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4322);
    check(ls2 >= 0 &&
          bind(ls2, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls2, 4) == 0,
          "strand recv listener");
    int cc = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in d2 = {
        .sin_family = AF_INET,
        .sin_port = htons(4322),
        .sin_addr.s_addr = htonl(0x7f000001),
    };
    check(cc >= 0 &&
          connect(cc, (struct sockaddr *)&d2, sizeof(d2)) == 0,
          "strand recv connect");
    int as = accept(ls2, NULL, NULL);
    check(as >= 0, "strand recv accept");
    sfd = cc; sop = 1; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[2] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand recv clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        close(cc);          /* orphan the conn under the park */
        close(as);          /* peer death drives the teardown */
        for (int i = 0; i < 600 && !sdone; i++) usleep(5000);
        check(sdone == 1 &&
              (sres == EBADF || sres == ECONNRESET || sres == 0),
              "parked recv resolves");
    }
    close(ls2);

    /* --- run-368: TCP lifecycle residuals.
       shutdown(SHUT_RD) on a shared-table fd resolves a parked
       recv EOF immediately — fin_rx alone used to leave the
       sleeper parked until data or its deadline. */
    int ls3 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4323);
    check(ls3 >= 0 &&
          bind(ls3, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls3, 4) == 0,
          "shutrd listener");
    int c3 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in d3 = {
        .sin_family = AF_INET,
        .sin_port = htons(4323),
        .sin_addr.s_addr = htonl(0x7f000001),
    };
    check(c3 >= 0 &&
          connect(c3, (struct sockaddr *)&d3, sizeof(d3)) == 0,
          "shutrd connect");
    int a3 = accept(ls3, NULL, NULL);
    check(a3 >= 0, "shutrd accept");
    sfd = c3; sop = 1; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[3] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "shutrd clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(shutdown(c3, SHUT_RD) == 0, "shutrd shutdown");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == 0, "parked recv EOF on SHUT_RD");
    }
    close(c3); close(a3); close(ls3);

    /* Closing a listener RSTs its established-but-unaccepted
       backlog children (Linux inet_csk_listen_stop) — the client
       sees ECONNRESET, not a silent orphaned conn pinning its
       slot until the peer FINs or the 12s orphan deadline. */
    int ls4 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4324);
    check(ls4 >= 0 &&
          bind(ls4, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls4, 4) == 0,
          "lclose listener");
    int c4 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in d4 = {
        .sin_family = AF_INET,
        .sin_port = htons(4324),
        .sin_addr.s_addr = htonl(0x7f000001),
    };
    check(c4 >= 0 &&
          connect(c4, (struct sockaddr *)&d4, sizeof(d4)) == 0,
          "lclose connect");
    check(close(ls4) == 0, "lclose close"); /* never accepted */
    {
        char one;
        check(recv(c4, &one, 1, MSG_DONTWAIT) < 0 &&
              errno == ECONNRESET,
              "lclose backlog RST");
    }
    close(c4);

    /* --- run-369: TCP wake broadcast. Two CLONE_FILES siblings
       parked in recv on one conn fd — a single 8-byte segment
       must resolve BOTH (4 bytes each out of rxl). Single-wake
       strands the second reader until the next segment or a
       close sweep. */
    int ls5 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4325);
    check(ls5 >= 0 &&
          bind(ls5, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls5, 4) == 0,
          "bcast listener");
    int c5 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in d5 = {
        .sin_family = AF_INET,
        .sin_port = htons(4325),
        .sin_addr.s_addr = htonl(0x7f000001),
    };
    check(c5 >= 0 &&
          connect(c5, (struct sockaddr *)&d5, sizeof(d5)) == 0,
          "bcast connect");
    int a5 = accept(ls5, NULL, NULL);
    check(a5 >= 0, "bcast accept");
    static struct r2 r2a, r2b;
    r2a.fd = a5; r2a.armed = 0; r2a.done = 0; r2a.res = -7;
    r2b.fd = a5; r2b.armed = 0; r2b.done = 0; r2b.res = -7;
    tc = clone(recv2_thr, sstk[7] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, &r2a);
    check(tc > 0, "bcast clone a");
    int tc2 = clone(recv2_thr, sstk[8] + 8192,
                    CLONE_FILES | CLONE_VM | SIGCHLD, &r2b);
    check(tc2 > 0, "bcast clone b");
    if (tc > 0 && tc2 > 0) {
        for (int i = 0; i < 400 && !(r2a.armed && r2b.armed); i++)
            usleep(5000);
        usleep(50000); /* both inside the parked recv */
        check(send(c5, "abcdefgh", 8, 0) == 8, "bcast send");
        for (int i = 0; i < 400 && !(r2a.done && r2b.done); i++)
            usleep(5000);
        check(r2a.done == 1 && r2a.res == 4, "bcast recv a");
        check(r2b.done == 1 && r2b.res == 4, "bcast recv b");
        /* recv(…, 0) answers 0 at once — never parks, never ACKs. */
        char z;
        check(recv(a5, &z, 0, 0) == 0, "recv zero len");
    }
    close(a5); close(c5); close(ls5);

    /* --- run-389: shutdown(2) semantics parity.
       ksys_shutdown: EINVAL on how>2 ahead of the fd lookup,
       ENOTSOCK on non-socket files, EOPNOTSUPP on sock_no_shutdown
       families. UDP latches sk_shutdown even on the ENOTCONN
       return, so pre-connect shutdown bits fire EPIPE after
       connect(); AF_UNIX answers 0 on every kind and EPIPEs sends
       to a read-shut peer; TCP disconnects LISTEN/SYN_SENT. */
    int pfd[2];
    check(pipe(pfd) == 0, "shutp pipe");
    if (pfd[0] >= 0) {
        /* ksys_shutdown resolves the fd before any family op
           validates `how` — a non-socket answers ENOTSOCK even
           for how>2 (verified on host Linux). */
        check(shutdown(pfd[0], 7) == -1 && errno == ENOTSOCK,
              "pipe shutdown bad how ENOTSOCK");
        check(shutdown(pfd[0], SHUT_RDWR) == -1 &&
              errno == ENOTSOCK, "pipe shutdown ENOTSOCK");
        check(shutdown(0, SHUT_RDWR) == -1 && errno == ENOTSOCK,
              "stdin shutdown ENOTSOCK");
        int ef = eventfd(0, 0);
        check(ef >= 0 && shutdown(ef, SHUT_RDWR) == -1 &&
              errno == ENOTSOCK, "eventfd shutdown ENOTSOCK");
        if (ef >= 0) close(ef);
    }
    int nl2 = socket(AF_NETLINK, SOCK_RAW, 0);
    check(nl2 >= 0 && shutdown(nl2, SHUT_RDWR) == -1 &&
          errno == EOPNOTSUPP, "netlink shutdown EOPNOTSUPP");
    if (nl2 >= 0) close(nl2);
    int pk2 = socket(AF_PACKET, SOCK_RAW, htons(0x88b5));
    check(pk2 >= 0 && shutdown(pk2, SHUT_RDWR) == -1 &&
          errno == EOPNOTSUPP, "packet shutdown EOPNOTSUPP");
    if (pk2 >= 0) close(pk2);
    /* ...but a real socket's family op does validate `how` —
       inet_shutdown/unix_shutdown answer EINVAL for how>2. */
    int bh = socket(AF_INET, SOCK_DGRAM, 0);
    check(bh >= 0 && shutdown(bh, 7) == -1 && errno == EINVAL,
          "socket shutdown bad how EINVAL");
    if (bh >= 0) close(bh);

    /* UDP: unconnected answers ENOTCONN but still latches the
       mask — a send after a later connect() hits the recorded
       EPIPE (inet_shutdown's TCP_CLOSE fallthrough). */
    struct sockaddr_in udA = {
        .sin_family = AF_INET,
        .sin_port = htons(4399),
        .sin_addr.s_addr = htonl(0x7f000001),
    };
    int ud = socket(AF_INET, SOCK_DGRAM, 0);
    check(ud >= 0, "shutu sock");
    if (ud >= 0) {
        check(shutdown(ud, SHUT_WR) == -1 && errno == ENOTCONN,
              "udp unconn shutdown");
        check(connect(ud, (struct sockaddr *)&udA,
                      sizeof(udA)) == 0, "udp connect");
        check(shutdown(ud, SHUT_WR) == 0, "udp shutwr");
        check(send(ud, "x", 1, 0) == -1 && errno == EPIPE,
              "udp send EPIPE");
        check(shutdown(ud, SHUT_RD) == 0, "udp shutrd");
        check(shutdown(ud, SHUT_WR) == 0, "udp shutwr repeat");
        close(ud);
    }
    int ud2 = socket(AF_INET, SOCK_DGRAM, 0);
    check(ud2 >= 0, "shutu2 sock");
    if (ud2 >= 0) {
        check(shutdown(ud2, SHUT_WR) == -1 && errno == ENOTCONN,
              "udp2 pre-shut ENOTCONN");
        check(connect(ud2, (struct sockaddr *)&udA,
                      sizeof(udA)) == 0, "udp2 connect");
        check(send(ud2, "x", 1, 0) == -1 && errno == EPIPE,
              "udp2 latched EPIPE");
        close(ud2);
    }

    /* AF_UNIX: unix_shutdown answers 0 on every kind — dgram,
       fresh stream, listen — and only stream propagates to the
       peer. A read-shut destination EPIPEs the sender's datagram. */
    int uds[2];
    check(socketpair(AF_UNIX, SOCK_DGRAM, 0, uds) == 0,
          "shutu socketpair");
    if (uds[0] >= 0) {
        check(shutdown(uds[0], SHUT_RDWR) == 0, "unix dgram shut");
        /* sock_alloc_send_pskb's SEND_SHUTDOWN gate: our own
           write side is shut — EPIPE before delivery. */
        check(send(uds[0], "y", 1, 0) == -1 && errno == EPIPE,
              "unix dgram self EPIPE");
        check(send(uds[1], "x", 1, 0) == -1 && errno == EPIPE,
              "unix dgram peer EPIPE");
        close(uds[0]); close(uds[1]);
    }
    int uf = socket(AF_UNIX, SOCK_STREAM, 0);
    check(uf >= 0 && shutdown(uf, SHUT_RDWR) == 0,
          "unix fresh shut");
    if (uf >= 0) close(uf);

    /* TCP listener: WR-only shutdown is a bare success that
       records nothing — accept still works. SHUT_RD/RDWR runs
       tcp_disconnect: state -> CLOSE, the accept queue is RST'd,
       accept answers EINVAL and a second shutdown ENOTCONN. */
    int ls6 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4326);
    check(ls6 >= 0 &&
          bind(ls6, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls6, 4) == 0, "shutlst listener");
    if (ls6 >= 0) {
        check(shutdown(ls6, SHUT_WR) == 0, "lst shutwr");
        int c6 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in d6 = {
            .sin_family = AF_INET,
            .sin_port = htons(4326),
            .sin_addr.s_addr = htonl(0x7f000001),
        };
        check(c6 >= 0 &&
              connect(c6, (struct sockaddr *)&d6, sizeof(d6)) == 0,
              "lst connect");
        int a6 = accept(ls6, NULL, NULL);
        check(a6 >= 0, "lst accept after WR");
        if (a6 >= 0) close(a6);
        if (c6 >= 0) close(c6);
        check(shutdown(ls6, SHUT_RD) == 0, "lst shutrd");
        check(accept(ls6, NULL, NULL) == -1 && errno == EINVAL,
              "lst accept EINVAL");
        check(shutdown(ls6, SHUT_WR) == -1 && errno == ENOTCONN,
              "lst re-shut ENOTCONN");
        close(ls6);
    }

    /* established conn: SHUT_WR sends the FIN — send() answers
       EPIPE off the latched SEND_SHUTDOWN mask and the peer's
       recv sees EOF once the segment lands. */
    int ls7 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4327);
    check(ls7 >= 0 &&
          bind(ls7, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls7, 4) == 0, "shutcn listener");
    if (ls7 >= 0) {
        int c7 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in d7 = {
            .sin_family = AF_INET,
            .sin_port = htons(4327),
            .sin_addr.s_addr = htonl(0x7f000001),
        };
        check(c7 >= 0 &&
              connect(c7, (struct sockaddr *)&d7, sizeof(d7)) == 0,
              "shutcn connect");
        int a7 = accept(ls7, NULL, NULL);
        check(a7 >= 0, "shutcn accept");
        if (a7 >= 0 && c7 >= 0) {
            check(shutdown(a7, SHUT_WR) == 0, "conn shutwr");
            check(send(a7, "x", 1, 0) == -1 && errno == EPIPE,
                  "conn send EPIPE");
            char eb;
            int re = -1;
            for (int i = 0; i < 100 && re != 0; i++) {
                usleep(10000);
                re = recv(c7, &eb, 1, MSG_DONTWAIT);
            }
            check(re == 0, "conn peer EOF");
        }
        if (a7 >= 0) close(a7);
        if (c7 >= 0) close(c7);
        close(ls7);
    }

    /* --- run-389 audit folds: RCV_SHUTDOWN answers EOF to a
       parked receiver (the __skb_wait_for_more_packets
       out_noerr arm), MSG_DONTWAIT still gets EAGAIN, and a
       parked accept() on a shut listener resolves EINVAL — the
       inet_csk_accept recheck, not the slot sweep's EBADF. */
    int ud3 = socket(AF_INET, SOCK_DGRAM, 0);
    check(ud3 >= 0, "udp eof sock");
    if (ud3 >= 0) {
        sfd = ud3; sop = 6; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[3] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "udp eof clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            /* unconnected still latches the mask (ENOTCONN) —
               the parked receiver sees the EOF either way. */
            check(shutdown(ud3, SHUT_RD) == -1 &&
                  errno == ENOTCONN, "udp eof unconn shut");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == 0, "parked udp EOF");
        }
        char rb[8];
        check(recv(ud3, rb, 8, MSG_DONTWAIT) == -1 &&
              errno == EAGAIN, "udp eof dontwait EAGAIN");
        /* datagram_poll's RCV_SHUTDOWN arm: the fd reads ready
           (EOF) even with an empty queue. */
        struct pollfd pfd3 = { ud3, POLLIN, 0 };
        check(poll(&pfd3, 1, 0) == 1 && (pfd3.revents & POLLIN),
              "udp eof poll POLLIN");
        close(ud3);
    }
    int udg[2];
    check(socketpair(AF_UNIX, SOCK_DGRAM, 0, udg) == 0,
          "udg pair");
    if (udg[0] >= 0) {
        sfd = udg[0]; sop = 6; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[4] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "udg eof clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(shutdown(udg[0], SHUT_RD) == 0, "udg shutrd");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == 0, "parked udg EOF");
        }
        close(udg[0]); close(udg[1]);
    }
    int ls8 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4328);
    check(ls8 >= 0 &&
          bind(ls8, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls8, 4) == 0, "accept eof listener");
    if (ls8 >= 0) {
        sfd = ls8; sop = 5; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[5] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "accept eof clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(shutdown(ls8, SHUT_RD) == 0, "lst2 shutrd");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EINVAL,
                  "parked accept EINVAL");
        }
        close(ls8);
    }
    /* a poll(-1) parked on the listener must wake on the same
       disconnect — the Closed state reports POLLIN|POLLHUP. */
    int ls9 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4329);
    check(ls9 >= 0 &&
          bind(ls9, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls9, 4) == 0, "poll eof listener");
    if (ls9 >= 0) {
        sfd = ls9; sop = 10; sres = -7; sdone = 0; sarm = 0;
        srevents = 0;
        tc = clone(strand_thr, sstk[6] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "poll eof clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(shutdown(ls9, SHUT_RD) == 0, "lst3 shutrd");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == 1 &&
                  (srevents & (POLLIN | POLLHUP)),
                  "parked poll listener wake");
        }
        close(ls9);
    }

    /* --- run-389 audit folds: the latched sk_shutdown mask must
       survive connect(). TCP: pre-connect SHUT_RD answers ENOTCONN
       but the RCV bit persists — post-connect recv EOFs even with
       MSG_DONTWAIT (tcp_stream's shutdown check precedes the
       EAGAIN arm, unlike UDP). AF_UNIX stream: pre-connect
       SHUT_WR rides the mask onto the new conn's send side —
       send() EPIPEs. */
    int c9 = socket(AF_INET, SOCK_STREAM, 0);
    check(c9 >= 0, "tcp latch sock");
    if (c9 >= 0) {
        check(shutdown(c9, SHUT_RD) == -1 && errno == ENOTCONN,
              "tcp pre-shut ENOTCONN");
        int l9 = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4330);
        check(l9 >= 0 &&
              bind(l9, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(l9, 4) == 0, "tcp latch listener");
        struct sockaddr_in d9 = {
            .sin_family = AF_INET,
            .sin_port = htons(4330),
            .sin_addr.s_addr = htonl(0x7f000001),
        };
        check(connect(c9, (struct sockaddr *)&d9, sizeof(d9)) == 0,
              "tcp latch connect");
        int a9 = accept(l9, NULL, NULL);
        check(a9 >= 0, "tcp latch accept");
        char rb9[8];
        check(recv(c9, rb9, 8, MSG_DONTWAIT) == 0,
              "tcp latch recv EOF");
        if (a9 >= 0) close(a9);
        close(l9); close(c9);
    }
    int ul = socket(AF_UNIX, SOCK_STREAM, 0);
    check(ul >= 0, "unix latch listener");
    if (ul >= 0) {
        struct sockaddr_un u9;
        memset(&u9, 0, sizeof u9);
        u9.sun_family = AF_UNIX;
        u9.sun_path[0] = 0;
        memcpy(u9.sun_path + 1, "r384a", 5);
        check(bind(ul, (struct sockaddr *)&u9, sizeof u9) == 0 &&
              listen(ul, 4) == 0, "unix latch listen");
        int uf9 = socket(AF_UNIX, SOCK_STREAM, 0);
        check(uf9 >= 0 && shutdown(uf9, SHUT_WR) == 0,
              "unix pre shutwr");
        if (uf9 >= 0) {
            check(connect(uf9, (struct sockaddr *)&u9,
                          sizeof u9) == 0, "unix latch connect");
            check(send(uf9, "x", 1, 0) == -1 && errno == EPIPE,
                  "unix latch send EPIPE");
            close(uf9);
        }
        /* the RCV bit rides the same latch — a pre-connect
           SHUT_RD EOFs the post-connect stream reads. */
        int uf10 = socket(AF_UNIX, SOCK_STREAM, 0);
        check(uf10 >= 0 && shutdown(uf10, SHUT_RD) == 0,
              "unix pre shutrd");
        if (uf10 >= 0) {
            check(connect(uf10, (struct sockaddr *)&u9,
                          sizeof u9) == 0, "unix rd connect");
            int ua10 = accept(ul, NULL, NULL);
            check(ua10 >= 0, "unix rd accept");
            char rb10[8];
            check(recv(uf10, rb10, 8, MSG_DONTWAIT) == 0,
                  "unix rd recv EOF");
            if (ua10 >= 0) close(ua10);
            close(uf10);
        }
        close(ul);
    }
    /* TCP Init|Closed ENOTCONN still runs sk_state_change — a
       poll(-1) parked on the fresh sock wakes on the latched
       mask (POLLIN|POLLHUP), it must not strand. */
    int tp9 = socket(AF_INET, SOCK_STREAM, 0);
    check(tp9 >= 0, "tcp poll sock");
    if (tp9 >= 0) {
        sfd = tp9; sop = 10; sres = -7; sdone = 0; sarm = 0;
        srevents = 0;
        tc = clone(strand_thr, sstk[0] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "tcp poll clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(shutdown(tp9, SHUT_RDWR) == -1 &&
                  errno == ENOTCONN, "tcp poll pre-shut");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == 1 &&
                  (srevents & (POLLIN | POLLHUP)),
                  "parked poll fresh wake");
        }
        close(tp9);
    }
    /* recvmsg on a read-shut unix dgram answers EOF (0) on the
       blocking path — the UnixDgramM arm must honor the mask
       like unix_recv_dgram does, not park. */
    int um[2];
    check(socketpair(AF_UNIX, SOCK_DGRAM, 0, um) == 0,
          "umsg pair");
    if (um[0] >= 0) {
        check(shutdown(um[0], SHUT_RD) == 0, "umsg shutrd");
        /* bound the probe: a regression parks -> EAGAIN at the
           deadline (check fails) instead of hanging the suite. */
        struct timeval umtv = {0, 200000};
        setsockopt(um[0], SOL_SOCKET, SO_RCVTIMEO, &umtv,
                   sizeof umtv);
        char mb[16];
        struct iovec iov = { mb, sizeof mb };
        struct msghdr mh;
        memset(&mh, 0, sizeof mh);
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        check(recvmsg(um[0], &mh, 0) == 0, "umsg recv EOF");
        close(um[0]); close(um[1]);
    }
    /* unix_shutdown writes the inverted mask onto the peer
       socket: local SHUT_RDWR gives the peer sk_shutdown==3,
       which unix_poll reports as POLLHUP|POLLIN. */
    int us2[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, us2) == 0,
          "uhup pair");
    if (us2[0] >= 0) {
        check(shutdown(us2[0], SHUT_RDWR) == 0, "uhup shut");
        struct pollfd pp = { us2[1], POLLIN, 0 };
        check(poll(&pp, 1, 0) == 1 && (pp.revents & POLLHUP) &&
              (pp.revents & POLLIN), "peer poll POLLHUP");
        close(us2[0]); close(us2[1]);
    }
    /* peer shutdown landing BEFORE accept: the conn flags carry
       the data-path EOF but the minted server sock's mask must
       derive POLLHUP too (unix_mint_fd's conn-flag read). */
    int ul2 = socket(AF_UNIX, SOCK_STREAM, 0);
    check(ul2 >= 0, "uhup2 listener");
    if (ul2 >= 0) {
        struct sockaddr_un u2;
        memset(&u2, 0, sizeof u2);
        u2.sun_family = AF_UNIX;
        u2.sun_path[0] = 0;
        memcpy(u2.sun_path + 1, "r388a", 5);
        check(bind(ul2, (struct sockaddr *)&u2, sizeof u2) == 0 &&
              listen(ul2, 4) == 0, "uhup2 listen");
        int uc2 = socket(AF_UNIX, SOCK_STREAM, 0);
        check(uc2 >= 0 &&
              connect(uc2, (struct sockaddr *)&u2, sizeof u2) == 0,
              "uhup2 connect");
        check(shutdown(uc2, SHUT_RDWR) == 0, "uhup2 client shut");
        int ua2 = accept(ul2, NULL, NULL);
        check(ua2 >= 0, "uhup2 accept");
        if (ua2 >= 0) {
            struct pollfd p2 = { ua2, POLLIN, 0 };
            check(poll(&p2, 1, 0) == 1 && (p2.revents & POLLHUP),
                  "accept peer POLLHUP");
            close(ua2);
        }
        close(uc2); close(ul2);
    }

    /* --- run-366: the same shared-close sweep for the
       datagram-family waiters — UdpRecv/PktRecv/NlRecv/NlRecvM
       keyed raw slot indices freed outright by ofd_release.
       Every case resolves EBADF — a dead fd recvfrom can't
       produce anything else. */
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    check(us >= 0, "strand udp sock");
    sfd = us; sop = 6; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[3] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand udp clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(us) == 0, "strand udp close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == EBADF, "parked udp EBADF");
    }
    /* bogus ethertype: nothing on the wire can match, so the
       park is guaranteed (ETH_P_ALL would flake on transit
       traffic — audit-caught). */
    int ps = socket(AF_PACKET, SOCK_RAW, htons(0x88b5));
    check(ps >= 0, "strand pkt sock");
    if (ps >= 0) {
        sfd = ps; sop = 7; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[4] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand pkt clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(ps) == 0, "strand pkt close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF,
                  "parked pkt EBADF");
        }
    }
    int ns = socket(AF_NETLINK, SOCK_RAW, 0);
    check(ns >= 0, "strand nl sock");
    sfd = ns; sop = 8; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[5] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand nl clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(ns) == 0, "strand nl close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == EBADF, "parked nl EBADF");
    }
    int nm = socket(AF_NETLINK, SOCK_RAW, 0);
    check(nm >= 0, "strand nlm sock");
    sfd = nm; sop = 9; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[6] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand nlm clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(nm) == 0, "strand nlm close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == EBADF, "parked nlm EBADF");
    }
    /* the same close must wake a poll(-1) parked on the fd —
       the re-scan sees POLLNVAL (ofd_release's wake_pollers). */
    int ps2 = socket(AF_INET, SOCK_DGRAM, 0);
    check(ps2 >= 0, "strand poll sock");
    sfd = ps2; sop = 10; sres = -7; srevents = 0; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[3] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand poll clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(ps2) == 0, "strand poll close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == 1 && (srevents & POLLNVAL),
              "parked poll POLLNVAL");
    }
    /* and an epoll_wait(-1) parked on the instance fd itself —
       the dead instance can't rescan, so ofd_release sweeps it
       EBADF (critic F-1). */
    int ep = epoll_create1(0);
    check(ep >= 0, "strand epoll fd");
    sfd = ep; sop = 11; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[4] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand epoll clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(ep) == 0, "strand epoll close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == EBADF, "parked epoll EBADF");
    }

    /* run-367: the same stranded-parked-read close sweep for the
       non-socket fd families — every case parks a sibling on the
       fd then kills it through the shared table. */
    int ef = eventfd(0, 0);
    check(ef >= 0, "strand evfd");
    if (ef >= 0) {
        sfd = ef; sop = 12; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[3] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand evfd clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(ef) == 0, "strand evfd close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked evfd EBADF");
        }
    }
    /* the write side: fill the counter to EFD_MAX-1 so the
       sibling's add blocks. */
    int ef2 = eventfd(0, 0);
    check(ef2 >= 0, "strand evfdw");
    if (ef2 >= 0) {
        uint64_t big = ~0ULL - 1;
        check(write(ef2, &big, 8) == 8, "strand evfdw fill");
        sfd = ef2; sop = 13; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[4] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand evfdw clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(ef2) == 0, "strand evfdw close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked evfdw EBADF");
        }
    }
    int tf = timerfd_create(CLOCK_MONOTONIC, 0);
    check(tf >= 0, "strand tfd");
    if (tf >= 0) {
        sfd = tf; sop = 12; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[5] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand tfd clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(tf) == 0, "strand tfd close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked tfd EBADF");
        }
    }
    int ino = inotify_init1(0);
    check(ino >= 0, "strand ino");
    if (ino >= 0) {
        sfd = ino; sop = 12; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[6] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand ino clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(ino) == 0, "strand ino close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked ino EBADF");
        }
    }
    int fg = syscall(SYS_fanotify_init, FAN_REPORT_FID, O_RDONLY);
    check(fg >= 0, "strand fano");
    if (fg >= 0) {
        sfd = fg; sop = 12; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[3] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand fano clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(fg) == 0, "strand fano close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked fano EBADF");
        }
    }
    /* mq waiters park on the QUEUE, not the fd — only a dead
       (unlinked) queue frees at last close, so unlink first. */
    char mqn[64];
    snprintf(mqn, sizeof mqn, "/strmq_%d", getpid());
    mqd_t q1 = mq_open(mqn, O_CREAT | O_EXCL | O_RDWR, 0600, NULL);
    check(q1 != (mqd_t)-1, "strand mq open");
    if (q1 != (mqd_t)-1) {
        check(mq_unlink(mqn) == 0, "strand mq unlink");
        sfd = q1; sop = 15; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[4] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand mq clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(mq_close(q1) == 0, "strand mq close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked mqrcv EBADF");
        }
    }
    /* the send side on a full queue — the parked MqSnd carries a
       staged record the sweep must free (frames gate proves it). */
    struct mq_attr ma = { 0 };
    ma.mq_maxmsg = 1; ma.mq_msgsize = 8;
    char mqn2[64];
    snprintf(mqn2, sizeof mqn2, "/strmq2_%d", getpid());
    mqd_t q2 = mq_open(mqn2, O_CREAT | O_EXCL | O_RDWR, 0600, &ma);
    check(q2 != (mqd_t)-1, "strand mqsnd open");
    if (q2 != (mqd_t)-1) {
        check(mq_send(q2, "x", 1, 0) == 0, "strand mqsnd fill");
        check(mq_unlink(mqn2) == 0, "strand mqsnd unlink");
        sfd = q2; sop = 14; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[5] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand mqsnd clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(mq_close(q2) == 0, "strand mqsnd close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked mqsnd EBADF");
        }
    }
    /* the other free path: close first (refs->0 but the named queue
       survives — the parked recv legitimately waits for later sends),
       then unlink -> sys_mq_unlink frees at refs==0 and must sweep. */
    char mqn3[64];
    snprintf(mqn3, sizeof mqn3, "/strmq3_%d", getpid());
    mqd_t q3 = mq_open(mqn3, O_CREAT | O_EXCL | O_RDWR, 0600, NULL);
    check(q3 != (mqd_t)-1, "strand mqu open");
    if (q3 != (mqd_t)-1) {
        sfd = q3; sop = 15; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[6] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand mqu clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(mq_close(q3) == 0, "strand mqu close");
            check(sdone == 0, "mqu still parked on named queue");
            check(mq_unlink(mqn3) == 0, "strand mqu unlink");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked mqu EBADF");
        }
    }
    /* a parked flock holds no fd pin either: close the waiter's
       own slot, then release the blocking lock — the wake must
       answer EBADF on the dead owner OFD, not plant an orphan
       OFD-namespaced lock (run-367 flock_wake_all check). */
    /* /etc, not / — a create in / lands in iotest's parent-dir
       IN_CREATE watch and false-FAILs it. */
    int l1 = open("/etc/strlk.tmp", O_CREAT | O_RDWR, 0600);
    int l2 = open("/etc/strlk.tmp", O_CREAT | O_RDWR, 0600);
    check(l1 >= 0 && l2 >= 0, "strand flock opens");
    if (l1 >= 0 && l2 >= 0) {
        check(flock(l1, LOCK_EX) == 0, "strand flock hold");
        sfd = l2; sop = 16; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[6] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand flock clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(l2) == 0, "strand flock close");
            check(flock(l1, LOCK_UN) == 0, "strand flock unlock");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF, "parked flock EBADF");
        }
        close(l1);
        unlink("/etc/strlk.tmp");
    }
    /* the pipe free path: a parked read survives its own fd's
       close (readers 1->0 wakes only writers), then the last
       writer close frees the ring — the both-zero free must
       resolve the parked read EOF, not strand it (critic
       F-NEW-1). */
    int pf[2];
    check(pipe(pf) == 0, "strand pipe");
    if (pf[0] >= 0) {
        sfd = pf[0]; sop = 17; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[3] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand pipe clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(pf[0]) == 0, "strand pipe r close");
            check(close(pf[1]) == 0, "strand pipe w close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == 0, "parked pipe read EOF");
        }
    }
    /* and the writer twin on a full ring — last reader close
       frees it, the parked write resolves EPIPE. */
    int pw[2];
    check(pipe(pw) == 0, "strand pipew");
    if (pw[0] >= 0) {
        static char fill[4096];
        /* ring is 64KiB now — fill it completely or the parked
           1-byte write never blocks (run-423 capacity bump). */
        int filled = 0;
        while (filled < 65536 &&
               write(pw[1], fill, sizeof fill) == (ssize_t)sizeof fill)
            filled += sizeof fill;
        check(filled == 65536, "strand pipew fill");
        sfd = pw[1]; sop = 18; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[4] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand pipew clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(pw[1]) == 0, "strand pipew w close");
            check(close(pw[0]) == 0, "strand pipew r close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EPIPE,
                  "parked pipe write EPIPE");
        }
    }

    /* ---- sockopt breadth: SOL_SOCKET/IP/TCP levels ---- */
    {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        check(s >= 0, "sockopt tcp sock");
        int v = -1;
        socklen_t vl = 4;
        check(getsockopt(s, SOL_SOCKET, SO_SNDBUF, NULL, &vl) == -1 &&
              errno == EFAULT, "sockopt NULL optval EFAULT");
        vl = 4; v = -1;
        check(getsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, &vl) == 0 &&
              v == 16384 && vl == 4, "sockopt tcp sndbuf dflt");
        vl = 4;
        check(getsockopt(s, SOL_SOCKET, SO_RCVBUF, &v, &vl) == 0 &&
              v == 131072, "sockopt tcp rcvbuf dflt");
        v = 1000;
        check(setsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, 4) == 0,
              "sockopt set sndbuf");
        vl = 4; v = -1;
        getsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, &vl);
        check(v == 4608, "sockopt sndbuf floor");
        v = 10000000;
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, 4);
        vl = 4;
        getsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, &vl);
        check(v == 8388608, "sockopt sndbuf cap");
        v = 1;
        check(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &v, 4) == 0,
              "sockopt reuseaddr set");
        vl = 4; v = -1;
        getsockopt(s, SOL_SOCKET, SO_REUSEADDR, &v, &vl);
        check(v == 1, "sockopt reuseaddr get");
        v = -5;
        setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &v, 4);
        vl = 4; v = -1;
        getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &v, &vl);
        check(v == 1, "sockopt keepalive neg");
        struct linger lg = { .l_onoff = 1, .l_linger = 3 };
        check(setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, 8) == 0,
              "sockopt linger set");
        vl = 4;
        int lb[2] = { -1, -1 };
        check(getsockopt(s, SOL_SOCKET, SO_LINGER, lb, &vl) == 0 &&
              vl == 4 && lb[0] == 1, "sockopt linger short get");
        vl = 16; memset(lb, 0, sizeof lb);
        getsockopt(s, SOL_SOCKET, SO_LINGER, lb, &vl);
        check(vl == 8 && lb[0] == 1 && lb[1] == 3,
              "sockopt linger get");
        vl = 2; v = -1;
        check(getsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, &vl) == 0 &&
              vl == 2, "sockopt partial optlen");
        vl = 0;
        check(getsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, &vl) == 0 &&
              vl == 0, "sockopt zero optlen");
        /* cap=0 copies nothing — a wild optval still succeeds */
        vl = 0;
        check(getsockopt(s, SOL_SOCKET, SO_SNDBUF, (void *)0x7fff0000,
                         &vl) == 0 && vl == 0,
              "sockopt wild optval cap0");
        v = 1;
        check(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &v, 4) == 0 &&
              ({ socklen_t l2 = 4; int r2 = 0;
                 getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &v, &l2) == 0 &&
                 v == 1; }), "sockopt nodelay");
        v = 1400;
        setsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &v, 4);
        vl = 4; v = -1;
        getsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &v, &vl);
        check(v == 1400, "sockopt maxseg set");
        v = 50;
        check(setsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &v, 4) == -1 &&
              errno == EINVAL, "sockopt maxseg low EINVAL");
        vl = 4;
        getsockopt(s, IPPROTO_TCP, TCP_MAXSEG, &v, &vl);
        check(v == 1400, "sockopt maxseg kept");
        char cg[16];
        check(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "reno", 5) == 0,
              "sockopt cong reno");
        vl = 16; memset(cg, 0, sizeof cg);
        getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, cg, &vl);
        check(vl == 16 && !memcmp(cg, "reno", 4), "sockopt cong get");
        check(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "bogus", 6) == -1 &&
              errno == ENOENT, "sockopt cong bogus ENOENT");
        v = 33;
        check(setsockopt(s, IPPROTO_IP, IP_TTL, &v, 4) == 0,
              "sockopt ttl set");
        vl = 4; v = -1;
        getsockopt(s, IPPROTO_IP, IP_TTL, &v, &vl);
        check(v == 33, "sockopt ttl get");
        v = 0;
        check(setsockopt(s, IPPROTO_IP, IP_TTL, &v, 4) == -1 &&
              errno == EINVAL, "sockopt ttl0 EINVAL");
        v = -1;
        setsockopt(s, IPPROTO_IP, IP_TTL, &v, 4);
        vl = 4; v = -1;
        getsockopt(s, IPPROTO_IP, IP_TTL, &v, &vl);
        check(v == 64, "sockopt ttl reset");
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        check(u >= 0, "sockopt udp sock");
        check(setsockopt(u, IPPROTO_TCP, TCP_NODELAY, &v, 4) == -1 &&
              errno == ENOPROTOOPT, "sockopt tcp-on-udp ENOPROTOOPT");
        check(setsockopt(u, 9999, 1, &v, 4) == -1 &&
              errno == ENOPROTOOPT, "sockopt unknown ENOPROTOOPT");
        vl = 4;
        check(getsockopt(u, IPPROTO_IP, IP_TTL, &v, &vl) == 0 &&
              v == 64, "sockopt udp ttl dflt");
        vl = 4;
        check(getsockopt(u, SOL_SOCKET, SO_SNDBUF, &v, &vl) == 0 &&
              v == 212992, "sockopt udp sndbuf dflt");
        v = 7;
        check(setsockopt(s, SOL_SOCKET, SO_TYPE, &v, 4) == -1 &&
              errno == ENOPROTOOPT, "sockopt SO_TYPE set ENOPROTOOPT");
        vl = 4;
        check(getsockopt(s, SOL_SOCKET, SO_DOMAIN, &v, &vl) == 0 &&
              v == AF_INET, "sockopt domain");
        vl = 4;
        check(getsockopt(s, SOL_SOCKET, SO_PROTOCOL, &v, &vl) == 0 &&
              v == IPPROTO_TCP, "sockopt protocol");
        /* ---- SOL_SOCKET residual parity (run-424) ---- */
        char bnd[64];
        /* BSDCOMPAT: set accepted, get always 0. */
        v = 1;
        check(setsockopt(u, SOL_SOCKET, 14, &v, 4) == 0,
              "sox bsdcompat set");
        vl = 4; v = -1;
        check(getsockopt(u, SOL_SOCKET, 14, &v, &vl) == 0 && v == 0,
              "sox bsdcompat get0");
        /* BINDTODEVICE: uid0 stores a known ifname — get reports
         * strlen+1 INCLUDING the NUL and needs optlen>=16 while
         * bound; unknown names ENODEV; a bound socket EPERMs
         * every rebind/clear (optlen 0 unbinds only unbound). */
        int bd = socket(AF_INET, SOCK_DGRAM, 0);
        vl = sizeof bnd;
        check(getsockopt(bd, SOL_SOCKET, 25, bnd, &vl) == 0 && vl == 0,
              "sox binddev unbound");
        check(setsockopt(bd, SOL_SOCKET, 25, "lo", 3) == 0,
              "sox binddev lo");
        memset(bnd, 0, sizeof bnd); vl = sizeof bnd;
        check(getsockopt(bd, SOL_SOCKET, 25, bnd, &vl) == 0 &&
              vl == 3 && !memcmp(bnd, "lo", 3), "sox binddev get lo");
        /* the name bind stores the shared sk_bound_dev_if
         * ifindex — get(62) reports it (host-verified). */
        vl = 4; v = 0;
        check(getsockopt(bd, SOL_SOCKET, 62, &v, &vl) == 0 && v == 1,
              "sox binddev get62");
        vl = 15; memset(bnd, 0, sizeof bnd);
        check(getsockopt(bd, SOL_SOCKET, 25, bnd, &vl) == -1 &&
              errno == EINVAL, "sox binddev get cap15 EINVAL");
        vl = 16; memset(bnd, 0, sizeof bnd);
        check(getsockopt(bd, SOL_SOCKET, 25, bnd, &vl) == 0 && vl == 3,
              "sox binddev get cap16");
        check(setsockopt(bd, SOL_SOCKET, 25, "lo", 3) == -1 &&
              errno == EPERM, "sox binddev rebind EPERM");
        check(setsockopt(bd, SOL_SOCKET, 25, "no0", 4) == -1 &&
              errno == ENODEV, "sox binddev ENODEV");
        check(setsockopt(bd, SOL_SOCKET, 25, "", 0) == -1 &&
              errno == EPERM, "sox binddev clear EPERM");
        vl = sizeof bnd; memset(bnd, 0, sizeof bnd);
        check(getsockopt(bd, SOL_SOCKET, 25, bnd, &vl) == 0 && vl == 3,
              "sox binddev stays");
        /* optlen>15 clamps to IFNAMSIZ — "lo\0pad" still binds
         * "lo"; a fresh socket's optlen-0 set is a no-op ok. */
        int bd2 = socket(AF_INET, SOCK_DGRAM, 0);
        char lnp[24]; memset(lnp, 0, sizeof lnp); memcpy(lnp, "lo", 3);
        check(setsockopt(bd2, SOL_SOCKET, 25, lnp, 20) == 0,
              "sox binddev len20 clamp");
        vl = sizeof bnd; memset(bnd, 0, sizeof bnd);
        check(getsockopt(bd2, SOL_SOCKET, 25, bnd, &vl) == 0 && vl == 3,
              "sox binddev len20 get");
        int bd3 = socket(AF_INET, SOCK_DGRAM, 0);
        check(setsockopt(bd3, SOL_SOCKET, 25, "", 0) == 0,
              "sox binddev len0 unbound ok");
        close(bd); close(bd2); close(bd3);
        /* GET_FILTER: no BPF ever — empty list, optlen 0. */
        vl = sizeof bnd;
        check(getsockopt(u, SOL_SOCKET, 26, bnd, &vl) == 0 && vl == 0,
              "sox getfilter empty");
        check(setsockopt(u, SOL_SOCKET, 27, &v, 4) == -1 &&
              errno == ENOENT, "sox detachfilter ENOENT");
        /* PEERNAME: unconnected ENOTCONN; connected UDP answers
         * the peer sockaddr_in. */
        vl = sizeof bnd;
        check(getsockopt(u, SOL_SOCKET, 28, bnd, &vl) == -1 &&
              errno == ENOTCONN, "sox peername unconn");
        int pc = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in pn = {0};
        pn.sin_family = AF_INET;
        pn.sin_port = htons(55555);
        pn.sin_addr.s_addr = htonl(0x7f000001);
        check(connect(pc, (void *)&pn, sizeof pn) == 0,
              "sox peername connect");
        memset(bnd, 0, sizeof bnd); vl = 16;
        check(getsockopt(pc, SOL_SOCKET, 28, bnd, &vl) == 0 &&
              vl == 16 && *(short *)bnd == AF_INET &&
              (unsigned char)bnd[2] == 0xD9 &&
              (unsigned char)bnd[3] == 0x03 &&
              (unsigned char)bnd[4] == 127 &&
              (unsigned char)bnd[5] == 0 &&
              (unsigned char)bnd[6] == 0 &&
              (unsigned char)bnd[7] == 1, "sox peername addr");
        /* move_addr_to_user: optlen beyond the sockaddr length
         * EINVALs; shorter caps still truncate. */
        vl = 17; memset(bnd, 0, sizeof bnd);
        check(getsockopt(pc, SOL_SOCKET, 28, bnd, &vl) == -1 &&
              errno == EINVAL, "sox peername cap17 EINVAL");
        vl = 8; memset(bnd, 0, sizeof bnd);
        check(getsockopt(pc, SOL_SOCKET, 28, bnd, &vl) == 0 && vl == 8,
              "sox peername cap8 trunc");
        /* getpeername(2) reports the as-connected 127.x tuple
         * (peer_given), not the wire-canonicalized our_ip. */
        struct sockaddr_in gp; socklen_t gl = sizeof gp;
        check(getpeername(pc, (void *)&gp, &gl) == 0 && gl == 16 &&
              gp.sin_port == htons(55555) &&
              gp.sin_addr.s_addr == htonl(0x7f000001),
              "sox getpeername 127");
        /* sign-bit optlen is EINVAL, not a huge cap. */
        vl = (socklen_t)-1;
        check(getsockopt(u, SOL_SOCKET, 4, &v, &vl) == -1 &&
              errno == EINVAL, "sox neg optlen EINVAL");
        /* PASSSEC: no LSM — EOPNOTSUPP both directions. */
        vl = 4;
        check(getsockopt(u, SOL_SOCKET, 34, &v, &vl) == -1 &&
              errno == EOPNOTSUPP, "sox passsec get EOPNOTSUPP");
        check(setsockopt(u, SOL_SOCKET, 34, &v, 4) == -1 &&
              errno == EOPNOTSUPP, "sox passsec set EOPNOTSUPP");
        /* TIMESTAMPING(37): 8-byte {flags,0}; mask-validated. */
        v = 1;
        check(setsockopt(u, SOL_SOCKET, 37, &v, 4) == 0,
              "sox ts set");
        memset(bnd, 0, sizeof bnd); vl = sizeof bnd;
        check(getsockopt(u, SOL_SOCKET, 37, bnd, &vl) == 0 &&
              vl == 8 && *(unsigned *)bnd == 1 &&
              *(unsigned *)(bnd + 4) == 0, "sox ts get");
        v = 0x1000;
        check(setsockopt(u, SOL_SOCKET, 37, &v, 4) == -1 &&
              errno == EINVAL, "sox ts bare STATS EINVAL");
        v = 0x1800;
        check(setsockopt(u, SOL_SOCKET, 37, &v, 4) == 0,
              "sox ts STATS|TSONLY ok");
        v = 0x8000;
        check(setsockopt(u, SOL_SOCKET, 37, &v, 4) == -1 &&
              errno == EOPNOTSUPP, "sox ts BIND_PHC EOPNOTSUPP");
        v = 0x10000;
        check(setsockopt(u, SOL_SOCKET, 37, &v, 4) == -1 &&
              errno == EINVAL, "sox ts ID_TCP EINVAL");
        v = 0x80000;
        check(setsockopt(u, SOL_SOCKET, 37, &v, 4) == -1 &&
              errno == EINVAL, "sox ts bit19 EINVAL");
        /* bool-normalized stores: set 2 -> get 1. */
        v = 2;
        check(setsockopt(u, SOL_SOCKET, 40, &v, 4) == 0,
              "sox rxqovfl set");
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 40, &v, &vl) == 0 && v == 1,
              "sox rxqovfl bool");
        v = 2;
        check(setsockopt(u, SOL_SOCKET, 75, &v, 4) == 0,
              "sox rcvmark set");
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 75, &v, &vl) == 0 && v == 1,
              "sox rcvmark bool");
        /* PEEK_OFF: default -1, verbatim store. */
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 42, &v, &vl) == 0 && v == -1,
              "sox peek dflt");
        v = 5;
        setsockopt(u, SOL_SOCKET, 42, &v, 4);
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 42, &v, &vl) == 0 && v == 5,
              "sox peek set");
        /* BUSY_POLL: nonnegative only, verbatim. */
        v = -1;
        check(setsockopt(u, SOL_SOCKET, 46, &v, 4) == -1 &&
              errno == EINVAL, "sox busypoll neg EINVAL");
        v = 100;
        setsockopt(u, SOL_SOCKET, 46, &v, 4);
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 46, &v, &vl) == 0 && v == 100,
              "sox busypoll get");
        /* MAX_PACING_RATE: u64, ~0 default. */
        unsigned long long pv = ~0ULL;
        vl = 8;
        check(getsockopt(u, SOL_SOCKET, 47, &pv, &vl) == 0 &&
              vl == 8 && pv == ~0ULL, "sox pacing dflt");
        pv = 0x100000005ULL;
        check(setsockopt(u, SOL_SOCKET, 47, &pv, 8) == 0,
              "sox pacing set");
        pv = 0;
        vl = 8;
        check(getsockopt(u, SOL_SOCKET, 47, &pv, &vl) == 0 &&
              pv == 0x100000005ULL, "sox pacing get");
        /* optlen 4..8 reads a u32: 0xFFFFFFFF means u64::MAX,
         * anything else zero-extends (host-verified). */
        unsigned int pu = 0xFFFFFFFFu;
        check(setsockopt(u, SOL_SOCKET, 47, &pu, 4) == 0,
              "sox pacing len4 set");
        pv = 0; vl = 8;
        check(getsockopt(u, SOL_SOCKET, 47, &pv, &vl) == 0 &&
              pv == ~0ULL, "sox pacing len4 max");
        unsigned long long p5 = 0x1122334455667788ULL;
        check(setsockopt(u, SOL_SOCKET, 47, &p5, 5) == 0,
              "sox pacing len5 set");
        pv = 0; vl = 8;
        check(getsockopt(u, SOL_SOCKET, 47, &pv, &vl) == 0 &&
              pv == 0x55667788ULL, "sox pacing len5 u32");
        /* BPF_EXTENSIONS: no BPF -> 0. */
        vl = 4; v = -1;
        check(getsockopt(u, SOL_SOCKET, 48, &v, &vl) == 0 && v == 0,
              "sox bpfext 0");
        /* INCOMING_CPU: -1 default, verbatim store. */
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 49, &v, &vl) == 0 && v == -1,
              "sox incpu dflt");
        v = 3;
        setsockopt(u, SOL_SOCKET, 49, &v, 4);
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 49, &v, &vl) == 0 && v == 3,
              "sox incpu set");
        /* MEMINFO: 36 bytes, rcvbuf/sndbuf at words 1/3. */
        memset(bnd, 0, sizeof bnd); vl = sizeof bnd;
        check(getsockopt(u, SOL_SOCKET, 55, bnd, &vl) == 0 &&
              vl == 36 && *(unsigned *)(bnd + 4) == 212992 &&
              *(unsigned *)(bnd + 12) == 212992,
              "sox meminfo udp");
        vl = 4; v = -1;
        check(getsockopt(u, SOL_SOCKET, 56, &v, &vl) == 0 && v == 0,
              "sox napiid 0");
        /* COOKIE: unique nonzero u64 per socket. */
        unsigned long long ck1 = 0, cko = 0; vl = 8;
        check(getsockopt(u, SOL_SOCKET, 57, &ck1, &vl) == 0 &&
              vl == 8 && ck1 != 0, "sox cookie u");
        check(getsockopt(pc, SOL_SOCKET, 57, &cko, &vl) == 0 &&
              cko != 0 && cko != ck1, "sox cookie uniq");
        vl = 4;
        check(getsockopt(u, SOL_SOCKET, 59, &v, &vl) == -1 &&
              errno == ENODATA, "sox peergroups ENODATA");
        /* ZEROCOPY: strictly 0/1. */
        v = 1;
        check(setsockopt(u, SOL_SOCKET, 60, &v, 4) == 0,
              "sox zerocopy set");
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 60, &v, &vl) == 0 && v == 1,
              "sox zerocopy get");
        v = 2;
        check(setsockopt(u, SOL_SOCKET, 60, &v, 4) == -1 &&
              errno == EINVAL, "sox zerocopy EINVAL");
        /* inet-only: unix dgram answers EOPNOTSUPP. */
        int ux = socket(AF_UNIX, SOCK_DGRAM, 0);
        v = 1;
        check(setsockopt(ux, SOL_SOCKET, 60, &v, 4) == -1 &&
              errno == EOPNOTSUPP, "sox zerocopy unix EOPNOTSUPP");
        close(ux);
        /* TXTIME: exactly-8 struct, MONOTONIC only, flags<=3. */
        unsigned tt[2] = { 1, 3 };
        check(setsockopt(u, SOL_SOCKET, 61, tt, 8) == 0,
              "sox txtime set");
        memset(bnd, 0, sizeof bnd); vl = sizeof bnd;
        check(getsockopt(u, SOL_SOCKET, 61, bnd, &vl) == 0 &&
              vl == 8 && *(unsigned *)bnd == 1 &&
              *(unsigned *)(bnd + 4) == 3, "sox txtime get");
        tt[0] = 99;
        check(setsockopt(u, SOL_SOCKET, 61, tt, 8) == -1 &&
              errno == EPERM, "sox txtime clk EPERM");
        tt[0] = 1; tt[1] = 4;
        check(setsockopt(u, SOL_SOCKET, 61, tt, 8) == -1 &&
              errno == EINVAL, "sox txtime flags EINVAL");
        check(setsockopt(u, SOL_SOCKET, 61, tt, 4) == -1 &&
              errno == EINVAL, "sox txtime len EINVAL");
        /* BINDTOIFINDEX: signed ifindex sharing the bound state
         * with SO_BINDTODEVICE — negative EINVAL; host accepts
         * ANY nonnegative ifindex with no existence check (0 is
         * a no-op ok unbound, unknown indexes store and only
         * fail get(25)'s name resolution with ENODEV); rebind
         * EPERM; while bound get(62) echoes the ifindex and
         * get(25) resolves it back to a name. (state-changing
         * binds run on dedicated sockets so `u` stays unbound.) */
        v = -1;
        check(setsockopt(u, SOL_SOCKET, 62, &v, 4) == -1 &&
              errno == EINVAL, "sox bindtoif neg EINVAL");
        v = 0;
        check(setsockopt(u, SOL_SOCKET, 62, &v, 4) == 0,
              "sox bindtoif zero ok");
        int bi = socket(AF_INET, SOCK_DGRAM, 0);
        v = 99;
        check(setsockopt(bi, SOL_SOCKET, 62, &v, 4) == 0,
              "sox bindtoif anyidx");
        vl = 4; v = 0;
        check(getsockopt(bi, SOL_SOCKET, 62, &v, &vl) == 0 && v == 99,
              "sox bindtoif get99");
        vl = sizeof bnd; memset(bnd, 0, sizeof bnd);
        check(getsockopt(bi, SOL_SOCKET, 25, bnd, &vl) == -1 &&
              errno == ENODEV, "sox bindtoif get25 ENODEV");
        v = 2;
        check(setsockopt(bi, SOL_SOCKET, 62, &v, 4) == -1 &&
              errno == EPERM, "sox bindtoif rebind EPERM");
        check(setsockopt(bi, SOL_SOCKET, 25, "lo", 3) == -1 &&
              errno == EPERM, "sox bindtoif setdev EPERM");
        /* ifindex 2 resolves back to "eth0" through get(25). */
        int bi3 = socket(AF_INET, SOCK_DGRAM, 0);
        v = 2;
        check(setsockopt(bi3, SOL_SOCKET, 62, &v, 4) == 0,
              "sox bindtoif eth0");
        vl = sizeof bnd; memset(bnd, 0, sizeof bnd);
        check(getsockopt(bi3, SOL_SOCKET, 25, bnd, &vl) == 0 &&
              vl == 5 && !memcmp(bnd, "eth0", 4),
              "sox bindtoif get25 eth0");
        close(bi3);
        /* a fresh socket binds by name then get62 reports the
         * resolved ifindex and refuses ifindex rebind. */
        int bi2 = socket(AF_INET, SOCK_DGRAM, 0);
        check(setsockopt(bi2, SOL_SOCKET, 25, "lo", 3) == 0,
              "sox binddev bi lo");
        vl = 4; v = 0;
        check(getsockopt(bi2, SOL_SOCKET, 62, &v, &vl) == 0 && v == 1,
              "sox binddev bi get62");
        v = 1;
        check(setsockopt(bi2, SOL_SOCKET, 62, &v, 4) == -1 &&
              errno == EPERM, "sox bindtoif namebound EPERM");
        close(bi); close(bi2);
        v = 2;
        check(setsockopt(u, SOL_SOCKET, 72, &v, 4) == 0,
              "sox buflock set");
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 72, &v, &vl) == 0 && v == 2,
              "sox buflock get");
        v = 1;
        check(setsockopt(u, SOL_SOCKET, 69, &v, 4) == 0,
              "sox preferbusy set");
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 69, &v, &vl) == 0 && v == 1,
              "sox preferbusy get");
        /* NETNS_COOKIE: get EINVAL. */
        vl = 4;
        check(getsockopt(u, SOL_SOCKET, 71, &v, &vl) == -1 &&
              errno == EINVAL, "sox netnscookie EINVAL");
        /* RESERVE_MEM get 0, set EOPNOTSUPP; TXREHASH/PASSPIDFD
         * EOPNOTSUPP; DETACH_REUSEPORT_BPF EINVAL; BUSY_POLL_
         * BUDGET uid0 EINVAL; PEERPIDFD ENODATA. */
        vl = 4; v = -1;
        check(getsockopt(u, SOL_SOCKET, 73, &v, &vl) == 0 && v == 0,
              "sox reservemem get");
        check(setsockopt(u, SOL_SOCKET, 73, &v, 4) == -1 &&
              errno == EOPNOTSUPP, "sox reservemem set");
        vl = 4;
        check(getsockopt(u, SOL_SOCKET, 74, &v, &vl) == -1 &&
              errno == EOPNOTSUPP, "sox txrehash get");
        check(setsockopt(u, SOL_SOCKET, 76, &v, 4) == -1 &&
              errno == EOPNOTSUPP, "sox passpidfd set");
        check(setsockopt(u, SOL_SOCKET, 68, &v, 4) == -1 &&
              errno == EINVAL, "sox detachreuseport EINVAL");
        check(setsockopt(u, SOL_SOCKET, 70, &v, 4) == -1 &&
              errno == EPERM, "sox busypollbudget EPERM");
        vl = 4;
        check(getsockopt(u, SOL_SOCKET, 77, &v, &vl) == -1 &&
              errno == ENODATA, "sox peerpidfd ENODATA");
        /* CNX_ADVICE: set-only — get stays ENOPROTOOPT. */
        v = 1;
        check(setsockopt(u, SOL_SOCKET, 53, &v, 4) == 0,
              "sox cnxadvice set");
        vl = 4;
        check(getsockopt(u, SOL_SOCKET, 53, &v, &vl) == -1 &&
              errno == ENOPROTOOPT, "sox cnxadvice get");
        /* TIMESTAMP_NEW(63)/NS_NEW(64): same flag bits as
         * 29/35 — set63 must read back on get29. */
        v = 1;
        check(setsockopt(u, SOL_SOCKET, 63, &v, 4) == 0,
              "sox tnew set");
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 29, &v, &vl) == 0 && v == 1,
              "sox tnew alias");
        v = 1;
        setsockopt(u, SOL_SOCKET, 64, &v, 4);
        vl = 4; v = 0;
        check(getsockopt(u, SOL_SOCKET, 35, &v, &vl) == 0 && v == 1,
              "sox tsnnew alias");
        /* TIMESTAMPING_NEW(65): same 8-byte store as 37. */
        v = 2;
        check(setsockopt(u, SOL_SOCKET, 65, &v, 4) == 0,
              "sox tsnew set");
        memset(bnd, 0, sizeof bnd); vl = sizeof bnd;
        check(getsockopt(u, SOL_SOCKET, 65, bnd, &vl) == 0 &&
              vl == 8 && *(unsigned *)bnd == 2, "sox tsnew get");
        /* RCVTIMEO_NEW(66)/SNDTIMEO_NEW(67): alias 20/21. */
        long long ntv[2] = { 7, 250000 };
        check(setsockopt(u, SOL_SOCKET, 66, ntv, 16) == 0,
              "sox rcvtimeo new set");
        memset(bnd, 0, sizeof bnd); vl = sizeof bnd;
        check(getsockopt(u, SOL_SOCKET, 20, bnd, &vl) == 0 &&
              vl == 16 && *(long long *)bnd == 7 &&
              *(long long *)(bnd + 8) == 250000,
              "sox rcvtimeo new alias");
        check(setsockopt(u, SOL_SOCKET, 67, ntv, 16) == 0,
              "sox sndtimeo new set");
        memset(bnd, 0, sizeof bnd); vl = sizeof bnd;
        check(getsockopt(u, SOL_SOCKET, 21, bnd, &vl) == 0 &&
              vl == 16 && *(long long *)bnd == 7,
              "sox sndtimeo new alias");
        v = 99;
        check(setsockopt(u, SOL_SOCKET, 66, ntv, 8) == -1 &&
              errno == EINVAL, "sox timeo new len EINVAL");
        /* Accepted TCP child mints its own SO_COOKIE — the
         * sk_clone copy doesn't carry the listener's id. */
        int clis = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4477);
        check(clis >= 0 &&
              bind(clis, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(clis, 1) == 0, "sox cookie listener");
        d2.sin_port = htons(4477);
        int ccli = socket(AF_INET, SOCK_STREAM, 0);
        check(ccli >= 0 &&
              connect(ccli, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "sox cookie connect");
        int cacc = accept(clis, NULL, NULL);
        check(cacc >= 0, "sox cookie accept");
        unsigned long long lck = 0, ack = 0;
        vl = 8;
        check(getsockopt(clis, SOL_SOCKET, 57, &lck, &vl) == 0 &&
              vl == 8 && lck != 0, "sox cookie lis");
        vl = 8;
        check(getsockopt(cacc, SOL_SOCKET, 57, &ack, &vl) == 0 &&
              vl == 8 && ack != 0 && ack != lck,
              "sox cookie accept uniq");
        close(cacc); close(ccli); close(clis);
        v = 99;
        check(setsockopt(s, SOL_SOCKET, SO_PRIORITY, &v, 4) == -1 &&
              errno == EINVAL, "sockopt prio 99 EINVAL");
        /* SO_LINGER{on,0} close: the peer sees ECONNRESET. */
        int bl = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4399);
        check(bl >= 0 &&
              bind(bl, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(bl, 1) == 0, "linger listener");
        int ck = socket(AF_INET, SOCK_STREAM, 0);
        d2.sin_port = htons(4399);
        check(ck >= 0 &&
              connect(ck, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "linger connect");
        int as2 = accept(bl, NULL, NULL);
        check(as2 >= 0, "linger accept");
        struct linger z = { .l_onoff = 1, .l_linger = 0 };
        check(setsockopt(ck, SOL_SOCKET, SO_LINGER, &z, 8) == 0,
              "linger0 set");
        check(close(ck) == 0, "linger0 close");
        char rb[8];
        check(recv(as2, rb, sizeof rb, 0) == -1 &&
              errno == ECONNRESET, "linger0 peer ECONNRESET");
        close(as2);
        close(bl);
        /* IP-level optlen granularity: Linux reads min(optlen,4)
         * bytes zero-padded — optlen 0..3 is legal. */
        v = 0x12;
        check(setsockopt(s, IPPROTO_IP, IP_TOS, &v, 1) == 0,
              "ip tos optlen1");
        v = 0;
        vl = 4;
        check(getsockopt(s, IPPROTO_IP, IP_TOS, &v, &vl) == 0 &&
              v == 0x12, "ip tos optlen1 readback");
        check(setsockopt(s, IPPROTO_IP, IP_TTL, &v, 0) == -1 &&
              errno == EINVAL, "ip ttl optlen0 EINVAL");
        v = 64;
        check(setsockopt(s, IPPROTO_IP, IP_TTL, &v, 2) == 0,
              "ip ttl optlen2");
        /* optlen 1..3 reads a SINGLE byte (Linux ucval path):
         * {0x40,0x01} stores 64, not 0x140. */
        unsigned char tb[4] = { 0x40, 0x01, 0, 0 };
        check(setsockopt(s, IPPROTO_IP, IP_TTL, tb, 2) == 0,
              "ip ttl 1byte");
        v = -1;
        vl = 4;
        check(getsockopt(s, IPPROTO_IP, IP_TTL, &v, &vl) == 0 &&
              v == 64, "ip ttl 1byte readback");
        /* IP_TOS stores the low byte verbatim — ECN bits kept. */
        v = 0xFF;
        check(setsockopt(s, IPPROTO_IP, IP_TOS, &v, 4) == 0,
              "ip tos ff set");
        v = 0;
        vl = 4;
        check(getsockopt(s, IPPROTO_IP, IP_TOS, &v, &vl) == 0 &&
              v == 0xFF, "ip tos ff readback");
        /* TCP_CONGESTION optlen>=1 reaches the name lookup ->
         * ENOENT, not EINVAL. */
        char cn1[1] = { 'x' };
        check(setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, cn1, 1) == -1 &&
              errno == ENOENT, "cong optlen1 ENOENT");
        /* getsockopt resolves the option before touching optval:
         * unknown name + wild pointer answers ENOPROTOOPT, not
         * EFAULT. */
        vl = 4;
        check(getsockopt(s, 9999, 9999, (void *)1, &vl) == -1 &&
              errno == ENOPROTOOPT, "getsockopt badptr ENOPROTOOPT");
        vl = 4;
        check(getsockopt(s, IPPROTO_IP, 9999, (void *)1, &vl) == -1 &&
              errno == ENOPROTOOPT, "getsockopt ip badptr ENOPROTOOPT");
        /* Payload validation precedes the CAP_NET_ADMIN check. */
        v = 4096;
        check(setsockopt(s, SOL_SOCKET, SO_SNDBUFFORCE, &v, 2) == -1 &&
              errno == EINVAL, "sndbufforce optlen2 EINVAL");
        /* SO_ERROR is a latched sk_err, consumed once: a refused
         * connect latches ECONNREFUSED, an established conn's RST
         * latches ECONNRESET. */
        int rf = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in rp = la;
        rp.sin_port = htons(1); /* closed loopback port */
        check(rf >= 0 &&
              connect(rf, (struct sockaddr *)&rp, sizeof(rp)) == -1 &&
              errno == ECONNREFUSED, "soerr refused connect");
        v = -1;
        vl = 4;
        check(getsockopt(rf, SOL_SOCKET, SO_ERROR, &v, &vl) == 0 &&
              v == ECONNREFUSED, "soerr refused latch");
        v = -1;
        vl = 4;
        check(getsockopt(rf, SOL_SOCKET, SO_ERROR, &v, &vl) == 0 &&
              v == 0, "soerr refused consumed");
        close(rf);
        /* Established conn RST: the accepted side linger0-closes,
         * the connector's SO_ERROR reports ECONNRESET once. */
        int bl2 = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4401);
        check(bl2 >= 0 &&
              bind(bl2, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(bl2, 1) == 0, "soerr listener");
        int ck2 = socket(AF_INET, SOCK_STREAM, 0);
        d2.sin_port = htons(4401);
        check(ck2 >= 0 &&
              connect(ck2, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "soerr connect");
        int as3 = accept(bl2, NULL, NULL);
        check(as3 >= 0, "soerr accept");
        struct linger z2 = { .l_onoff = 1, .l_linger = 0 };
        check(setsockopt(as3, SOL_SOCKET, SO_LINGER, &z2, 8) == 0,
              "soerr linger0 set");
        check(close(as3) == 0, "soerr linger0 close");
        v = -1;
        vl = 4;
        check(getsockopt(ck2, SOL_SOCKET, SO_ERROR, &v, &vl) == 0 &&
              v == ECONNRESET, "soerr rst latch");
        v = -1;
        vl = 4;
        check(getsockopt(ck2, SOL_SOCKET, SO_ERROR, &v, &vl) == 0 &&
              v == 0, "soerr rst consumed");
        close(ck2);
        close(bl2);
        /* tcp_reset's three-way split: a conn in CloseWait (peer
         * FIN received, ours still open) reports EPIPE, not
         * ECONNRESET. as4 FINs first (ck3 -> CloseWait), then
         * linger0-closes from FinWait — linger aborts any state —
         * and ck3's was==CloseWait arm latches EPIPE. */
        int bl3 = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4402);
        check(bl3 >= 0 &&
              bind(bl3, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(bl3, 1) == 0, "cw listener");
        int ck3 = socket(AF_INET, SOCK_STREAM, 0);
        d2.sin_port = htons(4402);
        check(ck3 >= 0 &&
              connect(ck3, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "cw connect");
        int as4 = accept(bl3, NULL, NULL);
        check(as4 >= 0, "cw accept");
        struct linger z3 = { .l_onoff = 1, .l_linger = 0 };
        check(setsockopt(as4, SOL_SOCKET, SO_LINGER, &z3, 8) == 0,
              "cw linger0 set");
        check(shutdown(as4, SHUT_WR) == 0, "cw peer fin");
        check(close(as4) == 0, "cw linger0 close");
        v = -1;
        vl = 4;
        check(getsockopt(ck3, SOL_SOCKET, SO_ERROR, &v, &vl) == 0 &&
              v == EPIPE, "cw rst latch EPIPE");
        close(ck3);
        close(bl3);
        /* Consume-once across the data path too: send() wins the
         * latched sk_err first (-ECONNRESET), then recv hits EOF
         * and SO_ERROR reads 0. */
        int bl4 = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4403);
        check(bl4 >= 0 &&
              bind(bl4, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(bl4, 1) == 0, "sc listener");
        int ck4 = socket(AF_INET, SOCK_STREAM, 0);
        d2.sin_port = htons(4403);
        check(ck4 >= 0 &&
              connect(ck4, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "sc connect");
        int as5 = accept(bl4, NULL, NULL);
        check(as5 >= 0, "sc accept");
        check(setsockopt(as5, SOL_SOCKET, SO_LINGER, &z3, 8) == 0,
              "sc linger0 set");
        check(close(as5) == 0, "sc linger0 close");
        char srb[8];
        check(send(ck4, srb, 1, 0) == -1 && errno == ECONNRESET,
              "sc send consume");
        check(send(ck4, srb, 1, 0) == -1 && errno == EPIPE,
              "sc send epipe");
        check(recv(ck4, srb, sizeof(srb), 0) == 0, "sc recv eof");
        v = -1;
        vl = 4;
        check(getsockopt(ck4, SOL_SOCKET, SO_ERROR, &v, &vl) == 0 &&
              v == 0, "sc all consumed");
        close(ck4);
        close(bl4);
        /* Same latch, recv() first: -ECONNRESET once, then EOF;
         * send afterwards answers EPIPE and SO_ERROR stays 0. */
        int bl5 = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4404);
        check(bl5 >= 0 &&
              bind(bl5, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(bl5, 1) == 0, "rc listener");
        int ck5 = socket(AF_INET, SOCK_STREAM, 0);
        d2.sin_port = htons(4404);
        check(ck5 >= 0 &&
              connect(ck5, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "rc connect");
        int as6 = accept(bl5, NULL, NULL);
        check(as6 >= 0, "rc accept");
        check(setsockopt(as6, SOL_SOCKET, SO_LINGER, &z3, 8) == 0,
              "rc linger0 set");
        check(close(as6) == 0, "rc linger0 close");
        check(recv(ck5, srb, sizeof(srb), 0) == -1 &&
              errno == ECONNRESET, "rc recv consume");
        check(recv(ck5, srb, sizeof(srb), 0) == 0, "rc recv eof");
        check(send(ck5, srb, 1, 0) == -1 && errno == EPIPE,
              "rc send epipe");
        v = -1;
        vl = 4;
        check(getsockopt(ck5, SOL_SOCKET, SO_ERROR, &v, &vl) == 0 &&
              v == 0, "rc all consumed");
        close(ck5);
        close(bl5);
        /* A RST'd child still in the accept backlog is destroyed
         * (inet_csk_destroy_sock), never minted: ca and cb both
         * complete into bl6's backlog, ca linger0-closes (RST),
         * and accept must hand back cb's live conn — proven by
         * cb's byte arriving on the accepted fd. */
        int bl6 = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4405);
        check(bl6 >= 0 &&
              bind(bl6, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(bl6, 4) == 0, "bq listener");
        int ca = socket(AF_INET, SOCK_STREAM, 0);
        int cb = socket(AF_INET, SOCK_STREAM, 0);
        d2.sin_port = htons(4405);
        check(ca >= 0 && cb >= 0 &&
              connect(ca, (struct sockaddr *)&d2, sizeof(d2)) == 0 &&
              connect(cb, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "bq connects");
        check(setsockopt(ca, SOL_SOCKET, SO_LINGER, &z3, 8) == 0,
              "bq linger0 set");
        check(close(ca) == 0, "bq rst close");
        int as7 = accept(bl6, NULL, NULL);
        check(as7 >= 0, "bq accept");
        check(send(cb, "x", 1, 0) == 1, "bq send");
        char xb = 0;
        check(recv(as7, &xb, 1, 0) == 1 && xb == 'x',
              "bq live child minted");
        close(as7);
        close(cb);
        close(bl6);
        /* MSG_PEEK snapshots without consuming: two peeks return
         * the same bytes, the real recv then gets them once. */
        int bl7 = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4406);
        check(bl7 >= 0 &&
              bind(bl7, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(bl7, 1) == 0, "pk listener");
        int ck6 = socket(AF_INET, SOCK_STREAM, 0);
        d2.sin_port = htons(4406);
        check(ck6 >= 0 &&
              connect(ck6, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "pk connect");
        int as8 = accept(bl7, NULL, NULL);
        check(as8 >= 0, "pk accept");
        check(send(as8, "hello", 5, 0) == 5, "pk send");
        char pk[8] = {0};
        check(recv(ck6, pk, 8, MSG_PEEK) == 5 &&
              memcmp(pk, "hello", 5) == 0, "pk peek once");
        memset(pk, 0, sizeof(pk));
        check(recv(ck6, pk, 8, MSG_PEEK) == 5 &&
              memcmp(pk, "hello", 5) == 0, "pk peek twice");
        /* recvfrom's peer sockaddr lands on the immediate path
         * too, not only after a parked wake. */
        memset(pk, 0, sizeof(pk));
        struct sockaddr_in pka;
        memset(&pka, 0, sizeof(pka));
        socklen_t pkal = sizeof(pka);
        check(recvfrom(ck6, pk, 8, MSG_PEEK,
                       (struct sockaddr *)&pka, &pkal) == 5,
              "pk recvfrom ret");
        /* peer_ip canonicalizes loopback to our_ip() — just
         * prove the sockaddr was written: family + nonzero
         * port/addr. */
        check(pka.sin_family == AF_INET && pka.sin_port != 0 &&
              pka.sin_addr.s_addr != 0, "pk recvfrom sa");
        memset(pk, 0, sizeof(pk));
        check(recv(ck6, pk, 8, 0) == 5 &&
              memcmp(pk, "hello", 5) == 0, "pk consume");
        check(recv(ck6, pk, 8, MSG_PEEK | MSG_DONTWAIT) == -1 &&
              errno == EAGAIN, "pk empty EAGAIN");
        close(ck6);
        close(as8);
        close(bl7);
        /* recvmsg MSG_PEEK distributes the snapshot across iovecs
         * and MSG_WAITALL fills short iovecs to completion. */
        int bl8 = socket(AF_INET, SOCK_STREAM, 0);
        la.sin_port = htons(4407);
        check(bl8 >= 0 &&
              bind(bl8, (struct sockaddr *)&la, sizeof(la)) == 0 &&
              listen(bl8, 1) == 0, "pm listener");
        int ck7 = socket(AF_INET, SOCK_STREAM, 0);
        d2.sin_port = htons(4407);
        check(ck7 >= 0 &&
              connect(ck7, (struct sockaddr *)&d2, sizeof(d2)) == 0,
              "pm connect");
        int as9 = accept(bl8, NULL, NULL);
        check(as9 >= 0, "pm accept");
        check(send(as9, "hello", 5, 0) == 5, "pm send");
        char i1[3] = {0}, i2[4] = {0};
        struct iovec iov[2] = {
            { .iov_base = i1, .iov_len = 3 },
            { .iov_base = i2, .iov_len = 4 },
        };
        struct msghdr pm = { .msg_iov = iov, .msg_iovlen = 2 };
        check(recvmsg(ck7, &pm, MSG_PEEK) == 5 &&
              memcmp(i1, "hel", 3) == 0 && memcmp(i2, "lo", 2) == 0,
              "pm peek iovecs");
        memset(i1, 0, 3); memset(i2, 0, 4);
        check(recvmsg(ck7, &pm, MSG_PEEK) == 5 &&
              memcmp(i1, "hel", 3) == 0, "pm peek again");
        /* Drain the peeked "hello" so WAITALL sees only "abc". */
        memset(pk, 0, sizeof(pk));
        check(recv(ck7, pk, 8, 0) == 5, "pm drain hello");
        /* WAITALL: 3 bytes arrive, peer FINs — recv(8,WAITALL)
         * returns the 3 at EOF rather than hanging. */
        check(send(as9, "abc", 3, 0) == 3, "pm send3");
        check(shutdown(as9, SHUT_WR) == 0, "pm peer fin");
        memset(pk, 0, sizeof(pk));
        check(recv(ck7, pk, 8, MSG_WAITALL) == 3 &&
              memcmp(pk, "abc", 3) == 0, "pm waitall eof");
        check(recv(ck7, pk, 8, MSG_WAITALL) == 0, "pm waitall eof2");
        close(ck7);
        close(as9);
        close(bl8);
        close(s);
        close(u);
    }

    /* A parked MSG_PEEK must wake on new data and serve the
     * snapshot WITHOUT consuming — the woken bytes stay in rxb
     * for the next real recv. */
    int bl9 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4408);
    check(bl9 >= 0 &&
          bind(bl9, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(bl9, 1) == 0, "pkp listener");
    int ck8 = socket(AF_INET, SOCK_STREAM, 0);
    d2.sin_port = htons(4408);
    check(ck8 >= 0 &&
          connect(ck8, (struct sockaddr *)&d2, sizeof(d2)) == 0,
          "pkp connect");
    int as10 = accept(bl9, NULL, NULL);
    check(as10 >= 0, "pkp accept");
    char pkp[8] = {0};
    sfd = ck8; sop = 19; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[7] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "pkp clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(send(as10, "peekme", 6, 0) == 6, "pkp send");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == 6 &&
              memcmp(sdata, "peekme", 6) == 0,
              "pkp parked peek wake");
        memset(pkp, 0, sizeof(pkp));
        check(recv(ck8, pkp, 8, 0) == 6 &&
              memcmp(pkp, "peekme", 6) == 0,
              "pkp peek did not consume");
    }
    /* Peek at EOF: drained buffer + peer FIN answers 0. */
    check(shutdown(as10, SHUT_WR) == 0, "pkp peer fin");
    memset(pkp, 0, sizeof(pkp));
    check(recv(ck8, pkp, 8, MSG_PEEK | MSG_DONTWAIT) == 0,
          "pkp peek eof");
    close(ck8);
    close(as10);
    close(bl9);

    /* WAITALL continuation vs sk_err: 3 bytes satisfy part of an
     * 8-byte waitall, the rest parks; the peer's linger0 RST must
     * answer the continuation with EOF (returning the 3) WITHOUT
     * consuming sk_err — the NEXT recv still sees ECONNRESET. */
    int blA = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4409);
    check(blA >= 0 &&
          bind(blA, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(blA, 1) == 0, "wa listener");
    int ckA = socket(AF_INET, SOCK_STREAM, 0);
    d2.sin_port = htons(4409);
    check(ckA >= 0 &&
          connect(ckA, (struct sockaddr *)&d2, sizeof(d2)) == 0,
          "wa connect");
    int asA = accept(blA, NULL, NULL);
    check(asA >= 0, "wa accept");
    check(send(asA, "abc", 3, 0) == 3, "wa send");
    sfd = ckA; sop = 20; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[7] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "wa clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000); /* let the waitall park for the remainder */
        struct linger lz = { .l_onoff = 1, .l_linger = 0 };
        check(setsockopt(asA, SOL_SOCKET, SO_LINGER, &lz, 8) == 0,
              "wa linger0 set");
        check(close(asA) == 0, "wa linger0 close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == 3 &&
              memcmp(sdata, "abc", 3) == 0,
              "wa waitall partial on rst");
        check(recv(ckA, pkp, 8, MSG_DONTWAIT) == -1 &&
              errno == ECONNRESET, "wa err still latched");
        check(recv(ckA, pkp, 8, MSG_DONTWAIT) == 0,
              "wa err consumed once");
    }
    close(ckA);
    close(blA);

    /* WAITALL parked on an EMPTY rxb: the first call itself parks
       (pre-fix the first wake returned the short count as the
       whole syscall result). "abc" must NOT release it; "defgh"
       completes the 8. */
    int blB = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4410);
    check(blB >= 0 &&
          bind(blB, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(blB, 1) == 0, "waf listener");
    int ckB = socket(AF_INET, SOCK_STREAM, 0);
    d2.sin_port = htons(4410);
    check(ckB >= 0 &&
          connect(ckB, (struct sockaddr *)&d2, sizeof(d2)) == 0,
          "waf connect");
    int asB = accept(blB, NULL, NULL);
    check(asB >= 0, "waf accept");
    memset(sdata, 0, sizeof sdata);
    sfd = ckB; sop = 21; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[7] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "waf clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000); /* let the waitall park on the empty rxb */
        check(send(asB, "abc", 3, 0) == 3, "waf send3");
        usleep(50000); /* a short wake must NOT complete it */
        check(sdone == 0, "waf still parked on partial");
        check(send(asB, "defgh", 5, 0) == 5, "waf send5");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == 8 &&
              memcmp(sdata, "abcdefgh", 8) == 0,
              "waf waitall full after park");
    }
    close(ckB);
    close(asB);
    close(blB);

    /* WAITALL recvmsg scatter: two iovecs {3,5} parked on an empty
       rxb — the wake must fill BOTH entries (pre-fix it completed
       only the current iovec's share). */
    int blC = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4411);
    check(blC >= 0 &&
          bind(blC, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(blC, 1) == 0, "was listener");
    int ckC = socket(AF_INET, SOCK_STREAM, 0);
    d2.sin_port = htons(4411);
    check(ckC >= 0 &&
          connect(ckC, (struct sockaddr *)&d2, sizeof(d2)) == 0,
          "was connect");
    int asC = accept(blC, NULL, NULL);
    check(asC >= 0, "was accept");
    sfd = ckC; sop = 22; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[7] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "was clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(send(asC, "abc", 3, 0) == 3, "was send3");
        usleep(50000);
        check(sdone == 0, "was still parked on partial");
        check(send(asC, "defgh", 5, 0) == 5, "was send5");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == 8 &&
              memcmp(sdata, "abcdefgh", 8) == 0,
              "was waitall scatter full");
    }
    close(ckC);
    close(asC);
    close(blC);

    /* SIGPIPE on EPIPE sends + MSG_NOSIGNAL suppression —
       Linux's sock_sendmsg send_sig parity. */
    struct sigaction psa;
    memset(&psa, 0, sizeof psa);
    psa.sa_handler = onpipe;
    sigaction(SIGPIPE, &psa, NULL);
    int sp_[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, sp_) == 0,
          "sigp socketpair");
    if (sp_[0] >= 0) {
        check(shutdown(sp_[1], SHUT_RD) == 0, "sigp peer shutrd");
        sp_hits = 0;
        check(send(sp_[0], "x", 1, 0) < 0 && errno == EPIPE,
              "sigp unix stream EPIPE");
        check(sp_hits == 1, "sigp SIGPIPE delivered");
        check(send(sp_[0], "y", 1, MSG_NOSIGNAL) < 0 &&
              errno == EPIPE, "sigp nosignal EPIPE");
        check(sp_hits == 1, "sigp MSG_NOSIGNAL suppressed");
        /* SIG_IGN: EPIPE still answers, no signal death. */
        psa.sa_handler = SIG_IGN;
        sigaction(SIGPIPE, &psa, NULL);
        check(send(sp_[0], "z", 1, 0) < 0 && errno == EPIPE,
              "sigp ign EPIPE");
        check(sp_hits == 1, "sigp SIG_IGN alive");
        /* write() carries no flags — SIGPIPE always pends. */
        psa.sa_handler = onpipe;
        sigaction(SIGPIPE, &psa, NULL);
        check(write(sp_[0], "w", 1) < 0 && errno == EPIPE,
              "sigp write EPIPE");
        check(sp_hits == 2, "sigp write SIGPIPE");
        /* zero-length send still hits the open check — Linux's
           unix_stream_sendmsg answers EPIPE+SIGPIPE for len 0 on
           a shut peer too. */
        check(send(sp_[0], "v", 0, 0) < 0 && errno == EPIPE,
              "sigp unix send0 EPIPE");
        check(sp_hits == 3, "sigp unix send0 SIGPIPE");
        close(sp_[0]);
        close(sp_[1]);
    }
    /* unix dgram: destination RCV_SHUTDOWN -> EPIPE but NO
       SIGPIPE — unix_dgram_sendmsg has no send_sig path
       (Linux-verified: datagram EPIPE never signals). */
    int sd_[2];
    check(socketpair(AF_UNIX, SOCK_DGRAM, 0, sd_) == 0,
          "sigp dgram pair");
    if (sd_[0] >= 0) {
        check(shutdown(sd_[1], SHUT_RD) == 0, "sigp dgram shutrd");
        sp_hits = 0;
        check(send(sd_[0], "q", 1, 0) < 0 && errno == EPIPE,
              "sigp dgram EPIPE");
        check(sp_hits == 0, "sigp dgram no SIGPIPE");
        close(sd_[0]);
        close(sd_[1]);
    }
    /* TCP: own SEND_SHUTDOWN -> EPIPE + SIGPIPE (needs a live
       conn — unconnected shutdown answers ENOTCONN). */
    int lb9 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in la9, d9;
    memset(&la9, 0, sizeof la9);
    memset(&d9, 0, sizeof d9);
    la9.sin_family = AF_INET;
    la9.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la9.sin_port = htons(4413);
    d9 = la9;
    check(lb9 >= 0 &&
          bind(lb9, (struct sockaddr *)&la9, sizeof(la9)) == 0 &&
          listen(lb9, 1) == 0, "sigp tcp listener");
    int ck9 = socket(AF_INET, SOCK_STREAM, 0);
    check(ck9 >= 0 &&
          connect(ck9, (struct sockaddr *)&d9, sizeof(d9)) == 0,
          "sigp tcp connect");
    int as9 = accept(lb9, NULL, NULL);
    check(as9 >= 0, "sigp tcp accept");
    if (ck9 >= 0 && as9 >= 0) {
        check(shutdown(ck9, SHUT_RDWR) == 0, "sigp tcp shut");
        sp_hits = 0;
        /* zero-length send still hits do_error — EPIPE+SIGPIPE. */
        check(send(ck9, "t", 0, 0) < 0 && errno == EPIPE,
              "sigp tcp send0 EPIPE");
        check(sp_hits == 1, "sigp tcp send0 SIGPIPE");
        check(send(ck9, "t", 1, 0) < 0 && errno == EPIPE,
              "sigp tcp EPIPE");
        check(sp_hits == 2, "sigp tcp SIGPIPE");
    }
    if (ck9 >= 0) close(ck9);
    if (as9 >= 0) close(as9);
    if (lb9 >= 0) close(lb9);
    /* pipe write with no readers -> EPIPE + SIGPIPE. */
    int pp_[2];
    check(pipe(pp_) == 0, "sigp pipe");
    if (pp_[0] >= 0) {
        close(pp_[0]);
        /* anon_pipe_write's len==0 precedes the readers check —
           a no-op write is 0, never EPIPE/SIGPIPE. */
        sp_hits = 0;
        check(write(pp_[1], "p", 0) == 0 && sp_hits == 0,
              "sigp pipe write0");
        check(write(pp_[1], "p", 1) < 0 && errno == EPIPE,
              "sigp pipe EPIPE");
        check(sp_hits == 1, "sigp pipe SIGPIPE");
        close(pp_[1]);
    }
    /* Parked send woken EPIPE: fill the 4096B unix ring
       nonblock, park a blocking send in a sibling, close the
       peer's read side — the waker must pend SIGPIPE too. */
    int pk_[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, pk_) == 0,
          "sigp park pair");
    if (pk_[0] >= 0) {
        static char fill[4200];
        memset(fill, 'f', sizeof fill);
        int fg = 0;
        while (fg < 4096) {
            long v = send(pk_[0], fill + fg,
                          sizeof fill - fg, MSG_DONTWAIT);
            if (v <= 0) break;
            fg += (int)v;
        }
        check(fg == 4096, "sigp park fill");
        sp_hits = 0;
        sfd = pk_[0]; sop = 23; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[7] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "sigp park clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000); /* let the send park on the full ring */
            check(shutdown(pk_[1], SHUT_RDWR) == 0,
                  "sigp park peer close");
            for (int i = 0; i < 400 && !sdone; i++)
                usleep(5000);
            check(sdone == 1 && sres == EPIPE,
                  "sigp parked send EPIPE");
            check(sp_hits == 1, "sigp parked SIGPIPE");
        }
        close(pk_[0]);
        close(pk_[1]);
    }
    /* SIG_DFL: SIGPIPE is fatal — a forked child dies by signal. */
    pid_t fp = fork();
    if (fp == 0) {
        signal(SIGPIPE, SIG_DFL);
        int bp[2];
        if (pipe(bp) == 0) {
            close(bp[0]);
            char b = 0;
            (void)!write(bp[1], &b, 1);
        }
        _exit(0); /* unreachable if SIGPIPE kills */
    }
    int fst = 0;
    if (fp > 0) {
        waitpid(fp, &fst, 0);
        check(WIFSIGNALED(fst) && WTERMSIG(fst) == SIGPIPE,
              "sigp default fatal");
    }

    /* SIGIO — F_SETOWN/F_GETOWN/F_SETSIG/F_NOTIFY/F_SETOWN_EX +
       O_ASYNC fasync delivery on pipe and TCP-loopback readiness. */
    {
        int sp2[2];
        check(pipe(sp2) == 0, "sigio pipe");
        if (sp2[0] >= 0) {
            signal(SIGUSR1, onio);
            io_hits = 0;
            check(fcntl(sp2[0], F_SETOWN, 999999) == -1 &&
                  errno == ESRCH, "sigio setown badpid");
            check(fcntl(sp2[0], F_SETOWN, -999999) == -1 &&
                  errno == ESRCH, "sigio setown badpgrp");
            check(fcntl(sp2[0], F_NOTIFY, 1) == -1 &&
                  errno == EINVAL, "sigio notify arg");
            check(fcntl(sp2[0], F_NOTIFY, 0) == 0, "sigio notify 0");
            check(fcntl(sp2[0], F_SETSIG, 65) == -1 &&
                  errno == EINVAL, "sigio setsig 65");
            /* Signals 32+ can't pend (31-bit table) — honest
               EINVAL where Linux's RT range would accept. */
            check(fcntl(sp2[0], F_SETSIG, 40) == -1 &&
                  errno == EINVAL, "sigio setsig rt");
            check(fcntl(sp2[0], F_SETSIG, SIGUSR1) == 0 &&
                  fcntl(sp2[0], F_GETSIG) == SIGUSR1,
                  "sigio setsig/getsig");
            int r2 = fcntl(sp2[0], F_GETOWN);
            int r1 = fcntl(sp2[0], F_SETOWN, getpid());
            int r3 = fcntl(sp2[0], F_GETOWN);
            check(r1 == 0 && r2 == 0 && r3 == (int)getpid(),
                  "sigio setown/getown");
            /* Owner+sig but no O_ASYNC: writes stay silent. */
            check(write(sp2[1], "a", 1) == 1, "sigio write1");
            usleep(20000);
            check(io_hits == 0, "sigio noasync quiet");
            int fl = fcntl(sp2[0], F_GETFL);
            check(fcntl(sp2[0], F_SETFL, fl | O_ASYNC) == 0 &&
                  (fcntl(sp2[0], F_GETFL) & O_ASYNC) != 0,
                  "sigio setfl/getfl async");
            check(write(sp2[1], "b", 1) == 1, "sigio write2");
            usleep(20000);
            check(io_hits == 1, "sigio pipe delivered");
            /* Drain then re-arm proof: next fill signals again. */
            char dr[2];
            check(read(sp2[0], dr, 2) == 2, "sigio drain");
            io_hits = 0;
            check(write(sp2[1], "c", 1) == 1, "sigio write3");
            usleep(20000);
            check(io_hits == 1, "sigio pipe redelivered");
            /* F_SETOWN_EX: 8-byte {type,pid} UAPI — echo + validation. */
            struct fown_ex { int type, pid; } fx;
            memset(&fx, 0, sizeof fx);
            fx.type = 3; fx.pid = (int)getpid();
            check(fcntl(sp2[0], F_SETOWN_EX, &fx) == -1 &&
                  errno == EINVAL, "sigio ex badtype");
            memset(&fx, 0, sizeof fx);
            fx.type = 1; fx.pid = -5;
            check(fcntl(sp2[0], F_SETOWN_EX, &fx) == -1 &&
                  errno == ESRCH, "sigio ex negpid");
            memset(&fx, 0, sizeof fx);
            fx.type = 0; fx.pid = (int)getpid();
            check(fcntl(sp2[0], F_SETOWN_EX, &fx) == 0,
                  "sigio ex set ty0");
            memset(&fx, 0xa5, sizeof fx);
            check(fcntl(sp2[0], F_GETOWN_EX, &fx) == 0 &&
                  fx.type == 0 && fx.pid == (int)getpid(),
                  "sigio ex get ty0");
            /* pid 0 clears the owner, type persists. */
            memset(&fx, 0, sizeof fx);
            fx.type = 1; fx.pid = 0;
            check(fcntl(sp2[0], F_SETOWN_EX, &fx) == 0,
                  "sigio ex clear");
            memset(&fx, 0xa5, sizeof fx);
            check(fcntl(sp2[0], F_GETOWN_EX, &fx) == 0 &&
                  fx.type == 1 && fx.pid == 0,
                  "sigio ex cleared echo");
            memset(&fx, 0, sizeof fx);
            fx.type = 2; fx.pid = (int)getpgrp();
            check(fcntl(sp2[0], F_SETOWN_EX, &fx) == 0,
                  "sigio ex set ty2");
            memset(&fx, 0xa5, sizeof fx);
            check(fcntl(sp2[0], F_GETOWN_EX, &fx) == 0 &&
                  fx.type == 2 && fx.pid == (int)getpgrp(),
                  "sigio ex get ty2");
            /* pgrp owner still delivers: write signals the group. */
            io_hits = 0;
            check(write(sp2[1], "d", 1) == 1, "sigio write4");
            usleep(20000);
            check(io_hits == 1, "sigio pgrp delivered");
            close(sp2[0]);
            close(sp2[1]);
        }
        /* TCP loopback: arm the accepted (receiving) end. */
        int sl = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = htons(4455);
        char ib[16];
        if (sl >= 0 && bind(sl, (struct sockaddr *)&sa,
                            sizeof(sa)) == 0 &&
            listen(sl, 1) == 0) {
            int c = socket(AF_INET, SOCK_STREAM, 0);
            check(c >= 0 &&
                  connect(c, (struct sockaddr *)&sa,
                          sizeof(sa)) == 0, "sigio tcp connect");
            int a = accept(sl, NULL, NULL);
            check(a >= 0, "sigio tcp accept");
            if (a >= 0) {
                io_hits = 0;
                fcntl(a, F_SETOWN, getpid());
                fcntl(a, F_SETSIG, SIGUSR1);
                fcntl(a, F_SETFL,
                      fcntl(a, F_GETFL) | O_ASYNC);
                check(send(c, "z", 1, 0) == 1, "sigio tcp send");
                usleep(50000);
                check(io_hits == 1, "sigio tcp delivered");
                /* Peer close → EOF readability also signals. */
                io_hits = 0;
                shutdown(c, SHUT_WR);
                usleep(50000);
                char rb[4];
                (void)recv(a, rb, sizeof rb, MSG_DONTWAIT);
                check(io_hits >= 1, "sigio tcp eof");
                close(a);
            }
            close(c);
            close(sl);
        }
        (void)ib;
    }

    /* SIGIO on AF_UNIX stream/dgram + TCP connect/accept edges. */
    {
        int us[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, us) == 0,
              "sigiox unix sp");
        if (us[0] >= 0) {
            signal(SIGUSR1, onio);
            io_hits = 0;
            fcntl(us[0], F_SETOWN, getpid());
            fcntl(us[0], F_SETSIG, SIGUSR1);
            fcntl(us[0], F_SETFL,
                  fcntl(us[0], F_GETFL) | O_ASYNC);
            check(write(us[1], "u", 1) == 1, "sigiox unix write");
            usleep(20000);
            check(io_hits == 1, "sigiox unix delivered");
            /* Peer close -> EOF readability signals again. */
            io_hits = 0;
            char ur[4];
            (void)read(us[0], ur, sizeof ur);
            close(us[1]);
            usleep(20000);
            check(io_hits >= 1, "sigiox unix eof");
            close(us[0]);
        }
        int ud[2];
        check(socketpair(AF_UNIX, SOCK_DGRAM, 0, ud) == 0,
              "sigiox unix dgram sp");
        if (ud[0] >= 0) {
            io_hits = 0;
            fcntl(ud[0], F_SETOWN, getpid());
            fcntl(ud[0], F_SETSIG, SIGUSR1);
            fcntl(ud[0], F_SETFL,
                  fcntl(ud[0], F_GETFL) | O_ASYNC);
            check(send(ud[1], "g", 1, 0) == 1,
                  "sigiox dgram send");
            usleep(20000);
            check(io_hits == 1, "sigiox dgram delivered");
            char gd[8];
            (void)recv(ud[0], gd, sizeof gd, MSG_DONTWAIT);
            close(ud[0]);
            close(ud[1]);
        }
    }
    /* TCP listener-readable (backlog push) + connect-completion
       (writability) edges — distinct signals so pends can't
       coalesce. */
    {
        int sl2 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa2;
        memset(&sa2, 0, sizeof sa2);
        sa2.sin_family = AF_INET;
        sa2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa2.sin_port = htons(4466);
        if (sl2 >= 0 && bind(sl2, (struct sockaddr *)&sa2,
                            sizeof(sa2)) == 0 &&
            listen(sl2, 4) == 0) {
            signal(SIGUSR2, onio2);
            io_hits = 0;
            io_hits2 = 0;
            fcntl(sl2, F_SETOWN, getpid());
            fcntl(sl2, F_SETSIG, SIGUSR1);
            fcntl(sl2, F_SETFL,
                  fcntl(sl2, F_GETFL) | O_ASYNC);
            int c2 = socket(AF_INET, SOCK_STREAM, 0);
            if (c2 >= 0) {
                fcntl(c2, F_SETOWN, getpid());
                fcntl(c2, F_SETSIG, SIGUSR2);
                fcntl(c2, F_SETFL,
                      fcntl(c2, F_GETFL) | O_ASYNC);
            }
            check(c2 >= 0 &&
                  connect(c2, (struct sockaddr *)&sa2,
                          sizeof(sa2)) == 0,
                  "sigiox tcp connect");
            usleep(50000);
            check(io_hits == 1, "sigiox listen readable");
            check(io_hits2 == 1, "sigiox connect writable");
            int a2 = accept(sl2, NULL, NULL);
            check(a2 >= 0, "sigiox tcp accept2");
            close(a2);
            close(c2);
            close(sl2);
        }
    }

    /* Non-socket SIGIO (host-verified): inotify event queues and
       pty Dev fds deliver like sockets; eventfd/timerfd confirmed
       silent on Linux and stay silent here by design. */
    {
        signal(SIGUSR1, onio);
        io_hits = 0;
        int iof = inotify_init1(0);
        check(iof >= 0, "sigioi init");
        if (iof >= 0) {
            fcntl(iof, F_SETOWN, getpid());
            fcntl(iof, F_SETSIG, SIGUSR1);
            fcntl(iof, F_SETFL, fcntl(iof, F_GETFL) | O_ASYNC);
            check(mkdir("/sigioi.d", 0700) == 0 ||
                  errno == EEXIST, "sigioi mkdir");
            int iwd = inotify_add_watch(iof, "/sigioi.d",
                                        IN_CREATE);
            check(iwd >= 0, "sigioi watch");
            int cf = open("/sigioi.d/x", O_CREAT | O_WRONLY,
                          0600);
            check(cf >= 0, "sigioi create");
            if (cf >= 0) close(cf);
            usleep(30000);
            check(io_hits == 1, "sigioi delivered");
            unlink("/sigioi.d/x");
            rmdir("/sigioi.d");
            close(iof);
        }
    }
    {
        signal(SIGUSR1, onio);
        signal(SIGUSR2, onio2);
        io_hits = 0;
        io_hits2 = 0;
        int m = posix_openpt(O_RDWR | O_NOCTTY);
        check(m >= 0, "sigio pty master");
        if (m >= 0) {
            check(unlockpt(m) == 0, "sigio pty unlock");
            char *pn = ptsname(m);
            int s = pn ? open(pn, O_RDWR | O_NOCTTY) : -1;
            check(s >= 0, "sigio pty slave");
            if (s >= 0) {
                /* slave armed on SIGUSR1: master->slave data makes
                   the slave readable; master armed on SIGUSR2 for
                   the reverse direction and the hangup edge. */
                fcntl(s, F_SETOWN, getpid());
                fcntl(s, F_SETSIG, SIGUSR1);
                fcntl(s, F_SETFL,
                      fcntl(s, F_GETFL) | O_ASYNC);
                fcntl(m, F_SETOWN, getpid());
                fcntl(m, F_SETSIG, SIGUSR2);
                fcntl(m, F_SETFL,
                      fcntl(m, F_GETFL) | O_ASYNC);
                char pb[8];
                check(write(m, "x", 1) == 1, "sigio pty m2s");
                usleep(30000);
                check(io_hits == 1, "sigio pty slave rd");
                /* Draining frees ring space — the peer WRITER's
                   fd gains writability and signals too. */
                read(s, pb, 1);
                usleep(20000);
                check(io_hits2 == 1, "sigio pty master wr");
                io_hits2 = 0;
                io_hits = 0;
                check(write(s, "y", 1) == 1, "sigio pty s2m");
                usleep(30000);
                check(io_hits2 == 1, "sigio pty master rd");
                read(m, pb, 1);
                usleep(20000);
                check(io_hits == 1, "sigio pty slave wr");
                io_hits = 0;
                int h0 = io_hits2;
                close(s);
                usleep(30000);
                check(io_hits2 == h0 + 1, "sigio pty hup");
            }
            close(m);
        }
    }
    /* signalfd fasync parity (host-verified): upstream signalfd has
       no .fasync — F_SETOWN/F_SETSIG still store, but F_SETFL O_ASYNC
       silently drops and no SIGIO ever fires. Same matrix as
       eventfd/timerfd//dev/null/epoll. */
    {
        sigset_t om, bm;
        sigemptyset(&bm);
        sigaddset(&bm, SIGUSR1);
        sigprocmask(SIG_BLOCK, &bm, &om);
        int sf = signalfd(-1, &bm, SFD_NONBLOCK);
        check(sf >= 0, "sigio sfd create");
        if (sf >= 0) {
            signal(SIGUSR2, onio2);
            io_hits2 = 0;
            check(fcntl(sf, F_SETOWN, getpid()) == 0, "sigio sfd setown");
            check(fcntl(sf, F_SETSIG, SIGUSR2) == 0, "sigio sfd setsig");
            int fl = fcntl(sf, F_GETFL);
            fcntl(sf, F_SETFL, fl | O_ASYNC);
            check((fcntl(sf, F_GETFL) & O_ASYNC) == 0,
                  "sigio sfd O_ASYNC drops");
            check(kill(getpid(), SIGUSR1) == 0, "sigio sfd raise");
            usleep(60000); /* would-be delivery window */
            check(io_hits2 == 0, "sigio sfd no SIGIO");
            struct signalfd_siginfo si;
            check(read(sf, &si, sizeof si) == (ssize_t)sizeof si &&
                  si.ssi_signo == SIGUSR1, "sigio sfd still reads");
            close(sf);
        }
        sigprocmask(SIG_SETMASK, &om, NULL);
    }

    /* Fatal SIGIO mid-scan: a SigTimed-blocked owner whose armed
       signum is fatal-default dies INLINE inside sigio_scan's
       delivery — pend_exit_sweep -> exit_bookkeeping -> ofd_release
       mutates OFDS while the scan walks it. The per-index
       snapshot-fire must keep this clean: the child dies of
       SIGSEGV and the suite survives. */
    {
        int fp[2];
        if (pipe(fp) == 0) {
            pid_t wp = fork();
            if (wp == 0) {
                close(fp[1]);
                fcntl(fp[0], F_SETOWN, getpid());
                fcntl(fp[0], F_SETSIG, SIGSEGV);
                fcntl(fp[0], F_SETFL,
                      fcntl(fp[0], F_GETFL) | O_ASYNC);
                sigset_t ws, om3;
                sigemptyset(&ws);
                sigaddset(&ws, SIGUSR1);
                sigprocmask(SIG_BLOCK, &ws, &om3);
                sigtimedwait(&ws, NULL, NULL);
                _exit(0); /* only reached if SIGSEGV never lands */
            }
            if (wp > 0) {
                usleep(200000); /* let the child arm + block */
                char qb = 'q';
                check(write(fp[1], &qb, 1) == 1,
                      "sigio fatal write");
                int st;
                waitpid(wp, &st, 0);
                check(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV,
                      "sigio fatal mid-scan");
            }
            close(fp[0]);
            close(fp[1]);
        }
    }

    /* TCP_INFO getsockopt — 280-byte struct tcp_info; honest
       state/mss/pmtu/rcv_space fills, zeroed untracked fields. */
    {
        int li = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in ti;
        memset(&ti, 0, sizeof ti);
        ti.sin_family = AF_INET;
        ti.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ti.sin_port = htons(4414);
        char ib[280];
        struct tcp_info *tb = (struct tcp_info *)ib;
        socklen_t tl;
        memset(ib, 0, sizeof ib);
        if (li >= 0 &&
            bind(li, (struct sockaddr *)&ti, sizeof(ti)) == 0 &&
            listen(li, 1) == 0) {
            tl = sizeof ib;
            check(getsockopt(li, IPPROTO_TCP, TCP_INFO,
                             ib, &tl) == 0 && tl == 280 &&
                  tb->tcpi_state == 10, "tcpi listen");
            int ck = socket(AF_INET, SOCK_STREAM, 0);
            check(ck >= 0 &&
                  connect(ck, (struct sockaddr *)&ti,
                          sizeof(ti)) == 0, "tcpi connect");
            int ac = accept(li, NULL, NULL);
            check(ac >= 0, "tcpi accept");
            if (ac >= 0) {
                memset(ib, 0, sizeof ib);
                tl = sizeof ib;
                check(getsockopt(ac, IPPROTO_TCP, TCP_INFO,
                                 ib, &tl) == 0 && tl == 280 &&
                      tb->tcpi_state == 1, "tcpi estab state");
                check(tb->tcpi_pmtu == 1500 &&
                      tb->tcpi_snd_mss == 1400 &&
                      tb->tcpi_advmss == 1400 &&
                      tb->tcpi_rcv_space > 0 &&
                      tb->tcpi_rcv_space <= 65536 &&
                      tb->tcpi_rcv_ssthresh == 0x7fffffffU &&
                      tb->tcpi_snd_ssthresh == 0x7fffffffU,
                      "tcpi fields");
                /* partial optlen copies min(cap, 280) like Linux */
                unsigned char small[16];
                socklen_t sl2 = sizeof small;
                memset(small, 0, sizeof small);
                check(getsockopt(ac, IPPROTO_TCP, TCP_INFO,
                                 small, &sl2) == 0 && sl2 == 16 &&
                      small[0] == 1, "tcpi partial");
                close(ac);
            }
            if (ck >= 0) close(ck);
        }
        if (li >= 0) close(li);
        /* non-TCP socket: ENOPROTOOPT like Linux */
        int ud = socket(AF_INET, SOCK_DGRAM, 0);
        if (ud >= 0) {
            tl = sizeof ib;
            check(getsockopt(ud, IPPROTO_TCP, TCP_INFO,
                             ib, &tl) == -1 &&
                  errno == ENOPROTOOPT, "tcpi udp ENOPROTOOPT");
            close(ud);
        }
    }

    /* POLLRDHUP — request-gated stream-socket bit: peer FIN or our
       own SHUT_RD sets it; datagrams and unrequested polls never
       see it. */
    {
        int l2 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in r2;
        memset(&r2, 0, sizeof r2);
        r2.sin_family = AF_INET;
        r2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r2.sin_port = htons(4416);
        if (l2 >= 0 &&
            bind(l2, (struct sockaddr *)&r2, sizeof(r2)) == 0 &&
            listen(l2, 1) == 0) {
            int ck2 = socket(AF_INET, SOCK_STREAM, 0);
            int ac2 = -1;
            if (ck2 >= 0 &&
                connect(ck2, (struct sockaddr *)&r2, sizeof(r2)) == 0)
                ac2 = accept(l2, NULL, NULL);
            if (ac2 >= 0) {
                struct pollfd rp = { ac2, POLLIN | POLLRDHUP, 0 };
                check(poll(&rp, 1, 2000) >= 0 &&
                      !(rp.revents & POLLRDHUP), "rdhup clean");
                shutdown(ck2, SHUT_WR);
                rp.revents = 0;
                check(poll(&rp, 1, 2000) > 0 &&
                      (rp.revents & POLLIN) != 0 &&
                      (rp.revents & POLLRDHUP) != 0,
                      "rdhup peer fin");
                /* request-gated: POLLIN alone never reports it */
                struct pollfd rq = { ac2, POLLIN, 0 };
                poll(&rq, 1, 0);
                check((rq.revents & POLLRDHUP) == 0,
                      "rdhup gated");
                /* our own SHUT_RD sets it too (fin_rx latch) */
                shutdown(ac2, SHUT_RD);
                rp.revents = 0;
                check(poll(&rp, 1, 2000) > 0 &&
                      (rp.revents & POLLRDHUP) != 0,
                      "rdhup self shut_rd");
                close(ac2);
            }
            if (ck2 >= 0) close(ck2);
            close(l2);
        }
        /* epoll: EPOLLRDHUP rides the same readiness bit */
        int l3 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in r3;
        memset(&r3, 0, sizeof r3);
        r3.sin_family = AF_INET;
        r3.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r3.sin_port = htons(4417);
        if (l3 >= 0 &&
            bind(l3, (struct sockaddr *)&r3, sizeof(r3)) == 0 &&
            listen(l3, 1) == 0) {
            int ck3 = socket(AF_INET, SOCK_STREAM, 0);
            int ac3 = -1;
            if (ck3 >= 0 &&
                connect(ck3, (struct sockaddr *)&r3, sizeof(r3)) == 0)
                ac3 = accept(l3, NULL, NULL);
            int ep2 = epoll_create1(0);
            if (ac3 >= 0 && ep2 >= 0) {
                struct epoll_event e2;
                memset(&e2, 0, sizeof e2);
                e2.events = EPOLLIN | EPOLLRDHUP;
                e2.data.fd = ac3;
                check(epoll_ctl(ep2, EPOLL_CTL_ADD, ac3, &e2) == 0,
                      "rdhup epoll add");
                /* negatives: own SHUT_WR and peer SHUT_RD (our
                   write side) must NOT set it */
                struct pollfd rn = { ac3, POLLIN | POLLRDHUP, 0 };
                check(shutdown(ac3, SHUT_WR) == 0,
                      "rdhup own shut_wr");
                poll(&rn, 1, 0);
                check((rn.revents & POLLRDHUP) == 0,
                      "rdhup own shut_wr none");
                rn.revents = 0;
                check(shutdown(ck3, SHUT_RD) == 0,
                      "rdhup peer shut_rd");
                poll(&rn, 1, 0);
                check((rn.revents & POLLRDHUP) == 0,
                      "rdhup peer shut_rd none");
                shutdown(ck3, SHUT_WR);
                struct epoll_event o2[2];
                int en = epoll_wait(ep2, o2, 2, 2000);
                check(en == 1 &&
                      (o2[0].events & EPOLLRDHUP) != 0 &&
                      (o2[0].events & EPOLLIN) != 0,
                      "rdhup epoll");
            }
            if (ac3 >= 0) close(ac3);
            if (ck3 >= 0) close(ck3);
            if (ep2 >= 0) close(ep2);
            close(l3);
        }
    }

    close(c);
    close(u);
    snprintf(lb, sizeof(lb), "nettest: %d failures, done\n", fails);
    say(lb);
    return fails;
}
