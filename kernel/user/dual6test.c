// dual6test — AF_INET6 dual-stack (v4-mapped) checks, run-600.
// socket(AF_INET6) with ::ffff:a.b.c.d riding the IPv4 transport,
// IPV6_V6ONLY respected, :: / ::1 mapped onto the v4 stack.
// Exit status = number of failed checks.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("dual6test: FAIL: %s (errno=%d)\n", what, errno);
        fails++;
    } else {
        printf("dual6test: ok: %s\n", what);
    }
}

/* Build ::ffff:a.b.c.d. */
static void mk_mapped(struct sockaddr_in6 *sa, uint16_t port,
                      uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    memset(sa, 0, sizeof(*sa));
    sa->sin6_family = AF_INET6;
    sa->sin6_port = htons(port);
    sa->sin6_addr.s6_addr[10] = 0xff;
    sa->sin6_addr.s6_addr[11] = 0xff;
    sa->sin6_addr.s6_addr[12] = a;
    sa->sin6_addr.s6_addr[13] = b;
    sa->sin6_addr.s6_addr[14] = c;
    sa->sin6_addr.s6_addr[15] = d;
}

static int is_mapped(const struct sockaddr_in6 *sa,
                     uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    static const uint8_t pre[10] = {0};
    if (memcmp(sa->sin6_addr.s6_addr, pre, 10) != 0) return 0;
    if (sa->sin6_addr.s6_addr[10] != 0xff) return 0;
    if (sa->sin6_addr.s6_addr[11] != 0xff) return 0;
    return sa->sin6_addr.s6_addr[12] == a &&
           sa->sin6_addr.s6_addr[13] == b &&
           sa->sin6_addr.s6_addr[14] == c &&
           sa->sin6_addr.s6_addr[15] == d;
}

static int is_mapped_any(const struct sockaddr_in6 *sa) {
    static const uint8_t pre[10] = {0};
    return memcmp(sa->sin6_addr.s6_addr, pre, 10) == 0 &&
           sa->sin6_addr.s6_addr[10] == 0xff &&
           sa->sin6_addr.s6_addr[11] == 0xff;
}

/* Loopback frames carry our_ip() (10.0.2.15) as the source — see
   udp_tx/tcp_tx building with our_ip() — so a loopback sender or
   accepted peer reports ::ffff:10.0.2.15, not ::ffff:127.0.0.1.
   The checks below therefore assert "mapped + ephemeral port",
   mirroring tcptest.S, instead of pinning 127.0.0.1. */

static int get_v6only(int fd) {
    int v = -1;
    socklen_t n = sizeof(v);
    if (getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v, &n) != 0) return -1;
    return v;
}

int main(void) {
    struct sockaddr_in6 sa, peer;
    socklen_t alen;
    char buf[64];

    /* --- socket creation --- */
    int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    check(u6 >= 0, "socket AF_INET6 DGRAM");
    int t6 = socket(AF_INET6, SOCK_STREAM, 0);
    check(t6 >= 0, "socket AF_INET6 STREAM");
    int u4 = socket(AF_INET, SOCK_DGRAM, 0);
    check(u4 >= 0, "socket AF_INET DGRAM");
    errno = 0;
    int bad = socket(AF_INET6, SOCK_DGRAM, IPPROTO_TCP);
    check(bad < 0 && errno == EPROTONOSUPPORT, "AF_INET6 DGRAM/TCP -> EPROTONOSUPPORT");
    /* t6 is only a creation check — free its TCP slot now. */
    close(t6);

    /* --- IPV6_V6ONLY default 0, set/get round-trip --- */
    check(get_v6only(u6) == 0, "V6ONLY default 0");
    int one = 1, zero = 0;
    check(setsockopt(u6, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0,
          "setsockopt V6ONLY=1");
    check(get_v6only(u6) == 1, "V6ONLY reads back 1");
    check(setsockopt(u6, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) == 0,
          "setsockopt V6ONLY=0");
    check(get_v6only(u6) == 0, "V6ONLY reads back 0");
    errno = 0;
    check(setsockopt(u4, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) < 0 &&
          errno == ENOPROTOOPT, "V6ONLY on AF_INET -> ENOPROTOOPT");
    errno = 0;
    check(setsockopt(u6, IPPROTO_IPV6, 27, &one, sizeof(one)) < 0 &&
          errno == ENOPROTOOPT, "IPV6 unknown opt -> ENOPROTOOPT");
    errno = 0;
    check(getsockopt(u4, IPPROTO_IPV6, IPV6_V6ONLY, &one, &(socklen_t){sizeof(one)}) < 0 &&
          errno == ENOPROTOOPT, "get V6ONLY on AF_INET -> ENOPROTOOPT");
    /* u4 is done — free its UDP slot (the global table holds 8). */
    close(u4);

    /* --- UDP bind: mapped, any, loopback, rejects --- */
    mk_mapped(&sa, 19101, 127, 0, 0, 1);
    check(bind(u6, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "UDP6 bind ::ffff:127.0.0.1:19101");
    alen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    check(getsockname(u6, (struct sockaddr *)&peer, &alen) == 0 &&
          alen == sizeof(struct sockaddr_in6) &&
          peer.sin6_family == AF_INET6 &&
          ntohs(peer.sin6_port) == 19101 &&
          is_mapped(&peer, 127, 0, 0, 1),
          "UDP6 getsockname reports mapped addr");
    int u6any = socket(AF_INET6, SOCK_DGRAM, 0);
    check(u6any >= 0, "socket AF_INET6 DGRAM any");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6; /* :: port 0 */
    check(bind(u6any, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "UDP6 bind :: port 0");
    alen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    check(getsockname(u6any, (struct sockaddr *)&peer, &alen) == 0 &&
          ntohs(peer.sin6_port) != 0 &&
          memcmp(&peer.sin6_addr, &in6addr_any, 16) == 0,
          "UDP6 getsockname :: gets ephemeral port");
    close(u6any);
    int u6pure = socket(AF_INET6, SOCK_DGRAM, 0);
    check(u6pure >= 0, "socket AF_INET6 DGRAM pure");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(19102);
    inet_pton(AF_INET6, "2001:db8::1", &sa.sin6_addr);
    errno = 0;
    check(bind(u6pure, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == EADDRNOTAVAIL, "UDP6 bind pure-v6 -> EADDRNOTAVAIL");
    close(u6pure);
    int u6only = socket(AF_INET6, SOCK_DGRAM, 0);
    check(u6only >= 0, "socket AF_INET6 DGRAM v6only");
    check(setsockopt(u6only, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0,
          "V6ONLY socket setup");
    mk_mapped(&sa, 19103, 127, 0, 0, 1);
    errno = 0;
    check(bind(u6only, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == EADDRNOTAVAIL, "UDP6 bind mapped with V6ONLY -> EADDRNOTAVAIL");
    close(u6only);
    /* Wrong-family sockaddr on a v6 socket. */
    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof(sa4));
    sa4.sin_family = AF_INET;
    sa4.sin_port = htons(19104);
    sa4.sin_addr.s_addr = htonl(0x7f000001);
    int u6wf = socket(AF_INET6, SOCK_DGRAM, 0);
    check(u6wf >= 0, "socket AF_INET6 DGRAM wrong-fam");
    errno = 0;
    check(bind(u6wf, (struct sockaddr *)&sa4, sizeof(sa4)) < 0 &&
          errno == EINVAL, "UDP6 bind sockaddr_in -> EINVAL");
    close(u6wf);
    /* ::1 binds as loopback. */
    int u6lo = socket(AF_INET6, SOCK_DGRAM, 0);
    check(u6lo >= 0, "socket AF_INET6 DGRAM loopback");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(19105);
    sa.sin6_addr = in6addr_loopback;
    check(bind(u6lo, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "UDP6 bind ::1");
    alen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    check(getsockname(u6lo, (struct sockaddr *)&peer, &alen) == 0 &&
          peer.sin6_family == AF_INET6 &&
          memcmp(&peer.sin6_addr, &in6addr_loopback, 16) == 0,
          "UDP6 getsockname ::1 kept");
    close(u6lo);

    /* --- UDP loopback datagram, mapped addrs both ways --- */
    int tx = socket(AF_INET6, SOCK_DGRAM, 0);
    check(tx >= 0, "socket AF_INET6 DGRAM tx");
    mk_mapped(&sa, 19101, 127, 0, 0, 1);
    check(sendto(tx, "hi", 2, 0, (struct sockaddr *)&sa, sizeof(sa)) == 2,
          "UDP6 sendto mapped loopback");
    close(tx); /* datagram already queued to u6 */
    alen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    memset(buf, 0, sizeof(buf));
    ssize_t n = recvfrom(u6, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &alen);
    check(n == 2 && memcmp(buf, "hi", 2) == 0 &&
          peer.sin6_family == AF_INET6 &&
          is_mapped_any(&peer) &&
          ntohs(peer.sin6_port) != 0,
          "UDP6 recvfrom reports mapped sender");
    /* connect(::1) + getpeername + send. */
    int cx = socket(AF_INET6, SOCK_DGRAM, 0);
    check(cx >= 0, "socket AF_INET6 DGRAM connect");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(19101);
    sa.sin6_addr = in6addr_loopback;
    check(connect(cx, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "UDP6 connect ::1");
    alen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    check(getpeername(cx, (struct sockaddr *)&peer, &alen) == 0 &&
          peer.sin6_family == AF_INET6 &&
          ntohs(peer.sin6_port) == 19101 &&
          memcmp(&peer.sin6_addr, &in6addr_loopback, 16) == 0,
          "UDP6 getpeername reports ::1");
    check(send(cx, "yo", 2, 0) == 2, "UDP6 connected send");
    alen = sizeof(peer);
    memset(buf, 0, sizeof(buf));
    n = recvfrom(u6, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &alen);
    check(n == 2 && memcmp(buf, "yo", 2) == 0, "UDP6 connected datagram arrives");
    close(cx);
    /* connect rejects. */
    int cx2 = socket(AF_INET6, SOCK_DGRAM, 0);
    check(cx2 >= 0, "socket AF_INET6 DGRAM connect2");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(19101);
    inet_pton(AF_INET6, "2001:db8::1", &sa.sin6_addr);
    errno = 0;
    check(connect(cx2, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == ENETUNREACH, "UDP6 connect pure-v6 -> ENETUNREACH");
    close(cx2);
    int cx3 = socket(AF_INET6, SOCK_DGRAM, 0);
    check(cx3 >= 0, "socket AF_INET6 DGRAM connect3");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(19101); /* :: */
    errno = 0;
    check(connect(cx3, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == EADDRNOTAVAIL, "UDP6 connect :: -> EADDRNOTAVAIL");
    close(cx3);
    int cx4 = socket(AF_INET6, SOCK_DGRAM, 0);
    check(cx4 >= 0, "socket AF_INET6 DGRAM connect4");
    check(setsockopt(cx4, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0,
          "V6ONLY connect socket setup");
    mk_mapped(&sa, 19101, 127, 0, 0, 1);
    errno = 0;
    check(connect(cx4, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == EADDRNOTAVAIL, "UDP6 connect mapped with V6ONLY -> EADDRNOTAVAIL");
    close(cx4);
    /* sendto pure-v6 -> ENETUNREACH. */
    int tx2 = socket(AF_INET6, SOCK_DGRAM, 0);
    check(tx2 >= 0, "socket AF_INET6 DGRAM tx2");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(19101);
    inet_pton(AF_INET6, "2001:db8::1", &sa.sin6_addr);
    errno = 0;
    check(sendto(tx2, "x", 1, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == ENETUNREACH, "UDP6 sendto pure-v6 -> ENETUNREACH");
    close(tx2);

    /* --- TCP loopback, mapped addrs --- */
    int lt = socket(AF_INET6, SOCK_STREAM, 0);
    check(lt >= 0, "socket AF_INET6 STREAM listen");
    mk_mapped(&sa, 19106, 127, 0, 0, 1);
    check(bind(lt, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "TCP6 bind ::ffff:127.0.0.1:19106");
    check(listen(lt, 4) == 0, "TCP6 listen");
    int ct = socket(AF_INET6, SOCK_STREAM, 0);
    check(ct >= 0, "socket AF_INET6 STREAM client");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(19106);
    sa.sin6_addr = in6addr_loopback;
    check(connect(ct, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "TCP6 connect ::1");
    alen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    check(getpeername(ct, (struct sockaddr *)&peer, &alen) == 0 &&
          peer.sin6_family == AF_INET6 &&
          ntohs(peer.sin6_port) == 19106 &&
          memcmp(&peer.sin6_addr, &in6addr_loopback, 16) == 0,
          "TCP6 getpeername reports ::1");
    alen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    int at = accept(lt, (struct sockaddr *)&peer, &alen);
    check(at >= 0, "TCP6 accept");
    check(peer.sin6_family == AF_INET6 &&
          is_mapped_any(&peer) &&
          ntohs(peer.sin6_port) >= 49152,
          "TCP6 accept reports mapped peer");
    check(send(ct, "ping", 4, 0) == 4, "TCP6 client send");
    memset(buf, 0, sizeof(buf));
    n = recv(at, buf, sizeof(buf), 0);
    check(n == 4 && memcmp(buf, "ping", 4) == 0, "TCP6 server recv");
    check(send(at, "pong", 4, 0) == 4, "TCP6 server send");
    memset(buf, 0, sizeof(buf));
    n = recv(ct, buf, sizeof(buf), 0);
    check(n == 4 && memcmp(buf, "pong", 4) == 0, "TCP6 client recv");
    /* recvfrom on TCP reports the mapped peer. */
    alen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    check(send(ct, "zz", 2, 0) == 2, "TCP6 client send 2");
    memset(buf, 0, sizeof(buf));
    n = recvfrom(at, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &alen);
    check(n == 2 && peer.sin6_family == AF_INET6 &&
          is_mapped_any(&peer),
          "TCP6 recvfrom reports mapped peer");
    close(at);
    close(ct);
    close(lt);
    /* TCP connect mapped with V6ONLY -> EADDRNOTAVAIL. */
    int ct2 = socket(AF_INET6, SOCK_STREAM, 0);
    check(ct2 >= 0, "socket AF_INET6 STREAM v6only");
    check(setsockopt(ct2, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0,
          "V6ONLY TCP socket setup");
    mk_mapped(&sa, 19106, 127, 0, 0, 1);
    errno = 0;
    check(connect(ct2, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == EADDRNOTAVAIL, "TCP6 connect mapped with V6ONLY -> EADDRNOTAVAIL");
    close(ct2);
    /* TCP connect pure-v6 -> ENETUNREACH. */
    int ct3 = socket(AF_INET6, SOCK_STREAM, 0);
    check(ct3 >= 0, "socket AF_INET6 STREAM pure");
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(19106);
    inet_pton(AF_INET6, "2001:db8::1", &sa.sin6_addr);
    errno = 0;
    check(connect(ct3, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == ENETUNREACH, "TCP6 connect pure-v6 -> ENETUNREACH");
    close(ct3);

    close(u6);
    printf("dual6test: %d failures\n", fails);
    return fails;
}
