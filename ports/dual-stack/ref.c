// ref.c — independent C reference for the dual-stack pure logic
// (run-600, ports/dual-stack). Written from RFC 4291 §2.5.5.2 and
// ipv6(7): v4-mapped classification, sockaddr_in6 build/parse,
// and the connect/sendto destination-resolution decision table.
// The kernel implements the same rules in kernel/src/user.rs
// (v4mapped / v6_bind_addr / v6_peer_addr / resolve_inet_dest);
// this file is the oracle those rules are diffed against.
//
// Driver protocol (stdin -> stdout, one line each):
//   CLASS   <32 hex>            -> CLASS MAPPED a.b.c.d | ANY | LOOPBACK | PURE
//   RESOLVE <32 hex> <v6only>   -> RESOLVE OK a.b.c.d | EADDRNOTAVAIL | ENETUNREACH
//   BUILD   <port> <32 hex>     -> BUILD <56 hex>            (28-byte sockaddr_in6)
//   PARSE   <56 hex>            -> PARSE OK <port> <32 hex> | EINVAL
// Build: gcc -O2 -Wall -Wextra -o ref ref.c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parse exactly n bytes (2n hex chars) from s. Returns 0/-1. */
static int unhex(const char *s, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int hi = hexval((unsigned char)s[2 * i]);
        int lo = hexval((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void hexout(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

/* 0=mapped (out=v4), 1=any (::), 2=loopback (::1), 3=pure-v6. */
static int v6_class(const uint8_t a[16], uint8_t out[4]) {
    static const uint8_t zero[16] = {0};
    static const uint8_t loop[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    if (memcmp(a, zero, 16) == 0) return 1;
    if (memcmp(a, loop, 16) == 0) { out[0]=127; out[1]=0; out[2]=0; out[3]=1; return 2; }
    if (memcmp(a, zero, 10) == 0 && a[10] == 0xff && a[11] == 0xff) {
        memcpy(out, a + 12, 4);
        return 0;
    }
    return 3;
}

static int resolve(const uint8_t a[16], int v6only, uint8_t out[4]) {
    /* returns 0 ok, 99 EADDRNOTAVAIL, 101 ENETUNREACH */
    uint8_t v4[4];
    int c = v6_class(a, v4);
    if (c == 0) {
        if (v6only) return 99;
        memcpy(out, v4, 4);
        return 0;
    }
    if (c == 2) { memcpy(out, v4, 4); return 0; }
    if (c == 1) return 99;
    return 101;
}

static void build_in6(uint16_t port, const uint8_t a[16], uint8_t s[28]) {
    memset(s, 0, 28);
    s[0] = 10; s[1] = 0; /* sin6_family = 10, little-endian host */
    s[2] = (uint8_t)(port >> 8); s[3] = (uint8_t)(port & 0xff);
    memcpy(s + 8, a, 16);
}

static int parse_in6(const uint8_t s[28], uint16_t *port, uint8_t a[16]) {
    if (s[0] != 10 || s[1] != 0) return -1;
    *port = (uint16_t)((s[2] << 8) | s[3]);
    memcpy(a, s + 8, 16);
    return 0;
}

int main(void) {
    char line[256];
    while (fgets(line, sizeof(line), stdin)) {
        char op[16];
        if (sscanf(line, "%15s", op) != 1) continue;
        if (strcmp(op, "CLASS") == 0) {
            char h[33];
            uint8_t a[16], v4[4] = {0,0,0,0};
            if (sscanf(line, "%*s %32s", h) != 1 || unhex(h, a, 16) != 0) {
                printf("CLASS BAD\n"); continue;
            }
            int c = v6_class(a, v4);
            if (c == 0) printf("CLASS MAPPED %u.%u.%u.%u\n", v4[0], v4[1], v4[2], v4[3]);
            else if (c == 1) printf("CLASS ANY\n");
            else if (c == 2) printf("CLASS LOOPBACK 127.0.0.1\n");
            else printf("CLASS PURE\n");
        } else if (strcmp(op, "RESOLVE") == 0) {
            char h[33];
            int vo = 0;
            uint8_t a[16], v4[4] = {0,0,0,0};
            if (sscanf(line, "%*s %32s %d", h, &vo) != 2 || unhex(h, a, 16) != 0) {
                printf("RESOLVE BAD\n"); continue;
            }
            int r = resolve(a, vo, v4);
            if (r == 0) printf("RESOLVE OK %u.%u.%u.%u\n", v4[0], v4[1], v4[2], v4[3]);
            else if (r == 99) printf("RESOLVE EADDRNOTAVAIL\n");
            else printf("RESOLVE ENETUNREACH\n");
        } else if (strcmp(op, "BUILD") == 0) {
            unsigned port = 0;
            char h[33];
            uint8_t a[16], s[28];
            if (sscanf(line, "%*s %u %32s", &port, h) != 2 || unhex(h, a, 16) != 0) {
                printf("BUILD BAD\n"); continue;
            }
            build_in6((uint16_t)port, a, s);
            printf("BUILD ");
            hexout(s, 28);
            printf("\n");
        } else if (strcmp(op, "PARSE") == 0) {
            char h[57];
            uint8_t s[28], a[16];
            uint16_t port = 0;
            if (sscanf(line, "%*s %56s", h) != 1 || unhex(h, s, 28) != 0) {
                printf("PARSE BAD\n"); continue;
            }
            if (parse_in6(s, &port, a) != 0) { printf("PARSE EINVAL\n"); continue; }
            printf("PARSE OK %u ", port);
            hexout(a, 16);
            printf("\n");
        } else {
            printf("UNKNOWN\n");
        }
    }
    return 0;
}
