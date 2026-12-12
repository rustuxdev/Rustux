# ports/dual-stack — AF_INET6 v4-mapped (run-600)

Pure, host-testable slice of the dual-stack rung: address
classification, `sockaddr_in6` build/parse, and the
connect/sendto destination-resolution decision table.

- `ref.c` — independent C reference (RFC 4291 §2.5.5.2, ipv6(7)).
- `port.rs` — Rust port, byte-for-byte the same functions as
  `kernel/src/user.rs` (`v4mapped`, `v6_bind_addr`,
  `v6_peer_addr`, `sockaddr_in6`, `parse_sockaddr_in6`,
  `resolve_inet_dest`); standalone driver + unit tests.
- `diff.py` — oracle (independent Python) + systematic corpus
  (16 addresses x CLASS/RESOLVE x BUILD/PARSE, 288 cases);
  replays it over both drivers and requires 100% match.
- `verify-all.sh` — build both drivers, unit tests, diff.

Rules (Linux, verified against the semantics the kernel
implements):

| input | V6ONLY=0 | V6ONLY=1 |
|---|---|---|
| `::ffff:a.b.c.d` | maps to `a.b.c.d` | `EADDRNOTAVAIL` |
| `::1` | maps to `127.0.0.1` | maps to `127.0.0.1` |
| `::` (peer) | `EADDRNOTAVAIL` | `EADDRNOTAVAIL` |
| pure-v6 | `ENETUNREACH` | `ENETUNREACH` |

Bind side: `::` binds `INADDR_ANY`, `::1` binds loopback,
pure-v6 bind is `EADDRNOTAVAIL` (no v6 wire in this base —
rungs 12/13 own the TCPv6/UDPv6 wire paths).

No `~/linux-ref` exists on this machine, so there is no
rust-anything `record` against the upstream C tree; the gate
here is the reference-vs-oracle-vs-port triple diff above,
plus the in-guest `dual6test` (`kernel/user/dual6test.c`).
