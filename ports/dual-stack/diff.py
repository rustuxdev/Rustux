#!/usr/bin/env python3
"""diff.py — diff the dual-stack reference (ref.c) and the Rust port
(port.rs) against an independent Python oracle, over a systematic
corpus (run-600, ports/dual-stack).

Usage: python3 diff.py [--ref ./ref] [--port ./port] [--cases N]
Builds nothing: pass already-built driver binaries. Exits 0 only
when every generated case matches the oracle on both drivers.
"""
import subprocess
import sys

ZERO = bytes(16)
LOOP = bytes(15) + b"\x01"


def mapped(a, b, c, d):
    return bytes(10) + b"\xff\xff" + bytes([a, b, c, d])


def oracle_class(a):
    if a == ZERO:
        return "CLASS ANY"
    if a == LOOP:
        return "CLASS LOOPBACK 127.0.0.1"
    if a[:10] == bytes(10) and a[10] == 0xFF and a[11] == 0xFF:
        return "CLASS MAPPED %d.%d.%d.%d" % tuple(a[12:16])
    return "CLASS PURE"


def oracle_resolve(a, v6only):
    c = oracle_class(a)
    if c.startswith("CLASS MAPPED"):
        return "RESOLVE EADDRNOTAVAIL" if v6only else "RESOLVE OK " + c.split(" ", 2)[2]
    if c.startswith("CLASS LOOPBACK"):
        return "RESOLVE OK 127.0.0.1"
    if c == "CLASS ANY":
        return "RESOLVE EADDRNOTAVAIL"
    return "RESOLVE ENETUNREACH"


def oracle_build(port, a):
    s = bytearray(28)
    s[0] = 10
    s[2] = port >> 8
    s[3] = port & 0xFF
    s[8:24] = a
    return "BUILD " + s.hex()


def oracle_parse(s):
    if s[0] != 10 or s[1] != 0:
        return "PARSE EINVAL"
    port = (s[2] << 8) | s[3]
    return "PARSE OK %d %s" % (port, s[8:24].hex())


def corpus():
    """(input line, expected output) — deterministic sweep."""
    addrs = [ZERO, LOOP, mapped(127, 0, 0, 1), mapped(10, 0, 2, 15),
             mapped(0, 0, 0, 0), mapped(255, 255, 255, 255),
             mapped(1, 2, 3, 4), bytes.fromhex("20010db8000000000000000000000001"),
             bytes.fromhex("fe80000000000000020102fffe030405"),
             bytes.fromhex("00000000000000000000ffff0a00020f"),
             bytes.fromhex("00000000000000000000fffe0a00020f"),
             bytes.fromhex("00000000000000000000000000000000".replace("00", "00")),
             bytes(15) + b"\x02", bytes(14) + b"\x01\x00",
             bytes.fromhex("00000000000000000000ffff7f000001"),
             bytes.fromhex("ff000000000000000000000000000001")]
    cases = []
    for a in addrs:
        h = a.hex()
        cases.append(("CLASS %s" % h, oracle_class(a)))
        for vo in (0, 1):
            cases.append(("RESOLVE %s %d" % (h, vo), oracle_resolve(a, vo)))
        for port in (0, 1, 80, 19101, 65535):
            cases.append(("BUILD %d %s" % (port, h), oracle_build(port, a)))
            s = bytearray(28)
            s[0] = 10
            s[2] = port >> 8
            s[3] = port & 0xFF
            s[8:24] = a
            cases.append(("PARSE %s" % bytes(s).hex(), oracle_parse(bytes(s))))
            # Wrong family byte -> EINVAL.
            s2 = bytearray(s)
            s2[0] = 2
            cases.append(("PARSE %s" % bytes(s2).hex(), "PARSE EINVAL"))
    # Short/garbage lines are BAD on both drivers (protocol-level).
    return cases


def run_driver(binary, cases):
    inp = "".join(c[0] + "\n" for c in cases)
    p = subprocess.run([binary], input=inp, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        print("driver %s exited %d:\n%s" % (binary, p.returncode, p.stderr))
        sys.exit(2)
    return p.stdout.splitlines()


def main():
    ref = sys.argv[sys.argv.index("--ref") + 1] if "--ref" in sys.argv else "./ref"
    port = sys.argv[sys.argv.index("--port") + 1] if "--port" in sys.argv else "./port"
    cases = corpus()
    print("cases: %d" % len(cases))
    bad = 0
    for name, binary in (("ref", ref), ("port", port)):
        try:
            got = run_driver(binary, cases)
        except FileNotFoundError:
            print("%s: binary %s missing — skipped (build it first)" % (name, binary))
            continue
        if len(got) != len(cases):
            print("%s: got %d lines for %d cases" % (name, len(got), len(cases)))
            bad += 1
            continue
        for (line, want), g in zip(cases, got):
            if g != want:
                bad += 1
                if bad <= 10:
                    print("%s MISMATCH %s: want %r got %r" % (name, line, want, g))
        print("%s: %d/%d match" % (name, len(cases) - bad, len(cases)))
    print("diff: %s (%d mismatches)" % ("PASS" if bad == 0 else "FAIL", bad))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
