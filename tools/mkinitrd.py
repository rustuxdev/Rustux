#!/usr/bin/env python3
# Emit a newc ("070701") cpio archive to stdout.
# Usage: mkinitrd.py <file> <arcname> [<file> <arcname> ...]
# Format per entry: 110-byte ascii-hex header, NUL-terminated name,
# 4-align, data, 4-align; a TRAILER!!! record ends the archive.
import gzip
import os
import sys
import zlib

# A .gz source is decompressed into the archive; used for PE binaries
# that host AV quarantines on sight (e.g. winheap.exe.gz -> "winheap").
def load(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rb").read()
    return open(path, "rb").read()

def entry(name, data, ino, mode=0o100644):
    hdr = b"070701" + b"".join(b"%08x" % v for v in [
        ino, mode, 0, 0, 1, 0, len(data), 0, 1, 0, 0, len(name) + 1, 0])
    out = hdr + name.encode() + b"\0"
    out += b"\0" * ((4 - len(out) % 4) % 4)
    out += data + b"\0" * ((4 - len(data) % 4) % 4)
    return out

out = b""
ino = 1
manifest = []
for path, arc in zip(sys.argv[1::2], sys.argv[2::2]):
    # A "link:<target>" source emits a symlink entry — multicall
    # binaries (busybox) get their applet names without duplicating
    # the binary per alias.
    if path.startswith("link:"):
        out += entry(arc, path[5:].encode(), ino, 0o120777)
        ino += 1
        continue
    # A "mode:NNNN:path" source overrides the recorded perm bits —
    # checked-out trees only carry the exec bit, so restrictive-mode
    # fixtures (0600 private-key class) need the forcing form.
    force_mode = None
    if path.startswith("mode:"):
        _, bits, path = path.split(":", 2)
        force_mode = int(bits, 8)
    data = load(path)
    # Record git-faithful perm bits, not the host checkout's: git only
    # stores 100644/100755, so a fresh clone yields 0644 for data
    # files — but a restrictive checkout mode (0660) leaked through
    # `& ~0o022` as 0640 and broke the statx fixture (motd.txt must
    # read 0644; run-624). Base mode is 0644; keep the exec bit only
    # when the host file carries one (mirrors git's 755) or the
    # payload is ELF (a quarantined .gz source may carry 0644). An
    # explicit mode:NNNN: override (e.g. accdac.txt 0600) still wins.
    # Setuid/setgid/sticky bits are dropped: git cannot record them,
    # so no fresh clone could ever reproduce them in the archive.
    if force_mode is not None:
        mode = force_mode
    else:
        mode = 0o644
        if os.stat(path).st_mode & 0o111:
            mode |= 0o111
    if data[:4] == b"\x7fELF":
        mode |= 0o111
    out += entry(arc, data, ino, 0o100000 | mode)
    ino += 1
    manifest.append("%s %08x\n" % (arc, zlib.crc32(data)))
# GSP firmware drop-in mirror: anything under kernel/user/gspfw/ is
# included at its path relative to that root — hardware-day firmware
# integration is "fetch-gsp-fw.py --out kernel/user/gspfw/nvidia/<ver>,
# rename to the canonical blob name, make". Absent directory = zero cost,
# zero behavior change; blobs are gitignored, never committed.
GSPFW_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "..", "kernel", "user", "gspfw")
if os.path.isdir(GSPFW_ROOT):
    for root, _dirs, files in os.walk(GSPFW_ROOT):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, GSPFW_ROOT)
            data = load(full)
            out += entry(rel, data, ino)
            ino += 1
            manifest.append("%s %08x\n" % (rel, zlib.crc32(data)))

# rustux.manifest: "name crc32" per regular member — the installer
# re-reads every member and refuses to write a disk built from a
# corrupted initrd (a dropped firmware read once left a 70KiB zero
# hole inside libapt-pkg.so mid-archive).
out += entry("rustux.manifest", "".join(manifest).encode(), ino)
ino += 1
out += entry("TRAILER!!!", b"", ino)
sys.stdout.buffer.write(out)
