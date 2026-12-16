#!/usr/bin/env python3
"""iso-verify.py — El Torito / hybrid ISO structure verifier.

Checks a bootable ISO the way the Rustux demo media is built
(Makefile `$(ISO)`: xorriso -as mkisofs, BIOS no-emulation default
entry + UEFI alt entry, isohybrid MBR + GPT):

  * ISO9660 primary volume descriptor present (sector 16, "CD001")
  * El Torito boot-record descriptor present, catalog LBA in range
  * boot catalog: validation-entry checksum sums to zero, default
    entry bootable, no-emulation media, load RBA in range
  * a bootable UEFI (platform 0xEF) section entry exists and its
    load RBA is the extent of ESP.IMG in the ISO9660 tree
  * the BIOS default entry's load RBA is the extent of BIOSBOOT.IMG
  * hybrid MBR: 0x55AA + partition table listed; a 0xEE entry
    requires a valid GPT header at LBA 1 (bad CRC is FAIL, absent
    GPT with no 0xEE is WARN — a BIOS-only ISO is still El Torito)

Usage: iso-verify.py <image.iso> — prints one PASS/FAIL/WARN line
per check, exits 0 only when every FAIL-class check passes.
"""
import struct
import sys
import zlib

SECTOR = 2048


class Fail(Exception):
    pass


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def read_sector(img, lba):
    off = lba * SECTOR
    if off + SECTOR > len(img):
        raise Fail(f"sector {lba} outside image ({len(img)} bytes)")
    return img[off:off + SECTOR]


def dir_records(img, extent, size):
    """Yield (name, extent, size) for one ISO9660 directory extent."""
    off = extent * SECTOR
    end = min(off + size, len(img))
    pos = off
    while pos < end:
        if pos + 1 > len(img):
            break
        ln = img[pos]
        if ln == 0:
            # Pad to the next sector.
            pos = ((pos // SECTOR) + 1) * SECTOR
            continue
        rec = img[pos:pos + ln]
        if len(rec) < 33:
            break
        nlen = rec[32]
        raw = rec[33:33 + nlen]
        if raw not in (b"\x00", b"\x01"):
            name = raw.decode("ascii", "replace").split(";")[0]
            yield name, u32(rec, 2), u32(rec, 10)
        pos += ln


def find_files(img):
    """Map upper-cased plain-ISO9660 names to (extent, size)."""
    pvd = read_sector(img, 16)
    if pvd[0] != 1 or pvd[1:6] != b"CD001":
        raise Fail("no ISO9660 primary volume descriptor at sector 16")
    root = pvd[156:156 + 34]
    files = {}
    for name, extent, size in dir_records(img, u32(root, 2), u32(root, 10)):
        files[name.upper()] = (extent, size)
    return files


def parse_catalog(img, cat_lba):
    """Return (validation_platform, [entries]) where each entry is
    (platform, bootable, media, load_segment, sys_type, count, lba)."""
    cat = read_sector(img, cat_lba)
    if len(cat) < 64:
        raise Fail("boot catalog shorter than two entries")
    v = cat[0:32]
    if v[0] != 0x01:
        raise Fail(f"validation entry id 0x{v[0]:02x} != 0x01")
    if sum(struct.unpack_from("<16H", v, 0)) & 0xFFFF != 0:
        raise Fail("validation entry checksum != 0")
    platform = v[1]
    entries = []

    def entry(b, plat):
        return (plat, b[0] == 0x88, b[1], u16(b, 2), b[4],
                u16(b, 6), u32(b, 8))

    entries.append(entry(cat[32:64], platform))
    pos = 64
    while pos + 32 <= len(cat):
        h = cat[pos:pos + 32]
        if h[0] == 0x90 or h[0] == 0x91:
            plat = h[1]
            n = u16(h, 2)
            pos += 32
            for _ in range(n):
                if pos + 32 > len(cat):
                    break
                entries.append(entry(cat[pos:pos + 32], plat))
                pos += 32
            if h[0] == 0x91:
                break
        elif h[0] in (0x88, 0x00):
            entries.append(entry(h, platform))
            pos += 32
        else:
            break
    return platform, entries


def check_gpt(img, results):
    # Hybrid MBR/GPT uses 512-byte units overlaid on the 2048-byte
    # ISO sectors: MBR at byte 0, GPT header at byte 512, entries at
    # byte 1024 — NOT at ISO sector 1 (byte 2048).
    mbr = img[:512]
    if len(mbr) < 512 or mbr[510] != 0x55 or mbr[511] != 0xAA:
        results.append(("FAIL", "sector 0 is not a bootable MBR (no 55AA)"))
        return
    types = [(mbr[446 + s * 16 + 4],
              u32(mbr, 446 + s * 16 + 8),
              u32(mbr, 446 + s * 16 + 12)) for s in range(4)]
    desc = ", ".join(f"type=0x{t:02x} lba={s}+{c}"
                     for t, s, c in types if t)
    results.append(("PASS", f"hybrid MBR present ({desc or 'empty'})"))
    if not any(t == 0xEE for t, _, _ in types):
        results.append(("WARN", "no protective 0xEE entry — MBR-only media, "
                        "no GPT to check"))
        return
    if len(img) < 1024:
        results.append(("FAIL", "0xEE entry but image has no GPT header"))
        return
    hdr = img[512:1024]
    if hdr[:8] != b"EFI PART":
        results.append(("FAIL", "0xEE entry but byte 512 is not 'EFI PART'"))
        return
    hsz = u32(hdr, 12)
    if not 92 <= hsz <= 512:
        results.append(("FAIL", f"GPT header size {hsz} out of range"))
        return
    want = u32(hdr, 16)
    h = bytearray(hdr[:hsz])
    h[16:20] = b"\x00\x00\x00\x00"
    if zlib.crc32(bytes(h)) & 0xFFFFFFFF != want:
        results.append(("FAIL", "GPT header CRC mismatch"))
        return
    alt = struct.unpack_from("<Q", hdr, 32)[0]
    total512 = len(img) // 512
    if alt != total512 - 1:
        results.append(("FAIL", f"GPT alternate LBA {alt} != image size "
                        f"in 512B sectors - 1 ({total512 - 1})"))
        return
    entries_lba = u32(hdr, 72)
    num_entries = u32(hdr, 80)
    entry_size = u32(hdr, 84)
    entries_crc = u32(hdr, 88)
    first_usable = struct.unpack_from("<Q", hdr, 40)[0]
    last_usable = struct.unpack_from("<Q", hdr, 48)[0]
    if entry_size < 128:
        results.append(("FAIL", f"GPT partition entry size {entry_size} "
                        "is less than 128"))
        return
    if num_entries == 0 or num_entries > 4096:
        results.append(("FAIL", f"GPT partition entry count {num_entries} "
                        "is invalid"))
        return
    entries_bytes = num_entries * entry_size
    entries_offset = entries_lba * 512
    if entries_offset + entries_bytes > len(img):
        results.append(("FAIL", "GPT partition entry table outside image"))
        return
    entries = img[entries_offset:entries_offset + entries_bytes]
    if zlib.crc32(entries) & 0xFFFFFFFF != entries_crc:
        results.append(("FAIL", "GPT partition entry table CRC mismatch"))
        return

    partitions = []
    for i in range(num_entries):
        entry = entries[i * entry_size:(i + 1) * entry_size]
        if entry[:16] == b"\0" * 16:
            continue
        start, end = struct.unpack_from("<QQ", entry, 32)
        if start == 0 and end == 0:
            continue
        if start > end:
            results.append(("FAIL", f"GPT partition {i + 1} has "
                            f"start LBA {start} after end LBA {end}"))
            return
        if start < first_usable or end > last_usable:
            results.append(("FAIL", f"GPT partition {i + 1} range "
                            f"{start}-{end} outside usable LBAs "
                            f"{first_usable}-{last_usable}"))
            return
        partitions.append((start, end))

    partitions.sort()
    for previous, current in zip(partitions, partitions[1:]):
        if current[0] <= previous[1]:
            results.append(("FAIL", f"GPT partition overlap "
                            f"{previous[0]}-{previous[1]} with "
                            f"{current[0]}-{current[1]}"))
            return

    results.append(("PASS", "GPT header at byte 512 valid "
                    f"(rev 0x{u32(hdr, 8):08x}, entries LBA "
                    f"{entries_lba} x {num_entries}, alternate LBA "
                    f"{alt})"))


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: iso-verify.py <image.iso>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    results = []
    try:
        with open(path, "rb") as f:
            img = f.read()
    except OSError as e:
        print(f"FAIL: cannot read {path}: {e}")
        return 1
    try:
        # Volume descriptors: PVD at 16, boot record (type 0) after it.
        pvd = read_sector(img, 16)
        if pvd[0] != 1 or pvd[1:6] != b"CD001":
            raise Fail("no ISO9660 PVD at sector 16")
        results.append(("PASS", "ISO9660 PVD present (CD001)"))
        cat_lba = None
        for s in range(17, 32):
            d = read_sector(img, s)
            if d[0] == 255:  # volume-descriptor terminator
                break
            if (d[0] == 0 and d[1:6] == b"CD001" and d[6] == 1
                    and d[7:30] == b"EL TORITO SPECIFICATION"):
                cat_lba = u32(d, 71)
                break
        if cat_lba is None:
            raise Fail("no El Torito boot-record descriptor found")
        results.append(("PASS", f"El Torito boot record, catalog LBA "
                        f"{cat_lba}"))
        platform, entries = parse_catalog(img, cat_lba)
        results.append(("PASS", "boot catalog validation entry checksum ok "
                        f"(platform 0x{platform:02x})"))
        if not entries or not entries[0][1]:
            results.append(("FAIL", "default boot entry is not bootable "
                            "(0x88) — legacy BIOS cannot boot this media"))
        files = find_files(img)
        results.append(("PASS", "ISO9660 root directory readable "
                        f"({len(files)} files)"))
        nboot = 0
        for plat, bootable, media, seg, systype, count, lba in entries:
            if not bootable:
                continue
            nboot += 1
            if media != 0:
                results.append(("FAIL", f"platform 0x{plat:02x}: bootable "
                                f"entry uses emulated media {media}"))
                continue
            if count == 0 and plat != 0xEF:
                # The sector-count field is u16 in 512-byte units, so
                # an ESP over 32 MiB cannot be expressed; xorriso
                # writes 0 for the UEFI entry and firmware sizes the
                # ESP from its FAT BPB instead (verified: the real
                # 192 MiB esp-iso.img boots in OVMF, run-574 gate).
                # A zero count on the BIOS entry is still a defect.
                results.append(("FAIL", f"platform 0x{plat:02x}: bootable "
                                "entry with sector count 0"))
            if lba * SECTOR >= len(img):
                results.append(("FAIL", f"platform 0x{plat:02x}: load RBA "
                                f"{lba} outside image"))
                continue
            if plat == 0xEF:
                esp = files.get("ESP.IMG")
                if esp is None:
                    results.append(("FAIL", "UEFI entry present but no "
                                    "ESP.IMG in the ISO9660 tree"))
                elif esp[0] != lba:
                    results.append(("FAIL", "UEFI entry load RBA "
                                    f"{lba} != ESP.IMG extent {esp[0]}"))
                else:
                    results.append(("PASS", "UEFI entry loads ESP.IMG "
                                    f"(LBA {lba}, {esp[1]} bytes)"))
            elif plat == platform:
                bios = files.get("BIOSBOOT.IMG")
                if bios is None:
                    results.append(("WARN", "BIOS default entry present "
                                    "but no BIOSBOOT.IMG in the tree"))
                elif bios[0] != lba:
                    results.append(("FAIL", "BIOS entry load RBA "
                                    f"{lba} != BIOSBOOT.IMG extent "
                                    f"{bios[0]}"))
                else:
                    results.append(("PASS", "BIOS entry loads BIOSBOOT.IMG "
                                    f"(LBA {lba})"))
        if nboot == 0:
            results.append(("FAIL", "no bootable entry in the catalog"))
        if not any(p == 0xEF and b for p, b, *_ in entries):
            results.append(("FAIL", "no bootable UEFI (0xEF) entry — "
                            "OVMF cannot boot this media"))
        check_gpt(img, results)
    except Fail as e:
        results.append(("FAIL", str(e)))
    failed = 0
    for level, msg in results:
        print(f"{level}: {msg}")
        if level == "FAIL":
            failed += 1
    print(f"iso-verify: {len(results)} checks, {failed} failures")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
