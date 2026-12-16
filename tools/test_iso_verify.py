import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
ISO_VERIFY = ROOT / "tools" / "iso-verify.py"
SECTOR = 2048
SECTOR512 = 512


def iso_u32(buf, offset, value):
    struct.pack_into("<I", buf, offset, value)
    if offset + 4 <= len(buf):
        struct.pack_into(">I", buf, offset + 4, value)


def make_directory_record(extent, size, name):
    raw_name = name.encode("ascii")
    length = 33 + len(raw_name)
    rec = bytearray(length)
    rec[0] = length
    struct.pack_into("<I", rec, 2, extent)
    struct.pack_into(">I", rec, 6, extent)
    struct.pack_into("<I", rec, 10, size)
    struct.pack_into(">I", rec, 14, size)
    rec[32] = len(raw_name)
    rec[33:] = raw_name
    return rec


def add_sector_padding(buf, pos):
    while pos % SECTOR:
        buf[pos] = 0
        pos += 1
    return pos


def build_valid_iso():
    disk_sectors = 32768
    data = bytearray(disk_sectors * SECTOR512)

    data[510:512] = b"\x55\xaa"
    data[446 + 4] = 0xee
    struct.pack_into("<I", data, 446 + 8, 1)
    struct.pack_into("<I", data, 446 + 12, disk_sectors - 1)

    pvd_off = 16 * SECTOR
    pvd = data[pvd_off:pvd_off + SECTOR]
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[7] = 1
    root_extent = 19
    root_size = SECTOR
    iso_u32(pvd, 156 + 2, root_extent)
    iso_u32(pvd, 156 + 10, root_size)
    data[pvd_off:pvd_off + SECTOR] = pvd

    boot_off = 17 * SECTOR
    boot_record = data[boot_off:boot_off + SECTOR]
    boot_record[0] = 0
    boot_record[1:6] = b"CD001"
    boot_record[6] = 1
    boot_record[7:30] = b"EL TORITO SPECIFICATION"
    struct.pack_into("<I", boot_record, 71, 18)
    data[boot_off:boot_off + SECTOR] = boot_record

    catalog_off = 18 * SECTOR
    catalog = data[catalog_off:catalog_off + SECTOR]
    catalog[0] = 1
    catalog[1] = 0
    validation_words = struct.unpack_from("<16H", catalog, 0)
    words = list(validation_words)
    words[14] = 0
    struct.pack_into("<16H", catalog, 0, *words)
    checksum = -sum(words) & 0xffff
    struct.pack_into("<H", catalog, 28, checksum)

    catalog[32] = 0x88
    catalog[33] = 0
    struct.pack_into("<H", catalog, 38, 4)
    struct.pack_into("<I", catalog, 40, 21)

    catalog[64] = 0x90
    catalog[65] = 0xef
    struct.pack_into("<H", catalog, 66, 1)
    catalog[96] = 0x88
    catalog[97] = 0
    struct.pack_into("<I", catalog, 104, 20)
    data[catalog_off:catalog_off + SECTOR] = catalog

    root_off = 19 * SECTOR
    root = data[root_off:root_off + SECTOR]
    pos = 0
    for name, extent, size in (
        ("ESP.IMG", 20, SECTOR),
        ("BIOSBOOT.IMG", 21, SECTOR),
    ):
        rec = make_directory_record(extent, size, name)
        root[pos:pos + len(rec)] = rec
        pos += len(rec)
    data[root_off:root_off + SECTOR] = root

    esp_sector = bytearray(SECTOR)
    esp_sector[:7] = b"\xe9\x10\xeb\xf0ESP"
    data[20 * SECTOR:21 * SECTOR] = esp_sector
    bios_sector = bytearray(SECTOR)
    bios_sector[:8] = b"\xe9\x10\xeb\xf0BIOS"
    data[21 * SECTOR:22 * SECTOR] = bios_sector

    hdr = bytearray(SECTOR512)
    hdr[:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x10000)
    struct.pack_into("<I", hdr, 12, 92)
    struct.pack_into("<Q", hdr, 24, 1)
    struct.pack_into("<Q", hdr, 32, disk_sectors - 1)
    struct.pack_into("<Q", hdr, 40, 34)
    struct.pack_into("<Q", hdr, 48, disk_sectors - 34)
    hdr[56:72] = bytes.fromhex("00112233445566778899aabbccddeeff")
    struct.pack_into("<Q", hdr, 72, 2)
    struct.pack_into("<I", hdr, 80, 128)
    struct.pack_into("<I", hdr, 84, 128)

    entries = bytearray(128 * 128)
    guid = bytes.fromhex("af3dc60f838447728e793d69d8477de4")
    entries[:16] = guid
    entries[16:32] = bytes.fromhex("aaf03d4273a34b008b1e5c9e0a0f9c05")
    struct.pack_into("<QQ", entries, 32, 2048, 2200)

    data[SECTOR512:2 * SECTOR512] = hdr
    data[2 * SECTOR512:2 * SECTOR512 + len(entries)] = entries

    entries_crc = zlib.crc32(entries) & 0xffffffff
    struct.pack_into("<I", hdr, 88, entries_crc)
    struct.pack_into("<I", hdr, 16, 0)
    crc = zlib.crc32(bytes(hdr[:92])) & 0xffffffff
    struct.pack_into("<I", hdr, 16, crc)
    data[SECTOR512:2 * SECTOR512] = hdr
    return bytes(data)


class IsoVerifyTests(unittest.TestCase):
    def run_verify(self, image):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        image_path = Path(tmp.name) / "test.iso"
        image_path.write_bytes(image)
        proc = subprocess.run(
            [sys.executable, str(ISO_VERIFY), str(image_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return proc, proc.stdout + proc.stderr

    def test_valid_iso_passes(self):
        proc, output = self.run_verify(build_valid_iso())
        self.assertEqual(proc.returncode, 0, output)
        self.assertIn("GPT header at byte 512 valid", output)
        self.assertIn("UEFI entry loads ESP.IMG", output)

    def test_truncated_image_fails(self):
        image = build_valid_iso()
        proc, output = self.run_verify(image[:len(image) - 1024])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("FAIL:", output)

    def test_bad_gpt_header_crc_fails(self):
        image = bytearray(build_valid_iso())
        struct.pack_into("<I", image, 512 + 16, 0)
        proc, output = self.run_verify(bytes(image))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("GPT header CRC mismatch", output)

    def test_bad_gpt_entries_crc_fails(self):
        image = bytearray(build_valid_iso())
        struct.pack_into("<I", image, 512 + 88, 0)
        hdr = bytearray(image[512:1024])
        struct.pack_into("<I", hdr, 16, 0)
        struct.pack_into("<I", hdr, 16,
                         zlib.crc32(bytes(hdr[:92])) & 0xffffffff)
        image[512:1024] = hdr
        proc, output = self.run_verify(bytes(image))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("GPT partition entry table CRC mismatch", output)

    def test_overlapping_gpt_partitions_fail(self):
        image = bytearray(build_valid_iso())
        entries_offset = 2 * SECTOR512
        struct.pack_into("<QQ", image, entries_offset + 128 + 32,
                         2100, 2300)
        guid = bytes.fromhex("af3dc60f838447728e793d69d8477de4")
        image[entries_offset + 128:entries_offset + 144] = guid
        entries = bytes(image[entries_offset:entries_offset + 128 * 128])
        struct.pack_into("<I", image, 512 + 88,
                         zlib.crc32(entries) & 0xffffffff)

        hdr = bytearray(image[512:1024])
        struct.pack_into("<I", hdr, 16, 0)
        struct.pack_into("<I", hdr, 16,
                         zlib.crc32(bytes(hdr[:92])) & 0xffffffff)
        image[512:1024] = hdr

        proc, output = self.run_verify(bytes(image))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("overlap", output.lower())

    def test_garbage_path_is_clean_error(self):
        proc = subprocess.run(
            [sys.executable, str(ISO_VERIFY),
             "/definitely/missing/test.iso"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        combined = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot read", combined.lower())
        self.assertNotIn("Traceback", combined)

    def test_missing_argument_is_usage_error(self):
        proc = subprocess.run(
            [sys.executable, str(ISO_VERIFY)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        combined = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("usage:", combined.lower())
        self.assertNotIn("Traceback", combined)


if __name__ == "__main__":
    unittest.main()
