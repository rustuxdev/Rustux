import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MKGPT = ROOT / "tools" / "mkgpt.py"
SECTOR = 512
DISK_SECTORS = 32768


class MkgptTests(unittest.TestCase):
    def build_image(self, ext4_data=b"test ext4 image"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        tmpdir = Path(tmp.name)
        ext4 = tmpdir / "test.ext4"
        out = tmpdir / "test.img"
        ext4.write_bytes(ext4_data)
        proc = subprocess.run(
            [sys.executable, str(MKGPT), str(out), str(ext4)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return out.read_bytes()

    def header_crc_valid(self, hdr):
        hsz = struct.unpack_from("<I", hdr, 12)[0]
        h = bytearray(hdr[:hsz])
        want = struct.unpack_from("<I", h, 16)[0]
        h[16:20] = b"\0\0\0\0"
        return zlib.crc32(h) & 0xffffffff == want

    def test_gpt_structure_and_checksums(self):
        img = self.build_image()
        self.assertEqual(len(img), DISK_SECTORS * SECTOR)

        mbr = img[:SECTOR]
        self.assertEqual(mbr[510:512], b"\x55\xaa")
        self.assertEqual(mbr[446 + 4], 0xee)

        primary = img[SECTOR:2 * SECTOR]
        self.assertEqual(primary[:8], b"EFI PART")
        self.assertTrue(self.header_crc_valid(primary))

        entries = img[2 * SECTOR:34 * SECTOR]
        entries_crc = zlib.crc32(entries) & 0xffffffff
        self.assertEqual(struct.unpack_from("<I", primary, 88)[0], entries_crc)

        num_entries = struct.unpack_from("<I", primary, 80)[0]
        entry_size = struct.unpack_from("<I", primary, 84)[0]
        self.assertEqual((num_entries, entry_size), (128, 128))

        used = []
        for index in range(num_entries):
            entry = entries[index * entry_size:(index + 1) * entry_size]
            type_guid = entry[:16]
            if type_guid == b"\0" * 16:
                continue
            start, end = struct.unpack_from("<QQ", entry, 32)
            self.assertLessEqual(start, end)
            self.assertGreater(type_guid, b"\0" * 16)
            used.append((start, end))

        self.assertEqual(len(used), 1)
        used.sort()
        previous_end = -1
        for start, end in used:
            self.assertGreater(start, previous_end)
            previous_end = end

        first_usable = struct.unpack_from("<Q", primary, 40)[0]
        last_usable = struct.unpack_from("<Q", primary, 48)[0]
        for start, end in used:
            self.assertGreaterEqual(start, first_usable)
            self.assertLessEqual(end, last_usable)

        backup_lba = struct.unpack_from("<Q", primary, 32)[0]
        backup_entries_lba = backup_lba - 32
        backup_entries = img[backup_entries_lba * SECTOR:backup_lba * SECTOR]
        self.assertEqual(backup_entries[:len(entries)], entries)
        backup = img[backup_lba * SECTOR:(backup_lba + 1) * SECTOR]
        self.assertEqual(backup[:8], b"EFI PART")
        self.assertTrue(self.header_crc_valid(backup))
        self.assertEqual(struct.unpack_from("<Q", backup, 24)[0], backup_lba)
        self.assertEqual(struct.unpack_from("<Q", backup, 32)[0], 1)
        self.assertEqual(struct.unpack_from("<Q", backup, 72)[0], backup_entries_lba)

    def test_missing_ext4_is_clean_error(self):
        proc = subprocess.run(
            [sys.executable, str(MKGPT), "/tmp/no-output.img",
             "/definitely/missing/test.ext4"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        combined = proc.stdout + proc.stderr
        self.assertIn("cannot read", combined.lower())
        self.assertNotIn("Traceback", combined)

    def test_missing_arguments_is_usage_error(self):
        proc = subprocess.run(
            [sys.executable, str(MKGPT)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        combined = proc.stdout + proc.stderr
        self.assertIn("usage:", combined.lower())
        self.assertNotIn("Traceback", combined)


if __name__ == "__main__":
    unittest.main()
