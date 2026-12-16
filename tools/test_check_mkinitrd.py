import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECKER = Path(__file__).with_name("check-mkinitrd.py")
REPOSITORY = CHECKER.parent.parent


class CheckMkinitrdTests(unittest.TestCase):
    def run_checker(self, makefile):
        return subprocess.run(
            [sys.executable, str(CHECKER), str(makefile)],
            cwd=REPOSITORY,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_current_makefile_passes(self):
        result = self.run_checker(REPOSITORY / "Makefile")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def run_synthetic(self, recipe):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "source").write_text("payload", encoding="utf-8")
            makefile = root / "Makefile"
            makefile.write_text(
                "INITRD := image.cpio\n"
                "$(INITRD):\n\t" + recipe + "\n",
                encoding="utf-8",
            )
            return self.run_checker(makefile)

    def test_misaligned_pair_fails_with_source_position(self):
        result = self.run_synthetic(
            "python3 tools/mkinitrd.py destination source > output"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source token 1", result.stderr)

    def test_duplicate_destination_fails_with_pair_positions(self):
        result = self.run_synthetic(
            "python3 tools/mkinitrd.py source init source init > output"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate destination 'init' at pair token 4", result.stderr)
        self.assertIn("first at pair token 2", result.stderr)

    def test_quadruple_redirect_fails_with_redirect_positions(self):
        result = self.run_synthetic(
            "python3 tools/mkinitrd.py source init > out > out > out > out"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "found 4 output redirects; expected exactly 1 (argument positions: "
            "3, 5, 7, 9)",
            result.stderr,
        )

    def test_literal_redirect_character_in_pair_token_fails(self):
        result = self.run_synthetic(
            "python3 tools/mkinitrd.py source init>oops > output"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pair token 2 contains literal '>'", result.stderr)


if __name__ == "__main__":
    unittest.main()
