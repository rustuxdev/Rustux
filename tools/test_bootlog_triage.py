import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import bootlog_triage


class BootLogTriageTests(unittest.TestCase):
    def test_passing_boot_and_recipe_echo(self):
        log = b"""[ 1.234] rustux: user: pid 7 init exit(0)
[ 2.345] rustux: user: pid 8 worker exit(1)
[ 3.456] rustux: tasks: 2 ran, frames 100 -> 100 after reap (zero leak)
boot test: PASS (qemu exit 33)
\tif [ $status -eq 33 ]; then echo "boot test: PASS (qemu exit 33)"; fi
"""
        report = bootlog_triage.analyze_bytes(log)
        self.assertEqual(report["boot_health"]["verdict"], "PASS")
        self.assertTrue(report["boot_health"]["boot_test_pass"])
        self.assertEqual(report["boot_health"]["frame_accounting"]["before"], 100)
        self.assertTrue(report["boot_health"]["zero_leak"])
        self.assertEqual(report["boot_health"]["last_guest_timestamp"], "3.456")
        self.assertEqual(report["exit_counts"], {"0": 1, "1": 1})
        self.assertFalse(report["boot_health"]["freeze_detection"]["qemu_never_exited"])

    def test_frozen_boot_without_summary_or_qemu_exit(self):
        log = b"""[ 9.100] rustux: user: pid 12 first exit(0)
[ 9.200] rustux: user: pid 13 next exit(0)
"""
        report = bootlog_triage.analyze_bytes(log)
        freeze = report["boot_health"]["freeze_detection"]
        self.assertEqual(report["boot_health"]["verdict"], "NO_QEMU_EXIT")
        self.assertTrue(freeze["output_stopped_mid_suite"])
        self.assertTrue(freeze["qemu_never_exited"])

    def test_panic_signature_includes_surrounding_lines(self):
        log = b"""before
rustux: PANIC: broken
after
boot test: FAIL (qemu exit 1)
"""
        report = bootlog_triage.analyze_bytes(log)
        self.assertEqual(report["boot_health"]["verdict"], "CRASH")
        self.assertEqual(
            report["corruption_signatures"]["PANIC"][0]["context"],
            ["before", "rustux: PANIC: broken", "after"],
        )

    def test_corrupt_bytes_failures_fault_names_and_other_signatures(self):
        log = (
            b"[ 4.321] rustux: cpu: user fault 14 task=bad-task rip=0x1\n"
            b"test-a: FAIL expected value\n"
            b"FAIL test-a: expected value\n"
            b"not ok 2 - test-b\n"
            b"nearby\x00\xff\n"
            b"index out of bounds\n"
            b"TRIPWIRE triggered\n"
            b"NoTask\n"
            b"EXCEPTION 13\n"
        )
        report = bootlog_triage.analyze_bytes(log)
        self.assertEqual(report["user_fault_tasks"], ["bad-task"])
        names = {failure["name"] for failure in report["test_failures"]}
        self.assertEqual(names, {"test-a", "test-b"})
        self.assertIn("index out of bounds", report["corruption_signatures"])
        self.assertIn("TRIPWIRE", report["corruption_signatures"])
        self.assertIn("NoTask", report["corruption_signatures"])
        self.assertIn("EXCEPTION", report["corruption_signatures"])
        bounds_context = report["corruption_signatures"]["index out of bounds"][0]["context"]
        self.assertIn(r"\0", bounds_context[0])

    def test_json_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "serial.log"
            log_path.write_bytes(b"boot test: PASS (qemu exit 33)\nframes 1 -> 1\n")
            result = subprocess.run(
                [sys.executable, str(Path(bootlog_triage.__file__)), "--json", str(log_path)],
                check=True,
                capture_output=True,
                text=True,
            )
        report = json.loads(result.stdout)
        self.assertEqual(report["boot_health"]["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
