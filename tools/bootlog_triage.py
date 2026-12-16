#!/usr/bin/env python3
"""Summarize Rustux QEMU serial boot logs for triage."""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path


EXIT_RE = re.compile(r"\bpid\s+(\d+)\s+(.+?)\s+exit\((-?\d+)\)")
FAULT_TASK_RE = re.compile(r"\buser fault\b.*?\btask=([^\s,]+)")
TIMESTAMP_RE = re.compile(r"\[\s*(\d+\.\d{3})\s*\]")
FRAME_RE = re.compile(r"\bframes\s+(\d+)\s*->\s*(\d+)\b")
BOOT_PASS_RE = re.compile(r"^boot test: PASS \(qemu exit 33\)\s*$")
BOOT_FAIL_RE = re.compile(r"^boot test: FAIL \(qemu exit (\d+)\)\s*$")
QEMU_EXIT_RE = re.compile(
    r"^(?:qemu exit\s+\d+|QEMU exited with status\s+\d+)\s*$",
    re.IGNORECASE,
)
SIGNATURES = ("PANIC", "EXCEPTION", "index out of bounds", "TRIPWIRE", "NoTask")
FAILURE_RE = re.compile(r"\bFAIL(?:ED)?\b", re.IGNORECASE)
NOT_OK_RE = re.compile(r"\bnot ok\b", re.IGNORECASE)


def _clean_line(raw_line):
    return raw_line.decode("utf-8", errors="replace").replace("\x00", r"\0")


def _test_name(line, failure_match, not_ok_match):
    if not_ok_match:
        name = line[not_ok_match.end() :].strip()
        name = re.sub(r"^\d+\s*(?:-\s*)?", "", name)
        return name or line.strip()

    before = line[: failure_match.start()].strip(" :-\t")
    after = line[failure_match.end() :].strip(" :-\t")
    if after:
        if not before or "rustux:" in before.lower():
            name = re.split(r"[:(\u2014]", after, maxsplit=1)[0].strip()
            if name:
                return name
        else:
            return re.split(r"[:(\u2014]", before, maxsplit=1)[-1].strip()
    if before:
        return re.split(r"[:(\u2014]", before, maxsplit=1)[-1].strip()
    return line.strip()


def analyze_bytes(data):
    """Parse log bytes and return a JSON-serializable triage report."""
    lines = [_clean_line(line) for line in data.splitlines()]

    task_exits = []
    exit_counts = Counter()
    for line in lines:
        match = EXIT_RE.search(line)
        if match:
            pid, name, code = match.groups()
            code = int(code)
            task_exits.append({"pid": int(pid), "task": name.strip(), "exit_code": code})
            exit_counts[str(code)] += 1

    fault_tasks = sorted(
        {
            match.group(1)
            for line in lines
            if (match := FAULT_TASK_RE.search(line))
        }
    )

    failures = {}
    for line in lines:
        failure_match = FAILURE_RE.search(line)
        not_ok_match = NOT_OK_RE.search(line)
        if not failure_match and not not_ok_match:
            continue
        name = _test_name(line, failure_match, not_ok_match)
        if name:
            entry = failures.setdefault(name, {"name": name, "lines": []})
            if line not in entry["lines"]:
                entry["lines"].append(line)

    frames = []
    for line in lines:
        match = FRAME_RE.search(line)
        if match:
            before, after = map(int, match.groups())
            frames.append({"before": before, "after": after, "line": line})
    last_frames = frames[-1] if frames else None

    pass_line = any(BOOT_PASS_RE.fullmatch(line) for line in lines)
    fail_codes = [int(match.group(1)) for line in lines if (match := BOOT_FAIL_RE.fullmatch(line))]
    qemu_exit_observed = (
        pass_line
        or bool(fail_codes)
        or any(QEMU_EXIT_RE.fullmatch(line) for line in lines)
    )

    signatures = {}
    for signature in SIGNATURES:
        hits = []
        for index, line in enumerate(lines):
            if signature.casefold() in line.casefold():
                hits.append(
                    {
                        "line_number": index + 1,
                        "context": lines[max(0, index - 1) : min(len(lines), index + 2)],
                    }
                )
        if hits:
            signatures[signature] = hits

    output_stopped_mid_suite = bool(task_exits) and last_frames is None
    qemu_never_exited = not qemu_exit_observed
    if "PANIC" in signatures or "EXCEPTION" in signatures:
        verdict = "CRASH"
    elif qemu_never_exited:
        verdict = "NO_QEMU_EXIT"
    elif fail_codes or (not pass_line and qemu_exit_observed):
        verdict = "BOOT_FAILED"
    elif last_frames is None:
        verdict = "MISSING_FRAME_ACCOUNTING"
    elif last_frames["before"] != last_frames["after"]:
        verdict = "FRAME_LEAK"
    else:
        verdict = "PASS"

    return {
        "task_exits": task_exits,
        "exit_counts": dict(sorted(exit_counts.items(), key=lambda item: int(item[0]))),
        "user_fault_tasks": fault_tasks,
        "test_failures": [failures[name] for name in sorted(failures)],
        "boot_health": {
            "verdict": verdict,
            "boot_test_pass": pass_line,
            "frame_accounting_present": last_frames is not None,
            "frame_accounting": last_frames,
            "zero_leak": (
                last_frames["before"] == last_frames["after"] if last_frames else None
            ),
            "last_guest_timestamp": next(
                (match.group(1) for line in reversed(lines) if (match := TIMESTAMP_RE.search(line))),
                None,
            ),
            "freeze_detection": {
                "output_stopped_mid_suite": output_stopped_mid_suite,
                "qemu_never_exited": qemu_never_exited,
                "qemu_exit_observed": qemu_exit_observed,
            },
        },
        "corruption_signatures": signatures,
    }


def format_report(report):
    """Render a concise, human-readable report."""
    health = report["boot_health"]
    output = [
        f"Boot health: {health['verdict']}",
        f"Boot test PASS marker: {'yes' if health['boot_test_pass'] else 'no'}",
        "Frame accounting: "
        + (
            f"{health['frame_accounting']['before']} -> "
            f"{health['frame_accounting']['after']} "
            f"(zero-leak: {'yes' if health['zero_leak'] else 'no'})"
            if health["frame_accounting_present"]
            else "not found"
        ),
        f"Last guest timestamp: {health['last_guest_timestamp'] or 'not found'}",
        "Freeze detection: "
        f"mid-suite={health['freeze_detection']['output_stopped_mid_suite']}, "
        f"qemu-never-exited={health['freeze_detection']['qemu_never_exited']}",
        "",
        "Task exits (pid | task | exit code):",
    ]
    output.extend(
        f"  {task['pid']} | {task['task']} | {task['exit_code']}"
        for task in report["task_exits"]
    )
    output.append(f"Exit counts: {report['exit_counts'] or '{}'}")
    output.append(f"User fault tasks: {', '.join(report['user_fault_tasks']) or 'none'}")
    output.append("")
    output.append("Test failures:")
    if report["test_failures"]:
        for failure in report["test_failures"]:
            output.append(f"  {failure['name']}")
    else:
        output.append("  none")
    output.append("")
    output.append("Corruption signatures:")
    if report["corruption_signatures"]:
        for signature, hits in report["corruption_signatures"].items():
            output.append(f"  {signature}:")
            for hit in hits:
                output.append(f"    line {hit['line_number']}:")
                output.extend(f"      {line}" for line in hit["context"])
    else:
        output.append("  none")
    return "\n".join(output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, help="QEMU serial log to analyze")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = parser.parse_args(argv)
    try:
        report = analyze_bytes(args.log.read_bytes())
    except OSError as error:
        parser.error(f"cannot read {args.log}: {error}")
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        print(format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
