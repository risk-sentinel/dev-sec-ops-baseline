#!/usr/bin/env python3
"""Fixture test for tools/evidence_gate.py.

Plain Python, no framework: `python3 tests/evidence_gate_test.py`.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "evidence_gate.py"

FAILURES = []


def check(label, ok):
    print(f"  {'ok  ' if ok else 'FAIL'} {label}")
    if not ok:
        FAILURES.append(label)


LABELLED = [{"name": "file:///w", "type": "repository",
             "labels": {"repo": "o/r", "commit": "abc"}}]
COUNTS = {"baselines": 1, "requirements": 1, "components": 1,
          "passed": 1, "failed": 0, "error": 0, "not_applicable": 0, "not_reviewed": 0}
EXPECT = ["--expect", "repo=o/r", "--expect", "commit=abc"]


def gate(tmp, labels, counts, expect=EXPECT):
    (tmp / "l.json").write_text(json.dumps(labels))
    (tmp / "c.json").write_text(json.dumps(counts))
    return subprocess.run([sys.executable, str(TOOL), "--labels", str(tmp / "l.json"),
                           "--list", str(tmp / "c.json"), "--base", str(tmp), *expect],
                          capture_output=True, text=True).returncode


with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    print("evidence gate")
    check("passes a labelled document with a result", gate(tmp, LABELLED, COUNTS) == 0)
    check("fails when there is no target (label set wrote nothing)",
          gate(tmp, [], COUNTS) == 1)
    check("fails when a label is missing",
          gate(tmp, [{"name": "x", "labels": {"repo": "o/r"}}], COUNTS) == 1)
    check("fails when a label has the wrong value",
          gate(tmp, LABELLED, COUNTS, ["--expect", "repo=other/r"]) == 1)
    check("fails when any one of several targets is unlabelled",
          gate(tmp, LABELLED + [{"name": "y", "labels": {}}], COUNTS) == 1)
    check("fails on zero requirements",
          gate(tmp, LABELLED, {**COUNTS, "requirements": 0, "passed": 0}) == 1)
    check("fails on requirements with no results",
          gate(tmp, LABELLED, {**COUNTS, "passed": 0}) == 1)
    check("a failed finding still counts as evidence",
          gate(tmp, LABELLED, {**COUNTS, "passed": 0, "failed": 1}) == 0)
    outside = subprocess.run([sys.executable, str(TOOL), "--labels", str(tmp / "l.json"),
                              "--list", str(tmp / "c.json"), *EXPECT],
                             cwd=ROOT, capture_output=True, text=True)
    check("refuses an input path outside the base directory", outside.returncode == 1)

print()
if FAILURES:
    print(f"FAIL — {len(FAILURES)} assertion(s): {', '.join(FAILURES)}")
    sys.exit(1)
print("PASS — all evidence-gate assertions held")
