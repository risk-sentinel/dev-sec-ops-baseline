#!/usr/bin/env python3
"""Test for tools/trufflehog_pin.py.

Plain Python, no framework: `python3 tests/trufflehog_pin_test.py`.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import trufflehog_pin as tp  # noqa: E402

FAILURES = []


def check(label, ok):
    print(f"  {'ok  ' if ok else 'FAIL'} {label}")
    if not ok:
        FAILURES.append(label)


def workflow(pin_line):
    return f"name: x\nenv:\n{pin_line}\n  OTHER: '1'\njobs: {{}}\n"


print("compare()")
code, lines = tp.compare(workflow("  TRUFFLEHOG_VERSION: '3.100.1'"), "v3.100.1")
check("equal pin is current", code == tp.CURRENT and lines == ["pinned=3.100.1", "latest=3.100.1"])

code, _ = tp.compare(workflow("  TRUFFLEHOG_VERSION: '3.96.0'"), "v3.100.1")
check("3.96.0 is behind 3.100.1 (numeric, not string, order)", code == tp.BEHIND)

code, _ = tp.compare(workflow("  TRUFFLEHOG_VERSION: 3.99.9  # comment"), "3.100.0")
check("unquoted pin with a comment, tag without v", code == tp.BEHIND)

code, _ = tp.compare(workflow('  TRUFFLEHOG_VERSION: "3.100.1"'), "v3.100.1")
check("double-quoted pin", code == tp.CURRENT)

code, _ = tp.compare(workflow("  TRUFFLEHOG_VERSION: '3.101.0'"), "v3.100.1")
check("pin ahead of the release is unusable, not current", code == tp.UNUSABLE)

code, _ = tp.compare("env:\n  OTHER: '1'\n", "v3.100.1")
check("no pin is unusable", code == tp.UNUSABLE)

two = workflow("  TRUFFLEHOG_VERSION: '3.96.0'") + "  TRUFFLEHOG_VERSION: '3.100.1'\n"
code, _ = tp.compare(two, "v3.100.1")
check("two pins are unusable", code == tp.UNUSABLE)

code, _ = tp.compare(workflow("  TRUFFLEHOG_VERSION: 'latest'"), "v3.100.1")
check("a floating pin is unusable", code == tp.UNUSABLE)

for bad in ("", "latest", "v3.100", "v3.100.1-rc1", "v3.100.1\nx"):
    code, _ = tp.compare(workflow("  TRUFFLEHOG_VERSION: '3.100.1'"), bad)
    check(f"malformed tag {bad!r} is unusable", code == tp.UNUSABLE)

print("CLI against the real workflow")
pinned = tp.PIN.findall(tp.WORKFLOW.read_text(encoding="utf-8"))
check("the real workflow has exactly one pin", len(pinned) == 1)
run = subprocess.run([sys.executable, str(ROOT / "tools" / "trufflehog_pin.py"), "--latest", f"v{pinned[0]}"],
                     capture_output=True, text=True)
check("its own version reports current", run.returncode == 0 and f"pinned={pinned[0]}" in run.stdout)
run = subprocess.run([sys.executable, str(ROOT / "tools" / "trufflehog_pin.py"), "--latest", "v999.0.0"],
                     capture_output=True, text=True)
check("a newer release reports behind", run.returncode == 3 and "latest=999.0.0" in run.stdout)

if FAILURES:
    print(f"\n{len(FAILURES)} failure(s)")
    sys.exit(1)
print("\nall passed")
