#!/usr/bin/env python3
"""Fixture test for tools/scan_receipt.py.

Plain Python, no framework: `python3 tests/scan_receipt_test.py`. The tool is
pure apart from file IO, so this runs anywhere without a token or a network.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "scan_receipt.py"
TS = "2026-08-18T12:00:00Z"

FAILURES = []


def check(label, ok):
    print(f"  {'ok  ' if ok else 'FAIL'} {label}")
    if not ok:
        FAILURES.append(label)


def run(args, cwd):
    return subprocess.run([sys.executable, str(TOOL), *args], cwd=cwd,
                          capture_output=True, text=True)


BASE = ["--scanner", "trufflehog", "--repo", "o/r", "--sha", "abc",
        "--ref", "refs/heads/main", "--run-id", "42", "--scanner-version", "3.96.0",
        "--mode", "git", "--timestamp", TS]

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)

    print("clean run")
    r = run([*BASE, "--findings", "0", "--out", "r.json"], tmp)
    check("exits 0", r.returncode == 0)
    doc = json.load(open(tmp / "r.json"))
    check("current schema, not legacy profiles[]",
          "baselines" in doc and "profiles" not in doc)
    check("one target, the repository, for hdf label set to stamp",
          doc["components"] == [{"name": "o/r", "type": "repository"}])
    reqs = doc["baselines"][0]["requirements"]
    check("exactly one requirement", len(reqs) == 1)
    req = reqs[0]
    check("requirement id names the scanner", req["id"] == "trufflehog-executed")
    check("one passing result", [x["status"] for x in req["results"]] == ["passed"])
    check("result uses the current field names",
          {"codeDesc", "startTime", "runTime"} <= set(req["results"][0]))
    check("scan mode recorded", req["tags"]["scan_mode"] == "git")
    check("impact present (the schema requires it)", req["impact"] == 0.5)
    check("integrity digest present",
          len(doc["baselines"][0]["integrity"]["checksum"]) == 64)

    print("refusals")
    r = run([*BASE, "--findings", "3", "--out", "f.json"], tmp)
    check("refuses to record findings as a clean run",
          r.returncode == 2 and not (tmp / "f.json").exists())
    r = run([*BASE, "--findings", "0", "--out", "../../../tmp/x.json"], tmp)
    check("refuses a path outside the base directory", r.returncode == 2)

print()
if FAILURES:
    print(f"FAIL — {len(FAILURES)} assertion(s): {', '.join(FAILURES)}")
    sys.exit(1)
print("PASS — all scan-receipt assertions held")
