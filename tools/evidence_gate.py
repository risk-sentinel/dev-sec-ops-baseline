#!/usr/bin/env python3
"""Gate an HDF evidence file on what the hdf CLI reports about it.

    evidence_gate.py --labels LABELS.json --list LIST.json \
                     --expect repo=owner/name --expect commit=abc ...

LABELS.json is the output of `hdf label show FILE --json`, LIST.json the output
of `hdf list FILE --json`. Neither exit status is evidence on its own:

  * `hdf label set` reports "Labels updated" and exits 0 on a document with no
    target, having written nothing. The labels have to be read back.
  * A document can be schema-valid and assess nothing. The counts have to be
    read too.

Fails (exit 1) unless the file has at least one target, every target carries
every expected label with the expected value, and at least one requirement
holds at least one result.
"""

import argparse
import json
import sys
from pathlib import Path

RESULT_KEYS = ("passed", "failed", "error", "not_applicable", "not_reviewed")


# The input paths are CLI arguments a workflow assembles. Confined to a base
# directory, the working directory by default, as in the other evidence tools.
def safe_path(value, base):
    """Resolve `value` and refuse anything outside `base`."""
    p = Path(value).resolve()
    if not p.is_relative_to(base):
        raise ValueError(f"path escapes {base}: {value}")
    return p


def check(labels, counts, expected):
    problems = []
    if not isinstance(labels, list) or not labels:
        problems.append("no target carries labels; hdf label set wrote nothing")
        labels = []
    for target in labels:
        name = target.get("name", "<unnamed>")
        have = target.get("labels") or {}
        for key, want in expected.items():
            got = have.get(key)
            if got != want:
                problems.append(f"target {name!r}: label {key}={got!r}, expected {want!r}")

    if counts.get("requirements", 0) < 1:
        problems.append("no requirements; nothing to file as evidence")
    if sum(counts.get(k, 0) for k in RESULT_KEYS) < 1:
        problems.append("no results; nothing to file as evidence")
    return problems


def parse_expect(pairs):
    out = {}
    for p in pairs:
        key, sep, value = p.partition("=")
        if not sep or not key:
            raise ValueError(f"--expect takes key=value, got {p!r}")
        out[key] = value
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", required=True, help="output of `hdf label show FILE --json`")
    ap.add_argument("--list", required=True, help="output of `hdf list FILE --json`")
    ap.add_argument("--expect", action="append", default=[], metavar="KEY=VALUE")
    ap.add_argument("--base", default=".",
                    help="directory the inputs must stay inside (default: cwd)")
    args = ap.parse_args()

    try:
        expected = parse_expect(args.expect)
        base = Path(args.base).resolve()
        with open(safe_path(args.labels, base)) as f:
            labels = json.load(f)
        with open(safe_path(args.list, base)) as f:
            counts = json.load(f)
    except (OSError, ValueError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    problems = check(labels, counts, expected)
    for p in problems:
        print(f"::error::{p}", file=sys.stderr)
    if problems:
        return 1

    tally = ", ".join(f"{counts.get(k, 0)} {k}" for k in RESULT_KEYS)
    print(f"OK: {len(labels)} labelled target(s), {counts['requirements']} "
          f"requirement(s); {tally}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
