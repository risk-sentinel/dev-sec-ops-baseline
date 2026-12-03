#!/usr/bin/env python3
"""Compare the TruffleHog version pinned in secret-scan-hdf.yml with a release tag.

    python3 tools/trufflehog_pin.py --latest v3.100.1

Prints `pinned=<x.y.z>` and `latest=<x.y.z>` lines, then exits:
  0  the pin matches the release
  3  the pin is behind the release
  2  the input is unusable: no single pin found, a malformed tag, or a pin
     ahead of the release. Never reported as "current".
"""
import argparse
import re
import sys
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "secret-scan-hdf.yml"

PIN = re.compile(r"""^[ \t]*TRUFFLEHOG_VERSION:[ \t]*['"]?([^'"\s#]+)['"]?[ \t]*(?:#.*)?$""", re.M)
VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")

CURRENT, BEHIND, UNUSABLE = 0, 3, 2


def parse_version(text):
    match = VERSION.match(text.strip())
    return tuple(int(part) for part in match.groups()) if match else None


def compare(workflow_text, latest_tag):
    """Return (exit_code, lines) for a workflow's text and a release tag."""
    latest = parse_version(latest_tag)
    if latest is None:
        return UNUSABLE, [f"error=latest release tag is not x.y.z: {latest_tag!r}"]
    pins = PIN.findall(workflow_text)
    if len(pins) != 1:
        return UNUSABLE, [f"error=expected exactly one TRUFFLEHOG_VERSION pin, found {len(pins)}"]
    pinned = parse_version(pins[0])
    if pinned is None:
        return UNUSABLE, [f"error=pinned version is not x.y.z: {pins[0]!r}"]
    lines = [f"pinned={'.'.join(map(str, pinned))}", f"latest={'.'.join(map(str, latest))}"]
    if pinned == latest:
        return CURRENT, lines
    if pinned < latest:
        return BEHIND, lines
    return UNUSABLE, lines + ["error=pin is ahead of the latest release"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--latest", required=True, help="latest release tag, e.g. v3.100.1")
    args = parser.parse_args(argv)
    code, lines = compare(WORKFLOW.read_text(encoding="utf-8"), args.latest)
    for line in lines:
        print(line)
    return code


if __name__ == "__main__":
    sys.exit(main())
