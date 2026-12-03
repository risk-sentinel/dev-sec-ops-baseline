#!/usr/bin/env bash
# Round-trip the evidence documents through the hdf CLI the workflows use:
# label, validate, read back, gate. The unit tests prove the documents have the
# right shape; this proves the pinned CLI accepts and labels them.
#
#   AUDITOR_IMAGE=risksentinel/sparc-auditor:<tag> tests/evidence_roundtrip.sh
set -euo pipefail
: "${AUDITOR_IMAGE:?set AUDITOR_IMAGE to the pinned sparc-auditor image}"

cd "$(dirname "$0")/.."
work="tests/.roundtrip"
rm -rf "$work" && mkdir -p "$work"
trap 'rm -rf "$work"' EXIT

hdf() { docker run --rm -v "$PWD:/w" -w /w --entrypoint hdf "$AUDITOR_IMAGE" "$@"; }
ts="2026-01-01T00:00:00Z"
labels=(scanner=fixture target=r repo=o/r commit=abc ref=refs/heads/main run_id=1)
expect=()
for l in "${labels[@]}"; do expect+=(--expect "$l"); done

python3 tools/scan_receipt.py --scanner trufflehog --repo o/r --sha abc \
  --ref refs/heads/main --run-id 1 --findings 0 --scanner-version 0 --mode git \
  --timestamp "$ts" --out "$work/receipt.json" >/dev/null
python3 tools/test_evidence.py --repo o/r --sha abc --ref refs/heads/main --run-id 1 \
  --timestamp "$ts" --junit tests/fixtures/junit-results.xml \
  --out "$work/tests.json" --base . >/dev/null
hdf convert tests/fixtures/trufflehog-git.jsonl -o "$work/findings.json" >/dev/null

for doc in receipt tests findings; do
  f="$work/$doc.json"
  hdf label set "$f" "${labels[@]}" --external-id github=o/r >/dev/null
  hdf validate "$f" --type results -q
  hdf label show "$f" --json > "$work/$doc.labels.json"
  hdf list "$f" --json > "$work/$doc.list.json"
  printf '%-9s ' "$doc"
  python3 tools/evidence_gate.py --labels "$work/$doc.labels.json" \
    --list "$work/$doc.list.json" "${expect[@]}"
done
echo "PASS — receipt, test-evidence and findings documents label, validate and gate"
