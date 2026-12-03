#!/usr/bin/env python3
"""Shared HDF results envelope for the evidence-record tools.

Both `scan_receipt.py` and `test_evidence.py` produce HDF that records that
something RAN, rather than converting a scanner's findings. They write the
current HDF results schema (`baselines[].requirements[]`) directly, because
the hdf CLI labels, validates and lists only that schema; a legacy
`profiles[]` document is refused by `hdf label set`.

Two requirements that are worth stating once rather than rediscovering:

  * The document carries one target in `components[]`: the repository the
    run was over. `hdf label set` stamps labels on targets, and on a document
    with none it reports success and writes nothing.
  * `impact` is the one requirement field the schema will not do without.
"""

import hashlib
import json

SCHEMA_STATUSES = ("passed", "failed", "notApplicable", "notReviewed", "error")


def severity_for(impact):
    """Heimdall's impact bands, the same mapping `hdf convert` applies."""
    if impact >= 0.9:
        return "critical"
    if impact >= 0.7:
        return "high"
    if impact >= 0.4:
        return "medium"
    if impact > 0.0:
        return "low"
    return "informational"


def results_document(name, title, summary, requirements, target, timestamp,
                     generator="dev-sec-ops-baseline/tools"):
    """Wrap requirements in an HDF results document with one repository target.

    `target` is the repository the run was over, as owner/name. It is the
    thing assessed, so it is the target; the CI runner is not.
    """
    baseline = {
        "name": name,
        "title": title,
        "version": "1.0.0",
        "summary": summary,
        "status": "loaded",
        "requirements": requirements,
    }
    # Digest of the baseline's own content, so the same run produces the same
    # document and a tampered one does not match. A constant here would be a
    # field that looks like provenance and carries none.
    baseline["integrity"] = {
        "algorithm": "sha256",
        "checksum": hashlib.sha256(
            json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
    }

    return {
        "baselines": [baseline],
        "components": [{"name": target, "type": "repository"}],
        "generator": {"name": generator, "version": "1.0.0"},
        "timestamp": timestamp,
    }


def control(control_id, title, desc, results, tags, rationale, check, fix,
            impact=0.5, source_ref="dev-sec-ops-baseline/tools"):
    """One HDF requirement, modelled the way a real InSpec control is.

    A requirement carries four distinct things, and a reader needs all of them:

        title       what this requirement is for
        desc        what it means            -> descriptions[label=default]
        rationale   why it matters           -> descriptions[label=rationale]
        check       how it was verified      -> descriptions[label=check]
        fix         what to do when it fails -> descriptions[label=fix]

    The estate's CIS and STIG profiles emit all four, because InSpec's
    `desc 'check'` / `desc 'fix'` serialise into `descriptions[]`. The check
    and fix text is exactly what an assessor uses to decide whether to believe
    a requirement, and an engineer uses to act on it.

    `rationale`, `check` and `fix` are REQUIRED arguments on purpose. Defaulting
    any of them to "" would let a caller omit it silently, and "nobody wrote one"
    would render identically to "there is nothing to say". A requirement whose
    reason for existing is unstated is one nobody can argue with, scope, or
    retire.
    """
    missing = [n for n, v in (("rationale", rationale), ("check", check), ("fix", fix)) if not v]
    if missing:
        raise ValueError(
            f"{control_id}: {', '.join(missing)} required. A control that cannot "
            "state why it exists, how it was verified, or what to do when it is "
            "absent, is asking to be taken on faith."
        )

    descriptions = [
        {"label": "default", "data": desc},
        {"label": "rationale", "data": rationale},
        {"label": "check", "data": check},
        {"label": "fix", "data": fix},
    ]

    return {
        "id": control_id,
        "title": title,
        "descriptions": descriptions,
        "impact": impact,
        "severity": severity_for(impact),
        "tags": {k: v for k, v in tags.items() if v not in (None, "")},
        "code": "",
        "sourceLocation": {"ref": source_ref, "line": 0},
        "results": results,
    }


def result(status, code_desc, timestamp, message=None, run_time=0.0):
    if status not in SCHEMA_STATUSES:
        raise ValueError(f"result status {status!r} is not one of {SCHEMA_STATUSES}")
    r = {"status": status, "codeDesc": code_desc,
         "startTime": timestamp, "runTime": run_time}
    if message:
        r["message"] = message
    return r
