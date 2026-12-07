#!/usr/bin/env python3
"""Run the vectors in the manifest through rsr_check and report each one.

    conformance.py

An invalid vector must fail the check its stated reason names: a record
rejected for the wrong reason does not prove the rule it was written for.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from rsr_check import check, is_required, verdict

ROOT = Path(__file__).resolve().parent

#: The stated reason a vector must fail for, and the check that must report it.
REASONS = {
    "unsupported-version": "rsr",
    "missing-required": "required.inputs.solver_image",
    "fingerprint-mismatch": "fingerprint",
    "case-mismatch": "case",
    "signature-mismatch": "signature.digest",
    "timestamp-mismatch": "timestamps[0].digest",
}


def main(argv: list[str]) -> int:
    manifest = json.loads((ROOT / "vectors" / "manifest.json").read_text(encoding="utf-8"))
    failures = 0
    for vector in manifest["vectors"]:
        document = json.loads((ROOT / "vectors" / vector["file"]).read_text(encoding="utf-8"))
        checks = check(document, witness=vector.get("case_yaml_parsed"))
        failed = {name for name, state, _ in checks if state == "failed"}
        deferred = {name for name, state, _ in checks if state == "skipped"}
        problems = []

        if vector["expect"] == "valid":
            if failed:
                problems.append(f"failed {sorted(failed)}")
        else:
            wanted = REASONS[vector["reason"]]
            if verdict(checks) != "invalid":
                problems.append(f"verdict {verdict(checks)}, not invalid")
            if wanted not in failed:
                problems.append(f"{wanted} did not fail")

        failures += bool(problems)
        marker = "ok  " if not problems else "FAIL"
        note = "; ".join(problems) or (f"deferred {sorted(deferred)}" if deferred else "")
        print(f"{marker} {vector['file']:<32} {vector['expect']:<7} {note}".rstrip())

    print(f"{len(manifest['vectors']) - failures}/{len(manifest['vectors'])} vectors conform")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
