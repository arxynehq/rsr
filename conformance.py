#!/usr/bin/env python3
"""Run the vectors in the manifest through rsr_check and report each one.

    conformance.py [--arxyne CMD]

An invalid vector must fail the check its stated reason names. A record rejected
for a different reason does not test the rule it was written for.

``--arxyne`` also runs the product's own checker over every vector, and requires
the same verdict. The product's checker is then tested against the same vectors
as any other implementation. Pass the command that runs it, for example:

    conformance.py --arxyne "arxyne"
    conformance.py --arxyne "/path/to/venv/bin/python -m arxyne_platform.cli --quiet"
"""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

from rsr_check import check, verdict

ROOT = Path(__file__).resolve().parent

#: Checks a partial implementation may skip. Verifying signature bytes needs an
#: Ed25519 library, and the RFC 3161 chain needs OpenSSL. A skipped check leaves
#: the record unverified.
DEFERRABLE = {"signature.value", "timestamps[0].chain"}

#: The reason each invalid vector is written to test, and the check that must fail.
REASONS = {
    "unsupported-version": "rsr",
    "missing-required": "required.inputs.solver_image",
    "fingerprint-mismatch": "fingerprint",
    "case-mismatch": "case",
    "signature-mismatch": "signature.digest",
    "timestamp-mismatch": "timestamps[0].digest",
    "timestamp-chain-mismatch": "timestamps[0].chain",
    "release-bytes-mismatch": "release.bytes",
}


def product_agrees(command: list[str], path: Path) -> bool | None:
    """The product's verdict on one record, or None when it cannot be run."""
    try:
        done = subprocess.run([*command, "record", "check", str(path)], capture_output=True, text=True)
    except OSError:
        return None
    return done.returncode == 0


def main(argv: list[str]) -> int:
    engine = None
    if "--arxyne" in argv:
        engine = shlex.split(argv[argv.index("--arxyne") + 1])

    manifest = json.loads((ROOT / "vectors" / "manifest.json").read_text(encoding="utf-8"))
    failures = 0
    agreed = compared = 0
    for vector in manifest["vectors"]:
        path = ROOT / "vectors" / vector["file"]
        document = json.loads(path.read_text(encoding="utf-8"))
        checks = check(document, witness=vector.get("case_yaml_parsed"), base=path.parent)
        failed = {name for name, state, _ in checks if state == "failed"}
        deferred = {name for name, state, _ in checks if state == "skipped"}
        problems = []

        if vector["expect"] == "valid":
            if failed:
                problems.append(f"failed {sorted(failed)}")
            unproven = deferred - DEFERRABLE
            if unproven:
                problems.append(f"unproven {sorted(unproven)}")
        else:
            wanted = REASONS[vector["reason"]]
            if verdict(checks) != "invalid":
                problems.append(f"verdict {verdict(checks)}, not invalid")
            if wanted not in failed:
                problems.append(f"{wanted} did not fail")

        if engine is not None:
            theirs = product_agrees(engine, path)
            if theirs is None:
                problems.append("the product checker could not be run")
            else:
                compared += 1
                agreed += theirs == (vector["expect"] == "valid")
                if theirs != (vector["expect"] == "valid"):
                    problems.append(f"the product says {'valid' if theirs else 'invalid'}")

        failures += bool(problems)
        marker = "ok  " if not problems else "FAIL"
        note = "; ".join(problems) or (f"deferred {sorted(deferred)}" if deferred else "")
        print(f"{marker} {vector['file']:<32} {vector['expect']:<7} {note}".rstrip())

    print(f"{len(manifest['vectors']) - failures}/{len(manifest['vectors'])} vectors conform")
    if engine is not None:
        print(f"{agreed}/{compared} vectors agree with the product's own checker")
        failures += compared - agreed
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
