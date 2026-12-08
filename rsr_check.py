#!/usr/bin/env python3
"""Check one Reproducible Simulation Record.

    rsr_check.py RECORD.json [--json]

Exit status: 0 valid, 1 invalid, 2 the file is not a readable record, 3 unverified.
A record is unverified when a check cannot run here. The fingerprint is computed
from `inputs.case`, so a record that carries its case as text alone needs a YAML
parser, or the parsed case in `vectors/manifest.json`.

This implementation uses the Python standard library only and imports nothing
from Arxyne. Read it as a worked example of `rsr/1.1` from `SPEC.md`.

What it checks: the version, the required fields, the fingerprint, and that the
case text and the hashed case describe one run. A signed record has its digest,
key id and signature checked. A record with timestamps has each digest checked.
Verifying the signature bytes needs an Ed25519 library; without one that check is
skipped and the record is unverified.

The RFC 3161 chain is verified with OpenSSL when it is on the path. The token must
verify against the certificates it carries, and the certificate the record pins
must be one of them. Without OpenSSL the check is skipped, and the command to run
by hand is in `SPEC.md`, section 7.

A record proves its inputs, not the physics. Reference cases cover the physics.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

VERSIONS = ("1.0", "1.1")
RELEASE_FACTS = (
    "product",
    "version",
    "timestamp",
    "git_commit",
    "layers",
    "validation_summary",
    "file",
    "file_sha256",
)

#: The checks whose absence leaves the record's integrity unproven. Everything
#: else proves an identity or contacts a service, and a small checker may defer it.
REQUIRED = ("rsr", "required.", "fingerprint", "case", "inputs")


class Unverifiable(Exception):
    """The fingerprint cannot be rebuilt here. The message gives the reason."""


def canonical(value) -> str:
    """The canonical JSON text of a value, byte for byte as `SPEC.md` section 4 defines it.

    Keys sort by code point. There is no whitespace. A float has six decimal places
    with trailing zeros removed, and a whole number is written as an integer. Every
    character outside printable ASCII is escaped.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value == 0:
            return "0"
        text = f"{value:.6f}".rstrip("0").rstrip(".")
        if "." not in text:
            return text
        if text.endswith(".0"):
            return text[:-2]
        return text
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, dict):
        return "{" + ",".join(f"{json.dumps(str(k))}:{canonical(v)}" for k, v in sorted(value.items())) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    return json.dumps(str(value))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_field(inputs: dict, key: str):
    """A canonical-JSON field, read as data. The field may hold an object or its text."""
    raw = inputs.get(key)
    if raw in (None, ""):
        return None
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        return json.loads(raw)
    raise ValueError(f"inputs.{key} must be an object or a JSON string")


def case_from_text(text: str):
    """Parse a case's YAML the way the writer parsed it. Needs a YAML parser."""
    try:
        import yaml
    except ImportError as exc:
        raise Unverifiable("no YAML parser installed; pass the manifest witness") from exc
    parsed = yaml.safe_load(text)
    return parsed if isinstance(parsed, dict) else {"case": parsed}


def hash_payload(document: dict, witness=None) -> dict:
    """The structure the fingerprint covers, rebuilt from the record alone.

    ``witness`` is the parsed form of ``inputs.case_yaml``, supplied by a caller
    that has a YAML parser, or by the vector manifest. The format stores the
    parsed case as ``inputs.case`` precisely so a checker needs no YAML; the
    witness serves only records written before that field existed.
    """
    if "release" in document:
        release = document["release"]
        return {key: release[key] for key in RELEASE_FACTS if key in release}
    inputs = document["inputs"]
    case = parse_field(inputs, "case")
    if case is None and witness is None and inputs.get("case_yaml"):
        witness = case_from_text(str(inputs["case_yaml"]))
    if case is None:
        case = witness
    image = str(inputs.get("solver_image") or "")
    return {
        "image": "" if image == "unknown" else image,
        "solver_version": str(inputs.get("solver_version") or ""),
        "solver_cert": str(inputs.get("solver_cert") or ""),
        "case": case if case is not None else {},
        "parameters": parse_field(inputs, "parameters") or {},
        "geometry": str(inputs.get("geometry") or "").removeprefix("sha256:"),
        "mesh_cache": str(inputs.get("mesh_cache") or "none") or "none",
    }


def attestation_body(document: dict, *, with_signature: bool) -> dict:
    body = {k: v for k, v in document.items() if k != "timestamps"}
    if not with_signature:
        body.pop("signature", None)
    return body


def ed25519_verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Verify an Ed25519 signature. Raises LookupError when no implementation is installed."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise LookupError("no Ed25519 implementation installed") from exc
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature:
        return False
    return True


def timestamp_chain(entry: dict, payload_text: str) -> tuple[bool, str]:
    """Verify one RFC 3161 token with OpenSSL. Returns (ok, detail).

    The token is checked against the certificates it carries. The certificate the
    record pins must be one of them. Trust comes from that pin, not from a
    certificate bundle on the checking machine.
    """
    openssl = shutil.which("openssl")
    if not openssl:
        raise LookupError("no openssl on PATH; SPEC.md section 7 gives the command")
    try:
        response = base64.b64decode(str(entry.get("response") or ""), validate=True)
    except (binascii.Error, ValueError) as exc:
        return False, f"the token is not base64 ({exc})"

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "response.der").write_bytes(response)
        (work / "payload.bin").write_bytes(payload_text.encode("utf-8"))
        done = subprocess.run(
            [openssl, "ts", "-reply", "-in", "response.der", "-token_out", "-out", "token.der"],
            cwd=work, capture_output=True, text=True,
        )
        if done.returncode != 0:
            return False, "the token is not an RFC 3161 response"
        done = subprocess.run(
            [openssl, "pkcs7", "-inform", "DER", "-in", "token.der", "-print_certs", "-out", "certs.pem"],
            cwd=work, capture_output=True, text=True,
        )
        if done.returncode != 0 or not (work / "certs.pem").is_file():
            return False, "the token carries no certificate"
        done = subprocess.run(
            [openssl, "ts", "-verify", "-in", "response.der", "-data", "payload.bin", "-CAfile", "certs.pem"],
            cwd=work, capture_output=True, text=True,
        )
        if done.returncode != 0:
            return False, "the token does not verify against the certificates it carries"

        pems = (work / "certs.pem").read_text(encoding="utf-8", errors="replace")
        digests = []
        for index, pem in enumerate(re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pems, re.S)):
            cert = work / f"cert{index}.pem"
            cert.write_text(pem, encoding="utf-8")
            der = subprocess.run(
                [openssl, "x509", "-in", str(cert), "-outform", "DER"], cwd=work, capture_output=True
            ).stdout
            digests.append(hashlib.sha256(der).hexdigest())
    stated = str(entry.get("certificate_sha256") or "")
    if stated not in digests:
        return False, f"the record pins {stated}, and the token carries {digests}"
    return True, ""


def check(document: dict, witness=None, base: Path | None = None) -> list[tuple[str, str, str]]:
    """Every check as ``(name, state, detail)``. State is ok, failed or skipped."""
    checks: list[tuple[str, str, str]] = []

    def add(name: str, ok: bool, detail: str = "", skipped: bool = False) -> None:
        checks.append((name, "skipped" if skipped else ("ok" if ok else "failed"), detail))

    version = document.get("rsr")
    add("rsr", version in VERSIONS, "" if version in VERSIONS else f"expected 1.0 or 1.1, got {version!r}")

    if "release" in document:
        release = document["release"]
        for key in ("product", "version", "file", "file_sha256"):
            add(f"required.release.{key}", bool(release.get(key)), "" if release.get(key) else "absent")
    else:
        inputs = document.get("inputs")
        if not isinstance(inputs, dict):
            add("inputs", False, "absent or not an object")
            return checks
        add("required.inputs.solver_image", bool(inputs.get("solver_image")),
            "" if inputs.get("solver_image") else "absent")
        present = bool(inputs.get("case")) or bool(inputs.get("case_yaml"))
        add("required.inputs.case", present, "" if present else "absent, and no case_yaml")

    stated = document.get("fingerprint")
    well_formed = isinstance(stated, str) and stated.startswith("sha256:") and len(stated) == 71
    add("fingerprint.format", well_formed, "" if well_formed else f"malformed: {stated!r}")

    if well_formed:
        try:
            recomputed = "sha256:" + sha256_text(canonical(hash_payload(document, witness)))
        except Unverifiable as exc:
            add("fingerprint", False, str(exc), skipped=True)
        except ValueError as exc:
            add("fingerprint", False, str(exc))
        else:
            add("fingerprint", recomputed == stated,
                "" if recomputed == stated else f"record says {stated}, its inputs give {recomputed}")

    inputs = document.get("inputs")
    if isinstance(inputs, dict) and inputs.get("case") is not None and inputs.get("case_yaml"):
        if witness is None:
            try:
                witness = case_from_text(str(inputs["case_yaml"]))
            except Unverifiable:
                witness = None
        if witness is None:
            add("case", False, "needs a YAML parser or the manifest witness", skipped=True)
        else:
            from_field = parse_field(inputs, "case")
            add("case", canonical(from_field) == canonical(witness),
                "" if canonical(from_field) == canonical(witness)
                else "inputs.case disagrees with inputs.case_yaml")

    signature = document.get("signature")
    if signature is not None:
        if not isinstance(signature, dict):
            add("signature", False, "present but not an object")
        else:
            add("signature.alg", signature.get("alg") == "ed25519",
                "" if signature.get("alg") == "ed25519" else f"unsupported alg {signature.get('alg')!r}")
            raw = None
            try:
                raw = base64.b64decode(str(signature.get("public_key") or ""), validate=True)
            except (binascii.Error, ValueError) as exc:
                add("signature.public_key", False, f"not base64 ({exc})")
            else:
                add("signature.public_key", len(raw) == 32,
                    "" if len(raw) == 32 else f"{len(raw)} bytes; an Ed25519 key is 32")
            if raw is not None and len(raw) == 32:
                derived = "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]
                stated_id = signature.get("key_id")
                add("signature.key_id", stated_id == derived,
                    "" if stated_id == derived else f"block says {stated_id!r}, the key hashes to {derived!r}")

            expected = "sha256:" + sha256_text(canonical(attestation_body(document, with_signature=False)))
            stated_digest = signature.get("digest")
            add("signature.digest", stated_digest == expected,
                "" if stated_digest == expected else f"block says {stated_digest!r}, the record gives {expected!r}")

            try:
                value = base64.b64decode(str(signature.get("value") or ""), validate=True)
            except (binascii.Error, ValueError) as exc:
                add("signature.value", False, f"not base64 ({exc})")
            else:
                if len(value) != 64:
                    add("signature.value", False, f"{len(value)} bytes; an Ed25519 signature is 64")
                elif raw is None or len(raw) != 32:
                    add("signature.value", False, "no usable public key")
                else:
                    try:
                        ok = ed25519_verify(raw, value, bytes.fromhex(expected.removeprefix("sha256:")))
                    except LookupError as exc:
                        add("signature.value", False, str(exc), skipped=True)
                    else:
                        add("signature.value", ok,
                            "" if ok else "does not verify against the record and its stated key")

    timestamps = document.get("timestamps")
    if timestamps:
        expected = "sha256:" + sha256_text(canonical(attestation_body(document, with_signature=True)))
        for index, entry in enumerate(timestamps):
            stated_digest = entry.get("digest") if isinstance(entry, dict) else None
            add(f"timestamps[{index}].digest", stated_digest == expected,
                "" if stated_digest == expected
                else f"entry says {stated_digest!r}, the record gives {expected!r}")
        for index, entry in enumerate(timestamps):
            if not isinstance(entry, dict):
                continue
            try:
                ok, detail = timestamp_chain(entry, canonical(attestation_body(document, with_signature=True)))
            except LookupError as exc:
                add(f"timestamps[{index}].chain", False, str(exc), skipped=True)
            else:
                add(f"timestamps[{index}].chain", ok, detail)

    release = document.get("release")
    if isinstance(release, dict):
        # A release record names a file. The file may sit beside the record. If it
        # is absent, the check is skipped, because a record can travel on its own.
        # If it is present, its bytes must match the record, because a record can be
        # intact while the file beside it was replaced.
        beside = (base or Path.cwd()) / str(release.get("file") or "")
        if beside.is_file():
            actual = "sha256:" + hashlib.sha256(beside.read_bytes()).hexdigest()
            add("release.bytes", actual == release.get("file_sha256"),
                "" if actual == release.get("file_sha256")
                else f"{beside.name} hashes to {actual}, the record says {release.get('file_sha256')}")

    return checks


def is_required(name: str) -> bool:
    return any(name == prefix or name.startswith(prefix) for prefix in REQUIRED)


def verdict(checks: list[tuple[str, str, str]]) -> str:
    """Return ``valid``, ``invalid`` or ``unverified``."""
    if any(state == "failed" for _, state, _ in checks):
        return "invalid"
    if any(state == "skipped" and is_required(name) for name, state, _ in checks):
        return "unverified"
    return "valid"


def report(path: Path, checks: list[tuple[str, str, str]], state: str) -> None:
    print(f"{path}")
    width = max(len(name) for name, _, _ in checks)
    for name, check_state, detail in checks:
        print(f"  {check_state:<8}{name:<{width}}  {detail}".rstrip())
    print(state)


def main(argv: list[str]) -> int:
    as_json = "--json" in argv
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        print("Check one Reproducible Simulation Record without Arxyne installed.", file=sys.stderr)
        print("usage: rsr_check.py RECORD.json [--json]", file=sys.stderr)
        return 2

    path = Path(args[0])
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"{path}: cannot read a record ({exc})", file=sys.stderr)
        return 2
    if not isinstance(document, dict):
        print(f"{path}: a record is a JSON object", file=sys.stderr)
        return 2

    checks = check(document, base=path.parent)
    state = verdict(checks)
    if as_json:
        print(json.dumps({
            "file": str(path),
            "verdict": state,
            "checks": [{"name": n, "state": s, "detail": d} for n, s, d in checks],
        }, indent=2))
    else:
        report(path, checks, state)
    return {"valid": 0, "invalid": 1, "unverified": 3}[state]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
