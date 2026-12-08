#!/usr/bin/env node
/**
 * Check one Reproducible Simulation Record. Uses only Node's standard library.
 *
 * This is a second implementation of rsr/1.0 and rsr/1.1. It is written from
 * `SPEC.md` and shares no code with `rsr_check.py`. Two implementations that agree
 * on every vector show that the specification is complete enough to implement.
 *
 * Usage: node rsr-check.mjs RECORD.json [--witness WITNESS.json] [--json]
 *
 * Exit status: 0 valid, 1 invalid, 2 unreadable, 3 unverified. `--witness` names a
 * JSON file holding the parsed form of the record's case, for a record that carries
 * the case as text alone.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const VERSIONS = ["1.0", "1.1"];
const RELEASE_FACTS = [
  "product", "version", "timestamp", "git_commit",
  "layers", "validation_summary", "file", "file_sha256",
];
const REQUIRED = ["rsr", "required.", "fingerprint", "case", "inputs"];

/** Escapes every character outside printable ASCII, as `SPEC.md` section 4 requires. */
function escapeString(value) {
  return JSON.stringify(value).replace(/[\u0080-\uffff]/g, (c) =>
    "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

/** Compares two strings by code point. This order differs from UTF-16 code unit order. */
function byCodePoint(a, b) {
  const left = [...a];
  const right = [...b];
  for (let i = 0; i < Math.min(left.length, right.length); i += 1) {
    const diff = left[i].codePointAt(0) - right[i].codePointAt(0);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

/** The canonical JSON text of a value, byte for byte, as `SPEC.md` section 4 defines it. */
export function canonical(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (Number.isInteger(value)) return String(value);
    if (value === 0) return "0";
    let text = value.toFixed(6).replace(/0+$/, "").replace(/\.$/, "");
    if (!text.includes(".")) return text;
    if (text.endsWith(".0")) return text.slice(0, -2);
    return text;
  }
  if (typeof value === "string") return escapeString(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value).sort(byCodePoint);
    return "{" + keys.map((k) => escapeString(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  throw new Error(`cannot canonicalise ${typeof value}`);
}

export function sha256(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function parseField(inputs, key) {
  const raw = inputs[key];
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw === "string") return JSON.parse(raw);
  return raw;
}

/** The structure the fingerprint covers, rebuilt from the record alone. */
function hashPayload(document, witness) {
  if (document.release) {
    const payload = {};
    for (const key of RELEASE_FACTS) {
      if (key in document.release) payload[key] = document.release[key];
    }
    return payload;
  }
  const inputs = document.inputs;
  let parsed = parseField(inputs, "case");
  if (parsed === null && witness !== undefined) parsed = witness;
  if (parsed === null && inputs.case_yaml) {
    throw new Error("the case is stored as text alone; needs a YAML parser or the manifest witness");
  }
  const image = String(inputs.solver_image || "");
  return {
    image: image === "unknown" ? "" : image,
    solver_version: String(inputs.solver_version || ""),
    solver_cert: String(inputs.solver_cert || ""),
    case: parsed === null ? {} : parsed,
    parameters: parseField(inputs, "parameters") || {},
    geometry: String(inputs.geometry || "").replace(/^sha256:/, ""),
    mesh_cache: String(inputs.mesh_cache || "none") || "none",
  };
}

function attestationBody(document, withSignature) {
  const body = {};
  for (const [key, value] of Object.entries(document)) {
    if (key !== "timestamps") body[key] = value;
  }
  if (!withSignature) delete body.signature;
  return body;
}

export function check(document, witness, base) {
  const checks = [];
  const add = (name, ok, detail = "", skipped = false) =>
    checks.push({ name, state: skipped ? "skipped" : ok ? "ok" : "failed", detail });

  const version = document.rsr;
  add("rsr", VERSIONS.includes(version), VERSIONS.includes(version) ? "" : `expected 1.0 or 1.1, got ${JSON.stringify(version)}`);

  if (document.release) {
    for (const key of ["product", "version", "file", "file_sha256"]) {
      add(`required.release.${key}`, Boolean(document.release[key]), document.release[key] ? "" : "absent");
    }
  } else {
    const inputs = document.inputs;
    if (!inputs || typeof inputs !== "object") {
      add("inputs", false, "absent or not an object");
      return checks;
    }
    add("required.inputs.solver_image", Boolean(inputs.solver_image), inputs.solver_image ? "" : "absent");
    const present = Boolean(inputs.case) || Boolean(inputs.case_yaml);
    add("required.inputs.case", present, present ? "" : "absent, and no case_yaml");
  }

  const stated = document.fingerprint;
  const wellFormed = typeof stated === "string" && stated.startsWith("sha256:") && stated.length === 71;
  add("fingerprint.format", wellFormed, wellFormed ? "" : `malformed: ${JSON.stringify(stated)}`);

  if (wellFormed) {
    let recomputed = null;
    try {
      recomputed = "sha256:" + sha256(canonical(hashPayload(document, witness)));
    } catch (error) {
      add("fingerprint", false, error.message, true);
    }
    if (recomputed !== null) {
      add("fingerprint", recomputed === stated, recomputed === stated ? "" : `record says ${stated}, its inputs give ${recomputed}`);
    }
  }

  const inputs = document.inputs;
  if (inputs && typeof inputs === "object" && inputs.case !== undefined && inputs.case !== null && inputs.case_yaml) {
    if (witness === undefined) {
      add("case", false, "needs a YAML parser or the manifest witness", true);
    } else {
      const fromField = parseField(inputs, "case");
      const agree = canonical(fromField) === canonical(witness);
      add("case", agree, agree ? "" : "inputs.case disagrees with inputs.case_yaml");
    }
  }

  const signature = document.signature;
  if (signature !== undefined && signature !== null) {
    if (typeof signature !== "object") {
      add("signature", false, "present but not an object");
    } else {
      add("signature.alg", signature.alg === "ed25519", signature.alg === "ed25519" ? "" : `unsupported alg ${JSON.stringify(signature.alg)}`);
      const raw = Buffer.from(String(signature.public_key || ""), "base64");
      add("signature.public_key", raw.length === 32, raw.length === 32 ? "" : `${raw.length} bytes; an Ed25519 key is 32`);
      if (raw.length === 32) {
        const derived = "ed25519:" + createHash("sha256").update(raw).digest("hex").slice(0, 16);
        add("signature.key_id", signature.key_id === derived,
          signature.key_id === derived ? "" : `block says ${JSON.stringify(signature.key_id)}, the key hashes to ${JSON.stringify(derived)}`);
      }
      const expected = "sha256:" + sha256(canonical(attestationBody(document, false)));
      add("signature.digest", signature.digest === expected,
        signature.digest === expected ? "" : `block says ${JSON.stringify(signature.digest)}, the record gives ${JSON.stringify(expected)}`);
      add("signature.value", false, "Ed25519 verification is not implemented in this checker", true);
    }
  }

  if (Array.isArray(document.timestamps) && document.timestamps.length > 0) {
    const expected = "sha256:" + sha256(canonical(attestationBody(document, true)));
    document.timestamps.forEach((entry, index) => {
      const digest = entry && typeof entry === "object" ? entry.digest : undefined;
      add(`timestamps[${index}].digest`, digest === expected,
        digest === expected ? "" : `entry says ${JSON.stringify(digest)}, the record gives ${JSON.stringify(expected)}`);
    });
    document.timestamps.forEach((entry, index) => {
      if (!entry || typeof entry !== "object") return;
      try {
        const result = timestampChain(entry, canonical(attestationBody(document, true)));
        add(`timestamps[${index}].chain`, result.ok, result.detail);
      } catch (error) {
        add(`timestamps[${index}].chain`, false, error.message, true);
      }
    });
  }

  if (document.release && base) {
    // The record's bytes must match the file it names, because the file can be replaced.
    const named = String(document.release.file || "");
    if (named) {
      let raw = null;
      try {
        raw = readFileSync(join(base, named));
      } catch {
        raw = null;
      }
      if (raw !== null) {
        const actual = "sha256:" + createHash("sha256").update(raw).digest("hex");
        add("release.bytes", actual === document.release.file_sha256,
          actual === document.release.file_sha256
            ? ""
            : `${named} hashes to ${actual}, the record says ${document.release.file_sha256}`);
      }
    }
  }

  return checks;
}

/** Verify one RFC 3161 token with OpenSSL. Throws when OpenSSL is not installed. */
function timestampChain(entry, payloadText) {
  const run = (args, cwd) => {
    try {
      return {
        ok: true,
        out: execFileSync("openssl", args, { cwd, stdio: ["ignore", "pipe", "pipe"] }),
      };
    } catch (error) {
      if (error.code === "ENOENT") throw new Error("no openssl on PATH; SPEC.md section 7 gives the command");
      return { ok: false, out: error.stdout ?? Buffer.alloc(0) };
    }
  };

  let response;
  try {
    response = Buffer.from(String(entry.response || ""), "base64");
  } catch {
    return { ok: false, detail: "the token is not base64" };
  }

  const work = mkdtempSync(join(tmpdir(), "rsr-"));
  writeFileSync(join(work, "response.der"), response);
  writeFileSync(join(work, "payload.bin"), payloadText, "utf8");

  if (!run(["ts", "-reply", "-in", "response.der", "-token_out", "-out", "token.der"], work).ok) {
    return { ok: false, detail: "the token is not an RFC 3161 response" };
  }
  if (!run(["pkcs7", "-inform", "DER", "-in", "token.der", "-print_certs", "-out", "certs.pem"], work).ok) {
    return { ok: false, detail: "the token carries no certificate" };
  }
  const verified = run(
    ["ts", "-verify", "-in", "response.der", "-data", "payload.bin", "-CAfile", "certs.pem"], work);
  if (!verified.ok) {
    return { ok: false, detail: "the token does not verify against the certificates it carries" };
  }

  const pems = readFileSync(join(work, "certs.pem"), "utf8");
  const blocks = pems.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
  const digests = blocks.map((pem, index) => {
    const file = join(work, `cert${index}.pem`);
    writeFileSync(file, pem);
    const der = run(["x509", "-in", file, "-outform", "DER"], work).out;
    return createHash("sha256").update(der).digest("hex");
  });
  const stated = String(entry.certificate_sha256 || "");
  if (!digests.includes(stated)) {
    return { ok: false, detail: `the record pins ${stated}, and the token carries ${JSON.stringify(digests)}` };
  }
  return { ok: true, detail: "" };
}

const isRequired = (name) => REQUIRED.some((prefix) => name === prefix || name.startsWith(prefix));

export function verdict(checks) {
  if (checks.some((c) => c.state === "failed")) return "invalid";
  if (checks.some((c) => c.state === "skipped" && isRequired(c.name))) return "unverified";
  return "valid";
}

function main(argv) {
  const args = argv.slice(2);
  const asJson = args.includes("--json");
  const witnessAt = args.indexOf("--witness");
  let witness;
  if (witnessAt !== -1) {
    witness = JSON.parse(readFileSync(args[witnessAt + 1], "utf8"));
  }
  const positional = args.filter((a, i) => !a.startsWith("--") && (witnessAt === -1 || i !== witnessAt + 1));
  if (positional.length !== 1) {
    console.error("usage: node rsr-check.mjs RECORD.json [--witness WITNESS.json] [--json]");
    return 2;
  }

  let document;
  try {
    document = JSON.parse(readFileSync(positional[0], "utf8"));
  } catch (error) {
    console.error(`${positional[0]}: cannot read a record (${error.message})`);
    return 2;
  }

  const checks = check(document, witness, dirname(positional[0]));
  const state = verdict(checks);
  if (asJson) {
    console.log(JSON.stringify({ file: positional[0], verdict: state, checks }, null, 2));
  } else {
    console.log(positional[0]);
    const width = Math.max(...checks.map((c) => c.name.length));
    for (const c of checks) {
      console.log(`  ${c.state.padEnd(8)}${c.name.padEnd(width)}  ${c.detail}`.trimEnd());
    }
    console.log(state);
  }
  return { valid: 0, invalid: 1, unverified: 3 }[state];
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exit(main(process.argv));
}
