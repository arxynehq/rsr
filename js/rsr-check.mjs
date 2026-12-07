#!/usr/bin/env node
/**
 * Check one Reproducible Simulation Record without any dependency.
 *
 * A second implementation of rsr/1.0 and rsr/1.1, written from the
 * specification and sharing no code with the Python reference. It exists to
 * prove the format is implementable by someone else: if two implementations
 * agree on every vector, the specification is doing its job.
 *
 * Usage: node rsr-check.mjs RECORD.json [--witness WITNESS.json] [--json]
 *
 * Exit 0 valid, 1 invalid, 2 unreadable, 3 unverified. `--witness` names a
 * JSON file holding the parsed form of the record's case, for a record that
 * carries the case as text alone.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const VERSIONS = ["1.0", "1.1"];
const RELEASE_FACTS = [
  "product", "version", "timestamp", "git_commit",
  "layers", "validation_summary", "file", "file_sha256",
];
const REQUIRED = ["rsr", "required.", "fingerprint", "case", "inputs"];

/** JSON escapes for everything outside printable ASCII, as the format requires. */
function escapeString(value) {
  return JSON.stringify(value).replace(/[\u0080-\uffff]/g, (c) =>
    "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

/** Compare two strings by code point, which differs from UTF-16 code unit order. */
function byCodePoint(a, b) {
  const left = [...a];
  const right = [...b];
  for (let i = 0; i < Math.min(left.length, right.length); i += 1) {
    const diff = left[i].codePointAt(0) - right[i].codePointAt(0);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

/** The canonical JSON text of a value, byte for byte as the format defines it. */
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

export function check(document, witness) {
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
    add("timestamps.chain", false, "the RFC 3161 chain needs OpenSSL; see the specification", true);
  }

  if (document.release) {
    add("release.file", false, "not checked here: this checker reads one file", true);
  }

  return checks;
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

  const checks = check(document, witness);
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
