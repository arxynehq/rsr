#!/usr/bin/env node
/**
 * Run every vector in the manifest through the JavaScript implementation.
 *
 * It applies the same expectations as `conformance.py`, so both implementations
 * must reach the same verdict on every record. A disagreement is a defect in
 * `SPEC.md` or in one of the implementations.
 *
 * Usage: node conformance.mjs
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { check, verdict } from "./rsr-check.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");

const REASONS = {
  "unsupported-version": "rsr",
  "missing-required": "required.inputs.solver_image",
  "fingerprint-mismatch": "fingerprint",
  "case-mismatch": "case",
  "signature-mismatch": "signature.digest",
  "timestamp-mismatch": "timestamps[0].digest",
  "timestamp-chain-mismatch": "timestamps[0].chain",
  "release-bytes-mismatch": "release.bytes",
};

/** Checks a partial implementation may skip. A skipped check leaves the record unverified. */
const DEFERRABLE = new Set(["timestamps[0].chain", "signature.value"]);

const manifest = JSON.parse(readFileSync(join(ROOT, "vectors", "manifest.json"), "utf8"));
let failures = 0;

for (const vector of manifest.vectors) {
  const document = JSON.parse(readFileSync(join(ROOT, "vectors", vector.file), "utf8"));
  const checks = check(document, vector.case_yaml_parsed, dirname(join(ROOT, "vectors", vector.file)));
  const failed = checks.filter((c) => c.state === "failed").map((c) => c.name);
  const deferred = checks.filter((c) => c.state === "skipped").map((c) => c.name);
  const problems = [];

  if (vector.expect === "valid") {
    if (failed.length) problems.push(`failed ${JSON.stringify(failed.sort())}`);
    const unproven = deferred.filter((name) => !DEFERRABLE.has(name));
    if (unproven.length) problems.push(`unproven ${JSON.stringify(unproven.sort())}`);
  } else {
    const wanted = REASONS[vector.reason];
    if (verdict(checks) !== "invalid") problems.push(`verdict ${verdict(checks)}, not invalid`);
    if (!failed.includes(wanted)) problems.push(`${wanted} did not fail`);
  }

  if (problems.length) failures += 1;
  const note = problems.join("; ") || (deferred.length ? `deferred ${JSON.stringify(deferred.sort())}` : "");
  console.log(`${problems.length ? "FAIL" : "ok  "} ${vector.file.padEnd(32)} ${vector.expect.padEnd(7)} ${note}`.trimEnd());
}

console.log(`${manifest.vectors.length - failures}/${manifest.vectors.length} vectors conform`);
process.exit(failures ? 1 : 0);
