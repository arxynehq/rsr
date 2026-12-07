# RSR 1.1 — Reproducible Simulation Record

Status: published, 1.1. 1.0 remains published and valid forever.

A record may be read and written without permission. This document, the schemas and
the vectors are MIT-licensed: use them in your own product, including one you sell.

## 1. What a record answers

A record answers one question: **were these the inputs that produced this
result?** It carries the inputs verbatim and a SHA256 over them. A reader
recomputes that hash from the record alone, with no network, no container and no
copy of the software that wrote it.

It does **not** answer whether the physics is right. That is what reference
cases are for. A bare record also does not say who wrote it or when; a signature
adds the key holder, a timestamp adds the time, and neither is claimed until the
block is present.

## 2. Conformance language

A document that claims to be a conforming implementation:

- SHOULD validate the document against the published schema before the checks
  below: the schema carries the field rules, this section the verdicts;
- MUST refuse a `rsr` value other than `1.0` or `1.1`;
- MUST reject a record whose fingerprint does not match its inputs;
- MUST reject a record whose `inputs.case` and `inputs.case_yaml` describe
  different runs when both are present;
- MUST, when a `signature` block is present, reject a record whose signature
  digest, key id or signature bytes do not verify;
- MUST, when `timestamps` is present, reject a record whose entry digest does
  not match the record;
- SHOULD verify the RFC 3161 token chain as section 7 describes, and say so when
  it does not;
- MUST NOT report a record as valid on the strength of the result block.

## 3. The document

A record is a JSON object. Two shapes are defined.

### 3.1 A run record

| Field | Required | Meaning |
|---|---|---|
| `rsr` | yes | `"1.0"` or `"1.1"` |
| `fingerprint` | yes | `"sha256:"` and 64 lowercase hex characters |
| `inputs` | yes | the object in section 5 |
| `run` | carried | `id`, `product`, `domain`, `solver`, `timestamp` — identity, never hashed |
| `result` | carried | `kpis` and `scalars` as the product returned them — evidence, never hashed |
| `recorded` | carried | wall-clock fields for readers |

A schema requires `rsr`, `fingerprint` and one of `inputs` or `release`. Every
other field is carried for the reader: a record that proves its inputs is valid
with no `run`, no `result` and no `recorded`, and a checker must not demand what
the format does not.

`inputs.solver_image` is required, and at least one of `inputs.case` or
`inputs.case_yaml`. Everything else in `inputs` is optional: a run may have no
parameters, no geometry, no certificate, and the fingerprint treats absent and
empty alike so that an archived record keeps verifying.

`inputs.case` is the parsed case as canonical JSON, stored as a string. It
exists so that checking needs only a JSON parser: YAML implementations disagree
about scalars, and a checker must not have to choose one. `inputs.case_yaml` is
the case text as the user wrote it, kept for a reader.

### 3.2 A release record

A `release` object replaces `inputs`, and `product`, `version`, `timestamp`,
`file` and `file_sha256` are required. Its fingerprint covers `product`,
`version`, `timestamp`, `git_commit`, `layers`, `validation_summary`, `file` and
`file_sha256`, with absent keys omitted. The same signature and timestamp blocks
apply.

### 3.3 Versioning

1.0 never changes again. 1.1 is additive: two optional blocks, no field moved,
no fingerprint changed. A 1.0 record that gains a signature or a timestamp MUST
be relabelled `1.1`, because a 1.0 checker refuses blocks it does not know
about, which is the honest outcome.

A future version that changes what the fingerprint covers breaks every archived
record, so it requires a new `rsr` value and a migration ruling; it can never be
done inside 1.1.

## 4. Canonical JSON

Two implementations must serialise one value to one byte string, or a valid
record looks tampered with. The canonical form is:

1. object keys sorted ascending **by Unicode code point**, not by UTF-16 code
   unit. The two orders differ for a key above U+FFFF beside one between
   U+E000 and U+FFFF, and the vectors include that pair;
2. no whitespace between tokens, and no trailing newline;
3. a number written as follows: an integer as its digits; otherwise to 6 decimal
   places, then trailing zeros stripped, then a trailing `.` stripped; `-0` and
   `0` both become `0`;
4. every character outside printable ASCII escaped as `\uXXXX` with lowercase
   hex digits, and a character above U+FFFF as its two surrogate escapes. This
   is the escaping `json.dumps` produces in Python; a JavaScript implementation
   must add it, because `JSON.stringify` leaves such characters literal;
5. `"`, `\` and the control characters escaped as JSON requires, `/` not
   escaped, and a non-ASCII key escaped by the same rule as a value;
6. `null` written as `null`.

The hash is `sha256:` followed by the lowercase hex SHA256 of the UTF-8 bytes of
that text.

Closed source needs no special case; this is an ordinary JSON serialiser with
three rules about floats, escapes and key order.

## 5. The fingerprint

Build this object from the record, then hash its canonical text:

```json
{
  "image": "inputs.solver_image",
  "solver_version": "inputs.solver_version",
  "solver_cert": "inputs.solver_cert",
  "case": "inputs.case, parsed",
  "parameters": "inputs.parameters, parsed",
  "geometry": "inputs.geometry, without its sha256: prefix",
  "mesh_cache": "inputs.mesh_cache"
}
```

Absent rules, each of which exists so that a record written before a field was
added still verifies:

- `image`: absent, `null` or the string `"unknown"` all become `""`;
- `solver_version`, `solver_cert`: absent or null become `""`;
- `case`: `inputs.case` parsed; when absent, the parsed form of
  `inputs.case_yaml`; when both are absent, `{}`. A parsed case that is not an
  object is wrapped as `{"case": <value>}`; text that cannot be parsed at all
  becomes `{"raw_case_yaml": <text>}`;
- `parameters`: absent becomes `{}`;
- `geometry`: absent becomes `""`, and a leading `sha256:` is removed because
  the field names a digest, not a scheme;
- `mesh_cache`: absent or empty becomes the string `"none"`.

The result is outside the fingerprint on purpose: two correct runs of one
configuration can differ in the last digits of a KPI, while the inputs are fixed
bytes and fixed values.

## 6. Signatures

A `signature` block signs the record's identity. It is Ed25519 and nothing else
in 1.1.

| Field | Meaning |
|---|---|
| `alg` | `"ed25519"`, and the only value the schema accepts |
| `public_key` | the 32 raw key bytes, base64 |
| `key_id` | `"ed25519:"` and the first 16 hex characters of SHA256 of those 32 bytes |
| `digest` | `signature.digest`, defined below |
| `value` | the 64-byte Ed25519 signature, base64 |
| `signed_at` | an ISO-8601 time; metadata, not covered by any digest |

The signed digest is `sha256:` plus the SHA256 of the canonical text of the
record **with `signature` and `timestamps` removed**. The signature is over the
32 digest bytes, not over the JSON text, so a checker can verify without knowing
which canonicaliser the writer used.

`key_id` names a key; it does not vouch for it. Only `--expect-key`-style policy
does that, and it belongs to the checker, not to the format.

## 7. Timestamps

A `timestamps` array holds RFC 3161 tokens. Each entry has `kind` (`"rfc3161"`),
`url` (the service that issued it), `digest`, `time`, `certificate_sha256`,
`issued_by` (the certificate's name, for a reader) and `response` (the DER
token, base64).

The timestamped digest is `sha256:` plus the SHA256 of the canonical text of the
record with `timestamps` removed — **including the signature when one is
present**. Sign first, timestamp last: signing again afterwards changes the
payload, and a checker must report the timestamp as stale rather than verify it
against different bytes.

To verify a token, in four commands:

```sh
base64 -d token.b64 > response.der                          # the response field
printf '%s' '<canonical payload>' > payload.bin             # the text section 7 defines
openssl ts -reply -in response.der -token_out -out token.der
openssl pkcs7 -inform DER -in token.der -print_certs -out certs.pem
openssl ts -verify -in response.der -data payload.bin -CAfile certs.pem
```

`Verification: OK` means the token is intact and was signed by one of the
certificates it carries. Trust on a stranger's record comes from the next step,
not from a bundle on your machine: the certificate the record pins as
`certificate_sha256` must be one of those certificates, and it must carry the
timeStamping extended key usage. Both checkers in this repository do exactly
that when OpenSSL is installed.

## 8. Checking a record

1. Refuse any `rsr` other than `1.0` or `1.1`.
2. Require `inputs.solver_image` and one of `inputs.case` / `inputs.case_yaml`,
   or for a release record the four required release facts.
3. Rebuild the payload of section 5, canonically serialise it, hash it, and
   compare with `fingerprint`.
4. When both `inputs.case` and `inputs.case_yaml` are present, parse the text and
   confirm its canonical form equals `inputs.case`.
5. When `signature` is present, rebuild the signed digest, compare it with
   `signature.digest`, derive `key_id` from `public_key`, and verify the
   signature bytes over the digest.
6. For each timestamp, rebuild the timestamped digest and compare.
7. Report every check by name. A verdict of "tampered" without the field that
   failed teaches the reader nothing.

A checker that cannot perform a step MUST say so. It MUST NOT report the record
as valid on the strength of the steps it could run.

## 9. Conformance suite

`vectors/manifest.json` lists every vector, the verdict it expects, and for an
invalid record the reason it must fail for. A vector that fails for a different
reason does not prove the rule it was written for, so the suites assert the
reason, not merely the rejection.

```sh
python3 conformance.py            # the Python implementation
node js/conformance.mjs           # the JavaScript implementation
```

Both must print `15/15 vectors conform`. The two share no code, which is the
point: a format is implementable when two independent implementations agree on
every vector. `--arxyne` additionally runs the product's own checker and
requires the same verdict on every vector, so the product is held to the
standard rather than the standard to the product.

The negative vectors are derived from a published record by one stated mutation
each: a changed case value, an unknown version, a removed required field, a case
that disagrees with its text, a broken signature digest, a broken timestamp
digest, a TSA token with one byte changed, and a release record whose file was
replaced beside it.

A checker may defer two checks and stay honest: verifying signature bytes needs
an Ed25519 library, and the RFC 3161 chain needs OpenSSL. A deferred check is
reported as skipped, and the record is then `unverified`, never `valid`.

`vectors/canonical-payloads.json` holds the canonical text of each vector's
hashed payload, so an implementation that disagrees can diff bytes instead of
guessing which rule it broke.

## 10. Change control

- A new vector is added with the rule it tests and the reason it must fail.
- A change that can make an already-published record fail is a new version, not
  a correction.
- A change to prose only — a clearer sentence about an unchanged rule — is a
  patch.
