# RSR — the Reproducible Simulation Record

Someone sends you a simulation result and a `.json` file. The file is how you check
the result without trusting the person who sent it.

A record holds the inputs a run was given, a SHA256 over those inputs, and the result
beside it. Recompute the hash and you know whether the inputs changed after the run
was written — with no network, no container, and nothing installed from us.

## If someone sent you a record

```sh
git clone https://github.com/arxynehq/rsr
cd rsr
python3 rsr_check.py the-record.json
```

It prints every check by name, and exits non-zero when the record does not hold.
Python's standard library is all it needs; there is nothing to install. Add `--json`
for a machine-readable answer.

A signed or timestamped record is checked by the same command: the signature against
the key the record names, the timestamp against the certificate the record pins. No
account, no service, no network.

## If you write software that reads records

- `SPEC.md` — the format: canonical JSON, the hash payload, the two optional claims.
- `schema/` — the JSON schemas, for the validator you already have.
- `vectors/` — 15 records, each with the verdict it must reach.
- `rsr_check.py` and `js/rsr-check.mjs` — two checkers that share no code. Read one as
  a worked example in Python, the other in JavaScript.

Check your implementation against the same records:

```sh
python3 conformance.py
node js/conformance.mjs
```

A record that must fail names the check that must fail, so a checker that rejects
everything cannot pass. `vectors/canonical-payloads.json` holds the exact bytes each
record hashes, so a disagreement is a diff rather than an argument.

## What a record proves

- These inputs are the inputs the fingerprint covers.
- Nobody changed the record after it was written.
- Any named key signed it, and any named timestamp service saw it, at the time stated.

It does not prove the physics is right. Reference cases do that; a file check cannot.

## Versions

`rsr/1.1` is current. `rsr/1.0` stays published and keeps verifying: 1.1 adds two
optional blocks and moves no field. A checker refuses a version it does not implement
rather than guess at it.

The record format is also documented at [docs.arxyne.com/rsr](https://docs.arxyne.com/rsr/),
which is where every record's schema identifies itself.

## Licence

MIT. Use it in your own product, including one you sell.
