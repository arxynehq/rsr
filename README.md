# RSR, the Reproducible Simulation Record

Every simulation run, on one record: what was modelled, which solver, what came out.

A record holds the inputs a run was given, a SHA256 fingerprint over those inputs, and the
result beside them. Anyone can recompute the fingerprint and see whether the inputs changed
after the run was written. No network, no container, and nothing to install from us.

## Check a record

```sh
git clone https://github.com/arxynehq/rsr
cd rsr
python3 rsr_check.py the-record.json
```

The checker prints each check by name. It exits 0 when the record is valid, 1 when it is
invalid, 3 when it cannot be verified on your machine, and 2 when the file is not a readable
record. Add `--json` for a machine-readable result.

A check that cannot run on your machine is reported as skipped. The verdict is then
`unverified`, never `valid`.

Two checks need a library. The rest run with the Python standard library alone.

- A record that carries its case as YAML text needs `pyyaml` to compare that text with the
  hashed inputs. Most records from a run do.
- A signed record needs `cryptography` to verify the signature. Without it, the key id and
  digest are still checked.

```sh
pip install pyyaml cryptography
```

A timestamp needs `openssl` on the PATH. Without it, the timestamp chain is skipped and the
record is `unverified`.

## Build a checker

- `SPEC.md`: the format, the canonical JSON, the fingerprint, and the two optional blocks.
- `schema/`: the JSON schemas for `rsr/1.0` and `rsr/1.1`.
- `vectors/`: 15 records, each with the verdict it must reach.
- `rsr_check.py` and `js/rsr-check.mjs`: two checkers that share no code. Read either as a
  worked example.

Test your checker against the same records:

```sh
python3 conformance.py
node js/conformance.mjs
```

Each record that must fail names the check that must fail. A checker that rejects everything
does not pass. `vectors/canonical-payloads.json` holds the exact bytes each record hashes, so
a disagreement shows as a diff.

## What a record proves

- The inputs are the ones the fingerprint covers.
- The record has not changed since it was written.
- A named key signed it, and a named timestamp service saw it, at the time stated.

A record does not prove the physics is right. Reference cases do that.

## Versions

`rsr/1.1` is current. `rsr/1.0` stays published and keeps verifying. `rsr/1.1` adds two
optional blocks and moves no field. A checker refuses a version it does not implement.

The format is also documented at [docs.arxyne.com/rsr](https://docs.arxyne.com/rsr/).

## Licence

MIT. Use it in your own product, including one you sell.
