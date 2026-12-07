# RSR — the Reproducible Simulation Record

A published format for one question a simulation buyer is entitled to ask: were
these the inputs that produced this result? A record carries the inputs verbatim
and a SHA256 over them, so the answer can be recomputed from the file alone,
with no network, no container and no copy of the software that wrote it.

This repository is the standard's home: the specification, the two JSON schemas,
the conformance vectors and two independent implementations that share no code.
It is not the product. The product that writes these records is
[Arxyne](https://github.com/arxynehq/arxyne), which publishes the same schemas
at [docs.arxyne.com/rsr](https://docs.arxyne.com/rsr/).

## What is here

| Path | What it is |
|---|---|
| [SPEC.md](SPEC.md) | the normative specification, rsr/1.0 and rsr/1.1 |
| `schema/1.0.json`, `schema/1.1.json` | the published schemas |
| `vectors/` | 15 conformance vectors: every one with an expected verdict and reason |
| `rsr_check.py` | a record checker in Python's standard library, one file, no dependencies |
| `conformance.py` | runs every vector through the Python checker |
| `js/rsr-check.mjs` | a second implementation in JavaScript, standard library only |
| `js/conformance.mjs` | runs every vector through the JavaScript implementation |
| `sync.py` | copies the published schemas from the product checkout, or checks the copies |

## Running the suite

```sh
python3 conformance.py
node js/conformance.mjs
```

Both must print `15/15 vectors conform`. Before publishing, `python3 sync.py --check`
confirms the schema copies here are byte-identical to the ones Arxyne publishes.

To hold the product to the standard, run the product's own checker over the same
vectors and require the same verdict:

```sh
python3 conformance.py --arxyne arxyne
``` The suites assert not only each vector's
verdict but the reason it fails for: a record rejected for the wrong reason
proves nothing.

## Verifying a record without the suite

```sh
python3 rsr_check.py my-run-record.json
```

Exit status 0 when it verifies, 1 when the record is invalid, 3 when the
checker cannot judge it (a case stored as text alone needs a YAML parser, and
verifying signature bytes needs an Ed25519 implementation). `--json` is for
scripts.

## Implementing the format

Read [SPEC.md](SPEC.md) section 4 first: canonical JSON is where a reimplementation
goes wrong. `vectors/canonical-payloads.json` holds the exact byte strings each
vector hashes, so an implementation that disagrees can diff bytes instead of
guessing.

## Licence

MIT. Copy the code, the schemas, the vectors and the specification text; the
format is only useful if anyone can implement it.
