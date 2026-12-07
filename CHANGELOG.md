# Changelog

## 1.1 — 2026-12-02

- A record can carry a `signature` block: Ed25519 over the SHA256 of the record
  without the signature and timestamps.
- A record can carry a `timestamps` array: RFC 3161 tokens over the record,
  including the signature when one is present.
- 1.0 records stay valid; 1.1 adds two optional blocks and moves no field.

## 1.0 — 2026-11-11

- First published format: a run record, its inputs, and the SHA256 fingerprint
  over them.
