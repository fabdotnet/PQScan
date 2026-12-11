# Changelog

## 0.9.0 - 2026-12-11

First public release.

- ML-KEM key exchange groups tested one by one: X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024.
- Server preference: PQ group chosen for a browser-like client, HelloRetryRequest to get PQ,
  classical-only clients still served.
- Classical groups (X25519, X448, NIST curves, FFDHE) with their CNSA 1.0 status; ffdhe2048
  flagged as weak.
- TLS 1.0 to 1.3 version probe; a server without TLS 1.3 gets a clear verdict.
- Certificate chain, handshake signature, ML-DSA certificate on request.
- NSA CNSA 1.0 (RFC 9151, TLS 1.2 and 1.3, including RSA 3072/4096 and the server preference
  check) and CNSA 2.0 (draft-becker-cnsa2-tls-profile) assessment, with missing items.
- `--advice web|cnsa2`: groups and versions to add, remove, prefer or keep, with suggested
  OpenSSL settings.
- `--guide` explains how to read the report; `--check` validates the local OpenSSL.
- STARTTLS, several targets, target files, `--all-addrs`, text, JSON, JSONL and CSV output.
