# pqscan

**Post-quantum readiness scanner for TLS services.** pqscan tells you whether a server
negotiates an ML-KEM key exchange, whether it prefers it, what certificate it uses, and how
far it is from the NSA CNSA 1.0 and CNSA 2.0 profiles. It does this with real handshakes,
driven by `openssl s_client`.

- One Python file, standard library only. Needs OpenSSL 3.5 or later (native ML-KEM and ML-DSA).
- Tested on Debian 13 only. Other Linux distributions with OpenSSL 3.5 or later should
  work; macOS is untested.
- Any TLS service: HTTPS, IMAPS, SMTPS, LDAPS... on a direct TLS port, or through STARTTLS.
- Colored text, JSON, JSONL or CSV output. Exit codes suit scripts and CI.

## Why

Harvest-now, decrypt-later attacks target recorded TLS traffic today: a key exchange that is
not post-quantum can be broken once a large quantum computer exists. Browsers and CDNs
already offer the hybrid **X25519MLKEM768**. pqscan checks whether your servers accept it,
choose it, and what is still missing.

## What it reports

For each target:

| Check | Details |
|---|---|
| ML-KEM groups | Each hybrid and pure group tested separately (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024) |
| Server preference | Does it pick PQ when a browser offers it? Does it force a HelloRetryRequest to get PQ? Does it still serve classical-only clients? |
| Classical groups | X25519, NIST curves, X448, FFDHE, each with its CNSA 1.0 status; ffdhe2048 is flagged as weak |
| TLS versions | TLS 1.0 to 1.3. Without TLS 1.3 there is no ML-KEM, and the verdict says so |
| Certificates | Chain as sent, key types and sizes, handshake signature, ML-DSA certificate available on request |
| NSA CNSA | CNSA 1.0 (RFC 9151, TLS 1.2 and 1.3) and CNSA 2.0 (TLS 1.3), with the list of missing items |
| Advice (optional) | Groups and versions to add, remove, prefer or keep, plus suggested OpenSSL settings |

Colors: **green** is good for post-quantum security, **orange** is missing or weak, **red** is
bad. `pqscan --guide` explains every line of the report.

## Example

```text
$ pqscan pypi.org
Target  : pypi.org:443  (SNI: pypi.org)

Group                 Codepoint  Type          CNSA 2.0  Result
------------------------------------------------------------------------------
X25519MLKEM768        0x11EC     hybrid        -         SUPPORTED
SecP256r1MLKEM768     0x11EB     hybrid        -         REJECTED
SecP384r1MLKEM1024    0x11ED     hybrid        hybrid    REJECTED
MLKEM512              0x0200     pure          -         REJECTED
MLKEM768              0x0201     pure          -         REJECTED
MLKEM1024             0x0202     pure          yes       REJECTED

Classical groups (fallback for clients without ML-KEM, not quantum-safe):
Group                            Type          CNSA 1.0  Result
------------------------------------------------------------------------------
X25519                           classical     -         SUPPORTED
secp256r1                        classical     -         SUPPORTED
secp384r1                        classical     yes       SUPPORTED
...

TLS versions: TLS 1.0: no | TLS 1.1: no | TLS 1.2: yes | TLS 1.3: yes

Server preference:
  browser-like client (X25519MLKEM768 + X25519 key shares) : X25519MLKEM768
  client without any PQ group                              : X25519
  client with a X25519 key share only, PQ advertised       : X25519
  => accepts PQ but keeps the classical group when the client already sent one

NSA CNSA suites (CNSA 1.0: RFC 9151; CNSA 2.0: draft-becker-cnsa2-tls-profile):
  CNSA 1.0 (TLS 1.2 or 1.3)   : NOT COMPLIANT
      TLS 1.3                 : NOT COMPLIANT  (secp384r1, rsa_pss_rsae_sha384, TLS_AES_256_GCM_SHA384)
          missing: RSA-2048 certificate key (3072 or 4096 bits required)
          ...
  CNSA 2.0 (TLS 1.3 only)     : NOT COMPLIANT
      missing: ML-KEM-1024 key exchange (MLKEM1024)
      missing: ML-DSA-87 certificate (mldsa87)

=> Post-quantum key exchange: YES | PQ signature: NO
```

This output is abridged. It was captured in December 2026 and the server may have changed since.

## Installation

### Linux

Requirements: OpenSSL 3.5 or later and Python 3.8 or later. pqscan is tested on Debian 13
only, which ships both. Other distributions are untested: check that `openssl version` shows
3.5 or later.

```sh
sudo apt install openssl python3
sudo install -m 755 pqscan.py /usr/local/bin/pqscan
pqscan --check        # verifies the local OpenSSL: version, ML-KEM groups, ML-DSA
```

Without installing: `python3 pqscan.py example.com`.

### macOS (untested)

pqscan has not been tested on macOS yet; feedback is welcome. `/usr/bin/openssl` on macOS
is LibreSSL, which pqscan does not support. Install OpenSSL 3.5 or later and point pqscan to
it:

```sh
brew install openssl@3
python3 pqscan.py example.com --openssl "$(brew --prefix openssl@3)/bin/openssl"
```

### Optional: oqs-provider

`--extra --provider oqsprovider` also tests experimental groups such as FrodoKEM. This needs
[oqs-provider](https://github.com/open-quantum-safe/oqs-provider), which is not packaged in
Debian; see the oqs-provider documentation to build it.

## Usage

```sh
pqscan example.com
pqscan example.com:8443 example.org [2001:db8::1]:443
pqscan 192.0.2.10 8443 --sni www.example.com
pqscan mail.example.com --starttls smtp
pqscan example.com --all-addrs                # every IPv4/IPv6 address of the name
pqscan -f targets.txt --format csv > results.csv
pqscan example.com --advice                   # what to change for a public web server
pqscan example.com --advice cnsa2             # what to change to reach CNSA 2.0
pqscan --guide                                # how to read the results
pqscan example.com -q && echo "PQ OK"
```

Target file (`-f`, or `-` for stdin): one target per line, as `host[:port] [sni]` or
`host port [sni]`. `#` starts a comment.

Exit status:

| Code | Meaning |
|---|---|
| 0 | Every target supports a post-quantum key exchange |
| 1 | At least one target without a post-quantum key exchange |
| 2 | Local error (OpenSSL, provider, arguments) |
| 3 | At least one undetermined target, for example a connection error |

`pqscan --help` lists every option.

### Supported protocols

pqscan works with any TLS-over-TCP service:

- on a direct TLS port: HTTPS, IMAPS, POP3S, SMTPS, LDAPS, FTPS, XMPP, MQTT or DNS over TLS...
- through STARTTLS: `--starttls smtp|imap|pop3|ftp|ldap|xmpp|postgres|...`

It cannot test protocols that do not run TLS over TCP: QUIC / HTTP/3, DTLS, SSH, IPsec,
WireGuard. `--guide` gives the full list.

## NSA CNSA assessment

Each profile is checked with real handshakes limited to the profile's algorithms. When a
full-profile handshake fails, pqscan tests each component separately and lists what is
missing. It also offers the CNSA algorithms first and other algorithms after them, the way a
CNSA client that keeps interoperability does. The server must pick the CNSA ones (RFC 9151,
sections 6 and 7).

| | CNSA 1.0, TLS 1.3 (RFC 9151) | CNSA 1.0, TLS 1.2 (RFC 9151) | CNSA 2.0, TLS 1.3 only (draft-becker-cnsa2-tls-profile) |
|---|---|---|---|
| Cipher suite | TLS_AES_256_GCM_SHA384 | TLS_ECDHE_ECDSA, TLS_ECDHE_RSA, TLS_DHE_RSA or TLS_RSA _WITH_AES_256_GCM_SHA384 | TLS_AES_256_GCM_SHA384 |
| Key exchange | secp384r1, ffdhe3072 or ffdhe4096 | ECDHE secp384r1, DHE 3072/4096 bits, RSA key transport | ML-KEM-1024 alone (MLKEM1024) |
| Signature | ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384 or rsa_pss_pss_sha384 | same, plus rsa_pkcs1_sha384 | ML-DSA-87 (mldsa87) |
| Certificate | ECDSA P-384 or RSA 3072/4096 (odd exponent, 2^16 < e < 2^256), SHA-384 | same | ML-DSA-87 |

The server is CNSA 1.0 COMPLIANT if either the TLS 1.2 or the TLS 1.3 profile passes; the
report shows both. A server without TLS 1.3 is NOT COMPLIANT with CNSA 2.0.

Notes:

- The CNSA 2.0 TLS profile is an Informational Internet-Draft written by NSA authors. It
  requires ML-KEM-1024 on its own. The hybrid SecP384r1MLKEM1024 contains ML-KEM-1024, but it
  is not the group that profile asks for, so pqscan reports it as "hybrid".
- X25519MLKEM768, the hybrid deployed by browsers and CDNs, is post-quantum but not CNSA 2.0.
- NSA's CNSA 2.0 timeline for browsers, servers and cloud services: support and prefer CNSA
  2.0 by 2025, use it exclusively by 2033.
- TLS 1.2 DHE: pqscan checks the size of the prime, not that it is the RFC 7919 prime.
- When the server accepts TLS 1.0 or 1.1, the report adds a note. RFC 9151 forbids these
  versions for CNSA connections, but a CNSA client never offers them.

## Advice

`--advice web` (the default profile) targets a public web service:

- offer X25519MLKEM768, and SecP256r1MLKEM768, first;
- keep X25519 / secp256r1 for older clients;
- drop TLS 1.0 and 1.1 and weak FFDHE groups.

`--advice cnsa2` targets CNSA 2.0: MLKEM1024 only, TLS_AES_256_GCM_SHA384, an ML-DSA-87
certificate. This profile also tests each TLS 1.3 cipher suite.

Each item says what to add, remove, prefer or keep, and why. Suggested OpenSSL settings
follow. `--guide` shows how to set them in nginx, Apache, HAProxy and `openssl.cnf`. The
advice only reflects what the scan saw: check it against your own clients before you deploy.

## Limitations

- Results come from one vantage point. Servers behind load balancers or anycast can answer
  differently: use `--all-addrs` and scan from several places when in doubt.
- pqscan reports what the server negotiates. It does not validate certificate trust, expiry
  or revocation.
- The groups pqscan can test depend on the local OpenSSL. `--check` shows what it supports.
- A scan runs a few dozen handshakes per target. Only scan servers you own or are authorized
  to test.

## Repository layout

```text
pqscan.py              the scanner (single file, standard library only)
CHANGELOG.md           release notes
SECURITY.md            how to report a vulnerability
LICENSE, NOTICE        Apache License 2.0
```

## License

pqscan is released under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
