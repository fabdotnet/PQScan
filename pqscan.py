#!/usr/bin/env python3
"""
pqscan - post-quantum (PQ) readiness scanner for TLS 1.3 services, built on `openssl s_client`.

Checks, per target:
  - ML-KEM key exchange groups accepted (hybrid and pure), one group per handshake
  - server preference: does it pick PQ, even at the cost of a HelloRetryRequest?
  - ML-DSA certificate (by default and on request) and the certificate chain
  - NSA CNSA 1.0 (RFC 9151, TLS 1.2 and 1.3) and CNSA 2.0 (draft-becker-cnsa2-tls-profile) profiles

Requirements: OpenSSL >= 3.5 (native ML-KEM / ML-DSA), Python >= 3.8, standard library only.
Optional: oqs-provider (--provider oqsprovider) for the experimental groups of --extra.
macOS: /usr/bin/openssl is LibreSSL -> `brew install openssl@3`, then use --openssl.
Windows: py pqscan.py --openssl <path of an OpenSSL >= 3.5 openssl.exe>, or WSL.

Install: sudo install -m 755 pqscan.py /usr/local/bin/pqscan

Exit status: 0 = every target supports a PQ key exchange
             1 = at least one target without PQ key exchange
             2 = local error (OpenSSL, provider, arguments)
             3 = at least one undetermined target (and none without PQ)

Copyright 2026 FabDotNET
Licensed under the Apache License, Version 2.0 (see LICENSE); you may not use this file except
in compliance with the License. Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied.
SPDX-License-Identifier: Apache-2.0
"""
import argparse
import csv
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

__version__ = "0.9.0"
__author__ = "FabDotNET"
__url__ = "https://github.com/fabdotnet"

BANNER = r"""
 ____     ___    ____
|  _ \   / _ \  / ___|    ___    __ _   _ __
| |_) | | | | | \___ \   / __|  / _` | | '_ \
|  __/  | |_| |  ___) | | (__  | (_| | | | | |
|_|      \__\_\ |____/   \___|  \__,_| |_| |_|
"""

# Native OpenSSL 3.5+ groups: (OpenSSL name, IANA codepoint, type, CNSA 2.0 status)
# CNSA 2.0 status: "yes" = the group required by the CNSA 2.0 TLS profile (pure ML-KEM-1024);
# "hybrid" = contains ML-KEM-1024 but is not the profile's group; "-" = not CNSA 2.0.
PQ_GROUPS = [
    ("X25519MLKEM768", "0x11EC", "hybrid", "-"),
    ("SecP256r1MLKEM768", "0x11EB", "hybrid", "-"),
    ("SecP384r1MLKEM1024", "0x11ED", "hybrid", "hybrid"),
    ("MLKEM512", "0x0200", "pure", "-"),
    ("MLKEM768", "0x0201", "pure", "-"),
    ("MLKEM1024", "0x0202", "pure", "yes"),
]

# Non-native groups (--extra): need a provider (oqs-provider 0.12: --provider oqsprovider).
# oqs-provider no longer ships Kyber (pre-standard): those two groups can only be tested with an
# older OpenSSL/provider, but servers deployed in 2023-2024 may still accept them.
EXTRA_GROUPS = [
    ("X25519Kyber768Draft00", "0x6399", "legacy Kyber", "-"),
    ("p256_kyber768", "0x639A", "legacy Kyber", "-"),
    ("x25519_mlkem512", "0x11EA", "oqs hybrid", "-"),
    ("p384_mlkem768", "0x2F4C", "oqs hybrid", "-"),
    ("x448_mlkem768", "0x2FB7", "oqs hybrid", "-"),
    ("p521_mlkem1024", "0x2F4D", "oqs hybrid", "-"),
    ("x25519_frodo640aes", "0xFE25", "oqs FrodoKEM", "-"),
    ("x25519_hqc1", "0xFE35", "oqs HQC", "-"),
    ("x25519_bikel1", "0xFE12", "oqs BIKE", "-"),
]
KNOWN_GROUPS = {g[0].lower(): g for g in PQ_GROUPS + EXTRA_GROUPS}

# Default port per STARTTLS protocol (names accepted by `openssl s_client -starttls`)
STARTTLS_PORTS = {
    "smtp": 25, "lmtp": 24, "pop3": 110, "imap": 143, "ftp": 21, "xmpp": 5222,
    "xmpp-server": 5269, "irc": 6667, "postgres": 5432, "mysql": 3306,
    "nntp": 119, "sieve": 4190, "ldap": 389,
}

ML_DSA_SIGALGS = "mldsa44:mldsa65:mldsa87"
CLASSIC_GROUPS = "?X25519:?secp256r1:?secp384r1:?X448:?secp521r1"
PQ_SIG_MARKERS = ("mldsa", "ml-dsa", "slh-dsa", "slhdsa", "falcon", "dilithium", "sphincs", "mayo")
MLKEM_MARKER = "mlkem"  # every native PQ group name contains "MLKEM"

# NSA CNSA suites: CNSA 1.0 in TLS 1.3 and TLS 1.2, CNSA 2.0 in TLS 1.3.
# CNSA 1.0 TLS 1.3 = RFC 9151 section 7: TLS_AES_256_GCM_SHA384; secp384r1, ffdhe3072 or ffdhe4096;
#   ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384 or rsa_pss_pss_sha384; RSA modulus 3072 or 4096.
# CNSA 2.0 = draft-becker-cnsa2-tls-profile (NSA authors, Informational draft):
#   TLS 1.3 only, TLS_AES_256_GCM_SHA384, ML-KEM-1024 alone for key establishment, ML-DSA-87.
CNSA_CIPHER = "TLS_AES_256_GCM_SHA384"
CNSA1_GROUPS = "secp384r1:ffdhe3072:ffdhe4096"
CNSA1_SIGALGS = "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pss_pss_sha384"
# CNSA 1.0 in TLS 1.2 (RFC 9151 section 6), OpenSSL names of the four cipher suites:
# TLS_ECDHE_ECDSA/ECDHE_RSA/DHE_RSA/RSA_WITH_AES_256_GCM_SHA384
CNSA12_CIPHERS = ("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                  "DHE-RSA-AES256-GCM-SHA384:AES256-GCM-SHA384")
CNSA12_SIGALGS = "ecdsa_secp384r1_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha384:rsa_pss_pss_sha384"
# What a CNSA client that keeps interoperability offers: the CNSA algorithms first, then others.
# The server MUST pick a CNSA one (RFC 9151 sections 6 and 7).
CNSA12_INTEROP_CIPHERS = CNSA12_CIPHERS + (":ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                                           "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
                                           "DHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256")
CNSA13_INTEROP_SUITES = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"
CNSA13_INTEROP_GROUPS = "secp384r1:ffdhe3072:ffdhe4096:?X25519:secp256r1"
CNSA2_GROUP = "MLKEM1024"
CNSA2_SIGALG = "mldsa87"
CNSA2_MISSING_SIG = "ML-DSA-87 certificate (mldsa87)"

# TLS versions (display name, OpenSSL -min/-max_protocol name). TLS 1.0-1.2 are probed with
# security level 0, otherwise OpenSSL 3.x refuses TLS 1.0/1.1 itself and the server would look
# like it does not support them. SSLv3 is not compiled in modern OpenSSL builds.
TLS_VERSIONS = [("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1.1"), ("TLS 1.2", "TLSv1.2"),
                ("TLS 1.3", "TLSv1.3")]
LEGACY_CIPHERS = "ALL:@SECLEVEL=0"

# Classical (not quantum-safe) groups, tested one by one as well. CNSA 1.0 (RFC 9151) allows
# only secp384r1, ffdhe3072 and ffdhe4096; it contains no post-quantum algorithm, which is why
# the PQ table has a CNSA 2.0 column and the classical table a CNSA 1.0 column.
CLASSICAL_GROUPS = ["X25519", "secp256r1", "secp384r1", "secp521r1", "X448",
                    "ffdhe2048", "ffdhe3072", "ffdhe4096"]
CNSA1_GROUP_SET = {"secp384r1", "ffdhe3072", "ffdhe4096"}
# --advice: extra probes (TLS 1.3 cipher suites) and recommended settings
TLS13_SUITES = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"]
ADVICE_PROFILES = ("web", "cnsa2")
# OpenSSL >= 3.5 group list: PQ tuple first (the server picks PQ even at the cost of a
# HelloRetryRequest), classical fallback for clients without ML-KEM.
WEB_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768/X25519:secp256r1:secp384r1"

RE_GROUP = re.compile(r"Negotiated TLS1\.3 group:\s*(\S+)", re.I)
# Classical groups have no "Negotiated TLS1.3 group" line, only a temporary key line:
# "ECDH, secp384r1, 384 bits", "DH, 3072 bits" (FFDHE, no name), "X25519, 253 bits".
RE_TMPKEY = re.compile(r"(?:Server Temp Key|Peer Temp Key):\s*([^\n]+)", re.I)
CURVE_ALIASES = {"prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1",
                 "p-521": "secp521r1"}
RE_SIGTYPE = re.compile(r"Peer signature type:\s*(\S+)", re.I)
# "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"; "New, (NONE), Cipher is (NONE)" on failure.
# Do not trust "Protocol: TLSv1.3": OpenSSL prints it even when the handshake fails.
# The "New, ..." line also shows the suite chosen in the ServerHello when the server aborts
# later (e.g. handshake_failure alert, no common signature algorithm): such a failure shows up
# as an "SSL routines" error line.
# The version in the "New, ..." line is the cipher suite's minimum version (TLS 1.1 with
# ECDHE-ECDSA-AES256-SHA shows "TLSv1.0"): the negotiated version comes from the SSL-Session
# block ("    Protocol  : TLSv1.1").
RE_SESSION = re.compile(r"^New, (\S+), Cipher is (\S+)", re.M)
RE_SESSION_PROTO = re.compile(r"^\s+Protocol\s+:\s*(\S+)", re.M)
RE_SSL_ERR = re.compile(r":error:[0-9A-Fa-f]+:SSL routines:")
RE_PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
RE_CERTSIG = re.compile(r"Signature Algorithm:\s*(\S+)")
RE_PUBKEY = re.compile(r"Public Key Algorithm:\s*(\S+)")
RE_KEYBITS = re.compile(r"Public-Key:\s*\((\d+) bit\)")
RE_CURVE = re.compile(r"(?:NIST CURVE|ASN1 OID):\s*(\S+)")
RE_EXPONENT = re.compile(r"Exponent:\s*(\d+)")
RE_SUBJECT = re.compile(r"^subject=(.*)$", re.M)
RE_CLIENTHELLO = re.compile(r"^>>> .*ClientHello", re.M)
# Errors printed by the local OpenSSL when it does not know a group or algorithm
# (e.g. "Call to SSL_CONF_cmd(-groups, xxx) failed"). Never add a bare "group" here:
# the word shows up in normal output ("Internet Security Research Group").
LOCAL_ERR = ("SSL_CONF_cmd", "Error with command", "Call to SSL_CONF")

S_OK, S_REFUSED, S_LOCAL = "SUPPORTED", "REJECTED", "UNKNOWN TO LOCAL OPENSSL"
S_TIMEOUT, S_CONN, S_UNDET, S_NO13 = "TIMEOUT", "CONNECTION ERROR", "UNDETERMINED", "NO TLS 1.3"
V_YES, V_NO, V_UNDET = "YES", "NO", "UNDETERMINED"
C_OK, C_KO, C_SKIP = "COMPLIANT", "NOT COMPLIANT", "NOT TESTED"
M_OFFERED, M_NOT = "offered", "not offered"


class LocalError(Exception):
    """Problem on the scanning side (OpenSSL binary, provider, arguments)."""


# --------------------------------------------------------------------------- targets

def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def connect_arg(host: str, port: int) -> str:
    if is_ip(host) and ipaddress.ip_address(host).version == 6:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def port_number(text) -> int:
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {text}")
    return port


def split_hostport(token: str):
    """'h', 'h:p', '[v6]', '[v6]:p' or bare IPv6 -> (host, port or None)."""
    m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", token)
    if m:
        return m.group(1), (port_number(m.group(2)) if m.group(2) else None)
    if token.count(":") == 1:
        h, p = token.split(":")
        if p.isdigit():
            return h, port_number(p)
    return token, None


def parse_target_line(line: str, default_port: int):
    """'host[:port] [sni]' or 'host port [sni]' -> (host, port, sni or None)."""
    parts = line.split()
    host, port = split_hostport(parts[0])
    rest = parts[1:]
    if port is None and rest and rest[0].isdigit():
        port = port_number(rest.pop(0))
    if len(rest) > 1:
        raise ValueError(f"too many fields: {line!r}")
    return host, port or default_port, (rest[0] if rest else None)


def resolve_all(host: str, port: int):
    """Every address of a name (IPv4 first, then IPv6), without duplicates."""
    if is_ip(host):
        return [host]
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addrs = []
    for fam in (socket.AF_INET, socket.AF_INET6):
        for f, _, _, _, sa in infos:
            if f == fam and sa[0] not in addrs:
                addrs.append(sa[0])
    return addrs


# --------------------------------------------------------------------------- openssl

def default_openssl():
    """OpenSSL used without --openssl: openssl.exe bundled in a frozen build (PyInstaller), else PATH."""
    if getattr(sys, "frozen", False):
        for base in (getattr(sys, "_MEIPASS", ""), os.path.dirname(sys.executable)):
            exe = os.path.join(base, "openssl.exe")
            if base and os.path.isfile(exe):
                return exe
    return "openssl"


def parse_version(text):
    m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", text)
    return tuple(int(x) for x in m.groups()) if m else None


class OpenSSL:
    def __init__(self, binary, timeout, starttls=None, providers=(), provider_path=None):
        self.binary = binary
        self.timeout = timeout
        self.starttls = starttls
        self.prov = []
        if provider_path:
            self.prov += ["-provider-path", provider_path]
        if providers:
            for p in providers:
                self.prov += ["-provider", p]
            self.prov += ["-provider", "default"]  # loading any provider disables the default one

    def run(self, *args, input_text=None):
        return subprocess.run([self.binary, *args], input=input_text, capture_output=True,
                              text=True, encoding="utf-8", errors="replace")

    def check(self):
        """Validate the OpenSSL binary; return a description dict, raise LocalError if unusable."""
        path = self.binary if os.path.dirname(self.binary) else shutil.which(self.binary)
        if not path or not os.path.isfile(path):
            raise LocalError(
                f"OpenSSL binary not found: {self.binary}\n"
                "    Debian/Ubuntu: sudo apt install openssl\n"
                "    macOS: brew install openssl@3, then --openssl \"$(brew --prefix openssl@3)/bin/openssl\"\n"
                "    Windows: pass --openssl C:\\path\\openssl.exe (OpenSSL >= 3.5), or use WSL")
        if not os.access(path, os.X_OK):
            raise LocalError(f"{path} is not executable")
        try:
            out = self.run("version").stdout.strip()
        except OSError as e:
            raise LocalError(f"cannot run {path}: {e.strerror}") from None
        if out.startswith("LibreSSL"):
            raise LocalError(f"{path} is {out}, which has no ML-KEM. Install OpenSSL >= 3.5 "
                             "(macOS: brew install openssl@3) and pass it with --openssl.")
        binv = parse_version(out)
        if not binv:
            raise LocalError(f"{path}: unrecognized version string '{out}'")
        m = re.search(r"\(Library: ([^)]*)\)", out)
        libv = parse_version(m.group(1)) if m else binv
        for what, v in (("binary", binv), ("library", libv)):
            if v < (3, 5, 0):
                raise LocalError(f"{path}: OpenSSL {what} {'.'.join(map(str, v))} is too old, "
                                 f"OpenSSL >= 3.5 is required for ML-KEM ('{out}').")
        info = {"path": path, "version": out, "binary": binv, "library": libv}
        if self.prov:
            p = self.run("list", "-providers", *self.prov)
            if p.returncode != 0:
                msg = (p.stderr.strip().splitlines() or ["failure"])[-1]
                m = re.search(r"name=(\S+)", msg)
                if m:
                    msg = f"module '{m.group(1)}' not found or invalid (see --provider-path)"
                raise LocalError(f"cannot load provider: {msg}")
        groups = self.run("list", "-tls-groups", "-tls1_3", *self.prov).stdout.strip().split(":")
        info["pq_groups"] = [g for g in groups if g.lower() in KNOWN_GROUPS]
        missing = [g[0] for g in PQ_GROUPS if g[0] not in groups]
        if missing:
            raise LocalError(f"{path} was built without some ML-KEM TLS groups: {', '.join(missing)}")
        sigs = self.run("list", "-tls-signature-algorithms", *self.prov).stdout.strip().split(":")
        info["ml_dsa"] = [s for s in sigs if s.startswith("mldsa")]
        if CNSA2_SIGALG not in sigs:
            raise LocalError(f"{path} was built without ML-DSA TLS signatures ({ML_DSA_SIGALGS})")
        return info

    def s_client(self, host, port, sni, groups=None, extra=(), proto=("-tls1_3",)):
        """(exit code or None on timeout, stdout+stderr)."""
        cmd = [self.binary, "s_client", "-connect", connect_arg(host, port)] + list(proto) + self.prov
        if self.starttls:
            cmd += ["-starttls", self.starttls]
        if groups:
            cmd += ["-groups", groups]
        cmd += ["-servername", sni] if sni else ["-noservername"]
        cmd += list(extra)
        try:
            p = subprocess.run(cmd, input="", capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=self.timeout)
            return p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            return None, "timeout"

    def x509_info(self, pem):
        x = self.run("x509", "-noout", "-subject", "-nameopt", "RFC2253", "-text", *self.prov,
                     input_text=pem)
        info = {}
        for key, rx in (("subject", RE_SUBJECT), ("signature", RE_CERTSIG), ("pubkey", RE_PUBKEY),
                        ("key_bits", RE_KEYBITS), ("curve", RE_CURVE), ("exponent", RE_EXPONENT)):
            m = rx.search(x.stdout)
            if m:
                info[key] = int(m.group(1)) if key in ("key_bits", "exponent") else m.group(1).strip()
        return info


def handshake(out: str):
    """(negotiated protocol, cipher suite) if the handshake completed, otherwise None."""
    m = RE_SESSION.search(out)
    if m and m.group(2) != "(NONE)" and not RE_SSL_ERR.search(out):
        p = RE_SESSION_PROTO.search(out)
        proto = p.group(1) if p else m.group(1)
        return ("TLSv1.0" if proto == "TLSv1" else proto), m.group(2)
    return None


def negotiated_group(out: str):
    m = RE_GROUP.search(out)
    if m and m.group(1) != "<NULL>":
        return m.group(1)
    m = RE_TMPKEY.search(out)
    if not m:
        return None
    fields = [f.strip() for f in m.group(1).split(",")]
    if fields[0] == "ECDH" and len(fields) > 1:
        return CURVE_ALIASES.get(fields[1].lower(), fields[1])
    if fields[0] == "DH" and len(fields) > 1:
        bits = re.match(r"(\d+) bits", fields[1])
        return f"ffdhe{bits.group(1)}" if bits else "DH"
    return fields[0]


def last_line(out: str) -> str:
    lines = [ln for ln in out.strip().splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def is_pq_sig(*values) -> bool:
    blob = " ".join(v for v in values if v).lower()
    return any(s in blob for s in PQ_SIG_MARKERS)


def is_pq_group(name) -> bool:
    return bool(name) and (MLKEM_MARKER in name.lower() or name.lower() in KNOWN_GROUPS)


# --------------------------------------------------------------------------- probes

def probe(ossl, host, port, sni, groups=None, sigalgs=None, ciphersuites=None,
          showcerts=False, msg=False, tls12=False, ciphers=None):
    """One handshake with the given restrictions (TLS 1.3, or TLS 1.2 with tls12=True).
    Returns {"ok": bool, ...}."""
    extra = []
    if ciphers:
        extra += ["-cipher", ciphers]
    if sigalgs:
        extra += ["-sigalgs", sigalgs]
    if ciphersuites:
        extra += ["-ciphersuites", ciphersuites]
    if showcerts:
        extra.append("-showcerts")
    if msg:
        extra.append("-msg")
    rc, out = ossl.s_client(host, port, sni, groups=groups, extra=extra,
                            proto=("-tls1_2",) if tls12 else ("-tls1_3",))
    if rc is None:
        return {"ok": False, "error": "timeout"}
    if "CONNECTED" not in out and any(e in out for e in LOCAL_ERR):
        return {"ok": False, "error": "unknown to local OpenSSL"}
    hs = handshake(out)
    if not hs:
        return {"ok": False, "error": "handshake failed"}
    m = RE_SIGTYPE.search(out)
    res = {"ok": True, "protocol": hs[0], "cipher": hs[1], "group": negotiated_group(out),
           "signature": m.group(1) if m else None}
    if msg:
        res["hrr"] = len(RE_CLIENTHELLO.findall(out)) > 1
    if showcerts:
        res["chain"] = [ossl.x509_info(p) for p in RE_PEM.findall(out)]
    return res


def test_group(ossl, host, port, sni, name, cp, kind, cnsa2):
    rc, out = ossl.s_client(host, port, sni, groups=name)
    res = {"group": name, "codepoint": cp, "type": kind, "cnsa2": cnsa2}
    if rc is None:
        res["status"] = S_TIMEOUT
        return res
    neg = negotiated_group(out)
    if neg and neg.lower() == name.lower() and handshake(out):
        res["status"] = S_OK
    elif "CONNECTED" not in out and any(e in out for e in LOCAL_ERR):
        res["status"] = S_LOCAL
    elif "CONNECTED" not in out:
        res["status"] = S_CONN
        res["detail"] = last_line(out)
    else:
        res["status"] = S_REFUSED
    if neg:
        res["negotiated"] = neg
    return res


def baseline(ossl, host, port, sni, groups=None, tls12=False):
    """Default handshake: negotiated group, signature, certificate chain."""
    rc, out = ossl.s_client(host, port, sni, groups=groups, extra=["-showcerts"],
                            proto=("-tls1_2",) if tls12 else ("-tls1_3",))
    if rc is None:
        return {"error": "timeout"}, []
    if "CONNECTED" not in out:
        return {"error": last_line(out) or "connection failed"}, []
    hs = handshake(out)
    info = {"handshake_ok": bool(hs)}
    if not hs:
        if ossl.starttls and "Didn't find STARTTLS" in out:
            info["starttls_error"] = f"the server does not advertise STARTTLS ({ossl.starttls})"
        return info, []
    info["protocol"], info["cipher"] = hs
    grp = negotiated_group(out)
    if grp:
        info["default_group"] = grp
    m = RE_SIGTYPE.search(out)
    if m:
        info["handshake_signature"] = m.group(1)
    chain = [ossl.x509_info(pem) for pem in RE_PEM.findall(out)]
    return info, chain


def probe_version(ossl, host, port, sni, version):
    """True if the server completes a handshake in exactly this TLS version (1.0 to 1.2)."""
    rc, out = ossl.s_client(host, port, sni, proto=("-min_protocol", version, "-max_protocol", version),
                            extra=["-cipher", LEGACY_CIPHERS])
    if rc is None:
        return None
    hs = handshake(out)
    return bool(hs) and hs[0] == ("TLSv1.0" if version == "TLSv1" else version)


def diagnose(ossl, host, port, sni, base, versions):
    """The default TLS 1.3 handshake failed: find out why.
    Returns (message, conclusive); conclusive = PQ is known to be absent."""
    if base.get("starttls_error"):
        return f"STARTTLS failed: {base['starttls_error']}", False
    older = [name for name, ok in versions.items() if ok and name != "TLS 1.3"]
    if older:
        return (f"pqscan worked: the server answers in {', '.join(older)} but does not support "
                "TLS 1.3, which post-quantum key exchange requires (ML-KEM is TLS 1.3 only)."), True
    if is_ip(host) and not sni:
        return ("Handshake rejected without SNI (common behind a CDN or reverse proxy): "
                "run again with --sni <site name>."), False
    return ("No handshake at all, not even TLS 1.2: not a TLS service, wrong SNI, or a server "
            "requirement (client certificate, cipher suites...)."), False


def cnsa1_cert_problems(cert):
    """CNSA 1.0 certificate requirements (RFC 9151 / RFC 8603) on the leaf certificate."""
    problems = []
    pub, bits, curve = cert.get("pubkey", ""), cert.get("key_bits"), (cert.get("curve") or "")
    if pub == "id-ecPublicKey":
        if curve not in ("P-384", "secp384r1"):
            nist = {"prime256v1": "P-256", "secp521r1": "P-521"}.get(curve)
            name = f"{nist} ({curve})" if nist else (curve or "unknown curve")
            problems.append(f"certificate key on {name} (P-384 required)")
    elif pub.startswith("rsa"):
        if bits not in (3072, 4096):
            problems.append(f"RSA-{bits} certificate key (3072 or 4096 bits required)")
        e = cert.get("exponent")
        if e is not None and not (e % 2 == 1 and 2 ** 16 < e < 2 ** 256):
            problems.append(f"RSA public exponent {e} (odd, 2^16 < e < 2^256 required)")
    else:
        problems.append(f"certificate key {pub or 'unknown'} (ECDSA P-384 or RSA-3072/4096 required)")
    sig = cert.get("signature", "")
    if "384" not in sig and "rsassaPss" not in sig:
        problems.append(f"certificate signed with {sig or 'unknown'} (SHA-384 required)")
    return problems


def with_cert_problems(missing, leaf):
    """Failed profile handshake: add what is wrong with the certificate (from the reference
    handshake), the usual cause."""
    return missing + [m for m in cnsa1_cert_problems(leaf) if m not in missing] if leaf else missing


def assess_cnsa(ossl, ex, host, port, sni, supported, probe_groups, leaf=None):
    """CNSA 1.0 and 2.0 TLS 1.3 assessment, by real handshakes.
    A full-profile handshake first needs each component; failing components are reported."""
    p = lambda **kw: ex.submit(probe, ossl, host, port, sni, **kw)  # noqa: E731
    f_aes = p(groups=probe_groups, ciphersuites=CNSA_CIPHER)
    f_sig2 = p(groups=probe_groups, sigalgs=CNSA2_SIGALG)
    f_kex1 = p(groups=CNSA1_GROUPS)
    f_sig1 = p(groups=probe_groups, sigalgs=CNSA1_SIGALGS)
    aes, sig2, kex1, sig1 = f_aes.result(), f_sig2.result(), f_kex1.result(), f_sig1.result()

    # CNSA 2.0: ML-KEM-1024 alone, ML-DSA-87, TLS_AES_256_GCM_SHA384
    missing2 = []
    if CNSA2_GROUP not in supported:
        missing2.append("ML-KEM-1024 key exchange (MLKEM1024)")
    if not sig2["ok"]:
        missing2.append(CNSA2_MISSING_SIG)
    if not aes["ok"]:
        missing2.append(f"{CNSA_CIPHER} cipher suite")
    full2 = None
    if not missing2:
        full2 = p(groups=CNSA2_GROUP, sigalgs=CNSA2_SIGALG, ciphersuites=CNSA_CIPHER)
    # CNSA 1.0: secp384r1/ffdhe3072/ffdhe4096, ECDSA P-384 or RSA-PSS SHA-384, AES-256-GCM
    missing1 = []
    if not kex1["ok"]:
        missing1.append("secp384r1, ffdhe3072 or ffdhe4096 key exchange")
    if not sig1["ok"]:
        missing1.append("ecdsa_secp384r1_sha384 or rsa_pss_*_sha384 signature")
    if not aes["ok"]:
        missing1.append(f"{CNSA_CIPHER} cipher suite")
    full1 = None
    if not missing1:
        full1 = p(groups=CNSA1_GROUPS, sigalgs=CNSA1_SIGALGS, ciphersuites=CNSA_CIPHER,
                  showcerts=True)

    cnsa2 = {"profile": "draft-becker-cnsa2-tls-profile (TLS 1.3)"}
    if full2 is not None:
        r = full2.result()
        if r["ok"]:
            cnsa2.update(status=C_OK, negotiated={k: r[k] for k in ("group", "signature", "cipher")})
        else:
            missing2.append("the combination of the above (handshake failed)")
    if "status" not in cnsa2:
        cnsa2.update(status=C_KO, missing=missing2)
        if "SecP384r1MLKEM1024" in supported and CNSA2_GROUP not in supported:
            cnsa2["note"] = ("SecP384r1MLKEM1024 is accepted: it contains ML-KEM-1024, but the "
                             "CNSA 2.0 TLS profile requires ML-KEM-1024 alone (MLKEM1024).")

    cnsa1 = {}
    if full1 is not None:
        r = full1.result()
        if r["ok"]:
            problems = cnsa1_cert_problems((r.get("chain") or [{}])[0])
            # A CNSA client that keeps interoperability offers CNSA first, then other algorithms
            pref = probe(ossl, host, port, sni, groups=CNSA13_INTEROP_GROUPS,
                         ciphersuites=CNSA13_INTEROP_SUITES)
            problems += cnsa1_pref_problems(pref, r, "TLS 1.3", {CNSA_CIPHER})
            neg = {k: r[k] for k in ("group", "signature", "cipher")}
            cnsa1.update(status=C_KO if problems else C_OK, negotiated=neg)
            if problems:
                cnsa1["missing"] = problems
        else:
            missing1.append("the combination of the above (handshake failed)")
    if "status" not in cnsa1:
        cnsa1.update(status=C_KO, missing=with_cert_problems(missing1, leaf))
    return {"cnsa1_tls13": cnsa1, "cnsa2": cnsa2}


def cnsa1_pref_problems(pref, full, version, cnsa_ciphers):
    """RFC 9151 sections 6 and 7: offered CNSA algorithms first, then others, the server MUST
    pick CNSA ones."""
    if not pref["ok"]:
        return [f"handshake fails when other {version} algorithms are offered after the CNSA ones"]
    problems = []
    if pref["cipher"] not in cnsa_ciphers:
        problems.append(f"picks {pref['cipher']} although CNSA cipher suites are offered first")
    if full.get("group") in CNSA1_GROUP_SET and pref.get("group") and pref["group"] != full["group"] \
            and pref["group"] not in CNSA1_GROUP_SET:
        problems.append(f"picks {pref['group']} although CNSA groups are offered first")
    return problems


def describe_kex12(r):
    """Key exchange of a TLS 1.2 handshake, for display."""
    cipher, group = r.get("cipher", ""), r.get("group")
    if cipher.startswith("DHE-") and group and group.startswith("ffdhe"):
        return f"DHE {group[5:]} bits"
    if cipher.startswith("ECDHE-"):
        return group or "ECDHE"
    if group is None and not cipher.startswith(("DHE-", "ECDHE-")):
        return "RSA key transport"
    return group or "?"


def assess_cnsa1_tls12(ossl, ex, host, port, sni, leaf=None):
    """CNSA 1.0 TLS 1.2 profile (RFC 9151 sections 5 and 6), by real handshakes."""
    p = lambda **kw: ex.submit(probe, ossl, host, port, sni, tls12=True, **kw)  # noqa: E731
    f_full = p(ciphers=CNSA12_CIPHERS, groups=CNSA1_GROUPS, sigalgs=CNSA12_SIGALGS, showcerts=True)
    f_pref = p(ciphers=CNSA12_INTEROP_CIPHERS, groups=CNSA13_INTEROP_GROUPS)
    full, pref = f_full.result(), f_pref.result()
    res = {}
    if full["ok"]:
        problems = []
        kex = describe_kex12(full)
        if kex.startswith("DHE") and kex not in ("DHE 3072 bits", "DHE 4096 bits"):
            problems.append(f"{kex} Diffie-Hellman (3072 or 4096 bits required)")
        problems += cnsa1_cert_problems((full.get("chain") or [{}])[0])
        problems += cnsa1_pref_problems(pref, full, "TLS 1.2", set(CNSA12_CIPHERS.split(":")))
        sig = full.get("signature") or ("none (RSA key transport)" if kex == "RSA key transport" else "?")
        res.update(status=C_KO if problems else C_OK,
                   negotiated={"group": kex, "signature": sig, "cipher": full["cipher"]})
        if problems:
            res["missing"] = problems
        if kex.startswith("DHE"):
            res["note"] = ("TLS 1.2 DHE: pqscan checks the prime size, not that it is the "
                           "RFC 7919 ffdhe3072/ffdhe4096 prime.")
        return res
    # Component diagnosis. In TLS 1.2 the client's group list also limits the curve of an
    # ECDSA certificate: secp384r1 alone rejects a P-256 certificate. The key exchange probe
    # therefore also offers the other NIST curves, after the CNSA groups, and checks the choice.
    f_c = p(ciphers=CNSA12_CIPHERS)
    f_k = p(groups=CNSA1_GROUPS + ":secp256r1:secp521r1")
    f_s = p(sigalgs=CNSA12_SIGALGS)
    missing = []
    if not f_c.result()["ok"]:
        missing.append("AES-256-GCM-SHA384 cipher suite (ECDHE-ECDSA, ECDHE-RSA, DHE-RSA or RSA)")
    k = f_k.result()
    kex = describe_kex12(k) if k["ok"] else None
    if not (kex in CNSA1_GROUP_SET or kex in ("DHE 3072 bits", "DHE 4096 bits", "RSA key transport")):
        missing.append("secp384r1, ffdhe3072 or ffdhe4096 key exchange"
                       + (f" (picks {kex})" if kex else ""))
    if not f_s.result()["ok"]:
        missing.append("ecdsa_secp384r1_sha384, rsa_pkcs1_sha384 or rsa_pss_*_sha384 signature")
    missing = with_cert_problems(missing, leaf)
    if not missing:
        missing.append("the combination of the above (handshake failed)")
    return {"status": C_KO, "missing": missing}


def combine_cnsa1(tls13, tls12, versions):
    """CNSA 1.0 allows TLS 1.2 or TLS 1.3 (RFC 9151 section 5): compliant if either is."""
    res = {"profile": "RFC 9151", "tls13": tls13, "tls12": tls12}
    tested = [r for r in (tls13, tls12) if r.get("status") in (C_OK, C_KO)]
    if not tested:
        res.update(status=C_SKIP, reason="no TLS 1.2 or TLS 1.3 handshake")
    else:
        res["status"] = C_OK if any(r["status"] == C_OK for r in tested) else C_KO
    old = [n for n in ("TLS 1.0", "TLS 1.1") if versions.get(n)]
    if old:
        res["note"] = (f"the server also accepts {', '.join(old)}: RFC 9151 forbids versions "
                       "before TLS 1.2 for CNSA connections (a CNSA client never offers them).")
    return res


def scan(ossl, ex, label, host, port, sni, groups, cnsa=True, advice=None):
    """Scan one address. `host` may be a name or an IP; `label` is what gets displayed.
    Runs in the main thread; tasks submitted to `ex` must never wait for other tasks of `ex`."""
    report = {"target": label, "connect": connect_arg(host, port), "sni": sni,
              "starttls": ossl.starttls}

    base, chain = baseline(ossl, host, port, sni)
    report["baseline"] = base
    if "error" in base:  # unreachable: no point testing every group
        status = S_TIMEOUT if base["error"] == "timeout" else S_CONN
        report["groups"] = [{"group": n, "codepoint": c, "type": k, "cnsa2": c2, "status": status}
                            for n, c, k, c2 in groups]
        report.update(pq_kex_supported=False, verdict=V_UNDET,
                      warning=f"Target unreachable ({base['error']}).")
        return report

    f_versions = {name: ex.submit(probe_version, ossl, host, port, sni, v)
                  for name, v in TLS_VERSIONS if v != "TLSv1.3"}
    results = list(ex.map(lambda g: test_group(ossl, host, port, sni, *g), groups))
    report["groups"] = results
    versions = {name: f.result() for name, f in f_versions.items()}
    supported = [r["group"] for r in results if r["status"] == S_OK]
    pq_ok = bool(supported)
    report["pq_kex_supported"] = pq_ok
    report["chain"] = chain

    # If even the default handshake fails, a REJECTED result proves nothing about the group.
    warning, conclusive = None, True
    if not pq_ok and base.get("handshake_ok") is False:
        warning, conclusive = diagnose(ossl, host, port, sni, base, versions)
        for r in results:
            if r["status"] == S_REFUSED:
                r["status"] = S_NO13 if conclusive else S_UNDET
    if any(r["status"] == S_LOCAL for r in results) and not ossl.prov:
        hint = "Some groups are unknown to the local OpenSSL: try --provider oqsprovider."
        warning = f"{warning} {hint}" if warning else hint
    if warning:
        report["warning"] = warning

    # The default handshake failed but a PQ group works (pure ML-KEM server, which OpenSSL
    # clients do not offer by default): redo the reference handshake with that group to get
    # the real signature and chain.
    probe_groups = None
    if not base.get("handshake_ok") and supported:
        probe_groups = supported[0]
        base2, chain2 = baseline(ossl, host, port, sni, groups=probe_groups)
        if base2.get("handshake_ok"):
            base, chain = dict(base2, default_handshake_ok=False, forced_group=probe_groups), chain2
            report["baseline"], report["chain"] = base, chain
    tls13 = bool(base.get("handshake_ok"))
    if not tls13 and versions.get("TLS 1.2"):
        # No TLS 1.3: take the certificate chain from a TLS 1.2 handshake
        _, chain12 = baseline(ossl, host, port, sni, tls12=True)
        if chain12:
            chain = report["chain"] = chain12
            report["chain_from"] = "TLS 1.2"
    # TLS 1.3 unknown (None) when nothing at all works: SNI problem, not a TLS service...
    versions["TLS 1.3"] = True if tls13 else (False if any(versions.values()) else None)
    report["tls_versions"] = versions

    jobs = {"ml_dsa": lambda: probe(ossl, host, port, sni, groups=probe_groups,
                                    sigalgs=ML_DSA_SIGALGS)}
    if pq_ok:
        # Browser-like client: X25519MLKEM768 and X25519 key shares sent upfront.
        jobs["browser"] = lambda: probe(ossl, host, port, sni, groups="?*X25519MLKEM768:*X25519",
                                        msg=True)
        # Classical-only client: is it still accepted?
        jobs["classic_only"] = lambda: probe(ossl, host, port, sni, groups=CLASSIC_GROUPS, msg=True)
    if tls13:
        for g in CLASSICAL_GROUPS:
            jobs["classic:" + g] = (lambda g=g: test_group(ossl, host, port, sni, g, "", "classical",
                                                           "yes" if g in CNSA1_GROUP_SET else "-"))
    if advice == "cnsa2" and tls13:
        for suite in TLS13_SUITES:
            jobs["suite:" + suite] = (lambda suite=suite: probe(
                ossl, host, port, sni, groups=probe_groups, ciphersuites=suite))
    futures = {k: ex.submit(f) for k, f in jobs.items()}
    if cnsa:
        leaf = chain[0] if chain else None
        if tls13:
            res = assess_cnsa(ossl, ex, host, port, sni, supported, probe_groups, leaf)
            c13, c2 = res["cnsa1_tls13"], res["cnsa2"]
        else:
            c13 = {"status": C_SKIP, "reason": "no TLS 1.3 handshake"}
            c2 = {"status": C_SKIP, "reason": "no TLS 1.3 handshake"}
            if versions["TLS 1.3"] is False:  # TLS 1.3 known to be absent
                c2 = {"status": C_KO, "missing": ["TLS 1.3 (the CNSA 2.0 profile is TLS 1.3 only)"]}
        # Run in this thread, not in the pool: it waits for its own probes, which would deadlock
        # a pool whose workers are all busy (-j 1).
        c12 = (assess_cnsa1_tls12(ossl, ex, host, port, sni, leaf) if versions.get("TLS 1.2")
               else {"status": C_SKIP, "reason": "no TLS 1.2 handshake"})
        c2["profile"] = "draft-becker-cnsa2-tls-profile"
        report["cnsa"] = {"cnsa1": combine_cnsa1(c13, c12, versions), "cnsa2": c2}

    md = futures["ml_dsa"].result()
    report["ml_dsa"] = ({"status": M_OFFERED, "signature": md["signature"]} if md["ok"]
                        else {"status": M_NOT})
    if pq_ok:
        pref = {"browser": futures["browser"].result(),
                "classic_only": futures["classic_only"].result()}
        classic = pref["classic_only"].get("group")
        if classic:
            # Classical key share only (a group the server accepts), PQ groups advertised without
            # a key share: if the server still picks PQ, it pays one more round trip
            # (HelloRetryRequest) -> it actively prefers PQ.
            pref["classic_first"] = probe(
                ossl, host, port, sni, groups=f"*{classic}:" + ":".join("?" + g for g in supported),
                msg=True)
        report["preference"] = pref

    leaf = chain[0] if chain else {}
    report["pq_signature"] = {
        "handshake": is_pq_sig(base.get("handshake_signature")),
        "leaf_certificate": is_pq_sig(leaf.get("signature"), leaf.get("pubkey")),
        "chain": any(is_pq_sig(c.get("signature"), c.get("pubkey")) for c in chain),
        "ml_dsa_on_request": report["ml_dsa"]["status"] == M_OFFERED,
    }
    report["verdict"] = V_YES if pq_ok else (V_NO if conclusive else V_UNDET)
    if tls13:
        classical = []
        for g in CLASSICAL_GROUPS:
            res = futures["classic:" + g].result()
            res["cnsa1"] = res.pop("cnsa2")
            classical.append(res)
        report["classical"] = classical
        report["classical_groups"] = [r["group"] for r in classical if r["status"] == S_OK]
        if advice == "cnsa2":
            report["tls13_suites"] = [s for s in TLS13_SUITES if futures["suite:" + s].result()["ok"]]
    if advice:
        report["advice"] = build_advice(report, advice)
    return report


def build_advice(r, profile):
    """Settings to add, remove or keep, from the scan results, for a target profile.
    pqscan only sees what the server accepts for the groups and versions it tested."""
    items, tips = [], {}

    def item(action, what, why):
        items.append({"action": action, "item": what, "why": why})

    if r["verdict"] == V_UNDET and not r.get("tls_versions", {}).get("TLS 1.2"):
        return {"profile": profile, "error": "no usable scan result to base advice on", "items": []}
    v = r.get("tls_versions", {})
    supported = [g["group"] for g in r["groups"] if g["status"] == S_OK]
    classical = r.get("classical_groups", [])
    legacy_tls = [n for n in ("TLS 1.0", "TLS 1.1") if v.get(n)]
    kyber = [g for g in supported if "kyber" in g.lower()]
    if not v.get("TLS 1.3"):
        item("add", "TLS 1.3", "required for any post-quantum key exchange (ML-KEM is TLS 1.3 only)")
    if kyber:
        item("remove", ", ".join(kyber), "pre-standard Kyber draft groups, superseded by ML-KEM")

    if profile == "web":
        if legacy_tls:
            item("remove", ", ".join(legacy_tls), "deprecated by RFC 8996")
        if "X25519MLKEM768" in supported:
            item("keep", "X25519MLKEM768", "the hybrid offered by current browsers and CDNs")
        else:
            item("add", "X25519MLKEM768", "the hybrid offered by current browsers and CDNs "
                 "(IETF Recommended); without it, browsers fall back to a classical exchange")
        pref = preference_summary(r.get("preference"))
        if pref[1] is False:
            item("prefer", "PQ groups first",
                 "the server keeps a classical group when the client sent one: put the PQ groups "
                 "in a first tuple of the group list (see suggested settings)")
        if "SecP256r1MLKEM768" not in supported and v.get("TLS 1.3"):
            item("consider", "SecP256r1MLKEM768", "hybrid on NIST P-256, for FIPS-constrained clients")
        weak = [g for g in classical if g in WEAK_CLASSICAL]
        if weak:
            item("remove", ", ".join(weak), "112-bit security, below CNSA 1.0 and the BSI minimum")
        if "MLKEM512" in supported:
            item("consider", "removing MLKEM512", "NIST category 1: below the CNSA 2.0 and BSI levels, "
                 "and offered by no mainstream client")
        if r.get("preference") and not r["preference"].get("classic_only", {}).get("ok"):
            item("consider", "a classical fallback (X25519, secp256r1)",
                 "clients without ML-KEM are rejected today; keep this only if every client is PQ")
        elif classical:
            item("keep", ", ".join(c for c in classical if c in ("X25519", "secp256r1", "secp384r1")) or
                 ", ".join(classical), "classical fallback for clients without ML-KEM")
        if not r.get("pq_signature", {}).get("ml_dsa_on_request"):
            item("consider", "an ML-DSA certificate (later)",
                 "as a second certificate, served only to clients that ask for ML-DSA, once your "
                 "clients and your CA support it")
        tips = {"Groups": WEB_GROUPS, "MinProtocol": "TLSv1.2"}

    else:  # cnsa2
        if v.get("TLS 1.2") or legacy_tls:
            item("remove", ", ".join(n for n in ("TLS 1.0", "TLS 1.1", "TLS 1.2") if v.get(n)),
                 "the CNSA 2.0 TLS profile is TLS 1.3 only")
        if "MLKEM1024" in supported:
            item("keep", "MLKEM1024", "the CNSA 2.0 key establishment (ML-KEM-1024 alone)")
        else:
            item("add", "MLKEM1024", "CNSA 2.0 requires ML-KEM-1024 alone for key establishment")
        c2 = r.get("cnsa", {}).get("cnsa2", {})
        if v.get("TLS 1.3") and (c2.get("status") == C_OK or (
                c2.get("status") == C_KO and CNSA2_MISSING_SIG not in c2.get("missing", []))):
            item("keep", "ML-DSA-87 certificate", "the CNSA 2.0 signature algorithm")
        else:
            item("add", "ML-DSA-87 certificate chain (mldsa87)", "CNSA 2.0 signature algorithm")
        suites = r.get("tls13_suites", [])
        if CNSA_CIPHER in suites:
            item("keep", CNSA_CIPHER, "the CNSA 2.0 cipher suite")
        elif suites:
            item("add", CNSA_CIPHER, "the only cipher suite of the CNSA 2.0 profile")
        others = [g for g in supported if g != "MLKEM1024"] + classical
        if others:
            item("remove", ", ".join(others), "for exclusive CNSA 2.0 use (NSA deadline for web "
                 "servers and cloud services: 2033); keep them during the transition if non-CNSA "
                 "clients must still connect")
        weak = [s for s in suites if s != CNSA_CIPHER]
        if weak:
            item("remove", ", ".join(weak), "not allowed by the CNSA 2.0 profile")
        tips = {"Groups": "MLKEM1024", "Ciphersuites": CNSA_CIPHER, "SignatureAlgorithms": "mldsa87",
                "MinProtocol": "TLSv1.3", "Certificate": "ML-DSA-87 chain"}
    return {"profile": profile, "items": items, "suggested_openssl_settings": tips}


def preference_summary(pref):
    """(short sentence, good for PQ?) describing the server preference."""
    if not pref:
        return None, None
    if not pref.get("classic_only", {}).get("ok"):
        return "PQ mandatory: a client without ML-KEM is rejected", True
    cf = pref.get("classic_first", {})
    if not cf.get("ok"):
        return f"undetermined ({cf.get('error', 'no result')})", None
    if is_pq_group(cf.get("group")):
        if cf.get("hrr"):
            return ("prefers PQ (forces a HelloRetryRequest when the client only sent a "
                    "classical key share)"), True
        return "prefers PQ", True
    return "accepts PQ but keeps the classical group when the client already sent one", False


# --------------------------------------------------------------------------- output

class Color:
    GREEN, ORANGE, RED, DIM, BOLD, CYAN = "32;1", "38;5;208", "31;1", "2", "1", "36;1"
    STATUS = {S_OK: GREEN, V_YES: GREEN, C_OK: GREEN, M_OFFERED: GREEN,
              S_REFUSED: ORANGE, S_UNDET: ORANGE, V_UNDET: ORANGE, C_KO: ORANGE, M_NOT: ORANGE,
              S_NO13: RED, S_TIMEOUT: RED, S_CONN: RED, V_NO: RED, S_LOCAL: DIM, C_SKIP: DIM}

    def __init__(self, enabled):
        self.on = enabled

    def __call__(self, text, code):
        return f"\033[{code}m{text}\033[0m" if self.on and code else str(text)

    def status(self, s):
        return self(s, self.STATUS.get(s))

    def good(self, text, good):
        """Green if good, orange if not, plain if unknown (None)."""
        return self(text, {True: self.GREEN, False: self.ORANGE}.get(good))


def windows_ansi():
    """Windows: turn on ANSI escape processing in the console (Windows 10 and later).
    False when that is not possible (old console): no colors then."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        vt = 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        return bool(mode.value & vt) or bool(k32.SetConsoleMode(handle, mode.value | vt))
    except (AttributeError, OSError):
        return False


def color_wanted(no_color_flag):
    return (sys.stdout.isatty() and not no_color_flag and not os.environ.get("NO_COLOR")
            and windows_ansi())


# Classical groups below 128-bit security: 112 bits, under CNSA 1.0 and the BSI TR-02102
# minimum of 3000-bit finite field groups.
WEAK_CLASSICAL = {"ffdhe2048"}


def classical_status(r, c):
    """Classical table colors: accepted and strong = green (a sound fallback), accepted but weak
    = orange, rejected = grey (neutral: a server needs only some of them), errors = red."""
    s = r["status"]
    if s == S_OK:
        if r["group"] in WEAK_CLASSICAL:
            return c(s, c.ORANGE) + c("  (weak: 112-bit security)", c.ORANGE)
        return c(s, c.GREEN)
    if s == S_REFUSED:
        return c(s, c.DIM)
    return c.status(s)


def print_text(report, c):
    st = f"  [STARTTLS {report['starttls']}]" if report.get("starttls") else ""
    print(c(f"Target  : {report['target']}", c.BOLD) + f"  (SNI: {report['sni'] or 'none'}){st}")
    if report["connect"] not in report["target"]:
        print(f"Connect : {report['connect']}")
    print()
    print(f"{'Group':<22}{'Codepoint':<11}{'Type':<14}{'CNSA 2.0':<10}Result")
    print("-" * 78)
    for r in report["groups"]:
        cn = {"yes": c("yes", c.GREEN), "hybrid": "hybrid"}.get(r["cnsa2"], "-")
        pad = " " * (10 - len(r["cnsa2"] if r["cnsa2"] in ("yes", "hybrid") else "-"))
        line = f"{r['group']:<22}{r['codepoint']:<11}{r['type']:<14}{cn}{pad}{c.status(r['status'])}"
        if r.get("detail"):
            line += f"  ({r['detail']})"
        print(line)

    classical = report.get("classical")
    if classical:
        print("\nClassical groups (fallback for clients without ML-KEM, not quantum-safe):")
        print(f"{'Group':<22}{'':<11}{'Type':<14}{'CNSA 1.0':<10}Result")
        print("-" * 78)
        for r in classical:
            cn = c("yes", c.GREEN) if r["cnsa1"] == "yes" else "-"
            pad = " " * (10 - (3 if r["cnsa1"] == "yes" else 1))
            print(f"{r['group']:<22}{'':<11}{r['type']:<14}{cn}{pad}{classical_status(r, c)}")

    base = report["baseline"]
    if base.get("forced_group"):
        print(f"\nReference handshake (the default handshake fails; forced group "
              f"{base['forced_group']}):")
    else:
        print("\nDefault handshake:")
    for k, v in base.items():
        if k in ("forced_group", "default_handshake_ok"):
            continue
        if k == "default_group":
            v = c.good(v, is_pq_group(v)) if v else v
        elif k == "handshake_signature":
            v = c.good(v, is_pq_sig(v))
        elif k == "handshake_ok":
            v = c(v, c.GREEN if v else c.RED)
        print(f"  {k:<20}: {v}")

    chain = report.get("chain")
    if chain:
        how = f", {report['chain_from']} handshake" if report.get("chain_from") else ""
        print(f"\nCertificate chain (as sent by the server{how}):")
        for i, cert in enumerate(chain):
            pq = is_pq_sig(cert.get("signature"), cert.get("pubkey"))
            key = cert.get("pubkey", "?")
            if cert.get("curve"):
                key += f" {cert['curve']}"
            elif cert.get("key_bits") and not pq:
                key += f" {cert['key_bits']} bit"
            print(f"  [{i}] {cert.get('subject', '?')}")
            print(f"      key {c.good(key, pq)}, signed {c.good(cert.get('signature', '?'), pq)}")

    versions = report.get("tls_versions")
    if versions:
        parts = []
        for name, _ in TLS_VERSIONS:
            ok = versions.get(name)
            txt = {True: "yes", False: "no", None: "?"}[ok]
            if name == "TLS 1.3":
                code = {True: c.GREEN, False: c.RED}.get(ok)
            elif name in ("TLS 1.0", "TLS 1.1"):
                code = {True: c.RED, False: c.GREEN}.get(ok)
            else:
                code = None
            parts.append(f"{name}: {c(txt, code)}")
        print("\nTLS versions: " + " | ".join(parts))

    if "ml_dsa" in report:
        m = report["ml_dsa"]
        txt = c.status(m["status"]) + (f" ({m['signature']})" if m.get("signature") else "")
        print(f"\nML-DSA certificate on request: {txt}")

    pref = report.get("preference")
    if pref:
        b, co = pref["browser"], pref["classic_only"]
        print("\nServer preference:")
        rows = [("browser-like client (X25519MLKEM768 + X25519 key shares)",
                 c.good(b.get("group"), is_pq_group(b.get("group"))) if b.get("ok") else b.get("error")),
                ("client without any PQ group",
                 co.get("group") if co.get("ok") else
                 c(co.get("error"), c.GREEN if co.get("error") == "handshake failed" else c.ORANGE))]
        cf = pref.get("classic_first")
        if cf:
            via = " via HelloRetryRequest" if cf.get("hrr") else ""
            val = (c.good(cf.get("group"), is_pq_group(cf.get("group"))) if cf.get("ok")
                   else cf.get("error"))
            rows.append((f"client with a {co.get('group')} key share only, PQ advertised",
                         f"{val}{via}"))
        width = max(len(r[0]) for r in rows)
        for label, val in rows:
            print(f"  {label:<{width}} : {val}")
        text, good = preference_summary(pref)
        print(f"  => {c.good(text, good)}")

    cnsa = report.get("cnsa")
    if cnsa:
        print("\nNSA CNSA suites (CNSA 1.0: RFC 9151; CNSA 2.0: draft-becker-cnsa2-tls-profile):")

        def show(label, r, indent):
            line = f"{indent}{label:<{30 - len(indent)}}: {c.status(r['status'])}"
            if r.get("negotiated"):
                n = r["negotiated"]
                line += f"  ({n['group']}, {n['signature']}, {n['cipher']})"
            if r.get("reason"):
                line += f"  ({r['reason']})"
            print(line)
            for miss in r.get("missing", []):
                print(f"{indent}    missing: {miss}")
            if r.get("note"):
                print(f"{indent}    note: {r['note']}")

        c1 = cnsa["cnsa1"]
        show("CNSA 1.0 (TLS 1.2 or 1.3)", {k: v for k, v in c1.items()
                                          if k in ("status", "reason")}, "  ")
        show("TLS 1.3", c1["tls13"], "      ")
        show("TLS 1.2", c1["tls12"], "      ")
        if c1.get("note"):
            print(f"      note: {c1['note']}")
        show("CNSA 2.0 (TLS 1.3 only)", cnsa["cnsa2"], "  ")

    adv = report.get("advice")
    if adv:
        print(f"\nAdvice (profile: {adv['profile']}):")
        if adv.get("error"):
            print(f"  {adv['error']}")
        marks = {"add": ("+ ADD", c.ORANGE), "remove": ("- REMOVE", c.RED),
                 "prefer": ("~ PREFER", c.ORANGE), "consider": ("? CONSIDER", c.DIM),
                 "keep": ("= KEEP", c.GREEN)}
        for it in sorted(adv["items"], key=lambda i: list(marks).index(i["action"])):
            label, code = marks[it["action"]]
            print(f"  {c(f'{label:<11}', code)} {it['item']}")
            print(f"              {it['why']}")
        tips = adv.get("suggested_openssl_settings")
        if tips:
            print("  Suggested OpenSSL settings (see --guide for nginx/Apache/HAProxy):")
            for k, val in tips.items():
                print(f"    {k} = {val}")

    if report.get("warning"):
        print(c(f"\n[!] {report['warning']}", c.ORANGE))

    sig = report.get("pq_signature", {}) if report["baseline"].get("handshake_ok") else {}
    sig_txt = c.good(V_YES if sig.get("handshake") else V_NO, bool(sig.get("handshake")))
    if not sig.get("handshake") and sig.get("ml_dsa_on_request"):
        sig_txt += c(" (ML-DSA on request)", c.GREEN)
    print(f"\n=> Post-quantum key exchange: {c.status(report['verdict'])}"
          + (f" | PQ signature: {sig_txt}" if sig else ""))


CSV_FIELDS = ["target", "connect", "sni", "starttls", "verdict", "supported_groups", "default_group",
              "preference", "hrr", "handshake_signature", "leaf_signature", "pq_signature",
              "ml_dsa_on_request", "cnsa1", "cnsa2", "tls_versions", "classical_groups", "warning"]


def csv_row(r):
    base = r.get("baseline", {})
    leaf = (r.get("chain") or [{}])[0]
    cf = (r.get("preference") or {}).get("classic_first", {})
    sig = r.get("pq_signature", {})
    cnsa = r.get("cnsa", {})
    return {
        "target": r["target"], "connect": r["connect"], "sni": r["sni"] or "",
        "starttls": r.get("starttls") or "", "verdict": r["verdict"],
        "supported_groups": ";".join(g["group"] for g in r["groups"] if g["status"] == S_OK),
        "default_group": base.get("default_group", ""),
        "preference": preference_summary(r.get("preference"))[0] or "",
        "hrr": cf.get("hrr", ""),
        "handshake_signature": base.get("handshake_signature", ""),
        "leaf_signature": leaf.get("signature", ""),
        "pq_signature": sig.get("handshake", ""),
        "ml_dsa_on_request": sig.get("ml_dsa_on_request", ""),
        "cnsa1": cnsa.get("cnsa1", {}).get("status", ""),
        "cnsa2": cnsa.get("cnsa2", {}).get("status", ""),
        "tls_versions": ";".join(n for n, ok in r.get("tls_versions", {}).items() if ok),
        "classical_groups": ";".join(r.get("classical_groups", [])),
        "warning": r.get("warning", ""),
    }


def print_check(info, c, providers):
    """Output of --check: what pqscan found about the local OpenSSL."""
    v = lambda t: ".".join(map(str, t))  # noqa: E731
    print(f"OpenSSL binary : {info['path']}")
    print(f"Version        : {info['version']}")
    print(f"Binary/library : {v(info['binary'])} / {v(info['library'])} "
          + c("(>= 3.5 required: OK)", c.GREEN))
    print("Providers      : default" + (f", {', '.join(providers)}" if providers else ""))
    print(f"PQ TLS groups  : {c(', '.join(info['pq_groups']), c.GREEN)}")
    print(f"ML-DSA sigalgs : {c(', '.join(info['ml_dsa']), c.GREEN)}")
    print(c("=> this OpenSSL can run every pqscan test", c.GREEN))


# --------------------------------------------------------------------------- guide

GUIDE = """\
PQSCAN GUIDE - how to read the results

1. WHAT PQSCAN DOES
  pqscan opens real TLS handshakes with `openssl s_client`, each one restricted to a single
  algorithm, and records what the server accepts. It never sends application data. A
  "post-quantum" (PQ) key exchange protects today's traffic against "harvest now, decrypt
  later": an attacker who records it cannot decrypt it with a future quantum computer.

2. COLORS
  green   good for post-quantum security (PQ group accepted, PQ preferred, ML-DSA, compliant)
  orange  missing or weak (group rejected, PQ not preferred, profile not met)
  red     bad (no PQ key exchange, no TLS 1.3, TLS 1.0/1.1 enabled, connection error)
  grey    neutral or not about the server (classical group not accepted, the local OpenSSL
          does not know the algorithm)

3. POST-QUANTUM GROUPS TABLE
  One handshake per group, offering only that group.
    SUPPORTED                 the server completed the handshake with this group
    REJECTED                  the server refused it (normal for most groups: servers usually
                              deploy X25519MLKEM768 only)
    NO TLS 1.3                the server has no TLS 1.3, so no ML-KEM at all
    UNDETERMINED              even a default handshake fails: nothing can be concluded
    TIMEOUT, CONNECTION ERROR the target did not answer
    UNKNOWN TO LOCAL OPENSSL  your OpenSSL lacks the group (use --provider oqsprovider)
  Types: "hybrid" = ML-KEM combined with a classical curve (secure as long as either part
  holds); "pure" = ML-KEM alone. X25519MLKEM768 is the hybrid used by browsers and CDNs.
  CNSA 2.0 column: "yes" for MLKEM1024 (the only CNSA 2.0 key exchange), "hybrid" for
  SecP384r1MLKEM1024 (contains ML-KEM-1024, but is not the CNSA 2.0 profile's group).

4. CLASSICAL GROUPS TABLE
  The same test for classical groups. They are not quantum-safe; they are the fallback for
  clients without ML-KEM. CNSA 1.0 contains no post-quantum algorithm: its only groups are
  secp384r1, ffdhe3072 and ffdhe4096, marked "yes" in the CNSA 1.0 column.
  Colors: SUPPORTED in green = a sound classical fallback; in orange = weak (ffdhe2048:
  112-bit security, below CNSA 1.0 and the BSI minimum of 3000 bits); REJECTED in grey =
  neutral (a server needs only some of these groups); red = connection error.

5. DEFAULT HANDSHAKE AND CERTIFICATES
  default_group        what a default OpenSSL client gets (green when PQ)
  handshake_signature  the server's signature (green when ML-DSA)
  Certificate chain    key and signature of each certificate sent (green when PQ)
  ML-DSA on request    the client accepts only ML-DSA: does the server have an ML-DSA
                       certificate? Servers can hold a classical and an ML-DSA certificate
                       and pick per client.
  Public web PKI certificates are still classical: a PQ signature is not expected yet. The
  key exchange is the urgent part (recorded traffic); signatures only matter once a quantum
  computer exists.

6. SERVER PREFERENCE (shown when a PQ group is supported)
  browser-like client   offers X25519MLKEM768 and X25519 key shares: which one wins?
  client without PQ     offers classical groups only: is it still accepted?
  client with a classical key share only, PQ advertised: if the server still picks PQ, it
  pays one more round trip (HelloRetryRequest) to get it, so it actively prefers PQ.
  Verdicts: "prefers PQ" (best), "accepts PQ but keeps the classical group" (PQ only for
  clients that send a PQ key share first), "PQ mandatory" (classical clients rejected).

7. TLS VERSIONS
  Each version is tested alone (TLS 1.0-1.2 with OpenSSL security level 0, so that a server
  that still accepts them is detected). ML-KEM exists only in TLS 1.3: a server without
  TLS 1.3 gets "NO" even though pqscan worked; the warning says which versions it speaks.
  TLS 1.0 and 1.1 are deprecated (RFC 8996) and shown in red when enabled.

8. NSA CNSA SUITES
  pqscan tries a handshake restricted to each profile; when it fails, each component is
  tested and the missing ones are listed. It then checks the server's choice when a CNSA
  client also offers other algorithms after the CNSA ones: the server MUST pick the CNSA ones.
    CNSA 1.0 (RFC 9151) allows TLS 1.2 or TLS 1.3; each is assessed, and CNSA 1.0 is
      COMPLIANT when at least one is. Classical only: CNSA 1.0 is not quantum-safe.
      TLS 1.3: TLS_AES_256_GCM_SHA384; secp384r1, ffdhe3072 or ffdhe4096;
        ecdsa_secp384r1_sha384 or rsa_pss_*_sha384.
      TLS 1.2: ECDHE-ECDSA, ECDHE-RSA, DHE-RSA or RSA key transport, always with
        AES-256-GCM-SHA384; ECDHE on secp384r1, DHE with a 3072 or 4096-bit prime;
        ecdsa_secp384r1_sha384, rsa_pkcs1_sha384 or rsa_pss_*_sha384.
      Both: certificate ECDSA P-384, or RSA 3072/4096 with an odd exponent
        2^16 < e < 2^256, signed with SHA-384. TLS 1.0/1.1 must not be used (noted).
    CNSA 2.0 (draft-becker-cnsa2-tls-profile, NSA authors): TLS 1.3 only,
      TLS_AES_256_GCM_SHA384, ML-KEM-1024 alone (MLKEM1024), ML-DSA-87 certificates.
      A server without TLS 1.3 is NOT COMPLIANT.
  X25519MLKEM768 is post-quantum but is not CNSA 2.0. NSA timeline for web browsers,
  servers and cloud services: support and prefer CNSA 2.0 by 2025, exclusively by 2033.

9. VERDICT AND EXIT STATUS
  "Post-quantum key exchange: YES" = at least one PQ group is accepted.
    0  every target supports a PQ key exchange
    1  at least one target without PQ (including "no TLS 1.3")
    2  local error (OpenSSL missing or too old, provider, arguments)
    3  at least one undetermined target (unreachable, STARTTLS refused, SNI needed...)
  Use -q in scripts and monitoring; --format json|jsonl|csv for reports.

10. ADVICE (--advice web | --advice cnsa2)
  Turns the results into actions: + ADD, - REMOVE, ~ PREFER, ? CONSIDER, = KEEP.
    web    public services and browsers: TLS 1.3, X25519MLKEM768 preferred, classical
           fallback kept, TLS 1.0/1.1 and Kyber drafts removed.
    cnsa2  National Security Systems: TLS 1.3 only, MLKEM1024, ML-DSA-87,
           TLS_AES_256_GCM_SHA384, everything else removed for exclusive use.
  The suggested settings use OpenSSL >= 3.5 syntax; "/" separates preference tuples: the
  server takes a group from the first tuple when the client supports one, even if that
  costs a HelloRetryRequest. Where to put the group list:
    nginx        ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768/X25519:secp256r1:secp384r1;
    Apache       SSLOpenSSLConfCmd Groups X25519MLKEM768:SecP256r1MLKEM768/X25519:secp256r1
    HAProxy      curves X25519MLKEM768:SecP256r1MLKEM768/X25519:secp256r1   (bind line)
    openssl.cnf  Groups = ...   (system_default section; applies to every program)
  The server must be linked with OpenSSL >= 3.5 for ML-KEM. Advice only covers what pqscan
  tested; check the server documentation before changing production settings.

11. SUPPORTED PROTOCOLS
  Any service that speaks TLS over TCP:
    Direct TLS (just give the port):
      HTTPS 443, SMTPS/submissions 465, IMAPS 993, POP3S 995, LDAPS 636, FTPS (implicit) 990,
      NNTPS 563, IRC over TLS 6697, XMPP direct TLS 5223/5270, DNS over TLS 853,
      SIP over TLS 5061, syslog over TLS 6514, MQTT 8883, AMQP 5671, Kubernetes API 6443,
      Docker daemon 2376, and any custom TLS port.
    STARTTLS (--starttls PROTO, default port in brackets):
      smtp (25; use 587 for submission), lmtp (24), pop3 (110), imap (143), ftp (21),
      xmpp (5222), xmpp-server (5269), irc (6667), postgres (5432), mysql (3306),
      nntp (119), sieve (4190), ldap (389).
  Not supported: QUIC / HTTP/3 and DTLS (UDP), SSH, IPsec/IKEv2, WireGuard, OpenVPN, RDP,
  SMB, and SSL 2.0/3.0. Those need protocol-specific tools.

12. LIMITS
  - pqscan sees one vantage point: a load balancer or CDN may answer differently elsewhere
    (use --all-addrs for every address of a name).
  - It tests the server, not the clients: a PQ server only helps clients that offer PQ.
  - Without SNI, many virtual hosts refuse the handshake (give --sni for an IP target).
  - Servers that require a client certificate may abort the handshake.
  - The results reflect the server's configuration at scan time.
"""


def show_guide(c):
    """--guide: print the guide, through a pager when the output is a terminal."""
    text = GUIDE
    if c.on:
        lines = []
        for line in text.splitlines():
            if re.match(r"^(PQSCAN GUIDE|\d+\. )", line):
                line = c(line, c.BOLD)
            lines.append(line)
        text = "\n".join(lines) + "\n"
    if sys.stdout.isatty():
        import pydoc
        pydoc.pager(text)
    else:
        sys.stdout.write(text)


# --------------------------------------------------------------------------- main

def build_groups(a):
    if a.groups:
        out = []
        for name in re.split(r"[,:\s]+", a.groups.strip()):
            if name:
                out.append(KNOWN_GROUPS.get(name.lower(), (name, "?", "custom", "-")))
        return out
    return PQ_GROUPS + (EXTRA_GROUPS if a.extra else [])


class BannerParser(argparse.ArgumentParser):
    """ArgumentParser whose --help starts with the PQScan banner."""
    banner = ""

    def format_help(self):
        return self.banner + "\n\n" + super().format_help()


def positive(kind):
    """argparse type: a number > 0."""
    def conv(text):
        try:
            v = kind(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid number: {text}") from None
        if v <= 0:
            raise argparse.ArgumentTypeError(f"must be > 0: {text}")
        return v
    conv.__name__ = kind.__name__
    return conv


def build_parser(colored):
    ap = BannerParser(
        prog="pqscan",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"pqscan {__version__} - post-quantum readiness scanner for TLS 1.3 services "
                    "(ML-KEM, ML-DSA, NSA CNSA 1.0/2.0), using openssl s_client.",
        epilog="examples:\n"
               "  pqscan example.com\n"
               "  pqscan example.com:8443 example.org [2001:db8::1]:443\n"
               "  pqscan 192.0.2.10 8443 --sni www.example.com\n"
               "  pqscan mail.example.com --starttls smtp\n"
               "  pqscan example.com --all-addrs\n"
               "  pqscan -f targets.txt --format csv > results.csv\n"
               "  pqscan example.com -q && echo 'PQ OK'\n"
               "  pqscan example.com --advice          (or --advice cnsa2)\n"
               "  pqscan --check\n"
               "  pqscan --guide                       (how to read the results)\n\n"
               "target file (-f, '-' = stdin): one target per line, 'host[:port] [sni]' or\n"
               "'host port [sni]'; IPv6 in brackets when a port is given; '#' starts a comment.\n\n"
               "exit status: 0 = PQ everywhere, 1 = at least one target without PQ,\n"
               "             2 = local error, 3 = at least one undetermined target.")
    ap.add_argument("targets", nargs="*", metavar="target [port]",
                    help="FQDN or IP, optionally host:port or [IPv6]:port; several allowed. "
                         "Default port: 443, or the STARTTLS protocol's port")
    ap.add_argument("-f", "--file", help="target file, one per line ('-' = standard input)")
    ap.add_argument("--sni", help="SNI to send (default: the host name; none for an IP)")
    ap.add_argument("--starttls", choices=sorted(STARTTLS_PORTS), metavar="PROTO",
                    help="upgrade to TLS with STARTTLS: " + ", ".join(sorted(STARTTLS_PORTS)))
    ap.add_argument("--all-addrs", action="store_true",
                    help="scan every IPv4/IPv6 address of the name (load balancers, anycast)")
    ap.add_argument("--groups", help="comma-separated groups to test instead of the default list")
    ap.add_argument("--extra", action="store_true",
                    help="also test non-native groups (legacy Kyber, oqs-provider)")
    ap.add_argument("--no-cnsa", action="store_true",
                    help="skip the NSA CNSA 1.0/2.0 assessment (fewer connections)")
    ap.add_argument("--advice", nargs="?", const="web", choices=ADVICE_PROFILES, metavar="PROFILE",
                    help="list what to add, remove or keep for a target profile: 'web' (default: "
                         "public services, browsers) or 'cnsa2' (NSA CNSA 2.0); tests more groups "
                         "and cipher suites")
    ap.add_argument("--guide", action="store_true",
                    help="explain the results, how to read them, and the supported protocols")
    ap.add_argument("--provider", action="append", default=[],
                    help="OpenSSL provider to load (e.g. oqsprovider); repeatable")
    ap.add_argument("--provider-path", help="directory of the provider modules")
    ap.add_argument("--openssl", default=None,
                    help="OpenSSL >= 3.5 binary (default: "
                         + ("the one bundled with this program)" if getattr(sys, "frozen", False)
                            else "openssl from PATH)"))
    ap.add_argument("--check", action="store_true",
                    help="check the local OpenSSL (version, ML-KEM, ML-DSA) and exit")
    ap.add_argument("--timeout", type=positive(float), default=10.0,
                    help="per-connection timeout, seconds")
    ap.add_argument("-j", "--jobs", type=positive(int), default=4, help="parallel connections")
    ap.add_argument("--format", choices=("text", "json", "jsonl", "csv"), default="text")
    ap.add_argument("--json", action="store_true", help="shortcut for --format json")
    ap.add_argument("-q", "--quiet", action="store_true", help="no output, exit status only")
    ap.add_argument("--no-color", action="store_true", help="disable colors (or set NO_COLOR=1)")
    ap.add_argument("-V", "--version", action="version",
                    version=f"%(prog)s {__version__} by {__author__}\n{__url__}")
    art = BANNER.strip("\n")
    tag = f"v{__version__} by {__author__}"
    ap.banner = art + "\n" + tag.rjust(max(len(ln) for ln in art.splitlines()))
    if colored:
        ap.banner = f"\033[{Color.CYAN}m{ap.banner}\033[0m"
    return ap


def main():
    ap = build_parser(color_wanted("--no-color" in sys.argv))
    a = ap.parse_args()
    fmt = "json" if a.json else a.format
    c = Color(color_wanted(a.no_color))
    if a.guide:
        show_guide(c)
        sys.exit(0)
    if a.advice == "cnsa2":
        a.no_cnsa = False  # the CNSA 2.0 advice needs the CNSA assessment

    def die(msg):
        print(c(f"[!] {msg}", c.RED), file=sys.stderr)
        sys.exit(2)

    ossl = OpenSSL(a.openssl or default_openssl(), a.timeout, a.starttls, a.provider, a.provider_path)
    try:
        info = ossl.check()
    except LocalError as e:
        die(str(e))
    vstr = info["version"]
    if a.check:
        print_check(info, c, a.provider)
        sys.exit(0)

    default_port = STARTTLS_PORTS[a.starttls] if a.starttls else 443
    targets = []  # (host, port, explicit SNI or None)
    try:
        cli, explicit = [], []
        for tok in a.targets:  # "host port": a bare number is the previous target's port
            if tok.isdigit() and cli and not explicit[-1]:
                cli[-1][1], explicit[-1] = port_number(tok), True
            else:
                h, p = split_hostport(tok)
                cli.append([h, p or default_port])
                explicit.append(p is not None)
        if a.sni and len(cli) > 1:
            raise ValueError("--sni only works with a single target (otherwise: 3rd field of -f)")
        targets += [(h, p, a.sni) for h, p in cli]
        if a.file:
            fh = sys.stdin if a.file == "-" else open(a.file, encoding="utf-8")
            with fh:
                for raw in fh:
                    line = raw.split("#", 1)[0].strip()
                    if line:
                        targets.append(parse_target_line(line, default_port))
    except (OSError, ValueError) as e:
        die(f"targets: {e}")
    if not targets:
        ap.error("give a target (host [port]) or a file (-f)")

    groups = build_groups(a)
    reports = []
    with ThreadPoolExecutor(max_workers=a.jobs) as ex:
        for host, port, sni in targets:
            sni = sni or (None if is_ip(host) else host)
            if a.all_addrs and not is_ip(host):
                try:
                    addrs = resolve_all(host, port)
                    err = None if addrs else "no IPv4 or IPv6 address"
                except socket.gaierror as e:
                    addrs, err = [], e.strerror
                if err:
                    reports.append({"target": connect_arg(host, port), "connect": connect_arg(host, port),
                                    "sni": sni, "starttls": a.starttls, "baseline": {"error": err},
                                    "groups": [], "verdict": V_UNDET,
                                    "warning": f"DNS resolution failed: {err}"})
                for ip in addrs:
                    reports.append(scan(ossl, ex, f"{connect_arg(host, port)} [{ip}]", ip, port, sni,
                                        groups, not a.no_cnsa, a.advice))
            else:
                reports.append(scan(ossl, ex, connect_arg(host, port), host, port, sni, groups,
                                    not a.no_cnsa, a.advice))

    verdicts = [r["verdict"] for r in reports]
    rc = 1 if V_NO in verdicts else (3 if V_UNDET in verdicts else 0)
    if a.quiet:
        sys.exit(rc)

    if fmt == "json":
        if len(reports) == 1:
            doc = dict(reports[0], openssl=vstr)
        else:
            doc = {"openssl": vstr, "targets": reports}
        print(json.dumps(doc, indent=2))  # ASCII (\uXXXX escapes): safe in any console encoding
    elif fmt == "jsonl":
        for r in reports:
            print(json.dumps(dict(r, openssl=vstr)))
    elif fmt == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
        w.writeheader()
        for r in reports:
            w.writerow(csv_row(r))
        sys.stdout.write(buf.getvalue())
    else:
        print(f"OpenSSL : {vstr}" + (f"  (providers: {', '.join(a.provider)})" if a.provider else ""))
        for r in reports:
            print("\n" + "=" * 78)
            print_text(r, c)
        if len(reports) > 1:
            print("\n" + "=" * 78 + "\nSummary:")
            for r in reports:
                sup = ", ".join(g["group"] for g in r["groups"] if g["status"] == S_OK) or "-"
                cn = r.get("cnsa", {})
                cn_txt = " ".join(f"{n}:{'yes' if cn.get(k, {}).get('status') == C_OK else 'no'}"
                                  for k, n in (("cnsa1", "CNSA1"), ("cnsa2", "CNSA2"))) if cn else ""
                pad = " " * (13 - len(r["verdict"]))
                print(f"  {r['target']:<42} {c.status(r['verdict'])}{pad}{cn_txt:<20} {sup}")
    sys.exit(rc)


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):  # never die on a character the console cannot show
        stream.reconfigure(errors="replace")
    try:
        main()
    except KeyboardInterrupt:
        sys.stderr.write("\ninterrupted\n")
        os._exit(130)  # do not wait for the running handshakes
