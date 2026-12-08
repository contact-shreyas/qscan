"""TLS endpoint scanner.

For each host:port it combines:
  * a normal handshake through Python's `ssl` module (protocol, cipher, leaf certificate)
  * protocol-version probes (TLS 1.0 - 1.3)
  * raw ClientHello probes for hybrid post-quantum groups and certificate family (pqprobe)

Only endpoints explicitly given by the user are contacted. No crawling, no port scanning.
"""

from __future__ import annotations

import re
import socket
import ssl
import warnings
from dataclasses import dataclass, field
from urllib.parse import urlparse

from cryptography import x509

from ..catalog import REC_KEX, REC_SAFE, REC_TLS_OLD, classify
from ..models import Finding, Risk
from . import pqprobe
from .certs import analyze_certificate

MAX_TARGETS = 64


def parse_target(target: str) -> tuple[str, int]:
    t = target.strip()
    if "://" in t:
        u = urlparse(t)
        if not u.hostname:
            raise ValueError(f"invalid target {target!r}")
        return u.hostname, u.port or 443
    m = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::(\d+))?", t)      # [ipv6]:port
    if m:
        return m.group(1), int(m.group(2) or 443)
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    if any(c in t for c in "/*") or not t:
        raise ValueError(f"invalid target {target!r}: give a single host or host:port (no ranges or wildcards)")
    return t, 443


@dataclass
class TLSResult:
    host: str
    port: int
    error: str | None = None
    version: str | None = None
    cipher: str | None = None
    leaf_der: bytes | None = None
    trusted: bool | None = None
    trust_error: str | None = None
    versions: dict[str, bool | None] = field(default_factory=dict)
    groups: dict[str, pqprobe.ProbeResult] = field(default_factory=dict)
    cert_family: dict[str, bool] | None = None


def _context(verify: bool, ca_file: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_file) if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _sni(host: str) -> str | None:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return None
    except OSError:
        return host


def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeout: float):
    # With hostname checking on, Python needs the name (or IP) to match against;
    # without it, only send SNI for DNS names.
    server_hostname = host if ctx.check_hostname else _sni(host)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=server_hostname) as s:
            return s.version(), s.cipher(), s.getpeercert(binary_form=True)


def _version_supported(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    ctx = _context(verify=False)
    try:
        with warnings.catch_warnings():           # probing legacy versions on purpose
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
        if version < ssl.TLSVersion.TLSv1_2:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None                       # local OpenSSL cannot even offer this version
    try:
        _handshake(host, port, ctx, timeout)
        return True
    except ssl.SSLError as exc:
        if "NO_PROTOCOLS_AVAILABLE" in str(exc).upper():
            return None                   # refused locally, says nothing about the server
        return False                      # server rejected the version
    except OSError:
        return None


def probe_endpoint(target: str, *, timeout: float = 5.0, ca_file: str | None = None, legacy: bool = True) -> TLSResult:
    host, port = parse_target(target)
    res = TLSResult(host, port)

    try:
        res.version, cipher, res.leaf_der = _handshake(host, port, _context(verify=False), timeout)
        res.cipher = cipher[0] if cipher else None
    except ssl.SSLError as exc:
        res.error = f"handshake failed with local {ssl.OPENSSL_VERSION}: {exc.reason or exc}"
    except OSError as exc:
        res.error = f"connection failed: {exc}"
        return res

    if res.leaf_der:
        try:
            _handshake(host, port, _context(verify=True, ca_file=ca_file), timeout)
            res.trusted = True
        except ssl.SSLCertVerificationError as exc:
            res.trusted, res.trust_error = False, exc.verify_message
        except (ssl.SSLError, OSError) as exc:
            res.trusted, res.trust_error = None, str(exc)

    versions = [("TLS-1.3", ssl.TLSVersion.TLSv1_3), ("TLS-1.2", ssl.TLSVersion.TLSv1_2)]
    if legacy:
        versions += [("TLS-1.1", ssl.TLSVersion.TLSv1_1), ("TLS-1.0", ssl.TLSVersion.TLSv1)]
    res.versions = {name: _version_supported(host, port, v, timeout) for name, v in versions}

    res.groups = pqprobe.probe_groups(host, port, timeout=timeout)
    accepted = next((g for g, r in res.groups.items() if r.accepted), None)
    if accepted and not res.versions.get("TLS-1.3"):
        # A ServerHello with supported_versions=TLS 1.3 from the raw probe is proof of TLS 1.3,
        # even when the local OpenSSL cannot finish the handshake (e.g. ML-DSA-only server).
        res.versions["TLS-1.3"] = True
    if accepted:
        res.cert_family = pqprobe.probe_certificate_family(host, port, accepted, timeout=timeout)
    return res


def _cipher_algorithm(cipher: str) -> str | None:
    c = cipher.upper().replace("_", "-")
    m = re.search(r"AES-?(128|256)", c)          # not the MAC/PRF hash: TLS_AES_128_GCM_SHA256 is AES-128
    size = m.group(1) if m else None
    if "CHACHA20" in c:
        return "ChaCha20-Poly1305"
    if "AES" in c:
        mode = "GCM" if "GCM" in c else "CCM" if "CCM" in c else "CBC"
        return f"AES-{size}-{mode}" if size else f"AES-{mode}"
    if "RC4" in c:
        return "RC4"
    if "3DES" in c or "DES-CBC3" in c:
        return "3DES"
    return None


def findings_from_result(res: TLSResult) -> list[Finding]:
    loc = f"{res.host}:{res.port}"
    out: list[Finding] = []

    if res.error and not res.groups:
        return [Finding("tls", loc, "protocol", "TLS", "endpoint", Risk.UNKNOWN, "Endpoint unreachable; nothing assessed.", detail=res.error)]

    # ---- protocol versions ------------------------------------------------------
    enabled = [v for v, ok in res.versions.items() if ok]
    legacy = [v for v in enabled if v in ("TLS-1.0", "TLS-1.1")]
    untested = [v for v, ok in res.versions.items() if ok is None]
    detail = "enabled: " + (", ".join(enabled) or "none detected")
    if untested:
        detail += f"; not testable with local OpenSSL: {', '.join(untested)}"
    out.append(Finding(
        "tls", loc, "protocol", legacy[-1] if legacy else (enabled[0] if enabled else "TLS"), "protocol versions",
        Risk.BROKEN if legacy else Risk.SAFE, REC_TLS_OLD if legacy else "TLS 1.0/1.1 disabled.", detail=detail,
        extra={"versions": res.versions, "negotiated": res.version, "cipher": res.cipher},
    ))

    # ---- key exchange -----------------------------------------------------------
    hybrid = [g for g in pqprobe.HYBRID_GROUPS if res.groups.get(g) and res.groups[g].accepted]
    classical = [g for g in ("x25519", "secp256r1") if res.groups.get(g) and res.groups[g].accepted]
    tls13 = bool(hybrid or classical)
    if hybrid:
        out.append(Finding(
            "tls", loc, "algorithm", hybrid[0], "TLS key exchange", Risk.SAFE, REC_SAFE,
            detail=f"hybrid PQC groups accepted: {', '.join(hybrid)}; classical also accepted: {', '.join(classical) or 'none'}",
            extra={"groups": {g: r.status for g, r in res.groups.items()}},
        ))
    elif tls13:
        out.append(Finding(
            "tls", loc, "algorithm", "ECDH-" + ("X25519" if "x25519" in classical else "P-256"), "TLS key exchange",
            Risk.QUANTUM_VULNERABLE, REC_KEX,
            detail=f"no hybrid PQC group accepted (tested {', '.join(pqprobe.HYBRID_GROUPS)}); classical groups: {', '.join(classical)}",
            extra={"groups": {g: r.status for g, r in res.groups.items()}},
        ))
    elif res.cipher:
        kex = "ECDH" if "ECDHE" in res.cipher else "DH" if "DHE" in res.cipher else "RSA"
        out.append(Finding(
            "tls", loc, "algorithm", kex, "TLS key exchange (TLS 1.2)", Risk.QUANTUM_VULNERABLE, REC_KEX,
            detail=f"TLS 1.3 not offered; cipher {res.cipher}" + ("; RSA key transport has no forward secrecy" if kex == "RSA" else ""),
        ))

    # ---- bulk cipher -------------------------------------------------------------
    if res.cipher:
        alg = _cipher_algorithm(res.cipher)
        if alg:
            info = classify(alg)
            out.append(Finding("tls", loc, "algorithm", alg, "TLS bulk encryption", info.risk, info.recommendation,
                               detail=f"negotiated {res.cipher} over {res.version}"))

    # ---- certificate ---------------------------------------------------------------
    fam = res.cert_family or {}
    conclusive = fam and fam.get("ML-DSA") != fam.get("classical")
    if res.leaf_der:
        f = analyze_certificate(x509.load_der_x509_certificate(res.leaf_der), loc, source="tls", role="server")
        if res.trusted is False:
            f.detail += f"; not trusted: {res.trust_error}"
        out.append(f)
    elif conclusive:
        is_pq = fam["ML-DSA"]
        out.append(Finding(
            "tls", loc, "certificate", "ML-DSA" if is_pq else "RSA/ECDSA", "server certificate",
            Risk.SAFE if is_pq else Risk.QUANTUM_VULNERABLE, REC_SAFE if is_pq else classify("ECDSA").recommendation,
            detail=("server only accepts ML-DSA signature schemes" if is_pq else "server only accepts classical signature schemes")
            + " (detected with signature_algorithms probes; full handshake needs OpenSSL 3.5+ locally: "
            + (res.error or "n/a") + ")",
            extra={"cert_family_probe": fam},
        ))
    return out


def scan_tls(targets: list[str], *, timeout: float = 5.0, ca_file: str | None = None, legacy: bool = True) -> list[Finding]:
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"refusing to scan more than {MAX_TARGETS} endpoints in one run")
    findings: list[Finding] = []
    for t in targets:
        try:
            res = probe_endpoint(t, timeout=timeout, ca_file=ca_file, legacy=legacy)
        except ValueError as exc:
            findings.append(Finding("tls", t, "protocol", "TLS", "endpoint", Risk.UNKNOWN, "Invalid target.", detail=str(exc)))
            continue
        findings.extend(findings_from_result(res))
    return findings
