"""X.509 certificate scanner (PEM bundles and DER files)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from ..catalog import classify, curve_name
from ..models import Finding, Risk, worst

CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".cert", ".ca-bundle"}

# Public key algorithm OIDs -> canonical names (keys that need sizes are resolved below)
PUBKEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "ECDSA",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
for i, suffix in enumerate(
    ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
     "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]
):
    PUBKEY_OIDS[f"2.16.840.1.101.3.4.3.{20 + i}"] = f"SLH-DSA-{suffix}"

SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "SHA1withECDSA",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA",
    "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.2.840.10040.4.3": "SHA1withDSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    **{k: v for k, v in PUBKEY_OIDS.items() if v.startswith(("ML-DSA", "SLH-DSA"))},
}


def public_key_name(cert: x509.Certificate) -> str:
    oid = cert.public_key_algorithm_oid.dotted_string
    base = PUBKEY_OIDS.get(oid, oid)
    try:
        key = cert.public_key()
    except Exception:  # unsupported key type in this cryptography build
        return base
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA-{key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA-{curve_name(key.curve.name)}"
    if base == "DSA":                     # by OID: isinstance(dsa...) triggers a deprecation warning
        return f"DSA-{key.key_size}"
    return base


def signature_name(cert: x509.Certificate) -> str:
    oid = cert.signature_algorithm_oid.dotted_string
    return SIGNATURE_OIDS.get(oid, oid)


def _cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else name.rfc4514_string()


def analyze_certificate(cert: x509.Certificate, location: str, *, source: str = "certificate", role: str = "") -> Finding:
    pk = public_key_name(cert)
    sig = signature_name(cert)
    pk_info = classify(pk)
    sig_info = classify(sig)
    risk = worst(pk_info.risk, sig_info.risk)
    driver = pk_info if pk_info.risk.severity >= sig_info.risk.severity else sig_info

    now = datetime.now(timezone.utc)
    not_after = cert.not_valid_after_utc
    not_before = cert.not_valid_before_utc
    self_signed = cert.issuer == cert.subject
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bc.ca
    except x509.ExtensionNotFound:
        is_ca = False

    notes = [f"key {pk}", f"signed with {sig}", f"expires {not_after:%Y-%m-%d}"]
    if not_after < now:
        notes.append("EXPIRED")
    elif (not_after - now).days < 30:
        notes.append(f"expires in {(not_after - now).days} days")
    if self_signed:
        notes.append("self-signed")
    if is_ca:
        notes.append("CA certificate")

    fingerprint = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    return Finding(
        source=source,
        location=location,
        asset_type="certificate",
        algorithm=pk,
        usage=f"{role + ' ' if role else ''}certificate".strip(),
        risk=risk,
        recommendation=driver.recommendation,
        detail=f"{_cn(cert.subject)}: " + ", ".join(notes),
        extra={
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial": format(cert.serial_number, "X"),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "expired": not_after < now,
            "self_signed": self_signed,
            "is_ca": is_ca,
            "public_key_algorithm": pk,
            "signature_algorithm": sig,
            "sha256": fingerprint,
        },
    )


def load_certificates(path: Path) -> list[x509.Certificate]:
    data = path.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificates(data)
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError:
        return []


def iter_cert_files(root: Path):
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() in CERT_SUFFIXES and p.stat().st_size < 1_000_000:
            yield p


def scan_certificates(paths: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for root in paths:
        for f in iter_cert_files(root):
            try:
                certs = load_certificates(f)
            except Exception as exc:  # malformed file: report, don't crash the scan
                findings.append(Finding("certificate", str(f), "certificate", "unparseable", "certificate",
                                        Risk.UNKNOWN, "Could not parse certificate file.", detail=str(exc)[:200]))
                continue
            for idx, cert in enumerate(certs):
                loc = str(f) if len(certs) == 1 else f"{f}#{idx}"
                findings.append(analyze_certificate(cert, loc))
    return findings
