from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

FIXTURES = Path(__file__).parent / "fixtures"


def make_cert(key, name: str, hash_alg=hashes.SHA256(), days: int = 30, not_before_days: int = -1) -> x509.Certificate:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=not_before_days))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hash_alg)
    )


@pytest.fixture(scope="session")
def cert_dir(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("certs")
    rsa2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    p256 = ec.generate_private_key(ec.SECP256R1())
    # cryptography >= 51 refuses to create SHA-1 signatures, so this one was made once with
    # `openssl req -x509 -newkey rsa:1024 -sha1` and committed (certificate only, no key).
    (d / "weak-rsa1024-sha1.pem").write_bytes((FIXTURES / "certs-legacy-rsa1024-sha1.pem").read_bytes())
    (d / "rsa2048.der").write_bytes(make_cert(rsa2048, "rsa2048").public_bytes(serialization.Encoding.DER))
    (d / "ecdsa-expired.crt").write_bytes(
        make_cert(p256, "old-ecdsa", days=-1, not_before_days=-10).public_bytes(serialization.Encoding.PEM))
    (d / "mldsa65-chain.pem").write_bytes((FIXTURES / "certs" / "mldsa65-chain.pem").read_bytes())
    (d / "notes.txt").write_text("not a certificate")
    return d
