import pytest

from qscan.catalog import classify
from qscan.models import Risk


@pytest.mark.parametrize(
    "name, usage, risk, primitive, qlevel",
    [
        ("RSA-2048", "", Risk.QUANTUM_VULNERABLE, "signature", 0),
        ("RSA-2048", "key transport", Risk.QUANTUM_VULNERABLE, "pke", 0),
        ("RSA-1024", "", Risk.BROKEN, "signature", 0),
        ("ECDSA-P-256", "", Risk.QUANTUM_VULNERABLE, "signature", 0),
        ("ECDH-X25519", "", Risk.QUANTUM_VULNERABLE, "key-agree", 0),
        ("X25519", "", Risk.QUANTUM_VULNERABLE, "key-agree", 0),
        ("Ed25519", "", Risk.QUANTUM_VULNERABLE, "signature", 0),
        ("DH", "", Risk.QUANTUM_VULNERABLE, "key-agree", 0),
        ("SHA256withRSA", "", Risk.QUANTUM_VULNERABLE, "signature", 0),
        ("SHA1withRSA", "", Risk.BROKEN, "hash", 0),
        ("SHA1withECDSA", "", Risk.BROKEN, "hash", 0),
        ("MD5", "", Risk.BROKEN, "hash", 0),
        ("SHA-1", "", Risk.BROKEN, "hash", 0),
        ("3DES", "", Risk.BROKEN, "block-cipher", 0),
        ("RC4", "", Risk.BROKEN, "stream-cipher", 0),
        ("AES-ECB", "", Risk.BROKEN, "block-cipher", 0),
        ("TLS-1.0", "", Risk.BROKEN, "other", 0),
        ("AES-128-GCM", "", Risk.WEAKENED, "ae", 1),
        ("AES-256-GCM", "", Risk.SAFE, "ae", 5),
        ("ChaCha20-Poly1305", "", Risk.SAFE, "ae", 5),
        ("SHA-256", "", Risk.SAFE, "hash", 2),
        ("ML-KEM-768", "", Risk.SAFE, "kem", 3),
        ("ML-KEM-1024", "", Risk.SAFE, "kem", 5),
        ("ML-DSA-44", "", Risk.SAFE, "signature", 2),
        ("ML-DSA-65", "", Risk.SAFE, "signature", 3),
        ("ML-DSA-87", "", Risk.SAFE, "signature", 5),
        ("SLH-DSA-SHA2-128s", "", Risk.SAFE, "signature", 1),
        ("X25519MLKEM768", "", Risk.SAFE, "kem", 3),
        ("SecP384r1MLKEM1024", "", Risk.SAFE, "kem", 5),
        ("X25519Kyber768Draft00", "", Risk.WEAKENED, "kem", 3),
        ("something-unknown", "", Risk.UNKNOWN, "unknown", 0),
    ],
)
def test_classify(name, usage, risk, primitive, qlevel):
    info = classify(name, usage)
    assert info.risk is risk
    assert info.primitive == primitive
    assert info.quantum_level == qlevel


def test_kex_gets_kex_recommendation():
    assert "X25519MLKEM768" in classify("ECDH-P-256").recommendation
    assert "ML-DSA" in classify("ECDSA-P-256").recommendation


def test_oids():
    assert classify("ML-DSA-65").oid == "2.16.840.1.101.3.4.3.18"
    assert classify("ML-KEM-768").oid == "2.16.840.1.101.3.4.4.2"
    assert classify("RSA-2048").oid == "1.2.840.113549.1.1.1"
