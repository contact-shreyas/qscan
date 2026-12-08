from qscan.models import Risk
from qscan.scanners.code import scan_code

from .conftest import FIXTURES

VULN = FIXTURES / "vulnerable"


def hits():
    return {(f.location, f.algorithm, f.risk) for f in scan_code([VULN])}


def test_python_rules():
    h = hits()
    assert ("legacy_crypto.py", "RSA-2048", Risk.QUANTUM_VULNERABLE) in h
    assert ("legacy_crypto.py", "RSA-1024", Risk.BROKEN) in h
    assert ("legacy_crypto.py", "ECDSA-P-256", Risk.QUANTUM_VULNERABLE) in h
    assert ("legacy_crypto.py", "MD5", Risk.BROKEN) in h
    assert ("legacy_crypto.py", "SHA-1", Risk.BROKEN) in h
    assert ("legacy_crypto.py", "3DES", Risk.BROKEN) in h
    assert ("legacy_crypto.py", "AES-ECB", Risk.BROKEN) in h


def test_js_rules():
    h = hits()
    assert ("server.js", "RSA", Risk.QUANTUM_VULNERABLE) in h
    assert ("server.js", "ECDH", Risk.QUANTUM_VULNERABLE) in h
    assert ("server.js", "SHA-1", Risk.BROKEN) in h
    assert ("server.js", "3DES", Risk.BROKEN) in h
    assert ("server.js", "AES-256-GCM", Risk.SAFE) in h


def test_java_rules():
    h = hits()
    assert ("Legacy.java", "ECDSA", Risk.QUANTUM_VULNERABLE) in h
    assert ("Legacy.java", "MD5", Risk.BROKEN) in h
    assert ("Legacy.java", "AES-ECB", Risk.BROKEN) in h          # bare "AES" defaults to ECB
    assert ("Legacy.java", "SHA1withRSA", Risk.BROKEN) in h
    assert ("Legacy.java", "ECDH", Risk.QUANTUM_VULNERABLE) in h


def test_go_rules_include_pqc_positive_findings():
    h = hits()
    assert ("main.go", "RSA-3072", Risk.QUANTUM_VULNERABLE) in h
    assert ("main.go", "ECDSA-P-384", Risk.QUANTUM_VULNERABLE) in h
    assert ("main.go", "ML-KEM-768", Risk.SAFE) in h
    assert ("main.go", "TLS-1.0", Risk.BROKEN) in h
    assert ("main.go", "X25519MLKEM768", Risk.SAFE) in h


def test_config_and_secret_rules():
    h = hits()
    assert ("nginx.conf", "TLS-1.0", Risk.BROKEN) in h
    assert ("nginx.conf", "RC4", Risk.BROKEN) in h
    assert ("nginx.conf", "X25519MLKEM768", Risk.SAFE) in h
    assert ("leaked.env", "RSA", Risk.BROKEN) in h


def test_findings_have_line_and_evidence():
    md5 = next(f for f in scan_code([VULN]) if f.algorithm == "MD5" and f.location == "legacy_crypto.py")
    assert md5.line == 11
    assert "hashlib.md5" in md5.evidence


def test_skips_vendor_dirs_and_binary(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text('crypto.createHash("md5")')
    (tmp_path / "bin.py").write_bytes(b"\x00\x01hashlib.md5(")
    (tmp_path / "ok.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    found = scan_code([tmp_path])
    assert [f.location for f in found] == ["ok.py"]
