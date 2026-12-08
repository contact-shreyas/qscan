from qscan.models import Risk
from qscan.scanners.certs import scan_certificates


def by_file(findings):
    out = {}
    for f in findings:
        out.setdefault(f.location.split("#")[0].replace("\\", "/").rsplit("/", 1)[-1], []).append(f)
    return out


def test_scan_directory(cert_dir):
    found = by_file(scan_certificates([cert_dir]))
    assert set(found) == {"weak-rsa1024-sha1.pem", "rsa2048.der", "ecdsa-expired.crt", "mldsa65-chain.pem"}

    weak = found["weak-rsa1024-sha1.pem"][0]
    assert weak.algorithm == "RSA-1024"
    assert weak.extra["signature_algorithm"] == "SHA1withRSA"
    assert weak.risk is Risk.BROKEN
    assert weak.extra["self_signed"]

    rsa = found["rsa2048.der"][0]
    assert rsa.algorithm == "RSA-2048"
    assert rsa.risk is Risk.QUANTUM_VULNERABLE

    old = found["ecdsa-expired.crt"][0]
    assert old.algorithm == "ECDSA-P-256"
    assert old.extra["expired"] is True
    assert "EXPIRED" in old.detail


def test_mldsa_chain_is_pqc_safe(cert_dir):
    chain = by_file(scan_certificates([cert_dir / "mldsa65-chain.pem"]))["mldsa65-chain.pem"]
    assert len(chain) == 2                       # leaf + intermediate
    for f in chain:
        assert f.algorithm == "ML-DSA-65"
        assert f.extra["signature_algorithm"] == "ML-DSA-65"
        assert f.risk is Risk.SAFE
    assert chain[1].extra["is_ca"] is True


def test_garbage_file_is_reported_not_crashing(tmp_path):
    bad = tmp_path / "broken.pem"
    bad.write_text("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
    [f] = scan_certificates([bad])
    assert f.risk is Risk.UNKNOWN
