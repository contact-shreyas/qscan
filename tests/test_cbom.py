import json

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from qscan.cbom import build_cbom, readiness_score
from qscan.models import Finding, Risk
from qscan.scanners.certs import scan_certificates
from qscan.scanners.code import scan_code
from qscan.scanners.tls import TLSResult, findings_from_result
from qscan.scanners.pqprobe import ProbeResult

from .conftest import FIXTURES


def _tls_findings():
    res = TLSResult(
        host="lab", port=8443, version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384",
        versions={"TLS-1.3": True, "TLS-1.2": False},
        groups={"X25519MLKEM768": ProbeResult("accepted", "X25519MLKEM768"), "x25519": ProbeResult("accepted", "x25519")},
        cert_family={"ML-DSA": True, "classical": False},
    )
    return findings_from_result(res)


def all_findings(cert_dir):
    return scan_certificates([cert_dir]) + scan_code([FIXTURES / "vulnerable"]) + _tls_findings()


def test_cbom_validates_against_cyclonedx_1_6(cert_dir):
    bom = build_cbom(all_findings(cert_dir))
    errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    assert errors is None, errors


def test_cbom_structure(cert_dir):
    bom = build_cbom(all_findings(cert_dir))
    comps = {c["bom-ref"]: c for c in bom["components"]}
    types = {c["cryptoProperties"]["assetType"] for c in comps.values()}
    assert types == {"algorithm", "certificate", "protocol", "related-crypto-material"}

    # every certificate references existing algorithm components
    for c in comps.values():
        if c["cryptoProperties"]["assetType"] == "certificate":
            props = c["cryptoProperties"]["certificateProperties"]
            assert props["signatureAlgorithmRef"] in comps
            assert props["subjectPublicKeyRef"] in comps

    mldsa = comps["crypto/algorithm/ml-dsa-65"]["cryptoProperties"]
    assert mldsa["oid"] == "2.16.840.1.101.3.4.3.18"
    assert mldsa["algorithmProperties"]["nistQuantumSecurityLevel"] == 3

    proto = comps["crypto/protocol/tls@lab:8443"]["cryptoProperties"]["protocolProperties"]
    assert proto["version"] == "1.3"
    assert "crypto/algorithm/x25519mlkem768" in proto["cryptoRefArray"]

    md5 = comps["crypto/algorithm/md5"]
    assert any(o.get("line") for o in md5["evidence"]["occurrences"])


def test_readiness_score():
    mk = lambda r: Finding("code", "x", "algorithm", "a", "u", r, "")  # noqa: E731
    assert readiness_score([mk(Risk.SAFE), mk(Risk.SAFE)]) == 100
    assert readiness_score([mk(Risk.SAFE), mk(Risk.QUANTUM_VULNERABLE)]) == 50
    assert readiness_score([mk(Risk.WEAKENED), mk(Risk.BROKEN)]) == 25
    assert readiness_score([mk(Risk.UNKNOWN)]) is None
