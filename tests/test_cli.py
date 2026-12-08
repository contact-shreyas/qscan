import json

from typer.testing import CliRunner

from qscan.cli import app

from .conftest import FIXTURES

runner = CliRunner()


def test_code_scan_writes_outputs_and_fails_on_broken(tmp_path):
    cbom, html, js = tmp_path / "cbom.json", tmp_path / "r.html", tmp_path / "f.json"
    res = runner.invoke(app, ["code", str(FIXTURES / "vulnerable"), "--cbom", str(cbom), "--html", str(html),
                              "--json", str(js), "--fail-on", "broken", "--quiet"])
    assert res.exit_code == 2, res.output
    assert json.loads(cbom.read_text())["specVersion"] == "1.6"
    assert "PQC Readiness Report" in html.read_text(encoding="utf-8")
    assert any(f["algorithm"] == "MD5" for f in json.loads(js.read_text()))


def test_pqc_only_cert_passes_quantum_gate():
    res = runner.invoke(app, ["certs", str(FIXTURES / "certs"), "--fail-on", "quantum-vulnerable"])
    assert res.exit_code == 0, res.output
    assert "PQC-ready" in res.output


def test_scan_requires_a_target():
    res = runner.invoke(app, ["scan"])
    assert res.exit_code != 0
