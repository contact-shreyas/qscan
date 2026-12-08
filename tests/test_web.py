import time

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from qscan.web.server import create_app  # noqa: E402

from .conftest import FIXTURES  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    with TestClient(create_app(tmp_path / "scans")) as c:
        yield c


def wait_done(client, scan_id, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] != "running":
            return s
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def test_dashboard_served(client):
    assert client.get("/", follow_redirects=False).headers["location"] == "/ui/"
    page = client.get("/ui/")
    assert page.status_code == 200 and "QScan" in page.text
    for asset in ("app.js", "charts.js", "style.css"):
        assert client.get(f"/ui/{asset}").status_code == 200
    assert "openssl" in client.get("/api/info").json()


def test_scan_lifecycle(client):
    r = client.post("/api/scans", json={"name": "fixtures", "code": [str(FIXTURES / "vulnerable")], "certs": [str(FIXTURES / "certs")]})
    assert r.status_code == 202
    sid = r.json()["id"]
    s = wait_done(client, sid)
    assert s["status"] == "done"
    assert s["by_source"]["code"] > 10 and s["by_source"]["certificate"] == 2
    assert s["counts"]["broken"] > 0 and 0 <= s["score"] <= 100
    assert any(f["algorithm"] == "ML-DSA-65" and f["risk"] == "pqc-safe" for f in s["findings"])

    listed = client.get("/api/scans").json()
    assert listed[0]["id"] == sid and "findings" not in listed[0]

    assert client.get(f"/api/scans/{sid}/cbom").json()["specVersion"] == "1.6"
    assert "PQC Readiness Report" in client.get(f"/api/scans/{sid}/report").text
    assert isinstance(client.get(f"/api/scans/{sid}/findings").json(), list)

    assert client.delete(f"/api/scans/{sid}").status_code == 204
    assert client.get(f"/api/scans/{sid}").status_code == 404


def test_history_persists_across_restarts(tmp_path):
    data = tmp_path / "scans"
    with TestClient(create_app(data)) as c:
        sid = c.post("/api/scans", json={"code": [str(FIXTURES / "vulnerable")]}).json()["id"]
        wait_done(c, sid)
    with TestClient(create_app(data)) as c:
        assert [s["id"] for s in c.get("/api/scans").json()] == [sid]


@pytest.mark.parametrize("body, msg", [
    ({}, "at least one"),
    ({"tls": ["10.0.0.0/24"]}, "no ranges"),
    ({"code": ["/definitely/not/here"]}, "path not found"),
])
def test_rejects_bad_requests(client, body, msg):
    r = client.post("/api/scans", json=body)
    assert r.status_code == 400 and msg in r.json()["detail"]


def test_scan_id_cannot_traverse(client):
    assert client.get("/api/scans/..%2F..%2Fetc").status_code == 404
