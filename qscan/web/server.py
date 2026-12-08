"""QScan web dashboard: run scans from the browser and explore the results.

    qscan serve                 # http://127.0.0.1:8900

Scans run in a background thread and are stored as JSON files (default ~/.qscan/scans),
so the history survives restarts. The server binds to localhost by default because it
reads local paths and opens outbound TLS connections on the user's behalf.
"""

from __future__ import annotations

import json
import ssl
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__
from ..cbom import build_cbom, readiness_score
from ..models import Finding, Risk
from ..report import render_html, sort_findings, verdict
from ..scanners import scan_certificates, scan_code, scan_tls
from ..scanners.tls import MAX_TARGETS, parse_target

STATIC = Path(__file__).parent / "static"


class ScanRequest(BaseModel):
    name: str | None = Field(None, max_length=80)
    tls: list[str] = Field(default_factory=list, max_length=MAX_TARGETS)
    certs: list[str] = Field(default_factory=list, max_length=50)
    code: list[str] = Field(default_factory=list, max_length=50)
    ca_file: str | None = None
    timeout: float = Field(5.0, ge=1, le=30)
    legacy: bool = True


class ScanStore:
    def __init__(self, directory: Path):
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _path(self, scan_id: str) -> Path:
        if not scan_id.isalnum():
            raise KeyError(scan_id)
        return self.dir / f"{scan_id}.json"

    def save(self, scan: dict) -> None:
        # Reads and writes share one lock: on Windows os.replace fails while another
        # handle has the target open. The retry covers antivirus/indexer handles.
        with self._lock:
            tmp = self._path(scan["id"]).with_suffix(".tmp")
            tmp.write_text(json.dumps(scan), encoding="utf-8")
            for attempt in range(20):
                try:
                    tmp.replace(self._path(scan["id"]))
                    return
                except PermissionError:
                    if attempt == 19:
                        raise
                    time.sleep(0.05)

    def get(self, scan_id: str) -> dict:
        p = self._path(scan_id)
        with self._lock:
            if not p.exists():
                raise KeyError(scan_id)
            return json.loads(p.read_text(encoding="utf-8"))

    def all(self) -> list[dict]:
        scans = []
        with self._lock:
            for p in self.dir.glob("*.json"):
                try:
                    scans.append(json.loads(p.read_text(encoding="utf-8")))
                except (OSError, json.JSONDecodeError):
                    continue
        return sorted(scans, key=lambda s: s["created_at"], reverse=True)

    def delete(self, scan_id: str) -> None:
        p = self._path(scan_id)
        with self._lock:
            if not p.exists():
                raise KeyError(scan_id)
            p.unlink()


def summarize(scan: dict) -> dict:
    findings = [Finding.from_dict(f) for f in scan.get("findings", [])]
    counts = {r.value: sum(1 for f in findings if f.risk is r) for r in Risk}
    v, color = verdict(findings) if scan["status"] == "done" else ("", "")
    return {
        **{k: scan[k] for k in ("id", "name", "created_at", "status", "targets", "duration_s", "error")},
        "score": readiness_score(findings),
        "counts": counts,
        "total": len(findings),
        "by_source": {s: sum(1 for f in findings if f.source == s) for s in ("tls", "certificate", "code")},
        "verdict": v,
        "verdict_level": color,
    }


def _targets(req: ScanRequest) -> list[str]:
    return [*req.tls, *req.certs, *req.code]


def create_app(data_dir: Path) -> FastAPI:
    store = ScanStore(data_dir)
    app = FastAPI(title="QScan dashboard", version=__version__, docs_url="/api/docs")

    def run(scan: dict, req: ScanRequest) -> None:
        t0 = time.perf_counter()
        findings: list[Finding] = []
        try:
            if req.tls:
                findings += scan_tls(req.tls, timeout=req.timeout, ca_file=req.ca_file, legacy=req.legacy)
            if req.certs:
                findings += scan_certificates([Path(p) for p in req.certs])
            if req.code:
                findings += scan_code([Path(p) for p in req.code])
            scan["status"] = "done"
        except Exception as exc:  # surface the error in the UI instead of a stuck "running"
            scan["status"], scan["error"] = "failed", f"{type(exc).__name__}: {exc}"
        scan["findings"] = [f.to_dict() for f in sort_findings(findings)]
        scan["duration_s"] = round(time.perf_counter() - t0, 2)
        store.save(scan)

    @app.get("/api/info")
    def info():
        return {
            "version": __version__,
            "openssl": ssl.OPENSSL_VERSION,
            "full_pqc_handshake": ssl.OPENSSL_VERSION_INFO >= (3, 5),
            "data_dir": str(store.dir),
            "cwd": str(Path.cwd()),
        }

    @app.post("/api/scans", status_code=202)
    def start_scan(req: ScanRequest):
        if not _targets(req):
            raise HTTPException(400, "add at least one TLS endpoint, certificate path or code path")
        for t in req.tls:
            try:
                parse_target(t)
            except ValueError as exc:
                raise HTTPException(400, str(exc))
        for p in [*req.certs, *req.code, *([req.ca_file] if req.ca_file else [])]:
            if not Path(p).exists():
                raise HTTPException(400, f"path not found on the scanning machine: {p}")
        scan = {
            "id": uuid.uuid4().hex[:12],
            "name": req.name or ", ".join(_targets(req))[:80],
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "status": "running",
            "targets": {"tls": req.tls, "certs": req.certs, "code": req.code},
            "duration_s": None,
            "error": None,
            "findings": [],
        }
        store.save(scan)
        threading.Thread(target=run, args=(scan, req), daemon=True).start()
        return {"id": scan["id"]}

    @app.get("/api/scans")
    def list_scans():
        return [summarize(s) for s in store.all()]

    def _get(scan_id: str) -> dict:
        try:
            return store.get(scan_id)
        except KeyError:
            raise HTTPException(404, "scan not found")

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str):
        scan = _get(scan_id)
        return {**summarize(scan), "findings": scan["findings"]}

    @app.delete("/api/scans/{scan_id}", status_code=204)
    def delete_scan(scan_id: str):
        try:
            store.delete(scan_id)
        except KeyError:
            raise HTTPException(404, "scan not found")

    @app.get("/api/scans/{scan_id}/cbom")
    def cbom(scan_id: str):
        scan = _get(scan_id)
        bom = build_cbom([Finding.from_dict(f) for f in scan["findings"]])
        return JSONResponse(bom, headers={"content-disposition": f'attachment; filename="qscan-{scan_id}.cbom.json"'})

    @app.get("/api/scans/{scan_id}/findings")
    def findings(scan_id: str):
        return JSONResponse(_get(scan_id)["findings"],
                            headers={"content-disposition": f'attachment; filename="qscan-{scan_id}.findings.json"'})

    @app.get("/api/scans/{scan_id}/report", response_class=HTMLResponse)
    def report(scan_id: str):
        scan = _get(scan_id)
        return render_html([Finding.from_dict(f) for f in scan["findings"]], _targets_from(scan))

    @app.get("/", include_in_schema=False)
    def index():
        return RedirectResponse("/ui/")

    app.mount("/ui", StaticFiles(directory=STATIC, html=True), name="ui")
    return app


def _targets_from(scan: dict) -> list[str]:
    t = scan["targets"]
    return [*t.get("tls", []), *t.get("certs", []), *t.get("code", [])]
