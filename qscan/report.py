from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import __version__
from .cbom import readiness_score
from .models import Finding, Risk

TEMPLATES = Path(__file__).parent / "templates"


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.risk.severity, f.source, f.location, f.line or 0))


def verdict(findings: list[Finding]) -> tuple[str, str]:
    counts = {r: sum(1 for f in findings if f.risk is r) for r in Risk}
    if not findings:
        return "No cryptographic assets found.", "unknown"
    if counts[Risk.BROKEN]:
        return f"Not ready: {counts[Risk.BROKEN]} asset(s) are insecure today, fix these first.", "broken"
    if counts[Risk.QUANTUM_VULNERABLE]:
        return (f"Not PQC-ready: {counts[Risk.QUANTUM_VULNERABLE]} asset(s) rely on RSA/ECC/DH, which a "
                "cryptographically relevant quantum computer would break.", "qv")
    if counts[Risk.WEAKENED] or counts[Risk.UNKNOWN]:
        return "Mostly PQC-ready: review the weakened / unclassified items.", "weak"
    return "PQC-ready: every detected asset is quantum-resistant.", "safe"


def render_html(findings: list[Finding], targets: list[str]) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))
    v, color = verdict(findings)
    return env.get_template("report.html.j2").render(
        findings=sort_findings(findings),
        counts={r.value: sum(1 for f in findings if f.risk is r) for r in Risk},
        risks=list(Risk),
        score=readiness_score(findings),
        verdict=v,
        verdict_color=color,
        targets=targets,
        version=__version__,
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )
