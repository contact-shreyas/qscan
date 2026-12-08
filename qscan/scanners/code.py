"""Source tree scanner: walks files and applies the regex rules in qscan.rules."""

from __future__ import annotations

from pathlib import Path

from ..catalog import REC_KEY_EXPOSED, classify
from ..models import Finding
from ..rules import RULES, Rule

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
             ".tox", ".mypy_cache", ".pytest_cache", "site-packages", "vendor", "target", ".next", ".idea"}
MAX_BYTES = 1_000_000


def _matches_file(rule: Rule, path: Path) -> bool:
    name = path.name
    return any(name == s or name.endswith(s) for s in rule.files)


def iter_source_files(root: Path):
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]):
            continue
        if p.is_file() and p.stat().st_size <= MAX_BYTES:
            yield p


def scan_file(path: Path, display: str) -> list[Finding]:
    rules = [rule for rule in RULES if _matches_file(rule, path)]
    if not rules:
        return []
    raw = path.read_bytes()
    if b"\x00" in raw[:4096]:
        return []
    text = raw.decode("utf-8", errors="replace")
    out: list[Finding] = []
    seen: set[tuple[int, str, str]] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:  # minified bundles: skip, too noisy
            continue
        for rule in rules:
            for m in rule.pattern.finditer(line):
                alg = rule.algorithm_for(m)
                key = (lineno, rule.id, alg)
                if key in seen:
                    continue
                seen.add(key)
                info = classify(alg, rule.usage)
                risk = rule.risk_override or info.risk
                rec = REC_KEY_EXPOSED if rule.id == "private-key-in-repo" else (rule.recommendation_override or info.recommendation)
                out.append(Finding(
                    source="code", location=display, asset_type="related-crypto-material" if rule.id == "private-key-in-repo" else "algorithm",
                    algorithm=alg, usage=rule.usage, risk=risk, recommendation=rec,
                    detail=f"rule {rule.id}", line=lineno, evidence=line.strip()[:160],
                ))
    return out


def scan_code(paths: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for root in paths:
        base = root if root.is_dir() else root.parent
        for f in iter_source_files(root):
            try:
                display = f.relative_to(base).as_posix()
            except ValueError:
                display = str(f)
            findings.extend(scan_file(f, display))
    return findings
