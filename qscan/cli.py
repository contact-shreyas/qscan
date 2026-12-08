"""qscan command line interface."""

from __future__ import annotations

import json
from enum import Enum
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .cbom import build_cbom, readiness_score
from .models import Finding, Risk
from .report import render_html, sort_findings, verdict
from .scanners import scan_certificates, scan_code, scan_tls

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Crypto discovery and post-quantum readiness scanner (TLS endpoints, certificates, source code).")
console = Console()

STYLE = {Risk.BROKEN: "bold red", Risk.QUANTUM_VULNERABLE: "bold dark_orange", Risk.WEAKENED: "yellow",
         Risk.UNKNOWN: "grey62", Risk.SAFE: "bold green"}


class FailOn(str, Enum):
    broken = "broken"
    quantum_vulnerable = "quantum-vulnerable"
    weakened = "weakened"
    never = "never"


CbomOpt = Annotated[Optional[Path], typer.Option("--cbom", help="Write a CycloneDX 1.6 CBOM (JSON) to this file.")]
HtmlOpt = Annotated[Optional[Path], typer.Option("--html", help="Write an HTML report to this file.")]
JsonOpt = Annotated[Optional[Path], typer.Option("--json", help="Write raw findings as JSON to this file.")]
FailOpt = Annotated[FailOn, typer.Option("--fail-on", help="Exit with code 2 if any finding is at least this severe (for CI).")]
QuietOpt = Annotated[bool, typer.Option("--quiet", "-q", help="Only print the summary.")]


def _print(findings: list[Finding], quiet: bool) -> None:
    if not quiet:
        table = Table(show_lines=False, header_style="bold", expand=True)
        for col, kw in (("Risk", {"no_wrap": True}), ("Location", {"overflow": "fold", "ratio": 3}), ("Algorithm", {"ratio": 2}),
                        ("Usage", {"ratio": 2}), ("Detail", {"ratio": 5})):
            table.add_column(col, **kw)
        for f in sort_findings(findings):
            table.add_row(f"[{STYLE[f.risk]}]{f.risk.label}[/]", f.where, f.algorithm, f.usage, f.detail)
        console.print(table)
    counts = {r: sum(1 for f in findings if f.risk is r) for r in Risk}
    score = readiness_score(findings)
    console.print(
        f"\n[bold]Readiness score:[/] {'n/a' if score is None else f'{score}/100'}   "
        + "   ".join(f"[{STYLE[r]}]{r.label}: {counts[r]}[/]" for r in Risk)
    )
    console.print(f"[bold]{verdict(findings)[0]}[/]")


def _run(tls: list[str], certs: list[Path], code: list[Path], *, timeout: float, ca_file: Optional[Path], legacy: bool,
         cbom: Optional[Path], html: Optional[Path], json_out: Optional[Path], fail_on: FailOn, quiet: bool) -> None:
    findings: list[Finding] = []
    with console.status("scanning..."):
        if tls:
            findings += scan_tls(tls, timeout=timeout, ca_file=str(ca_file) if ca_file else None, legacy=legacy)
        if certs:
            findings += scan_certificates(certs)
        if code:
            findings += scan_code(code)

    _print(findings, quiet)
    targets = [*tls, *map(str, certs), *map(str, code)]
    if cbom:
        cbom.write_text(json.dumps(build_cbom(findings), indent=2), encoding="utf-8")
        console.print(f"CBOM written to {cbom}")
    if html:
        html.write_text(render_html(findings, targets), encoding="utf-8")
        console.print(f"HTML report written to {html}")
    if json_out:
        json_out.write_text(json.dumps([f.to_dict() for f in sort_findings(findings)], indent=2), encoding="utf-8")
        console.print(f"Findings written to {json_out}")

    if fail_on is not FailOn.never:
        threshold = Risk(fail_on.value).severity
        if any(f.risk.severity >= threshold for f in findings):
            raise typer.Exit(code=2)


@app.command()
def scan(
    tls: Annotated[list[str], typer.Option("--tls", help="host[:port] or https:// URL. Repeatable.")] = [],
    certs: Annotated[list[Path], typer.Option("--certs", exists=True, help="Certificate file or folder. Repeatable.")] = [],
    code: Annotated[list[Path], typer.Option("--code", exists=True, help="Source file or folder. Repeatable.")] = [],
    timeout: Annotated[float, typer.Option(help="Per-connection timeout in seconds.")] = 5.0,
    ca_file: Annotated[Optional[Path], typer.Option("--ca-file", exists=True, help="Extra trust anchor (PEM) for TLS verification.")] = None,
    legacy: Annotated[bool, typer.Option(help="Also test TLS 1.0/1.1 support.")] = True,
    cbom: CbomOpt = None, html: HtmlOpt = None, json_out: JsonOpt = None,
    fail_on: FailOpt = FailOn.never, quiet: QuietOpt = False,
):
    """Scan any mix of TLS endpoints, certificate files and source trees into one report."""
    if not (tls or certs or code):
        raise typer.BadParameter("give at least one of --tls, --certs, --code")
    _run(tls, certs, code, timeout=timeout, ca_file=ca_file, legacy=legacy, cbom=cbom, html=html,
         json_out=json_out, fail_on=fail_on, quiet=quiet)


@app.command("tls")
def tls_cmd(
    targets: Annotated[list[str], typer.Argument(help="host[:port] or https:// URL")],
    timeout: float = 5.0,
    ca_file: Annotated[Optional[Path], typer.Option("--ca-file", exists=True)] = None,
    legacy: bool = True,
    cbom: CbomOpt = None, html: HtmlOpt = None, json_out: JsonOpt = None,
    fail_on: FailOpt = FailOn.never, quiet: QuietOpt = False,
):
    """Scan TLS endpoints: versions, hybrid PQC key exchange, cipher, certificate."""
    _run(targets, [], [], timeout=timeout, ca_file=ca_file, legacy=legacy, cbom=cbom, html=html,
         json_out=json_out, fail_on=fail_on, quiet=quiet)


@app.command("certs")
def certs_cmd(
    paths: Annotated[list[Path], typer.Argument(exists=True, help="Certificate files or folders (PEM/DER)")],
    cbom: CbomOpt = None, html: HtmlOpt = None, json_out: JsonOpt = None,
    fail_on: FailOpt = FailOn.never, quiet: QuietOpt = False,
):
    """Scan X.509 certificates: key and signature algorithms, expiry, self-signed."""
    _run([], paths, [], timeout=5, ca_file=None, legacy=False, cbom=cbom, html=html,
         json_out=json_out, fail_on=fail_on, quiet=quiet)


@app.command("code")
def code_cmd(
    paths: Annotated[list[Path], typer.Argument(exists=True, help="Source files or folders")],
    cbom: CbomOpt = None, html: HtmlOpt = None, json_out: JsonOpt = None,
    fail_on: FailOpt = FailOn.never, quiet: QuietOpt = False,
):
    """Scan source code and configs for cryptographic API usage."""
    _run([], [], paths, timeout=5, ca_file=None, legacy=False, cbom=cbom, html=html,
         json_out=json_out, fail_on=fail_on, quiet=quiet)


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Interface to bind. Keep the default unless you know why: the server reads local paths.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port for the dashboard.")] = 8900,
    data_dir: Annotated[Path, typer.Option("--data-dir", help="Where scan results are stored.")] = Path.home() / ".qscan" / "scans",
):
    """Start the web dashboard (needs: pip install "qscan[web]")."""
    try:
        import uvicorn

        from .web.server import create_app
    except ImportError:
        console.print('[red]The dashboard needs extra packages:[/] pip install "qscan[web]"')
        raise typer.Exit(1)
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(f"[yellow]Warning:[/] binding to {host} lets anyone who can reach it run scans from this machine.")
    console.print(f"QScan dashboard on [bold]http://{'localhost' if host in ('127.0.0.1', '::1') else host}:{port}[/]  (results in {data_dir})")
    uvicorn.run(create_app(data_dir), host=host, port=port, log_level="warning")


@app.command()
def version():
    """Print the qscan version."""
    console.print(f"qscan {__version__}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
