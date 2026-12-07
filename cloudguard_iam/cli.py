"""Typer CLI for CloudGuard-IAM."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal, Optional

import typer
from rich.console import Console
from rich.table import Table

from cloudguard_iam import __version__
from cloudguard_iam.connectors import AWSLiveConnector, OfflineParseError, load_offline_snapshot
from cloudguard_iam.engine import ESCALATION_RULES, analyze_snapshot
from cloudguard_iam.logging_config import configure_logging
from cloudguard_iam.models import AuditReport, SEVERITY_ORDER
from cloudguard_iam.reporters import (
    render_console_report,
    to_json,
    to_pentest_reporter_yaml,
    to_sarif,
)

app = typer.Typer(
    name="cloudguard-iam",
    help="Enterprise AWS IAM Privilege Escalation & Blast Radius Auditor.",
    add_completion=False,
)
scan_app = typer.Typer(help="Executa auditoria IAM em modo Live (AWS/LocalStack) ou Offline (JSON/Terraform).")
app.add_typer(scan_app, name="scan")


def _emit_outputs(
    report: AuditReport,
    fmt: Literal["console", "json", "sarif"],
    json_out: Optional[Path],
    sarif_out: Optional[Path],
    yaml_out: Optional[Path],
    fail_on: Optional[str],
) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    if fmt == "json":
        sys.stdout.write(to_json(report) + "\n")
    elif fmt == "sarif":
        sys.stdout.write(to_sarif(report) + "\n")
    else:
        render_console_report(report)

    err_con = Console(stderr=True)
    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(to_json(report), encoding="utf-8")
        err_con.print(f"[cyan][+][/cyan] JSON report saved to {json_out.resolve()}")
    if sarif_out:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(to_sarif(report), encoding="utf-8")
        err_con.print(f"[cyan][+][/cyan] SARIF 2.1.0 report saved to {sarif_out.resolve()}")
    if yaml_out:
        yaml_out.parent.mkdir(parents=True, exist_ok=True)
        yaml_out.write_text(to_pentest_reporter_yaml(report), encoding="utf-8")
        err_con.print(f"[cyan][+][/cyan] pentest-reporter YAML saved to {yaml_out.resolve()}")

    if fail_on:
        target_sev = fail_on.upper()
        if target_sev not in SEVERITY_ORDER:
            err_con.print(f"[red][x][/red] Severidade inválida em --fail-on: {fail_on}")
            raise typer.Exit(code=1)
        threshold = SEVERITY_ORDER[target_sev]  # type: ignore[index]
        if any(SEVERITY_ORDER[f.severity] <= threshold for f in report.findings):
            raise typer.Exit(code=2)


@scan_app.command("live")
def scan_live(
    profile: Optional[str] = typer.Option(None, "--profile", "-p", help="Perfil AWS CLI (~/.aws/credentials)"),
    region: str = typer.Option("us-east-1", "--region", "-r", help="Região AWS"),
    endpoint_url: Optional[str] = typer.Option(None, "--endpoint-url", help="Endpoint customizado (ex.: http://localhost:4566 para LocalStack)"),
    max_workers: int = typer.Option(8, "--max-workers", min=1, max=32, help="Threads para coleta paralela"),
    max_depth: int = typer.Option(6, "--max-depth", min=1, max=12, help="Profundidade máxima no grafo de AssumeRole"),
    fmt: Literal["console", "json", "sarif"] = typer.Option("console", "--format", "-f", help="Formato em stdout"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Exporta relatório JSON para arquivo"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif-out", help="Exporta relatório SARIF 2.1.0 para arquivo"),
    yaml_out: Optional[Path] = typer.Option(None, "--export-yaml", help="Exporta YAML para o FonsecR/pentest-reporter"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Sai com código 2 se houver achado >= SEV (CRITICAL|HIGH|MEDIUM|LOW)"),
    log_level: str = typer.Option("WARNING", "--log-level", help="Nível de log (DEBUG|INFO|WARNING|ERROR)"),
    log_format: Literal["text", "json"] = typer.Option("text", "--log-format", help="Formato de log em stderr"),
) -> None:
    """Coleta e audita políticas IAM diretamente da AWS ou LocalStack via boto3."""
    configure_logging(level=log_level, log_format=log_format)
    err_con = Console(stderr=True)
    try:
        with err_con.status("[cyan]Collecting AWS IAM state...[/cyan]", spinner="dots"):
            connector = AWSLiveConnector(
                profile=profile,
                region=region,
                endpoint_url=endpoint_url,
                max_workers=max_workers,
            )
            snapshot = connector.collect()
            report = analyze_snapshot(snapshot, max_depth=max_depth)
    except Exception as exc:
        err_con.print(f"[bold red][x] Live scan failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from None

    _emit_outputs(report, fmt, json_out, sarif_out, yaml_out, fail_on)


@scan_app.command("offline")
def scan_offline(
    file: Path = typer.Argument(..., help="Arquivo JSON (AWS get-account-authorization-details, Terraform plan ou snapshot)"),
    max_depth: int = typer.Option(6, "--max-depth", min=1, max=12, help="Profundidade máxima no grafo de AssumeRole"),
    fmt: Literal["console", "json", "sarif"] = typer.Option("console", "--format", "-f", help="Formato em stdout"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Exporta relatório JSON para arquivo"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif-out", help="Exporta relatório SARIF 2.1.0 para arquivo"),
    yaml_out: Optional[Path] = typer.Option(None, "--export-yaml", help="Exporta YAML para o FonsecR/pentest-reporter"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Sai com código 2 se houver achado >= SEV (CRITICAL|HIGH|MEDIUM|LOW)"),
    log_level: str = typer.Option("WARNING", "--log-level", help="Nível de log"),
    log_format: Literal["text", "json"] = typer.Option("text", "--log-format", help="Formato de log em stderr"),
) -> None:
    """Analisa arquivos IAM JSON ou planos Terraform 100% offline sem credenciais AWS."""
    configure_logging(level=log_level, log_format=log_format)
    err_con = Console(stderr=True)
    try:
        snapshot = load_offline_snapshot(file)
        report = analyze_snapshot(snapshot, max_depth=max_depth)
    except OfflineParseError as exc:
        err_con.print(f"[bold red][x] Parse error:[/bold red] {exc}")
        raise typer.Exit(code=1) from None

    _emit_outputs(report, fmt, json_out, sarif_out, yaml_out, fail_on)


@app.command("rules")
def list_rules() -> None:
    """Lista todos os vetores de escalonamento de privilégio suportados pelo motor."""
    con = Console()
    tbl = Table(title=f"CloudGuard-IAM Detection Rules ({len(ESCALATION_RULES) + 1} vectors)", header_style="bold cyan")
    tbl.add_column("Rule ID", style="bold", no_wrap=True)
    tbl.add_column("Severity", no_wrap=True)
    tbl.add_column("CVSS", justify="right")
    tbl.add_column("Required Actions")
    tbl.add_column("Title")
    for r in ESCALATION_RULES:
        tbl.add_row(r.rule_id, r.severity, f"{r.cvss:.1f}", ", ".join(r.required_actions), r.title)
    tbl.add_row("CG-IAM-019", "CRITICAL", "9.2", "sts:AssumeRole (multi-hop)", "AssumeRoleChain (Transitive Graph Escalation)")
    con.print(tbl)


@app.command("version")
def version_cmd() -> None:
    """Exibe a versão instalada do CloudGuard-IAM."""
    typer.echo(f"cloudguard-iam {__version__}")


if __name__ == "__main__":
    app()
