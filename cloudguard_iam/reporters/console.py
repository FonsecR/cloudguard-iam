"""Rich executive terminal showcase: summary banner, severity table, Blast Radius, and Attack Path Trees."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from cloudguard_iam.models import AuditReport

SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold black on dark_orange",
    "MEDIUM": "bold black on yellow",
    "LOW": "bold black on green",
}

SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "bold dark_orange",
    "MEDIUM": "bold yellow",
    "LOW": "bold green",
}


def render_console_report(report: AuditReport, console: Console | None = None) -> None:
    con = console or Console()
    counts = report.severity_counts

    header = Text()
    header.append("CloudGuard-IAM ", style="bold cyan")
    header.append(f"v{report.version}\n", style="dim")
    header.append(f"Account: {report.account_id}  |  Source: {report.source}  |  Principals: {report.principals_scanned}\n", style="white")
    header.append("CRITICAL: ", style="bold red")
    header.append(f"{counts['CRITICAL']}   ", style="bold white")
    header.append("HIGH: ", style="bold dark_orange")
    header.append(f"{counts['HIGH']}   ", style="bold white")
    header.append("MEDIUM: ", style="bold yellow")
    header.append(f"{counts['MEDIUM']}   ", style="bold white")
    header.append("LOW: ", style="bold green")
    header.append(f"{counts['LOW']}", style="bold white")
    if report.partial_visibility:
        header.append("\n[!] Partial visibility: some IAM objects returned AccessDenied (see warnings).", style="bold yellow")

    con.print(Panel(header, border_style="cyan", expand=False))

    # 1. Executive Findings Table
    if not report.findings:
        con.print("\n[bold green][✓] No privilege escalation paths detected.[/bold green]\n")
    else:
        tbl = Table(title="Privilege Escalation Findings", show_lines=True, header_style="bold cyan")
        tbl.add_column("Severity", justify="center", no_wrap=True)
        tbl.add_column("Rule ID", style="bold", no_wrap=True)
        tbl.add_column("Principal", style="bold white")
        tbl.add_column("Vector / Title")
        tbl.add_column("Policy Source", style="dim")
        tbl.add_column("Confidence", justify="center", no_wrap=True)

        for f in report.findings:
            sev_badge = Text(f" {f.severity} ", style=SEV_STYLE[f.severity])
            conf_style = "green" if f.confidence == "HIGH" else "yellow"
            tbl.add_row(
                sev_badge,
                f.rule_id,
                f"{f.principal_name}\n[dim]({f.principal_type})[/dim]",
                f"{f.title}\n[dim]Actions: {', '.join(f.matched_actions)}[/dim]",
                ", ".join(f.policy_sources[:3]),
                f"[{conf_style}]{f.confidence}[/{conf_style}]",
            )
        con.print(tbl)

    # 2. Visual Attack Path Trees (Rich Tree)
    if report.findings:
        con.print()
        root_tree = Tree("[bold red]Escalation Attack Paths (Privilege Graph)[/bold red]")
        seen_paths: set[tuple[str, ...]] = set()
        for f in report.findings:
            key = tuple(f.attack_path)
            if not key or key in seen_paths:
                continue
            seen_paths.add(key)

            branch = root_tree.add(
                f"[{SEV_COLOR[f.severity]}]{f.severity}[/{SEV_COLOR[f.severity]}] "
                f"[bold white]{f.attack_path[0]}[/bold white] [dim]({f.rule_id})[/dim]"
            )
            node = branch
            # attack_path alternates: principal, action, target, action, target...
            idx = 1
            while idx + 1 < len(f.attack_path):
                action = f.attack_path[idx]
                target = f.attack_path[idx + 1]
                node = node.add(f"[bold yellow]{action}[/bold yellow] ──▶ [bold magenta]{target}[/bold magenta]")
                idx += 2
            if idx < len(f.attack_path):
                node = node.add(f"[bold red]{f.attack_path[idx]}[/bold red]")
            if f.conditions_detected:
                node.add(f"[dim]Condition: {'; '.join(f.conditions_detected[:2])}[/dim]")
            node.add(f"[green]Fix:[/green] {f.remediation}")
        con.print(root_tree)

    # 3. Blast Radius Table
    if report.blast_radius:
        con.print()
        btbl = Table(title="Identity Blast Radius (Top Risk)", header_style="bold magenta")
        btbl.add_column("Principal", style="bold white")
        btbl.add_column("Type", style="dim")
        btbl.add_column("Score", justify="right", no_wrap=True)
        btbl.add_column("Tier", justify="center", no_wrap=True)
        btbl.add_column("Admin Path", justify="center")
        btbl.add_column("Vectors", justify="right")
        btbl.add_column("Reachable Roles")

        for b in report.blast_radius[:12]:
            bar_filled = b.score // 10
            bar = f"[{SEV_COLOR[b.tier]}]{'█' * bar_filled}[/{SEV_COLOR[b.tier]}][dim]{'░' * (10 - bar_filled)}[/dim]"
            btbl.add_row(
                b.principal_name,
                b.principal_type,
                f"{bar} [bold]{b.score:>3}[/bold]",
                Text(f" {b.tier} ", style=SEV_STYLE[b.tier]),
                "[bold red]YES[/bold red]" if b.reaches_admin else "[green]NO[/green]",
                str(b.escalation_vectors),
                ", ".join(b.reachable_roles) if b.reachable_roles else "[dim]—[/dim]",
            )
        con.print(btbl)
