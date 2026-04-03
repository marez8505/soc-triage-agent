#!/usr/bin/env python3
"""
SOC Triage Agent — Interactive CLI Demo

Demonstrates the AI-powered triage pipeline using IBM watsonx.ai Granite
models (or a fully-functional rule-based fallback in demo mode).

Usage
-----
    # Run demo mode (no API key required):
    python demo.py --mode demo --all

    # Triage a specific alert:
    python demo.py --mode demo --alert-id ALERT-003

    # Run with watsonx (requires API key in .env):
    python demo.py --mode watsonx --alert-id ALERT-001

    # Verbose mode with reasoning trace:
    python demo.py --mode demo --alert-id ALERT-002 --verbose
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from config.settings import get_settings
from src.agent.soc_agent import SOCTriageAgent
from src.models.schemas import TriageVerdict
from src.tools.alert_ingest import _load_sample_alerts
from src.utils.formatters import (
    format_alert_summary,
    format_triage_verdict,
    severity_color,
    verdict_color,
    risk_color,
)

console = Console()


# ── Banner ──────────────────────────────────────────────────────────────────

BANNER = r"""
[bold cyan]
  ███████  ██████   ██████     ████████ ██████  ██  █████   ██████  ███████
  ██      ██    ██ ██             ██    ██   ██ ██ ██   ██ ██       ██
  ███████ ██    ██ ██             ██    ██████  ██ ███████ ██   ███ █████
       ██ ██    ██ ██             ██    ██   ██ ██ ██   ██ ██    ██ ██
  ███████  ██████   ██████        ██    ██   ██ ██ ██   ██  ██████  ███████
[/bold cyan]
[dim]  AI-Powered SOC Triage Agent · Built on IBM watsonx.ai Granite[/dim]
"""


def print_banner() -> None:
    """Display the application banner."""
    console.print(BANNER)
    console.print()


# ── Alert listing ───────────────────────────────────────────────────────────


def list_alerts() -> None:
    """Print a table of all available sample alerts."""
    alerts = _load_sample_alerts()
    table = Table(title="Available Sample Alerts", show_lines=True, expand=False)
    table.add_column("Alert ID", style="bold", width=12)
    table.add_column("Type", width=18)
    table.add_column("Severity", width=10)
    table.add_column("Source", width=24)
    table.add_column("Description", max_width=60)

    for alert in alerts.values():
        sev = alert.severity if isinstance(alert.severity, str) else alert.severity.value
        table.add_row(
            alert.id,
            str(alert.alert_type),
            Text(sev, style=severity_color(sev)),
            alert.source,
            alert.description[:80] + "..." if len(alert.description) > 80 else alert.description,
        )

    console.print(table)
    console.print()


# ── Single alert triage ────────────────────────────────────────────────────


def triage_single(agent: SOCTriageAgent, alert_id: str, verbose: bool) -> TriageVerdict:
    """Triage a single alert with animated output."""
    console.print(Rule(f"[bold]Triaging {alert_id}[/bold]"))
    console.print()

    # Show the raw alert
    alerts = _load_sample_alerts()
    if alert_id in alerts:
        console.print(format_alert_summary(alerts[alert_id]))
        console.print()

    # Run triage with progress indicator
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Running SOC triage analysis...", total=None)

        start = time.time()
        verdict = agent.triage_alert(alert_id)
        elapsed = time.time() - start

    # Display verdict
    console.print(format_triage_verdict(verdict))
    console.print(f"\n[dim]Triage completed in {elapsed:.2f}s using {agent.mode} mode[/dim]")

    # Show reasoning trace if verbose
    if verbose and verdict.reasoning_trace:
        console.print()
        console.print(Rule("[bold]Reasoning Trace[/bold]"))
        tree = Tree("[bold]Agent Reasoning[/bold]")
        for step in verdict.reasoning_trace:
            if step.startswith("STEP"):
                branch = tree.add(f"[bold cyan]{step}[/bold cyan]")
            elif step.startswith("  "):
                if tree.children:
                    tree.children[-1].add(step.strip())
                else:
                    tree.add(step.strip())
            else:
                tree.add(step)
        console.print(tree)

    return verdict


# ── Batch triage ────────────────────────────────────────────────────────────


def triage_all(agent: SOCTriageAgent, verbose: bool) -> list[TriageVerdict]:
    """Triage all sample alerts and display a summary dashboard."""
    alerts = _load_sample_alerts()
    alert_ids = list(alerts.keys())

    console.print(
        f"[bold]Triaging {len(alert_ids)} alerts in {agent.mode} mode...[/bold]\n"
    )

    verdicts: list[TriageVerdict] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Processing alerts...", total=len(alert_ids))

        start = time.time()
        for aid in alert_ids:
            progress.update(task, description=f"Triaging {aid}...")
            v = agent.triage_alert(aid)
            verdicts.append(v)
            progress.advance(task)
        elapsed = time.time() - start

    # Summary dashboard
    console.print()
    console.print(Rule("[bold]Triage Results Dashboard[/bold]"))
    console.print()

    # Results table
    table = Table(title="SOC Triage Summary", show_lines=True, expand=False)
    table.add_column("Alert ID", style="bold", width=12)
    table.add_column("Type", width=18)
    table.add_column("Severity", width=10)
    table.add_column("Verdict", width=22)
    table.add_column("Confidence", width=12, justify="right")
    table.add_column("Risk Score", width=12, justify="right")
    table.add_column("Risk Level", width=10)

    for v in verdicts:
        alert = alerts.get(v.alert_id)
        at_val = str(alert.alert_type) if alert else "N/A"
        sev_val = (alert.severity if isinstance(alert.severity, str) else alert.severity.value) if alert else "N/A"

        vstr = v.verdict if isinstance(v.verdict, str) else v.verdict.value
        rl = v.risk_assessment.risk_level
        rl_str = rl if isinstance(rl, str) else rl.value

        table.add_row(
            v.alert_id,
            at_val,
            Text(sev_val, style=severity_color(sev_val)),
            Text(vstr, style=verdict_color(vstr)),
            f"{v.confidence:.0%}",
            f"{v.risk_assessment.score:.0f}/100",
            Text(rl_str, style=risk_color(rl_str)),
        )

    console.print(table)

    # Statistics
    console.print()
    tp = sum(1 for v in verdicts if (v.verdict if isinstance(v.verdict, str) else v.verdict.value) == "TRUE_POSITIVE")
    fp = sum(1 for v in verdicts if (v.verdict if isinstance(v.verdict, str) else v.verdict.value) == "FALSE_POSITIVE")
    ni = sum(1 for v in verdicts if (v.verdict if isinstance(v.verdict, str) else v.verdict.value) == "NEEDS_INVESTIGATION")

    stats_table = Table(show_header=False, box=None, padding=(0, 3))
    stats_table.add_column("Label", style="bold")
    stats_table.add_column("Value")
    stats_table.add_row("Total Alerts", str(len(verdicts)))
    stats_table.add_row("True Positives", Text(str(tp), style="bold red"))
    stats_table.add_row("False Positives", Text(str(fp), style="green"))
    stats_table.add_row("Needs Investigation", Text(str(ni), style="bold yellow"))
    stats_table.add_row("Avg Risk Score", f"{sum(v.risk_assessment.score for v in verdicts) / len(verdicts):.1f}/100")
    stats_table.add_row("Processing Time", f"{elapsed:.2f}s ({elapsed / len(verdicts):.2f}s per alert)")
    stats_table.add_row("Mode", agent.mode)

    console.print(Panel(stats_table, title="[bold]Statistics[/bold]", expand=False))

    # Show individual details for HIGH/CRITICAL verdicts
    critical_verdicts = [
        v for v in verdicts
        if (v.verdict if isinstance(v.verdict, str) else v.verdict.value) == "TRUE_POSITIVE"
        and v.risk_assessment.score >= 60
    ]

    if critical_verdicts:
        console.print()
        console.print(Rule("[bold red]High-Priority True Positives — Detail[/bold red]"))
        for v in critical_verdicts[:5]:
            console.print()
            console.print(format_triage_verdict(v))

    return verdicts


# ── Main entry point ────────────────────────────────────────────────────────


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SOC Triage Agent — AI-powered security alert triage",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python demo.py --mode demo --all            Triage all sample alerts
  python demo.py --alert-id ALERT-003         Triage a specific alert
  python demo.py --mode watsonx --all         Use IBM watsonx.ai Granite
  python demo.py --list                       List available sample alerts
        """,
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "watsonx", "demo"],
        default="auto",
        help="Execution mode: auto (detect), watsonx (LLM), demo (rule-based)",
    )
    parser.add_argument(
        "--alert-id",
        type=str,
        default=None,
        help="Triage a specific alert by ID (e.g., ALERT-001)",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Triage all sample alerts",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        dest="list_alerts",
        help="List all available sample alerts",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show detailed reasoning trace",
    )
    return parser.parse_args()


def main() -> None:
    """CLI entry point."""
    args = parse_args()
    print_banner()

    settings = get_settings()

    # Show mode info
    if args.mode == "auto":
        if settings.watsonx_available:
            console.print(
                "[green]✓ watsonx.ai credentials detected — using Granite LLM[/green]"
            )
        else:
            console.print(
                "[yellow]⚠ No watsonx.ai credentials — running in demo mode (rule-based triage)[/yellow]"
            )
            console.print(
                "[dim]  Set WATSONX_API_KEY and WATSONX_PROJECT_ID in .env for LLM mode[/dim]"
            )
    console.print()

    # List alerts
    if args.list_alerts:
        list_alerts()
        return

    # Validate args
    if not args.alert_id and not args.all:
        console.print(
            "[yellow]Specify --alert-id ALERT-XXX or --all to begin triage.[/yellow]"
        )
        console.print("[dim]Use --list to see available alerts, or --help for usage.[/dim]")
        list_alerts()
        return

    # Build agent
    try:
        agent = SOCTriageAgent(
            settings=settings,
            mode=args.mode,
            verbose=args.verbose,
        )
    except EnvironmentError as e:
        console.print(f"[bold red]Configuration Error:[/bold red] {e}")
        sys.exit(1)

    # Execute triage
    if args.all:
        triage_all(agent, verbose=args.verbose)
    elif args.alert_id:
        triage_single(agent, args.alert_id, verbose=args.verbose)


if __name__ == "__main__":
    main()
