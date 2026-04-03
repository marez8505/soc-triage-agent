"""
Output formatting utilities for the SOC Triage Agent.

Provides helpers for rendering alerts, verdicts, and risk assessments as
rich terminal output and plain-text summaries.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

if TYPE_CHECKING:
    from src.models.schemas import (
        RiskAssessment,
        SecurityAlert,
        TriageVerdict,
    )

console = Console()

# ── Colour mapping ──────────────────────────────────────────────────────────

_SEVERITY_COLORS: dict[str, str] = {
    "LOW": "green",
    "MEDIUM": "yellow",
    "HIGH": "red",
    "CRITICAL": "bold red",
}

_VERDICT_COLORS: dict[str, str] = {
    "TRUE_POSITIVE": "bold red",
    "FALSE_POSITIVE": "green",
    "NEEDS_INVESTIGATION": "bold yellow",
}

_RISK_COLORS: dict[str, str] = {
    "LOW": "green",
    "MEDIUM": "yellow",
    "HIGH": "red",
    "CRITICAL": "bold white on red",
}


def severity_color(severity: str) -> str:
    """Return a Rich colour string for a severity level."""
    return _SEVERITY_COLORS.get(severity, "white")


def verdict_color(verdict: str) -> str:
    """Return a Rich colour string for a triage verdict."""
    return _VERDICT_COLORS.get(verdict, "white")


def risk_color(risk_level: str) -> str:
    """Return a Rich colour string for a risk level."""
    return _RISK_COLORS.get(risk_level, "white")


# ── Alert formatting ────────────────────────────────────────────────────────


def format_alert_summary(alert: SecurityAlert) -> Panel:
    """Render a SecurityAlert as a rich Panel."""
    sev = alert.severity if isinstance(alert.severity, str) else alert.severity.value
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="bold cyan", width=16)
    table.add_column("Value")

    table.add_row("Alert ID", alert.id)
    table.add_row("Timestamp", alert.timestamp)
    table.add_row("Source", alert.source)
    table.add_row("Type", str(alert.alert_type))
    table.add_row("Severity", Text(sev, style=severity_color(sev)))
    if alert.source_ip:
        table.add_row("Source IP", alert.source_ip)
    if alert.dest_ip:
        table.add_row("Dest IP", alert.dest_ip)
    if alert.username:
        table.add_row("Username", alert.username)
    if alert.hostname:
        table.add_row("Hostname", alert.hostname)
    table.add_row("Description", alert.description)

    return Panel(
        table,
        title=f"[bold]Security Alert — {alert.id}[/bold]",
        border_style=severity_color(sev),
        expand=False,
    )


def format_risk_badge(assessment: RiskAssessment) -> Text:
    """Return a colourised risk badge: e.g. '● CRITICAL (92/100)'."""
    rl = assessment.risk_level
    if hasattr(rl, "value"):
        rl = rl.value
    rl = str(rl)
    color = risk_color(rl)
    return Text(f"● {rl} ({assessment.score:.0f}/100)", style=color)


def format_triage_verdict(verdict: TriageVerdict) -> Panel:
    """Render a full TriageVerdict as a rich Panel."""
    v = verdict.verdict if isinstance(verdict.verdict, str) else verdict.verdict.value
    vc = verdict_color(v)

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="bold cyan", width=20)
    table.add_column("Value")

    table.add_row("Alert ID", verdict.alert_id)
    table.add_row("Verdict", Text(v, style=vc))
    table.add_row("Confidence", f"{verdict.confidence:.0%}")
    table.add_row("Risk Score", str(format_risk_badge(verdict.risk_assessment)))
    table.add_row("Business Impact", verdict.risk_assessment.business_impact)

    # Contributing factors
    factors_text = "\n".join(f"  • {f}" for f in verdict.risk_assessment.contributing_factors)
    table.add_row("Risk Factors", factors_text)

    # Remediation actions
    if verdict.recommended_actions:
        actions_lines: list[str] = []
        for action in verdict.recommended_actions:
            auto_flag = getattr(action, "automated", False)
            auto_tag = "[AUTO]" if auto_flag else "[MANUAL]"
            desc = getattr(action, "description", str(action))
            est = getattr(action, "estimated_time", "N/A")
            pri = getattr(action, "priority", "?")
            actions_lines.append(
                f"  {pri}. {auto_tag} {desc} ({est})"
            )
        table.add_row("Remediation", "\n".join(actions_lines))

    table.add_row("Summary", verdict.analyst_summary)

    return Panel(
        table,
        title=f"[bold]Triage Verdict — {verdict.alert_id}[/bold]",
        border_style=vc,
        expand=False,
    )


def format_batch_summary_table(verdicts: list[TriageVerdict]) -> Table:
    """Render a summary table for a batch of triage verdicts."""
    table = Table(title="SOC Triage Results", show_lines=True)
    table.add_column("Alert ID", style="bold")
    table.add_column("Type")
    table.add_column("Verdict")
    table.add_column("Confidence")
    table.add_column("Risk Score")
    table.add_column("Risk Level")

    for v in verdicts:
        vstr = v.verdict if isinstance(v.verdict, str) else v.verdict.value
        rl = (
            v.risk_assessment.risk_level
            if isinstance(v.risk_assessment.risk_level, str)
            else v.risk_assessment.risk_level.value
        )
        table.add_row(
            v.alert_id,
            "",  # Type is not on the verdict; caller can extend
            Text(vstr, style=verdict_color(vstr)),
            f"{v.confidence:.0%}",
            f"{v.risk_assessment.score:.0f}",
            Text(rl, style=risk_color(rl)),
        )

    return table


def plain_verdict_summary(verdict: TriageVerdict) -> str:
    """Return a plain-text one-liner for logging."""
    v = verdict.verdict if isinstance(verdict.verdict, str) else verdict.verdict.value
    rl = (
        verdict.risk_assessment.risk_level
        if isinstance(verdict.risk_assessment.risk_level, str)
        else verdict.risk_assessment.risk_level.value
    )
    return (
        f"[{verdict.alert_id}] {v} | confidence={verdict.confidence:.0%} "
        f"| risk={verdict.risk_assessment.score:.0f}/100 ({rl}) "
        f"| {verdict.analyst_summary[:120]}"
    )
