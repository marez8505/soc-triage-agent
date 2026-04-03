"""
Tool: Multi-Factor Risk Scoring Engine

Computes a 0-100 risk score based on five weighted factors:

  ┌────────────────────┬────────┐
  │ Factor             │ Weight │
  ├────────────────────┼────────┤
  │ Alert severity     │  30 %  │
  │ Threat intel conf. │  25 %  │
  │ Asset criticality  │  20 %  │
  │ Temporal anomaly   │  15 %  │
  │ Frequency          │  10 %  │
  └────────────────────┴────────┘

Each factor is normalised to 0-100 before weighting.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Optional

from langchain_core.tools import tool

from src.models.schemas import RiskAssessment, RiskLevel

# ── Weight configuration ────────────────────────────────────────────────────

WEIGHT_SEVERITY = 0.30
WEIGHT_THREAT_INTEL = 0.25
WEIGHT_ASSET_CRITICALITY = 0.20
WEIGHT_TEMPORAL = 0.15
WEIGHT_FREQUENCY = 0.10

# ── Severity mapping ────────────────────────────────────────────────────────

_SEVERITY_SCORES: dict[str, float] = {
    "LOW": 20.0,
    "MEDIUM": 50.0,
    "HIGH": 80.0,
    "CRITICAL": 100.0,
}

# ── Asset-criticality heuristic (based on IP subnet) ───────────────────────
# In a real deployment this would query a CMDB.  Here we simulate by
# assigning criticality tiers to private IP ranges.

_ASSET_CRITICALITY: list[tuple[str, float, str]] = [
    # (prefix, score 0-100, label)
    ("10.0.1.", 95.0, "Domain Controllers / AD servers"),
    ("10.0.2.", 90.0, "Database servers"),
    ("10.0.3.", 85.0, "Payment / PCI segment"),
    ("10.0.10.", 70.0, "Application servers"),
    ("10.0.20.", 60.0, "Development servers"),
    ("10.0.50.", 40.0, "Employee workstations"),
    ("10.0.100.", 30.0, "Guest WiFi segment"),
    ("172.16.0.", 80.0, "Core infrastructure"),
    ("172.16.1.", 75.0, "DMZ web servers"),
    ("192.168.1.", 50.0, "General office network"),
    ("192.168.10.", 45.0, "IoT / BYOD segment"),
]


def _asset_criticality_score(ip: Optional[str]) -> tuple[float, str]:
    """Return (score, label) for the asset identified by *ip*."""
    if not ip:
        return 50.0, "Unknown asset (default medium criticality)"

    for prefix, score, label in _ASSET_CRITICALITY:
        if ip.startswith(prefix):
            return score, label

    # External / unrecognised IPs get a moderate default
    return 50.0, f"Unclassified network ({ip})"


# ── Temporal anomaly scoring ────────────────────────────────────────────────

def _temporal_anomaly_score(timestamp_str: Optional[str]) -> tuple[float, str]:
    """Score the time-of-day anomaly (higher = more unusual)."""
    if not timestamp_str:
        return 50.0, "No timestamp available"

    try:
        ts = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return 50.0, "Unparseable timestamp"

    hour = ts.hour
    weekday = ts.weekday()  # 0=Mon, 6=Sun

    # Weekend activity is more suspicious for enterprise
    is_weekend = weekday >= 5
    # Off-hours: before 07:00 or after 19:00 local
    is_off_hours = hour < 7 or hour >= 19
    # Deep-night: 00:00-05:00
    is_deep_night = hour < 5

    score = 30.0  # baseline
    reasons: list[str] = []

    if is_deep_night:
        score += 40.0
        reasons.append("deep-night activity (00:00-05:00)")
    elif is_off_hours:
        score += 25.0
        reasons.append("off-hours activity")
    if is_weekend:
        score += 20.0
        reasons.append("weekend activity")

    score = min(score, 100.0)
    reason = ", ".join(reasons) if reasons else "business-hours activity"
    return score, reason


# ── Frequency scoring (simulated) ──────────────────────────────────────────

# Pre-loaded simulated frequency data: alert_type -> avg daily count
_SIMULATED_FREQ: dict[str, int] = {
    "BRUTE_FORCE": 45,
    "PHISHING": 12,
    "MALWARE": 5,
    "INTRUSION": 3,
    "DATA_EXFIL": 2,
    "ANOMALY": 20,
    "POLICY_VIOLATION": 8,
}


def _frequency_score(alert_type: str, count_today: Optional[int] = None) -> tuple[float, str]:
    """Score based on how unusual this alert frequency is.
    High frequency of normally-rare alerts → higher risk.
    """
    baseline = _SIMULATED_FREQ.get(alert_type, 10)
    # Simulate today's count as baseline * 1.5 for demo (slightly elevated)
    today = count_today if count_today is not None else int(baseline * 1.3)

    if baseline == 0:
        ratio = 5.0
    else:
        ratio = today / baseline

    if ratio >= 3.0:
        return 100.0, f"Alert spike: {today}x today vs {baseline}x avg ({ratio:.1f}x)"
    elif ratio >= 2.0:
        return 75.0, f"Elevated: {today}x today vs {baseline}x avg ({ratio:.1f}x)"
    elif ratio >= 1.5:
        return 50.0, f"Slightly elevated: {today}x vs {baseline}x avg"
    else:
        return 25.0, f"Normal volume: {today}x vs {baseline}x avg"


def _score_to_risk_level(score: float) -> RiskLevel:
    """Map a 0-100 score to a qualitative risk level."""
    if score >= 80:
        return RiskLevel.CRITICAL
    elif score >= 60:
        return RiskLevel.HIGH
    elif score >= 40:
        return RiskLevel.MEDIUM
    else:
        return RiskLevel.LOW


def _business_impact_statement(risk_level: RiskLevel, alert_type: str, asset_label: str) -> str:
    """Generate a human-readable business impact statement."""
    rl = risk_level if isinstance(risk_level, str) else risk_level.value
    impacts: dict[str, dict[str, str]] = {
        "CRITICAL": {
            "MALWARE": f"Active ransomware/malware on {asset_label} — potential operational shutdown and data loss.",
            "DATA_EXFIL": f"Confirmed data exfiltration from {asset_label} — regulatory breach notification may be required.",
            "INTRUSION": f"Active intrusion targeting {asset_label} — immediate containment required.",
            "default": f"Critical-severity event on {asset_label} — executive notification recommended.",
        },
        "HIGH": {
            "BRUTE_FORCE": f"Sustained brute-force attack against {asset_label} — account compromise likely if not contained.",
            "PHISHING": f"Targeted phishing with credential harvesting — potential unauthorized access to {asset_label}.",
            "default": f"High-severity event on {asset_label} — SOC escalation required.",
        },
        "MEDIUM": {
            "default": f"Moderate-risk event on {asset_label} — warrants investigation within SLA.",
        },
        "LOW": {
            "default": f"Low-risk event on {asset_label} — log for trend analysis.",
        },
    }
    level_impacts = impacts.get(rl, impacts["MEDIUM"])
    return level_impacts.get(alert_type, level_impacts["default"])


@tool
def calculate_risk_score(
    severity: str,
    threat_intel_confidence: float,
    alert_type: str,
    dest_ip: str = "",
    timestamp: str = "",
    alert_count_today: int = -1,
) -> str:
    """Calculate a multi-factor risk score (0-100) for a security alert.

    Weighted factors: severity (30%), threat_intel (25%), asset_criticality (20%),
    temporal_anomaly (15%), frequency (10%).

    Args:
        severity: Alert severity — LOW, MEDIUM, HIGH, or CRITICAL.
        threat_intel_confidence: Threat intel abuse-confidence (0-100).
        alert_type: Alert type (e.g. MALWARE, BRUTE_FORCE).
        dest_ip: Destination IP to assess asset criticality (optional).
        timestamp: ISO-8601 timestamp for temporal analysis (optional).
        alert_count_today: How many similar alerts seen today; -1 = auto.
    """
    factors: list[str] = []
    breakdown: dict[str, float] = {}

    # 1. Severity
    sev_score = _SEVERITY_SCORES.get(severity.upper(), 50.0)
    weighted_sev = sev_score * WEIGHT_SEVERITY
    factors.append(f"Severity ({severity}): {sev_score:.0f}/100 × {WEIGHT_SEVERITY:.0%} = {weighted_sev:.1f}")
    breakdown["severity"] = weighted_sev

    # 2. Threat Intel confidence
    ti_score = min(max(threat_intel_confidence, 0.0), 100.0)
    weighted_ti = ti_score * WEIGHT_THREAT_INTEL
    factors.append(f"Threat intel confidence: {ti_score:.0f}/100 × {WEIGHT_THREAT_INTEL:.0%} = {weighted_ti:.1f}")
    breakdown["threat_intel"] = weighted_ti

    # 3. Asset criticality
    asset_score, asset_label = _asset_criticality_score(dest_ip if dest_ip else None)
    weighted_asset = asset_score * WEIGHT_ASSET_CRITICALITY
    factors.append(f"Asset criticality ({asset_label}): {asset_score:.0f}/100 × {WEIGHT_ASSET_CRITICALITY:.0%} = {weighted_asset:.1f}")
    breakdown["asset_criticality"] = weighted_asset

    # 4. Temporal anomaly
    temp_score, temp_reason = _temporal_anomaly_score(timestamp if timestamp else None)
    weighted_temp = temp_score * WEIGHT_TEMPORAL
    factors.append(f"Temporal anomaly ({temp_reason}): {temp_score:.0f}/100 × {WEIGHT_TEMPORAL:.0%} = {weighted_temp:.1f}")
    breakdown["temporal_anomaly"] = weighted_temp

    # 5. Frequency
    count = alert_count_today if alert_count_today >= 0 else None
    freq_score, freq_reason = _frequency_score(alert_type.upper(), count)
    weighted_freq = freq_score * WEIGHT_FREQUENCY
    factors.append(f"Frequency ({freq_reason}): {freq_score:.0f}/100 × {WEIGHT_FREQUENCY:.0%} = {weighted_freq:.1f}")
    breakdown["frequency"] = weighted_freq

    # Composite score
    total = weighted_sev + weighted_ti + weighted_asset + weighted_temp + weighted_freq
    total = round(min(max(total, 0.0), 100.0), 1)

    risk_level = _score_to_risk_level(total)
    impact = _business_impact_statement(risk_level, alert_type.upper(), asset_label)

    assessment = RiskAssessment(
        score=total,
        risk_level=risk_level,
        contributing_factors=factors,
        business_impact=impact,
        factor_breakdown=breakdown,
    )

    # Format for the agent
    lines = [
        f"=== RISK ASSESSMENT ===",
        f"Score       : {assessment.score:.1f} / 100",
        f"Risk Level  : {assessment.risk_level.value if hasattr(assessment.risk_level, 'value') else assessment.risk_level}",
        f"Impact      : {assessment.business_impact}",
        "",
        "Contributing Factors:",
    ]
    for f in assessment.contributing_factors:
        lines.append(f"  • {f}")

    return "\n".join(lines)
