"""
Pydantic data models for the SOC Triage Agent.

These schemas enforce data integrity across every stage of the triage
pipeline — from raw SIEM alert ingestion through threat enrichment,
risk scoring, and final verdict.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


# ── Enumerations ────────────────────────────────────────────────────────────


class AlertType(str, Enum):
    """Category of security alert."""

    INTRUSION = "INTRUSION"
    MALWARE = "MALWARE"
    PHISHING = "PHISHING"
    DATA_EXFIL = "DATA_EXFIL"
    BRUTE_FORCE = "BRUTE_FORCE"
    ANOMALY = "ANOMALY"
    POLICY_VIOLATION = "POLICY_VIOLATION"


class Severity(str, Enum):
    """Alert severity levels (ISM-aligned)."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Verdict(str, Enum):
    """Triage verdict for an alert."""

    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_INVESTIGATION = "NEEDS_INVESTIGATION"


class RiskLevel(str, Enum):
    """Qualitative risk level derived from the 0-100 score."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# ── Core models ─────────────────────────────────────────────────────────────


class SecurityAlert(BaseModel):
    """A single security alert as ingested from a SIEM."""

    id: str = Field(default_factory=lambda: f"ALERT-{uuid4().hex[:8].upper()}")
    timestamp: str = Field(
        ...,
        description="ISO-8601 timestamp of the alert",
        examples=["2026-04-02T14:23:11Z"],
    )
    source: str = Field(
        ...,
        description="Originating SIEM / detection source",
        examples=["Suricata", "CrowdStrike Falcon", "Splunk"],
    )
    alert_type: AlertType = Field(..., description="Category of security alert")
    severity: Severity = Field(..., description="Severity level")
    source_ip: Optional[str] = Field(
        default=None, description="Source IP address (if applicable)"
    )
    dest_ip: Optional[str] = Field(
        default=None, description="Destination IP address (if applicable)"
    )
    source_port: Optional[int] = Field(default=None, description="Source port")
    dest_port: Optional[int] = Field(default=None, description="Destination port")
    username: Optional[str] = Field(
        default=None, description="Associated username (if any)"
    )
    hostname: Optional[str] = Field(
        default=None, description="Associated hostname (if any)"
    )
    description: str = Field(..., description="Human-readable alert description")
    raw_log: Optional[str] = Field(
        default=None, description="Original log entry / raw event data"
    )
    indicators: Optional[dict[str, Any]] = Field(
        default=None,
        description="Extracted IOCs: IPs, domains, file hashes, URLs, etc.",
    )

    model_config = ConfigDict(use_enum_values=True)


class ThreatIntelResult(BaseModel):
    """Threat intelligence enrichment for a single indicator."""

    indicator: str = Field(..., description="The IOC that was queried (IP, domain, or hash)")
    indicator_type: str = Field(
        ...,
        description="Type of indicator: ip, domain, hash, url",
    )
    is_malicious: bool = Field(..., description="Whether the indicator is known-malicious")
    abuse_confidence: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description="Confidence score (0-100) that the indicator is abusive",
    )
    threat_categories: list[str] = Field(
        default_factory=list,
        description="E.g., ['C2', 'Botnet', 'Scanner']",
    )
    mitre_techniques: list[str] = Field(
        default_factory=list,
        description="Mapped MITRE ATT&CK technique IDs, e.g., ['T1566.001']",
    )
    related_cves: list[str] = Field(
        default_factory=list,
        description="Related CVE identifiers",
    )
    geo_location: Optional[str] = Field(
        default=None, description="Geo-location of the indicator"
    )
    source: str = Field(
        default="simulated",
        description="Intel source: 'simulated', 'virustotal', 'abuseipdb'",
    )
    raw_response: Optional[dict[str, Any]] = Field(
        default=None, description="Raw API response (when using live APIs)"
    )


class RiskAssessment(BaseModel):
    """Multi-factor risk score for an alert."""

    score: float = Field(
        ..., ge=0.0, le=100.0, description="Composite risk score (0-100)"
    )
    risk_level: RiskLevel = Field(..., description="Qualitative risk level")
    contributing_factors: list[str] = Field(
        ...,
        description="Human-readable list of factors that contributed to the score",
    )
    business_impact: str = Field(
        ...,
        description="Estimated business impact statement",
    )
    factor_breakdown: Optional[dict[str, float]] = Field(
        default=None,
        description="Per-factor weighted scores for transparency",
    )


class RemediationAction(BaseModel):
    """A single recommended remediation action."""

    action_id: str = Field(
        default_factory=lambda: f"REM-{uuid4().hex[:6].upper()}"
    )
    priority: int = Field(
        ..., ge=1, le=10, description="Priority rank (1 = highest)"
    )
    action_type: str = Field(
        ...,
        description="Category: 'containment', 'eradication', 'recovery', 'monitoring'",
    )
    description: str = Field(..., description="What to do")
    automated: bool = Field(
        ..., description="Whether this action can be automated via SOAR"
    )
    estimated_time: str = Field(
        ..., description="Estimated time to execute, e.g., '5 minutes', '2 hours'"
    )
    nist_phase: str = Field(
        default="Respond",
        description="NIST IR lifecycle phase: Preparation, Detection, Containment, Eradication, Recovery, Post-Incident",
    )


class TriageVerdict(BaseModel):
    """Final triage verdict produced by the SOC agent."""

    alert_id: str = Field(..., description="ID of the triaged alert")
    verdict: Verdict = Field(..., description="Triage classification")
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Agent confidence in the verdict (0.0-1.0)",
    )
    risk_assessment: RiskAssessment = Field(
        ..., description="Detailed risk assessment"
    )
    threat_intel_results: list[ThreatIntelResult] = Field(
        default_factory=list,
        description="Threat intelligence enrichments gathered",
    )
    recommended_actions: list[RemediationAction] = Field(
        default_factory=list,
        description="Prioritized list of remediation actions",
    )
    analyst_summary: str = Field(
        ...,
        description="Natural-language summary explaining the verdict and reasoning",
    )
    triage_timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        description="When the triage was completed",
    )
    reasoning_trace: Optional[list[str]] = Field(
        default=None,
        description="Step-by-step reasoning trace from the agent",
    )

    model_config = ConfigDict(use_enum_values=True)
