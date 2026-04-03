"""
Tool: Alert Ingestion & Parsing

Reads security alerts from the sample data file or from raw JSON input,
validates them against the SecurityAlert schema, extracts key IOCs
(indicators of compromise), and returns a structured summary for the agent.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from langchain_core.tools import tool

from config.settings import get_settings
from src.models.schemas import SecurityAlert

# Regex patterns for IOC extraction
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|tk)\b"
)
_HASH_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_HASH_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_URL_RE = re.compile(r"https?://[^\s\"'>]+")

# ── Cache of loaded sample alerts ───────────────────────────────────────────
_alert_cache: dict[str, SecurityAlert] = {}


def _load_sample_alerts() -> dict[str, SecurityAlert]:
    """Load and cache sample alerts from data/sample_alerts.json."""
    if _alert_cache:
        return _alert_cache

    settings = get_settings()
    path = settings.sample_alerts_path
    if not path.exists():
        return _alert_cache

    with open(path) as f:
        raw = json.load(f)

    alerts_list = raw if isinstance(raw, list) else raw.get("alerts", [])
    for item in alerts_list:
        alert = SecurityAlert(**item)
        _alert_cache[alert.id] = alert

    return _alert_cache


def extract_iocs(alert: SecurityAlert) -> dict[str, list[str]]:
    """Extract indicators of compromise from alert fields."""
    text_blob = " ".join(
        filter(
            None,
            [
                alert.description,
                alert.raw_log or "",
                alert.source_ip or "",
                alert.dest_ip or "",
                json.dumps(alert.indicators) if alert.indicators else "",
            ],
        )
    )

    ips = list(set(_IP_RE.findall(text_blob)))
    domains = list(set(_DOMAIN_RE.findall(text_blob)))
    md5s = list(set(_HASH_MD5_RE.findall(text_blob)))
    sha256s = list(set(_HASH_SHA256_RE.findall(text_blob)))
    urls = list(set(_URL_RE.findall(text_blob)))

    # Combine hash lists
    hashes = md5s + sha256s

    return {
        "ips": ips,
        "domains": domains,
        "hashes": hashes,
        "urls": urls,
    }


def _format_alert_for_agent(alert: SecurityAlert, iocs: dict) -> str:
    """Produce a concise text summary for the LLM agent."""
    parts = [
        f"=== SECURITY ALERT: {alert.id} ===",
        f"Timestamp : {alert.timestamp}",
        f"Source    : {alert.source}",
        f"Type      : {alert.alert_type}",
        f"Severity  : {alert.severity}",
    ]
    if alert.source_ip:
        parts.append(f"Source IP : {alert.source_ip}")
    if alert.dest_ip:
        parts.append(f"Dest IP   : {alert.dest_ip}")
    if alert.source_port:
        parts.append(f"Src Port  : {alert.source_port}")
    if alert.dest_port:
        parts.append(f"Dst Port  : {alert.dest_port}")
    if alert.username:
        parts.append(f"Username  : {alert.username}")
    if alert.hostname:
        parts.append(f"Hostname  : {alert.hostname}")
    parts.append(f"Description: {alert.description}")
    if alert.raw_log:
        parts.append(f"Raw Log   : {alert.raw_log[:500]}")

    # IOCs
    ioc_lines = []
    for ioc_type, values in iocs.items():
        if values:
            ioc_lines.append(f"  {ioc_type}: {', '.join(values[:10])}")
    if ioc_lines:
        parts.append("Extracted IOCs:")
        parts.extend(ioc_lines)

    return "\n".join(parts)


@tool
def ingest_alert(alert_input: str) -> str:
    """Ingest and parse a security alert. Accepts either an alert ID
    (e.g., 'ALERT-001') to load from sample data, or raw JSON representing
    a security alert. Returns a structured summary with extracted IOCs.

    Args:
        alert_input: An alert ID string or a JSON-encoded security alert.
    """
    # Try to interpret as an alert ID first
    sample_alerts = _load_sample_alerts()

    alert: Optional[SecurityAlert] = None

    # Direct ID match
    if alert_input.strip() in sample_alerts:
        alert = sample_alerts[alert_input.strip()]
    else:
        # Try to parse as JSON
        try:
            data = json.loads(alert_input)
            if isinstance(data, dict):
                alert = SecurityAlert(**data)
        except (json.JSONDecodeError, Exception):
            pass

    # Fuzzy ID search (prefix match)
    if alert is None:
        clean = alert_input.strip().upper()
        for aid, a in sample_alerts.items():
            if clean in aid.upper():
                alert = a
                break

    if alert is None:
        available = ", ".join(list(sample_alerts.keys())[:10])
        return (
            f"ERROR: Could not parse or find alert '{alert_input}'. "
            f"Available sample alerts: {available}"
        )

    # Extract IOCs
    iocs = extract_iocs(alert)

    return _format_alert_for_agent(alert, iocs)
