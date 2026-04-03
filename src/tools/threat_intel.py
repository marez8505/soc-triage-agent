"""
Tool: Threat Intelligence Lookup

Queries a simulated threat-intelligence database of known-malicious
indicators and maps them to MITRE ATT&CK techniques.  When live API keys
are configured (VirusTotal, AbuseIPDB) the tool transparently switches to
real lookups; otherwise it works in demo mode with built-in data.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Optional

from langchain_core.tools import tool

from config.settings import get_settings
from src.models.schemas import ThreatIntelResult

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  SIMULATED THREAT INTELLIGENCE DATABASE                                ║
# ║  Realistic-looking data used when no live API keys are present.        ║
# ╚══════════════════════════════════════════════════════════════════════════╝

_KNOWN_MALICIOUS_IPS: dict[str, dict[str, Any]] = {
    "198.51.100.23": {
        "abuse_confidence": 95.0,
        "threat_categories": ["C2", "Botnet Controller"],
        "mitre_techniques": ["T1071.001", "T1573.002"],
        "related_cves": [],
        "geo_location": "Russia, Moscow",
    },
    "203.0.113.66": {
        "abuse_confidence": 88.0,
        "threat_categories": ["Brute Force", "SSH Scanner"],
        "mitre_techniques": ["T1110.001", "T1110.003"],
        "related_cves": ["CVE-2023-48795"],
        "geo_location": "China, Shanghai",
    },
    "192.0.2.99": {
        "abuse_confidence": 92.0,
        "threat_categories": ["Ransomware C2", "Data Exfiltration"],
        "mitre_techniques": ["T1486", "T1041", "T1573.001"],
        "related_cves": ["CVE-2024-1709"],
        "geo_location": "North Korea, Pyongyang",
    },
    "198.51.100.45": {
        "abuse_confidence": 78.0,
        "threat_categories": ["Phishing Infrastructure", "Credential Harvesting"],
        "mitre_techniques": ["T1566.001", "T1566.002", "T1078"],
        "related_cves": [],
        "geo_location": "Nigeria, Lagos",
    },
    "203.0.113.42": {
        "abuse_confidence": 85.0,
        "threat_categories": ["Cryptominer", "Exploitation"],
        "mitre_techniques": ["T1496", "T1190"],
        "related_cves": ["CVE-2024-3400", "CVE-2023-46805"],
        "geo_location": "Romania, Bucharest",
    },
    "198.51.100.78": {
        "abuse_confidence": 91.0,
        "threat_categories": ["DNS Tunneling", "Data Exfiltration"],
        "mitre_techniques": ["T1071.004", "T1048.001"],
        "related_cves": [],
        "geo_location": "Iran, Tehran",
    },
    "203.0.113.15": {
        "abuse_confidence": 82.0,
        "threat_categories": ["Lateral Movement", "RDP Abuse"],
        "mitre_techniques": ["T1021.001", "T1076"],
        "related_cves": ["CVE-2019-0708"],
        "geo_location": "Ukraine, Kyiv",
    },
    "192.0.2.200": {
        "abuse_confidence": 97.0,
        "threat_categories": ["APT Infrastructure", "Spear Phishing"],
        "mitre_techniques": ["T1566.001", "T1059.001", "T1547.001"],
        "related_cves": ["CVE-2023-23397"],
        "geo_location": "China, Beijing",
    },
    "198.51.100.101": {
        "abuse_confidence": 70.0,
        "threat_categories": ["Web Scanner", "Vulnerability Probing"],
        "mitre_techniques": ["T1595.002", "T1190"],
        "related_cves": ["CVE-2024-21887"],
        "geo_location": "Vietnam, Hanoi",
    },
    "203.0.113.88": {
        "abuse_confidence": 93.0,
        "threat_categories": ["Malware Distribution", "Dropper"],
        "mitre_techniques": ["T1204.002", "T1059.005", "T1105"],
        "related_cves": [],
        "geo_location": "Brazil, Sao Paulo",
    },
}

_KNOWN_MALICIOUS_DOMAINS: dict[str, dict[str, Any]] = {
    "evil-c2-server.xyz": {
        "abuse_confidence": 98.0,
        "threat_categories": ["C2", "Malware Distribution"],
        "mitre_techniques": ["T1071.001", "T1105"],
        "related_cves": [],
        "geo_location": "Russia",
    },
    "phish-login.tk": {
        "abuse_confidence": 96.0,
        "threat_categories": ["Phishing", "Credential Harvesting"],
        "mitre_techniques": ["T1566.002", "T1078"],
        "related_cves": [],
        "geo_location": "Netherlands",
    },
    "data-drop.cc": {
        "abuse_confidence": 90.0,
        "threat_categories": ["Data Exfiltration", "Dead Drop"],
        "mitre_techniques": ["T1041", "T1567.002"],
        "related_cves": [],
        "geo_location": "Seychelles",
    },
    "cryptomine-pool.top": {
        "abuse_confidence": 75.0,
        "threat_categories": ["Cryptominer Pool"],
        "mitre_techniques": ["T1496"],
        "related_cves": [],
        "geo_location": "Panama",
    },
    "update-service-ms.com": {
        "abuse_confidence": 89.0,
        "threat_categories": ["Typosquatting", "Malware Distribution"],
        "mitre_techniques": ["T1204.001", "T1036.005"],
        "related_cves": [],
        "geo_location": "Russia",
    },
}

_KNOWN_MALICIOUS_HASHES: dict[str, dict[str, Any]] = {
    "e99a18c428cb38d5f260853678922e03": {
        "abuse_confidence": 99.0,
        "threat_categories": ["Ransomware", "LockBit 3.0"],
        "mitre_techniques": ["T1486", "T1490", "T1489"],
        "related_cves": [],
        "geo_location": "N/A",
    },
    "5d41402abc4b2a76b9719d911017c592": {
        "abuse_confidence": 88.0,
        "threat_categories": ["Trojan", "Remote Access Tool"],
        "mitre_techniques": ["T1059.001", "T1547.001", "T1055"],
        "related_cves": [],
        "geo_location": "N/A",
    },
    "a3f2c8d1e4b5a6f7890123456789abcdef0123456789abcdef0123456789abcd": {
        "abuse_confidence": 94.0,
        "threat_categories": ["Infostealer", "Credential Theft"],
        "mitre_techniques": ["T1555", "T1539", "T1005"],
        "related_cves": [],
        "geo_location": "N/A",
    },
}


def _lookup_simulated(indicator: str, indicator_type: str) -> ThreatIntelResult:
    """Check the simulated DB for a known-malicious indicator."""
    indicator_lower = indicator.lower().strip()

    db: dict[str, dict[str, Any]] = {}
    if indicator_type == "ip":
        db = _KNOWN_MALICIOUS_IPS
    elif indicator_type == "domain":
        db = _KNOWN_MALICIOUS_DOMAINS
    elif indicator_type == "hash":
        db = _KNOWN_MALICIOUS_HASHES

    if indicator_lower in db:
        entry = db[indicator_lower]
        return ThreatIntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            is_malicious=True,
            abuse_confidence=entry["abuse_confidence"],
            threat_categories=entry["threat_categories"],
            mitre_techniques=entry["mitre_techniques"],
            related_cves=entry.get("related_cves", []),
            geo_location=entry.get("geo_location"),
            source="simulated",
        )

    # Unknown indicator — return benign result
    return ThreatIntelResult(
        indicator=indicator,
        indicator_type=indicator_type,
        is_malicious=False,
        abuse_confidence=0.0,
        threat_categories=[],
        mitre_techniques=[],
        related_cves=[],
        geo_location="Unknown",
        source="simulated",
    )


def _detect_indicator_type(indicator: str) -> str:
    """Heuristic to classify an indicator as ip, domain, hash, or url."""
    indicator = indicator.strip()
    import re

    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", indicator):
        return "ip"
    if re.match(r"^https?://", indicator):
        return "url"
    if re.match(r"^[a-fA-F0-9]{32}$", indicator) or re.match(
        r"^[a-fA-F0-9]{64}$", indicator
    ):
        return "hash"
    if "." in indicator and not indicator.startswith("/"):
        return "domain"
    return "unknown"


@tool
def lookup_threat_intel(indicator: str) -> str:
    """Query threat intelligence for an indicator of compromise (IOC).
    Accepts an IP address, domain, file hash (MD5/SHA256), or URL.
    Returns threat intelligence including maliciousness assessment,
    abuse confidence score, MITRE ATT&CK mappings, and related CVEs.

    Args:
        indicator: The IOC to look up — an IP, domain, hash, or URL.
    """
    indicator = indicator.strip()
    if not indicator:
        return "ERROR: No indicator provided."

    indicator_type = _detect_indicator_type(indicator)
    settings = get_settings()

    # ── Attempt live API lookups when keys are available ─────────────
    # (Graceful fallback to simulated data on any failure)
    result: Optional[ThreatIntelResult] = None

    if indicator_type == "ip" and settings.abuseipdb_available:
        try:
            result = _query_abuseipdb(indicator, settings.abuseipdb_api_key)  # type: ignore[arg-type]
        except Exception:
            result = None

    if result is None and settings.virustotal_available:
        try:
            result = _query_virustotal(indicator, indicator_type, settings.virustotal_api_key)  # type: ignore[arg-type]
        except Exception:
            result = None

    # ── Fallback to simulated DB ────────────────────────────────────
    if result is None:
        result = _lookup_simulated(indicator, indicator_type)

    # Format for agent consumption
    return _format_result(result)


def _format_result(r: ThreatIntelResult) -> str:
    """Convert a ThreatIntelResult into an agent-readable string."""
    lines = [
        f"=== THREAT INTEL: {r.indicator} ({r.indicator_type}) ===",
        f"Malicious     : {'YES' if r.is_malicious else 'NO'}",
        f"Confidence    : {r.abuse_confidence:.0f}%",
        f"Categories    : {', '.join(r.threat_categories) if r.threat_categories else 'None'}",
        f"MITRE ATT&CK  : {', '.join(r.mitre_techniques) if r.mitre_techniques else 'None'}",
        f"Related CVEs  : {', '.join(r.related_cves) if r.related_cves else 'None'}",
        f"Geo-location  : {r.geo_location or 'Unknown'}",
        f"Intel Source  : {r.source}",
    ]
    return "\n".join(lines)


# ── Optional live API integrations ──────────────────────────────────────────


def _query_abuseipdb(ip: str, api_key: str) -> ThreatIntelResult:
    """Query the AbuseIPDB API (v2) for an IP address."""
    import httpx

    resp = httpx.get(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": ip, "maxAgeInDays": 90},
        headers={"Key": api_key, "Accept": "application/json"},
        timeout=10,
    )
    resp.raise_for_status()
    data = resp.json()["data"]

    return ThreatIntelResult(
        indicator=ip,
        indicator_type="ip",
        is_malicious=data["abuseConfidenceScore"] > 50,
        abuse_confidence=float(data["abuseConfidenceScore"]),
        threat_categories=[str(c) for c in data.get("usageType", "").split(",") if c],
        mitre_techniques=[],
        related_cves=[],
        geo_location=f"{data.get('countryCode', 'Unknown')}",
        source="abuseipdb",
        raw_response=data,
    )


def _query_virustotal(
    indicator: str, indicator_type: str, api_key: str
) -> ThreatIntelResult:
    """Query the VirusTotal API (v3) for any indicator type."""
    import httpx

    vt_type_map = {
        "ip": f"ip_addresses/{indicator}",
        "domain": f"domains/{indicator}",
        "hash": f"files/{indicator}",
        "url": f"urls/{hashlib.sha256(indicator.encode()).hexdigest()}",
    }
    endpoint = vt_type_map.get(indicator_type)
    if not endpoint:
        raise ValueError(f"Unsupported indicator type for VT: {indicator_type}")

    resp = httpx.get(
        f"https://www.virustotal.com/api/v3/{endpoint}",
        headers={"x-apikey": api_key},
        timeout=10,
    )
    resp.raise_for_status()
    attrs = resp.json()["data"]["attributes"]

    stats = attrs.get("last_analysis_stats", {})
    malicious_count = stats.get("malicious", 0)
    total_count = sum(stats.values()) or 1
    confidence = (malicious_count / total_count) * 100

    return ThreatIntelResult(
        indicator=indicator,
        indicator_type=indicator_type,
        is_malicious=malicious_count > 3,
        abuse_confidence=round(confidence, 1),
        threat_categories=attrs.get("tags", [])[:5],
        mitre_techniques=[],
        related_cves=[],
        geo_location=attrs.get("country", "Unknown"),
        source="virustotal",
        raw_response=attrs,
    )
