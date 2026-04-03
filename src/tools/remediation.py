"""
Tool: Remediation Playbook Generator

Maps (alert_type, risk_level) pairs to prioritised remediation actions
following the NIST Incident Response (IR) framework phases:

  Preparation → Detection & Analysis → Containment → Eradication →
  Recovery → Post-Incident Activity

Each action indicates whether it can be automated via SOAR.
"""
from __future__ import annotations

import json
from typing import Any

from langchain_core.tools import tool

from src.models.schemas import RemediationAction

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  REMEDIATION PLAYBOOKS                                                 ║
# ║  Keyed by (alert_type, risk_tier).  risk_tier: "high" (HIGH/CRITICAL)  ║
# ║  or "low" (LOW/MEDIUM).                                               ║
# ╚══════════════════════════════════════════════════════════════════════════╝

_PLAYBOOKS: dict[str, dict[str, list[dict[str, Any]]]] = {
    "INTRUSION": {
        "high": [
            {"priority": 1, "action_type": "containment", "description": "Isolate affected host from the network via EDR network quarantine", "automated": True, "estimated_time": "2 minutes", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "containment", "description": "Block source IP at perimeter firewall and WAF", "automated": True, "estimated_time": "1 minute", "nist_phase": "Containment"},
            {"priority": 3, "action_type": "eradication", "description": "Run full endpoint scan and remove any implants or web shells", "automated": False, "estimated_time": "30 minutes", "nist_phase": "Eradication"},
            {"priority": 4, "action_type": "eradication", "description": "Rotate credentials for all accounts on the compromised host", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Eradication"},
            {"priority": 5, "action_type": "recovery", "description": "Restore host from last known-good image and validate integrity", "automated": False, "estimated_time": "2 hours", "nist_phase": "Recovery"},
            {"priority": 6, "action_type": "monitoring", "description": "Enable enhanced logging on the network segment for 72 hours", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Post-Incident"},
        ],
        "low": [
            {"priority": 1, "action_type": "monitoring", "description": "Add source IP to watchlist for 7-day observation period", "automated": True, "estimated_time": "1 minute", "nist_phase": "Detection"},
            {"priority": 2, "action_type": "monitoring", "description": "Review firewall logs for additional probing from the same /24 subnet", "automated": False, "estimated_time": "15 minutes", "nist_phase": "Detection"},
            {"priority": 3, "action_type": "containment", "description": "Apply rate-limiting rule to source IP", "automated": True, "estimated_time": "2 minutes", "nist_phase": "Containment"},
        ],
    },
    "MALWARE": {
        "high": [
            {"priority": 1, "action_type": "containment", "description": "Immediately isolate infected endpoint from the network", "automated": True, "estimated_time": "1 minute", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "containment", "description": "Block all C2 communication domains/IPs at DNS and firewall", "automated": True, "estimated_time": "3 minutes", "nist_phase": "Containment"},
            {"priority": 3, "action_type": "eradication", "description": "Perform forensic memory dump before remediation", "automated": False, "estimated_time": "20 minutes", "nist_phase": "Eradication"},
            {"priority": 4, "action_type": "eradication", "description": "Remove malware artifacts and persistence mechanisms", "automated": False, "estimated_time": "1 hour", "nist_phase": "Eradication"},
            {"priority": 5, "action_type": "recovery", "description": "Reimage endpoint and restore user data from clean backup", "automated": False, "estimated_time": "3 hours", "nist_phase": "Recovery"},
            {"priority": 6, "action_type": "monitoring", "description": "Sweep environment for same malware hash/IOCs on all endpoints", "automated": True, "estimated_time": "30 minutes", "nist_phase": "Post-Incident"},
        ],
        "low": [
            {"priority": 1, "action_type": "containment", "description": "Quarantine the suspicious file via EDR", "automated": True, "estimated_time": "1 minute", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "eradication", "description": "Submit sample to sandbox for dynamic analysis", "automated": True, "estimated_time": "10 minutes", "nist_phase": "Eradication"},
            {"priority": 3, "action_type": "monitoring", "description": "Monitor endpoint for 48 hours for reinfection indicators", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Post-Incident"},
        ],
    },
    "PHISHING": {
        "high": [
            {"priority": 1, "action_type": "containment", "description": "Purge phishing email from all mailboxes via Exchange/M365 admin", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "containment", "description": "Block sender domain and phishing URL at email gateway and proxy", "automated": True, "estimated_time": "3 minutes", "nist_phase": "Containment"},
            {"priority": 3, "action_type": "eradication", "description": "Force password reset for any user who clicked the link", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Eradication"},
            {"priority": 4, "action_type": "eradication", "description": "Revoke active sessions and OAuth tokens for compromised accounts", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Eradication"},
            {"priority": 5, "action_type": "recovery", "description": "Notify affected users and provide guidance on credential hygiene", "automated": False, "estimated_time": "30 minutes", "nist_phase": "Recovery"},
            {"priority": 6, "action_type": "monitoring", "description": "Monitor for suspicious logins from compromised accounts for 30 days", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Post-Incident"},
        ],
        "low": [
            {"priority": 1, "action_type": "containment", "description": "Block phishing URL at web proxy", "automated": True, "estimated_time": "1 minute", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "monitoring", "description": "Send awareness reminder to the targeted user/department", "automated": False, "estimated_time": "10 minutes", "nist_phase": "Post-Incident"},
        ],
    },
    "DATA_EXFIL": {
        "high": [
            {"priority": 1, "action_type": "containment", "description": "Block outbound connection to the exfiltration destination immediately", "automated": True, "estimated_time": "1 minute", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "containment", "description": "Isolate the source host and disable the user account", "automated": True, "estimated_time": "3 minutes", "nist_phase": "Containment"},
            {"priority": 3, "action_type": "eradication", "description": "Identify and catalogue all data that was exfiltrated", "automated": False, "estimated_time": "4 hours", "nist_phase": "Eradication"},
            {"priority": 4, "action_type": "recovery", "description": "Engage legal/compliance team for breach assessment and notification", "automated": False, "estimated_time": "1 day", "nist_phase": "Recovery"},
            {"priority": 5, "action_type": "monitoring", "description": "Deploy DLP rules to detect similar exfiltration patterns", "automated": True, "estimated_time": "30 minutes", "nist_phase": "Post-Incident"},
        ],
        "low": [
            {"priority": 1, "action_type": "monitoring", "description": "Review DLP logs and outbound transfer volume for the user", "automated": False, "estimated_time": "20 minutes", "nist_phase": "Detection"},
            {"priority": 2, "action_type": "containment", "description": "Add destination to monitoring watchlist", "automated": True, "estimated_time": "2 minutes", "nist_phase": "Containment"},
        ],
    },
    "BRUTE_FORCE": {
        "high": [
            {"priority": 1, "action_type": "containment", "description": "Block attacking IP at firewall and IDS", "automated": True, "estimated_time": "1 minute", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "containment", "description": "Lock targeted user account(s) and enforce MFA re-enrollment", "automated": True, "estimated_time": "3 minutes", "nist_phase": "Containment"},
            {"priority": 3, "action_type": "eradication", "description": "Audit authentication logs for successful logins from attacker IP", "automated": False, "estimated_time": "30 minutes", "nist_phase": "Eradication"},
            {"priority": 4, "action_type": "recovery", "description": "Force password reset on targeted accounts", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Recovery"},
            {"priority": 5, "action_type": "monitoring", "description": "Enable geo-fencing and adaptive auth for targeted accounts", "automated": True, "estimated_time": "10 minutes", "nist_phase": "Post-Incident"},
        ],
        "low": [
            {"priority": 1, "action_type": "containment", "description": "Apply temporary rate-limiting on the targeted service", "automated": True, "estimated_time": "2 minutes", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "monitoring", "description": "Log and observe — may be an automated scanner", "automated": True, "estimated_time": "1 minute", "nist_phase": "Detection"},
        ],
    },
    "ANOMALY": {
        "high": [
            {"priority": 1, "action_type": "containment", "description": "Restrict anomalous account to read-only pending investigation", "automated": True, "estimated_time": "3 minutes", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "eradication", "description": "Investigate root cause — correlate with recent changes and access logs", "automated": False, "estimated_time": "1 hour", "nist_phase": "Eradication"},
            {"priority": 3, "action_type": "monitoring", "description": "Tune anomaly detection baseline with findings", "automated": False, "estimated_time": "30 minutes", "nist_phase": "Post-Incident"},
        ],
        "low": [
            {"priority": 1, "action_type": "monitoring", "description": "Log anomaly for trend analysis — no immediate action required", "automated": True, "estimated_time": "1 minute", "nist_phase": "Detection"},
            {"priority": 2, "action_type": "monitoring", "description": "Review if anomaly persists beyond 24 hours", "automated": False, "estimated_time": "10 minutes", "nist_phase": "Detection"},
        ],
    },
    "POLICY_VIOLATION": {
        "high": [
            {"priority": 1, "action_type": "containment", "description": "Disable the policy-violating service/device immediately", "automated": True, "estimated_time": "5 minutes", "nist_phase": "Containment"},
            {"priority": 2, "action_type": "eradication", "description": "Notify user's manager and HR per acceptable-use policy", "automated": False, "estimated_time": "30 minutes", "nist_phase": "Eradication"},
            {"priority": 3, "action_type": "recovery", "description": "Ensure no data was exposed or exfiltrated via the violation", "automated": False, "estimated_time": "2 hours", "nist_phase": "Recovery"},
        ],
        "low": [
            {"priority": 1, "action_type": "monitoring", "description": "Send automated policy-reminder email to the user", "automated": True, "estimated_time": "1 minute", "nist_phase": "Post-Incident"},
            {"priority": 2, "action_type": "monitoring", "description": "Log for compliance audit trail", "automated": True, "estimated_time": "1 minute", "nist_phase": "Post-Incident"},
        ],
    },
}


def _get_risk_tier(risk_level: str) -> str:
    """Collapse four risk levels into two tiers for playbook selection."""
    return "high" if risk_level.upper() in ("HIGH", "CRITICAL") else "low"


@tool
def generate_remediation(alert_type: str, risk_level: str) -> str:
    """Generate a prioritised remediation playbook for a triaged alert.

    Maps the alert type and risk level to specific containment, eradication,
    recovery, and monitoring actions aligned with the NIST IR framework.

    Args:
        alert_type: Type of alert (INTRUSION, MALWARE, PHISHING, DATA_EXFIL,
                    BRUTE_FORCE, ANOMALY, POLICY_VIOLATION).
        risk_level: Risk level (LOW, MEDIUM, HIGH, CRITICAL).
    """
    tier = _get_risk_tier(risk_level)
    playbook_key = alert_type.upper()

    playbook = _PLAYBOOKS.get(playbook_key, {}).get(tier)
    if not playbook:
        # Fallback: generic playbook
        playbook = [
            {"priority": 1, "action_type": "monitoring", "description": f"Investigate {alert_type} alert — no specific playbook matched", "automated": False, "estimated_time": "30 minutes", "nist_phase": "Detection"},
            {"priority": 2, "action_type": "containment", "description": "Apply default containment measures per SOC runbook", "automated": False, "estimated_time": "15 minutes", "nist_phase": "Containment"},
        ]

    actions = [RemediationAction(**a) for a in playbook]

    # Format for agent
    lines = [
        f"=== REMEDIATION PLAYBOOK ({alert_type} / {risk_level}) ===",
        f"NIST IR Phase Mapping — {len(actions)} actions recommended:",
        "",
    ]
    for a in actions:
        auto_tag = "🤖 AUTO" if a.automated else "👤 MANUAL"
        lines.append(
            f"  [{a.priority}] ({a.nist_phase}) {auto_tag} — {a.description}  "
            f"[ETA: {a.estimated_time}]"
        )

    return "\n".join(lines)
