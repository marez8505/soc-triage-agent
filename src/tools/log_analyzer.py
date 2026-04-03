"""
Tool: Log Correlation & Analysis

Simulates SIEM log correlation by searching a built-in set of sample log
entries for activity related to an IP, user, or host.  Identifies patterns
such as repeated failed logins, lateral movement, data exfiltration
indicators, and privilege escalation attempts.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Optional

from langchain_core.tools import tool

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  SIMULATED LOG ENTRIES                                                 ║
# ║  A realistic set of log lines that the tool "searches" through.        ║
# ╚══════════════════════════════════════════════════════════════════════════╝

_SIMULATED_LOGS: list[dict[str, Any]] = [
    # ── Brute-force pattern (SSH) ───────────────────────────────────────
    {"timestamp": "2026-04-02T02:10:05Z", "source": "sshd", "event": "Failed password for admin from 203.0.113.66 port 44821 ssh2", "src_ip": "203.0.113.66", "dst_ip": "10.0.1.25", "user": "admin", "action": "auth_failure"},
    {"timestamp": "2026-04-02T02:10:08Z", "source": "sshd", "event": "Failed password for admin from 203.0.113.66 port 44822 ssh2", "src_ip": "203.0.113.66", "dst_ip": "10.0.1.25", "user": "admin", "action": "auth_failure"},
    {"timestamp": "2026-04-02T02:10:11Z", "source": "sshd", "event": "Failed password for root from 203.0.113.66 port 44823 ssh2", "src_ip": "203.0.113.66", "dst_ip": "10.0.1.25", "user": "root", "action": "auth_failure"},
    {"timestamp": "2026-04-02T02:10:14Z", "source": "sshd", "event": "Failed password for root from 203.0.113.66 port 44824 ssh2", "src_ip": "203.0.113.66", "dst_ip": "10.0.1.25", "user": "root", "action": "auth_failure"},
    {"timestamp": "2026-04-02T02:10:17Z", "source": "sshd", "event": "Failed password for admin from 203.0.113.66 port 44825 ssh2", "src_ip": "203.0.113.66", "dst_ip": "10.0.1.25", "user": "admin", "action": "auth_failure"},
    {"timestamp": "2026-04-02T02:11:02Z", "source": "sshd", "event": "Accepted password for admin from 203.0.113.66 port 44830 ssh2", "src_ip": "203.0.113.66", "dst_ip": "10.0.1.25", "user": "admin", "action": "auth_success"},

    # ── C2 / malware beacon ─────────────────────────────────────────────
    {"timestamp": "2026-04-02T08:15:00Z", "source": "proxy", "event": "CONNECT evil-c2-server.xyz:443 HTTP/1.1 — 200 OK (beacon interval 60s)", "src_ip": "10.0.50.101", "dst_ip": "198.51.100.23", "user": "jsmith", "action": "http_connect"},
    {"timestamp": "2026-04-02T08:16:01Z", "source": "proxy", "event": "CONNECT evil-c2-server.xyz:443 HTTP/1.1 — 200 OK", "src_ip": "10.0.50.101", "dst_ip": "198.51.100.23", "user": "jsmith", "action": "http_connect"},
    {"timestamp": "2026-04-02T08:17:02Z", "source": "proxy", "event": "CONNECT evil-c2-server.xyz:443 HTTP/1.1 — 200 OK", "src_ip": "10.0.50.101", "dst_ip": "198.51.100.23", "user": "jsmith", "action": "http_connect"},

    # ── Data exfiltration ───────────────────────────────────────────────
    {"timestamp": "2026-04-02T23:45:10Z", "source": "dlp", "event": "Large outbound transfer: 2.3 GB to 192.0.2.99 over HTTPS", "src_ip": "10.0.2.15", "dst_ip": "192.0.2.99", "user": "dbadmin", "action": "data_transfer"},
    {"timestamp": "2026-04-02T23:48:30Z", "source": "dlp", "event": "Continued transfer to 192.0.2.99: additional 1.1 GB", "src_ip": "10.0.2.15", "dst_ip": "192.0.2.99", "user": "dbadmin", "action": "data_transfer"},
    {"timestamp": "2026-04-02T23:55:00Z", "source": "fw", "event": "Connection to 192.0.2.99:443 flagged — destination in threat feed", "src_ip": "10.0.2.15", "dst_ip": "192.0.2.99", "user": "", "action": "fw_alert"},

    # ── Lateral movement (RDP) ──────────────────────────────────────────
    {"timestamp": "2026-04-02T14:22:00Z", "source": "windows", "event": "EventID 4624: Logon Type 10 (RemoteInteractive) from 10.0.50.101", "src_ip": "10.0.50.101", "dst_ip": "10.0.1.25", "user": "jsmith", "action": "rdp_logon"},
    {"timestamp": "2026-04-02T14:25:00Z", "source": "windows", "event": "EventID 4624: Logon Type 10 (RemoteInteractive) from 10.0.50.101", "src_ip": "10.0.50.101", "dst_ip": "10.0.2.15", "user": "jsmith", "action": "rdp_logon"},
    {"timestamp": "2026-04-02T14:28:00Z", "source": "windows", "event": "EventID 4624: Logon Type 10 (RemoteInteractive) from 10.0.50.101", "src_ip": "10.0.50.101", "dst_ip": "10.0.3.10", "user": "jsmith", "action": "rdp_logon"},

    # ── Privilege escalation ────────────────────────────────────────────
    {"timestamp": "2026-04-02T15:01:00Z", "source": "windows", "event": "EventID 4672: Special privileges assigned — SeDebugPrivilege for jsmith", "src_ip": "10.0.1.25", "dst_ip": "10.0.1.25", "user": "jsmith", "action": "priv_escalation"},
    {"timestamp": "2026-04-02T15:02:30Z", "source": "windows", "event": "EventID 4688: New process — mimikatz.exe by jsmith", "src_ip": "10.0.1.25", "dst_ip": "10.0.1.25", "user": "jsmith", "action": "process_create"},

    # ── DNS tunneling ───────────────────────────────────────────────────
    {"timestamp": "2026-04-02T10:00:05Z", "source": "dns", "event": "TXT query: aGVsbG8gd29ybGQ.data-drop.cc — encoded payload detected", "src_ip": "10.0.50.77", "dst_ip": "198.51.100.78", "user": "", "action": "dns_query"},
    {"timestamp": "2026-04-02T10:00:10Z", "source": "dns", "event": "TXT query: dGhpcyBpcyBhIHRlc3Q.data-drop.cc — high-entropy subdomain", "src_ip": "10.0.50.77", "dst_ip": "198.51.100.78", "user": "", "action": "dns_query"},
    {"timestamp": "2026-04-02T10:00:15Z", "source": "dns", "event": "TXT query: c2VjcmV0IGRhdGE.data-drop.cc — 50+ unique subdomains in 60s", "src_ip": "10.0.50.77", "dst_ip": "198.51.100.78", "user": "", "action": "dns_query"},

    # ── Phishing click + download ───────────────────────────────────────
    {"timestamp": "2026-04-02T09:30:00Z", "source": "proxy", "event": "GET https://phish-login.tk/office365/login.html — 200 OK", "src_ip": "10.0.50.44", "dst_ip": "198.51.100.45", "user": "mwilson", "action": "http_get"},
    {"timestamp": "2026-04-02T09:30:45Z", "source": "proxy", "event": "POST https://phish-login.tk/office365/submit — credentials submitted", "src_ip": "10.0.50.44", "dst_ip": "198.51.100.45", "user": "mwilson", "action": "http_post"},
    {"timestamp": "2026-04-02T09:31:10Z", "source": "email", "event": "User mwilson opened attachment 'Invoice_Q1_2026.docm' from external sender", "src_ip": "10.0.50.44", "dst_ip": "", "user": "mwilson", "action": "attachment_open"},

    # ── Ransomware file-system activity ─────────────────────────────────
    {"timestamp": "2026-04-02T03:14:00Z", "source": "edr", "event": "Mass file rename: 847 files changed to .locked extension in /data/finance", "src_ip": "10.0.3.10", "dst_ip": "", "user": "SYSTEM", "action": "file_modify"},
    {"timestamp": "2026-04-02T03:14:30Z", "source": "edr", "event": "Ransom note dropped: README_RESTORE.txt in 12 directories", "src_ip": "10.0.3.10", "dst_ip": "", "user": "SYSTEM", "action": "file_create"},
    {"timestamp": "2026-04-02T03:15:00Z", "source": "edr", "event": "Shadow copy deletion: vssadmin delete shadows /all /quiet", "src_ip": "10.0.3.10", "dst_ip": "", "user": "SYSTEM", "action": "process_create"},

    # ── Legitimate admin activity (false positive context) ──────────────
    {"timestamp": "2026-04-02T11:00:00Z", "source": "windows", "event": "EventID 4624: Logon Type 10 from 10.0.50.200 (IT-Admin workstation)", "src_ip": "10.0.50.200", "dst_ip": "10.0.1.25", "user": "itadmin", "action": "rdp_logon"},
    {"timestamp": "2026-04-02T11:05:00Z", "source": "windows", "event": "EventID 4688: powershell.exe — scheduled patch management script", "src_ip": "10.0.1.25", "dst_ip": "", "user": "itadmin", "action": "process_create"},
    {"timestamp": "2026-04-02T14:00:00Z", "source": "nessus", "event": "Scheduled vulnerability scan started from 10.0.20.5 — scan policy: Full Audit", "src_ip": "10.0.20.5", "dst_ip": "10.0.0.0/8", "user": "scanner-svc", "action": "vuln_scan"},

    # ── USB policy violation ────────────────────────────────────────────
    {"timestamp": "2026-04-02T16:30:00Z", "source": "dlp", "event": "USB mass storage device connected: SanDisk Ultra 64GB on HR-PC-042", "src_ip": "10.0.50.42", "dst_ip": "", "user": "hruser01", "action": "usb_connect"},
    {"timestamp": "2026-04-02T16:32:00Z", "source": "dlp", "event": "File copy to USB: employee_salaries_2026.xlsx (4.2 MB)", "src_ip": "10.0.50.42", "dst_ip": "", "user": "hruser01", "action": "file_copy"},
]


def _search_logs(
    ip: Optional[str] = None,
    user: Optional[str] = None,
    hostname: Optional[str] = None,
    time_window_hours: int = 24,
) -> list[dict[str, Any]]:
    """Search simulated logs for entries matching the given criteria."""
    results: list[dict[str, Any]] = []
    for entry in _SIMULATED_LOGS:
        match = False
        if ip and (entry.get("src_ip") == ip or entry.get("dst_ip") == ip):
            match = True
        if user and entry.get("user", "").lower() == user.lower():
            match = True
        if hostname and hostname.lower() in entry.get("event", "").lower():
            match = True
        if match:
            results.append(entry)
    return results


def _detect_patterns(logs: list[dict[str, Any]]) -> list[str]:
    """Analyse a set of log entries and identify notable patterns."""
    patterns: list[str] = []

    # Count actions
    action_counts: dict[str, int] = {}
    for log in logs:
        action = log.get("action", "unknown")
        action_counts[action] = action_counts.get(action, 0) + 1

    # Pattern: brute-force
    if action_counts.get("auth_failure", 0) >= 3:
        count = action_counts["auth_failure"]
        success = action_counts.get("auth_success", 0)
        patterns.append(
            f"BRUTE FORCE PATTERN: {count} failed authentication attempts detected"
            + (f" — followed by {success} successful login(s) (possible compromise!)" if success else "")
        )

    # Pattern: lateral movement
    rdp_targets: set[str] = set()
    for log in logs:
        if log.get("action") == "rdp_logon":
            rdp_targets.add(log.get("dst_ip", ""))
    if len(rdp_targets) >= 2:
        patterns.append(
            f"LATERAL MOVEMENT: RDP sessions to {len(rdp_targets)} distinct hosts "
            f"({', '.join(sorted(rdp_targets))})"
        )

    # Pattern: data exfiltration
    if action_counts.get("data_transfer", 0) >= 1:
        patterns.append(
            f"DATA EXFILTRATION INDICATOR: {action_counts['data_transfer']} large "
            "outbound data transfer(s) detected"
        )

    # Pattern: C2 beaconing
    beacon_count = sum(
        1 for log in logs
        if log.get("action") == "http_connect"
        and any(
            domain in log.get("event", "")
            for domain in ["evil-c2-server.xyz", "data-drop.cc", "cryptomine-pool.top"]
        )
    )
    if beacon_count >= 2:
        patterns.append(
            f"C2 BEACONING: {beacon_count} connections to known C2 infrastructure "
            "with regular interval — indicates active implant"
        )

    # Pattern: DNS tunneling
    dns_count = action_counts.get("dns_query", 0)
    if dns_count >= 2:
        patterns.append(
            f"DNS TUNNELING: {dns_count} high-entropy DNS queries to suspicious domain — "
            "possible covert data channel"
        )

    # Pattern: privilege escalation
    if action_counts.get("priv_escalation", 0) >= 1:
        patterns.append(
            "PRIVILEGE ESCALATION: Special privileges assigned — review if authorised"
        )

    # Pattern: ransomware
    file_mods = action_counts.get("file_modify", 0) + action_counts.get("file_create", 0)
    if file_mods >= 2:
        patterns.append(
            f"RANSOMWARE INDICATOR: Mass file modifications ({file_mods} events) — "
            "check for encryption and ransom notes"
        )

    # Pattern: credential harvesting (phishing)
    if action_counts.get("http_post", 0) >= 1 and action_counts.get("attachment_open", 0) >= 1:
        patterns.append(
            "CREDENTIAL HARVESTING: User submitted credentials to phishing site "
            "and opened a suspicious attachment"
        )

    # Pattern: policy violation
    if action_counts.get("usb_connect", 0) >= 1:
        patterns.append(
            "POLICY VIOLATION: Unauthorized USB device connected — check DLP for data copy"
        )

    if not patterns:
        patterns.append("No significant attack patterns detected in the correlated logs.")

    return patterns


@tool
def analyze_logs(
    ip: str = "",
    username: str = "",
    hostname: str = "",
) -> str:
    """Analyze related log entries to provide context for a security alert.
    Searches SIEM logs for activity involving the given IP, username, or hostname,
    and identifies attack patterns (brute-force, lateral movement, exfiltration, etc.).

    Args:
        ip: IP address to search for in log entries (source or destination).
        username: Username to search for in log entries.
        hostname: Hostname to search for in log entries.
    """
    if not any([ip, username, hostname]):
        return "ERROR: Provide at least one of: ip, username, or hostname."

    logs = _search_logs(
        ip=ip if ip else None,
        user=username if username else None,
        hostname=hostname if hostname else None,
    )

    if not logs:
        return (
            f"=== LOG ANALYSIS ===\n"
            f"Search criteria: ip={ip or 'N/A'}, user={username or 'N/A'}, host={hostname or 'N/A'}\n"
            f"Result: No related log entries found in the last 24 hours."
        )

    # Detect patterns
    patterns = _detect_patterns(logs)

    # Build output
    lines = [
        f"=== LOG ANALYSIS ===",
        f"Search criteria: ip={ip or 'N/A'}, user={username or 'N/A'}, host={hostname or 'N/A'}",
        f"Related entries found: {len(logs)}",
        "",
        "--- Detected Patterns ---",
    ]
    for p in patterns:
        lines.append(f"  ⚠ {p}")

    lines.append("")
    lines.append("--- Related Log Entries (most recent first) ---")
    # Sort by timestamp descending, show up to 10
    sorted_logs = sorted(logs, key=lambda x: x.get("timestamp", ""), reverse=True)
    for entry in sorted_logs[:10]:
        lines.append(
            f"  [{entry.get('timestamp', '?')}] "
            f"({entry.get('source', '?')}) "
            f"{entry.get('event', 'N/A')}"
        )
    if len(logs) > 10:
        lines.append(f"  ... and {len(logs) - 10} more entries")

    return "\n".join(lines)
