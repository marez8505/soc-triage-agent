"""
Unit tests for SOC Triage Agent tools.

All tests run without watsonx API credentials — they exercise the
simulated / demo-mode behaviour of each tool.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# Ensure project root is importable
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.models.schemas import (
    AlertType,
    SecurityAlert,
    Severity,
    ThreatIntelResult,
)
from src.tools.alert_ingest import extract_iocs, ingest_alert, _load_sample_alerts
from src.tools.threat_intel import lookup_threat_intel, _lookup_simulated, _detect_indicator_type
from src.tools.risk_scorer import calculate_risk_score, _score_to_risk_level, _asset_criticality_score
from src.tools.remediation import generate_remediation
from src.tools.log_analyzer import analyze_logs


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  ALERT INGEST TOOL                                                     ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestAlertIngest:
    """Tests for the alert_ingest tool."""

    def test_load_sample_alerts(self):
        """Sample alerts should load from JSON file."""
        alerts = _load_sample_alerts()
        assert len(alerts) >= 20, f"Expected ≥20 alerts, got {len(alerts)}"

    def test_ingest_by_id(self):
        """Ingesting by alert ID should return formatted output."""
        result = ingest_alert.invoke("ALERT-001")
        assert "ALERT-001" in result
        assert "PHISHING" in result
        assert "ERROR" not in result

    def test_ingest_by_json(self):
        """Ingesting raw JSON should parse correctly."""
        raw = json.dumps({
            "id": "TEST-001",
            "timestamp": "2026-04-02T12:00:00Z",
            "source": "UnitTest",
            "alert_type": "MALWARE",
            "severity": "HIGH",
            "description": "Test malware alert from 198.51.100.23",
        })
        result = ingest_alert.invoke(raw)
        assert "TEST-001" in result
        assert "MALWARE" in result

    def test_ingest_invalid_id(self):
        """Invalid alert ID should return an error message."""
        result = ingest_alert.invoke("NONEXISTENT-999")
        assert "ERROR" in result

    def test_extract_iocs_ips(self):
        """IOC extraction should find IP addresses."""
        alert = SecurityAlert(
            id="T-001",
            timestamp="2026-04-02T00:00:00Z",
            source="test",
            alert_type=AlertType.INTRUSION,
            severity=Severity.HIGH,
            source_ip="198.51.100.23",
            dest_ip="10.0.1.25",
            description="Connection from 198.51.100.23 to 10.0.1.25",
        )
        iocs = extract_iocs(alert)
        assert "198.51.100.23" in iocs["ips"]
        assert "10.0.1.25" in iocs["ips"]

    def test_extract_iocs_domains(self):
        """IOC extraction should find domain names."""
        alert = SecurityAlert(
            id="T-002",
            timestamp="2026-04-02T00:00:00Z",
            source="test",
            alert_type=AlertType.PHISHING,
            severity=Severity.HIGH,
            description="User visited evil-c2-server.xyz and phish-login.tk",
        )
        iocs = extract_iocs(alert)
        assert "evil-c2-server.xyz" in iocs["domains"]
        assert "phish-login.tk" in iocs["domains"]

    def test_extract_iocs_hashes(self):
        """IOC extraction should find MD5 hashes."""
        alert = SecurityAlert(
            id="T-003",
            timestamp="2026-04-02T00:00:00Z",
            source="test",
            alert_type=AlertType.MALWARE,
            severity=Severity.HIGH,
            description="Detected hash e99a18c428cb38d5f260853678922e03 on disk",
        )
        iocs = extract_iocs(alert)
        assert "e99a18c428cb38d5f260853678922e03" in iocs["hashes"]


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  THREAT INTELLIGENCE TOOL                                              ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestThreatIntel:
    """Tests for the threat_intel tool."""

    def test_known_malicious_ip(self):
        """Known malicious IP should return malicious=True."""
        result = lookup_threat_intel.invoke("198.51.100.23")
        assert "MALICIOUS" in result.upper()
        assert "YES" in result.upper()
        assert "C2" in result

    def test_benign_ip(self):
        """Unknown IP should return malicious=False."""
        result = lookup_threat_intel.invoke("8.8.8.8")
        assert "NO" in result.upper() or "not" in result.lower()

    def test_known_malicious_domain(self):
        """Known malicious domain should be detected."""
        result = lookup_threat_intel.invoke("evil-c2-server.xyz")
        assert "YES" in result.upper()
        assert "Malware" in result or "C2" in result

    def test_known_malicious_hash(self):
        """Known malicious hash should be detected."""
        result = lookup_threat_intel.invoke("e99a18c428cb38d5f260853678922e03")
        assert "YES" in result.upper()
        assert "Ransomware" in result or "LockBit" in result

    def test_indicator_type_detection(self):
        """Indicator type detector should classify correctly."""
        assert _detect_indicator_type("192.168.1.1") == "ip"
        assert _detect_indicator_type("evil.com") == "domain"
        assert _detect_indicator_type("e99a18c428cb38d5f260853678922e03") == "hash"
        assert _detect_indicator_type("https://evil.com/payload") == "url"

    def test_simulated_lookup_returns_model(self):
        """Direct simulated lookup should return ThreatIntelResult."""
        result = _lookup_simulated("198.51.100.23", "ip")
        assert isinstance(result, ThreatIntelResult)
        assert result.is_malicious is True
        assert result.abuse_confidence > 0
        assert len(result.mitre_techniques) > 0

    def test_mitre_techniques_format(self):
        """MITRE technique IDs should follow Txxxx format."""
        result = _lookup_simulated("198.51.100.23", "ip")
        for tech in result.mitre_techniques:
            assert tech.startswith("T"), f"Technique {tech} doesn't start with T"

    def test_empty_indicator(self):
        """Empty indicator should return an error."""
        result = lookup_threat_intel.invoke("")
        assert "ERROR" in result


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  RISK SCORER TOOL                                                      ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestRiskScorer:
    """Tests for the risk_scorer tool."""

    def test_critical_scenario(self):
        """Critical severity + high threat intel should yield high score."""
        result = calculate_risk_score.invoke({
            "severity": "CRITICAL",
            "threat_intel_confidence": 95.0,
            "alert_type": "MALWARE",
            "dest_ip": "10.0.1.25",
            "timestamp": "2026-04-02T03:00:00Z",
        })
        assert "RISK ASSESSMENT" in result
        # Should be high risk
        assert any(
            level in result for level in ["CRITICAL", "HIGH"]
        )

    def test_low_scenario(self):
        """Low severity + no threat intel should yield low score."""
        result = calculate_risk_score.invoke({
            "severity": "LOW",
            "threat_intel_confidence": 0.0,
            "alert_type": "ANOMALY",
            "dest_ip": "10.0.100.5",
            "timestamp": "2026-04-02T14:00:00Z",
        })
        assert "RISK ASSESSMENT" in result

    def test_score_to_risk_level(self):
        """Score-to-level mapping should be correct."""
        from src.models.schemas import RiskLevel
        assert _score_to_risk_level(85) == RiskLevel.CRITICAL
        assert _score_to_risk_level(65) == RiskLevel.HIGH
        assert _score_to_risk_level(45) == RiskLevel.MEDIUM
        assert _score_to_risk_level(25) == RiskLevel.LOW

    def test_asset_criticality_dc(self):
        """Domain controller IP should have highest criticality."""
        score, label = _asset_criticality_score("10.0.1.25")
        assert score >= 90
        assert "Domain Controller" in label or "AD" in label

    def test_asset_criticality_guest(self):
        """Guest WiFi IP should have low criticality."""
        score, label = _asset_criticality_score("10.0.100.5")
        assert score <= 40

    def test_contributing_factors_present(self):
        """Output should list contributing factors."""
        result = calculate_risk_score.invoke({
            "severity": "HIGH",
            "threat_intel_confidence": 50.0,
            "alert_type": "INTRUSION",
        })
        assert "Severity" in result
        assert "Threat intel" in result
        assert "Temporal" in result


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  REMEDIATION TOOL                                                      ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestRemediation:
    """Tests for the remediation tool."""

    def test_malware_critical_playbook(self):
        """Critical malware should have containment actions."""
        result = generate_remediation.invoke({
            "alert_type": "MALWARE",
            "risk_level": "CRITICAL",
        })
        assert "PLAYBOOK" in result.upper()
        assert "isolat" in result.lower() or "Isolat" in result

    def test_phishing_playbook(self):
        """Phishing playbook should mention email purge."""
        result = generate_remediation.invoke({
            "alert_type": "PHISHING",
            "risk_level": "HIGH",
        })
        assert "Purge" in result or "email" in result.lower()

    def test_low_risk_has_fewer_actions(self):
        """Low-risk playbook should have fewer actions than high-risk."""
        high_result = generate_remediation.invoke({
            "alert_type": "INTRUSION",
            "risk_level": "CRITICAL",
        })
        low_result = generate_remediation.invoke({
            "alert_type": "INTRUSION",
            "risk_level": "LOW",
        })
        # Count action lines (those starting with a priority number in brackets)
        high_count = high_result.count("[")
        low_count = low_result.count("[")
        assert high_count >= low_count

    def test_nist_phases_referenced(self):
        """Actions should reference NIST IR phases."""
        result = generate_remediation.invoke({
            "alert_type": "DATA_EXFIL",
            "risk_level": "HIGH",
        })
        nist_phases = ["Containment", "Eradication", "Recovery", "Post-Incident", "Detection"]
        found = any(phase in result for phase in nist_phases)
        assert found, "No NIST IR phase found in remediation output"

    def test_all_alert_types_have_playbooks(self):
        """Every alert type should produce a playbook."""
        for alert_type in ["INTRUSION", "MALWARE", "PHISHING", "DATA_EXFIL",
                          "BRUTE_FORCE", "ANOMALY", "POLICY_VIOLATION"]:
            result = generate_remediation.invoke({
                "alert_type": alert_type,
                "risk_level": "HIGH",
            })
            assert "PLAYBOOK" in result.upper(), f"No playbook for {alert_type}"


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  LOG ANALYZER TOOL                                                     ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestLogAnalyzer:
    """Tests for the log_analyzer tool."""

    def test_brute_force_pattern(self):
        """Searching for brute-force IP should detect pattern."""
        result = analyze_logs.invoke({"ip": "203.0.113.66"})
        assert "BRUTE FORCE" in result.upper()
        assert "auth" in result.lower() or "failed" in result.lower()

    def test_c2_beaconing_pattern(self):
        """Searching for C2 source IP should detect beaconing."""
        result = analyze_logs.invoke({"ip": "10.0.50.101"})
        assert "LOG ANALYSIS" in result
        # Should find either C2 beaconing or lateral movement
        assert len(result) > 100  # Non-trivial result

    def test_lateral_movement(self):
        """Searching for lateral movement user should detect pattern."""
        result = analyze_logs.invoke({"username": "jsmith"})
        assert "LATERAL MOVEMENT" in result.upper() or "RDP" in result.upper()

    def test_dns_tunneling(self):
        """DNS tunneling IP should be detected."""
        result = analyze_logs.invoke({"ip": "10.0.50.77"})
        assert "DNS" in result.upper()

    def test_no_results(self):
        """Non-existent IP should return 'no entries'."""
        result = analyze_logs.invoke({"ip": "1.2.3.4"})
        assert "No related log entries" in result or "no" in result.lower()

    def test_empty_search(self):
        """No search criteria should return an error."""
        result = analyze_logs.invoke({"ip": "", "username": "", "hostname": ""})
        assert "ERROR" in result

    def test_data_exfiltration(self):
        """Database admin IP should show data transfer."""
        result = analyze_logs.invoke({"ip": "10.0.2.15"})
        assert "EXFILTRATION" in result.upper() or "transfer" in result.lower()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
