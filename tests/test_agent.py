"""
Integration tests for the SOC Triage Agent.

All tests run in demo (rule-based) mode — no watsonx API credentials required.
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

from src.agent.soc_agent import SOCTriageAgent
from src.models.schemas import (
    RiskLevel,
    SecurityAlert,
    TriageVerdict,
    Verdict,
)
from src.tools.alert_ingest import _load_sample_alerts


@pytest.fixture
def agent() -> SOCTriageAgent:
    """Create a demo-mode agent for testing."""
    return SOCTriageAgent(mode="demo", verbose=False)


@pytest.fixture
def sample_alerts() -> dict[str, SecurityAlert]:
    """Load sample alerts."""
    return _load_sample_alerts()


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  AGENT INITIALISATION                                                  ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestAgentInit:
    """Tests for agent creation and configuration."""

    def test_demo_mode(self):
        """Agent should initialise in demo mode."""
        agent = SOCTriageAgent(mode="demo")
        assert agent.mode == "demo"

    def test_auto_mode_fallback(self):
        """Auto mode without credentials should fallback to demo."""
        agent = SOCTriageAgent(mode="auto")
        # Without credentials, should be demo mode
        assert agent.mode == "demo"

    def test_watsonx_mode_without_creds_raises(self):
        """Forcing watsonx mode without credentials should raise."""
        with pytest.raises(EnvironmentError):
            SOCTriageAgent(mode="watsonx")


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  SINGLE ALERT TRIAGE                                                   ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestSingleTriage:
    """Tests for triaging individual alerts."""

    def test_ransomware_alert(self, agent: SOCTriageAgent):
        """Ransomware alert should be TRUE_POSITIVE with high risk."""
        verdict = agent.triage_alert("ALERT-003")
        assert isinstance(verdict, TriageVerdict)
        assert verdict.alert_id == "ALERT-003"
        v = verdict.verdict if isinstance(verdict.verdict, str) else verdict.verdict.value
        assert v == "TRUE_POSITIVE"
        assert verdict.risk_assessment.score >= 60
        assert verdict.confidence >= 0.7

    def test_false_positive_scan(self, agent: SOCTriageAgent):
        """Scheduled scan alert should be FALSE_POSITIVE."""
        verdict = agent.triage_alert("ALERT-010")
        v = verdict.verdict if isinstance(verdict.verdict, str) else verdict.verdict.value
        assert v == "FALSE_POSITIVE"
        assert verdict.risk_assessment.score < 50

    def test_phishing_alert(self, agent: SOCTriageAgent):
        """Phishing alert should be TRUE_POSITIVE."""
        verdict = agent.triage_alert("ALERT-001")
        v = verdict.verdict if isinstance(verdict.verdict, str) else verdict.verdict.value
        assert v in ("TRUE_POSITIVE", "NEEDS_INVESTIGATION")
        assert verdict.confidence > 0.5

    def test_brute_force_alert(self, agent: SOCTriageAgent):
        """Brute-force alert should be detected."""
        verdict = agent.triage_alert("ALERT-002")
        v = verdict.verdict if isinstance(verdict.verdict, str) else verdict.verdict.value
        assert v in ("TRUE_POSITIVE", "NEEDS_INVESTIGATION")

    def test_data_exfil_alert(self, agent: SOCTriageAgent):
        """Data exfiltration should have high risk."""
        verdict = agent.triage_alert("ALERT-004")
        assert verdict.risk_assessment.score >= 50

    def test_admin_activity_alert(self, agent: SOCTriageAgent):
        """Legitimate admin activity should be lower risk."""
        verdict = agent.triage_alert("ALERT-021")
        assert verdict.risk_assessment.score < 60

    def test_verdict_has_required_fields(self, agent: SOCTriageAgent):
        """Verdict should contain all required fields."""
        verdict = agent.triage_alert("ALERT-001")
        assert verdict.alert_id
        assert verdict.verdict
        assert 0 <= verdict.confidence <= 1
        assert 0 <= verdict.risk_assessment.score <= 100
        assert verdict.risk_assessment.risk_level
        assert len(verdict.risk_assessment.contributing_factors) > 0
        assert verdict.risk_assessment.business_impact
        assert verdict.analyst_summary

    def test_verdict_has_remediation(self, agent: SOCTriageAgent):
        """High-risk verdicts should include remediation actions."""
        verdict = agent.triage_alert("ALERT-003")  # Ransomware
        assert len(verdict.recommended_actions) > 0
        for action in verdict.recommended_actions:
            assert action.priority >= 1
            assert action.action_type in (
                "containment", "eradication", "recovery", "monitoring"
            )
            assert action.estimated_time

    def test_verdict_has_threat_intel(self, agent: SOCTriageAgent):
        """Alerts with known-malicious IOCs should include threat intel results."""
        verdict = agent.triage_alert("ALERT-003")  # Has known C2 IP
        assert len(verdict.threat_intel_results) > 0
        # At least one should be malicious
        malicious = [t for t in verdict.threat_intel_results if t.is_malicious]
        assert len(malicious) > 0

    def test_reasoning_trace(self, agent: SOCTriageAgent):
        """Verdict should include a reasoning trace."""
        verdict = agent.triage_alert("ALERT-001")
        assert verdict.reasoning_trace is not None
        assert len(verdict.reasoning_trace) > 0
        # Should contain step markers
        steps = [s for s in verdict.reasoning_trace if "STEP" in s]
        assert len(steps) >= 5  # 6 steps expected

    def test_triage_by_json(self, agent: SOCTriageAgent):
        """Agent should accept raw JSON alert input."""
        raw = json.dumps({
            "id": "JSON-TEST-001",
            "timestamp": "2026-04-02T12:00:00Z",
            "source": "TestSource",
            "alert_type": "MALWARE",
            "severity": "HIGH",
            "source_ip": "198.51.100.23",
            "dest_ip": "10.0.1.25",
            "description": "Malware beacon to 198.51.100.23",
        })
        verdict = agent.triage_alert(raw)
        assert verdict.alert_id == "JSON-TEST-001"

    def test_nonexistent_alert(self, agent: SOCTriageAgent):
        """Non-existent alert should return NEEDS_INVESTIGATION."""
        verdict = agent.triage_alert("NONEXISTENT-999")
        v = verdict.verdict if isinstance(verdict.verdict, str) else verdict.verdict.value
        assert v == "NEEDS_INVESTIGATION"
        assert verdict.confidence == 0.0


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  BATCH TRIAGE                                                          ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestBatchTriage:
    """Tests for batch alert processing."""

    def test_batch_all_alerts(self, agent: SOCTriageAgent, sample_alerts):
        """Batch processing should return a verdict for every alert."""
        alert_ids = list(sample_alerts.keys())
        verdicts = agent.triage_batch(alert_ids)
        assert len(verdicts) == len(alert_ids)
        for v in verdicts:
            assert isinstance(v, TriageVerdict)

    def test_batch_mixed_results(self, agent: SOCTriageAgent):
        """Batch should produce a mix of verdict types."""
        alert_ids = ["ALERT-003", "ALERT-010", "ALERT-005"]
        verdicts = agent.triage_batch(alert_ids)
        verdict_types = set(
            v.verdict if isinstance(v.verdict, str) else v.verdict.value
            for v in verdicts
        )
        # Should have at least 2 different verdict types
        assert len(verdict_types) >= 2

    def test_batch_resilience(self, agent: SOCTriageAgent):
        """Batch should handle invalid alerts gracefully."""
        alert_ids = ["ALERT-001", "INVALID-999", "ALERT-003"]
        verdicts = agent.triage_batch(alert_ids)
        assert len(verdicts) == 3  # All should return something


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  VERDICT QUALITY                                                       ║
# ╚══════════════════════════════════════════════════════════════════════════╝


class TestVerdictQuality:
    """Tests validating the quality of triage verdicts."""

    def test_critical_alerts_high_risk(self, agent: SOCTriageAgent, sample_alerts):
        """CRITICAL severity alerts should have higher avg risk than LOW."""
        critical_ids = [
            a.id for a in sample_alerts.values()
            if (a.severity if isinstance(a.severity, str) else a.severity.value) == "CRITICAL"
        ]
        low_ids = [
            a.id for a in sample_alerts.values()
            if (a.severity if isinstance(a.severity, str) else a.severity.value) == "LOW"
        ]

        if critical_ids and low_ids:
            crit_verdicts = agent.triage_batch(critical_ids)
            low_verdicts = agent.triage_batch(low_ids)

            avg_crit = sum(v.risk_assessment.score for v in crit_verdicts) / len(crit_verdicts)
            avg_low = sum(v.risk_assessment.score for v in low_verdicts) / len(low_verdicts)

            assert avg_crit > avg_low, (
                f"Critical avg ({avg_crit:.1f}) should exceed low avg ({avg_low:.1f})"
            )

    def test_risk_level_matches_score(self, agent: SOCTriageAgent):
        """Risk level should be consistent with the numeric score."""
        for alert_id in ["ALERT-001", "ALERT-003", "ALERT-010", "ALERT-014"]:
            verdict = agent.triage_alert(alert_id)
            score = verdict.risk_assessment.score
            rl = verdict.risk_assessment.risk_level
            rl_str = rl if isinstance(rl, str) else rl.value

            if score >= 80:
                assert rl_str == "CRITICAL", f"{alert_id}: score={score}, level={rl_str}"
            elif score >= 60:
                assert rl_str == "HIGH", f"{alert_id}: score={score}, level={rl_str}"
            elif score >= 40:
                assert rl_str == "MEDIUM", f"{alert_id}: score={score}, level={rl_str}"
            else:
                assert rl_str == "LOW", f"{alert_id}: score={score}, level={rl_str}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
