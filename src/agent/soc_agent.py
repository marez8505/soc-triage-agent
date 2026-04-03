"""
SOC Triage Agent — Main agentic orchestrator.

Uses IBM watsonx.ai Granite models via LangChain's ChatWatsonx integration
and LangGraph's ReAct agent for autonomous tool-calling.  Falls back to a
deterministic rule-based engine when watsonx credentials are not configured.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Optional
from uuid import uuid4

from config.settings import Settings, get_settings
from src.agent.prompts import FULL_SYSTEM_PROMPT, TRIAGE_REQUEST_TEMPLATE
from src.models.schemas import (
    AlertType,
    RemediationAction,
    RiskAssessment,
    RiskLevel,
    SecurityAlert,
    Severity,
    ThreatIntelResult,
    TriageVerdict,
    Verdict,
)
from src.tools import ALL_TOOLS
from src.tools.alert_ingest import _load_sample_alerts, extract_iocs
from src.tools.log_analyzer import _detect_patterns, _search_logs
from src.tools.risk_scorer import (
    WEIGHT_ASSET_CRITICALITY,
    WEIGHT_FREQUENCY,
    WEIGHT_SEVERITY,
    WEIGHT_TEMPORAL,
    WEIGHT_THREAT_INTEL,
    _asset_criticality_score,
    _business_impact_statement,
    _frequency_score,
    _score_to_risk_level,
    _temporal_anomaly_score,
)
from src.tools.threat_intel import _lookup_simulated, _detect_indicator_type


class SOCTriageAgent:
    """AI-powered SOC triage agent.

    Parameters
    ----------
    settings : Settings, optional
        Application settings.  Defaults to the global singleton.
    mode : str, optional
        ``"auto"`` (default) uses watsonx when credentials are available and
        falls back to rule-based triage otherwise.  ``"watsonx"`` forces the
        LLM path (will raise if credentials are missing).  ``"demo"`` forces
        the deterministic rule-based path.
    verbose : bool
        Print reasoning traces to stdout.
    """

    def __init__(
        self,
        settings: Optional[Settings] = None,
        mode: str = "auto",
        verbose: bool = False,
    ) -> None:
        self.settings = settings or get_settings()
        self.verbose = verbose
        self._mode = mode
        self._agent: Any = None  # lazy-initialised LangGraph agent

        if mode == "auto":
            self._use_llm = self.settings.watsonx_available
        elif mode == "watsonx":
            if not self.settings.watsonx_available:
                raise EnvironmentError(
                    "watsonx mode requested but WATSONX_API_KEY and/or "
                    "WATSONX_PROJECT_ID are not set.  "
                    "Configure them in .env or use mode='demo'."
                )
            self._use_llm = True
        else:
            self._use_llm = False

    # ── Public API ──────────────────────────────────────────────────────

    def triage_alert(self, alert_id_or_json: str) -> TriageVerdict:
        """Triage a single alert and return a structured verdict.

        Parameters
        ----------
        alert_id_or_json : str
            Either an alert ID (e.g. ``"ALERT-001"``) referencing sample
            data, or a raw JSON-encoded SecurityAlert.
        """
        if self._use_llm:
            return self._triage_with_llm(alert_id_or_json)
        return self._triage_rule_based(alert_id_or_json)

    def triage_batch(
        self, alert_ids: list[str], max_concurrent: int = 5
    ) -> list[TriageVerdict]:
        """Triage multiple alerts sequentially (or concurrently with the LLM).

        Returns a list of TriageVerdict objects in the same order as input.
        """
        results: list[TriageVerdict] = []
        for aid in alert_ids:
            try:
                verdict = self.triage_alert(aid)
                results.append(verdict)
            except Exception as exc:
                # Produce a fallback verdict so batch processing is resilient
                results.append(
                    TriageVerdict(
                        alert_id=aid,
                        verdict=Verdict.NEEDS_INVESTIGATION,
                        confidence=0.0,
                        risk_assessment=RiskAssessment(
                            score=50.0,
                            risk_level=RiskLevel.MEDIUM,
                            contributing_factors=[f"Error during triage: {exc}"],
                            business_impact="Unable to assess — triage failed.",
                        ),
                        analyst_summary=f"Triage failed with error: {exc}",
                    )
                )
        return results

    @property
    def mode(self) -> str:
        """Return the effective runtime mode."""
        if self._use_llm:
            return "watsonx"
        return "demo"

    # ── LLM-based triage (watsonx + LangGraph) ─────────────────────────

    def _build_agent(self) -> Any:
        """Lazily construct the LangGraph ReAct agent."""
        if self._agent is not None:
            return self._agent

        from langchain_ibm import ChatWatsonx
        from langgraph.prebuilt import create_react_agent

        llm = ChatWatsonx(
            model_id=self.settings.watsonx_model_id,
            url=self.settings.watsonx_url,
            apikey=self.settings.watsonx_api_key,
            project_id=self.settings.watsonx_project_id,
            params=self.settings.model_parameters,
        )

        self._agent = create_react_agent(
            model=llm,
            tools=ALL_TOOLS,
            prompt=FULL_SYSTEM_PROMPT,
        )
        return self._agent

    def _triage_with_llm(self, alert_id_or_json: str) -> TriageVerdict:
        """Run the full LangGraph ReAct loop and parse the verdict."""
        agent = self._build_agent()
        user_msg = TRIAGE_REQUEST_TEMPLATE.format(alert_id=alert_id_or_json)

        # Invoke the agent
        result = agent.invoke({"messages": [("user", user_msg)]})

        # Collect reasoning trace
        trace: list[str] = []
        final_text = ""
        for msg in result.get("messages", []):
            content = getattr(msg, "content", "")
            msg_type = getattr(msg, "type", "")
            if content:
                trace.append(f"[{msg_type}] {content[:500]}")
            if msg_type == "ai" and content:
                final_text = content

        # Attempt to parse a structured verdict from the LLM output
        verdict = self._parse_llm_verdict(alert_id_or_json, final_text, trace)
        return verdict

    def _parse_llm_verdict(
        self, alert_id: str, text: str, trace: list[str]
    ) -> TriageVerdict:
        """Best-effort extraction of verdict fields from LLM text."""
        # Verdict
        verdict = Verdict.NEEDS_INVESTIGATION
        text_upper = text.upper()
        if "TRUE_POSITIVE" in text_upper or "TRUE POSITIVE" in text_upper:
            verdict = Verdict.TRUE_POSITIVE
        elif "FALSE_POSITIVE" in text_upper or "FALSE POSITIVE" in text_upper:
            verdict = Verdict.FALSE_POSITIVE

        # Confidence
        confidence = 0.5
        conf_match = re.search(r"[Cc]onfidence[:\s]*(\d{1,3})\s*%", text)
        if conf_match:
            confidence = min(int(conf_match.group(1)) / 100.0, 1.0)

        # Risk score
        risk_score = 50.0
        risk_match = re.search(r"[Rr]isk[:\s]*(\d{1,3})\s*/\s*100", text)
        if risk_match:
            risk_score = min(float(risk_match.group(1)), 100.0)

        risk_level = _score_to_risk_level(risk_score)

        return TriageVerdict(
            alert_id=alert_id,
            verdict=verdict,
            confidence=confidence,
            risk_assessment=RiskAssessment(
                score=risk_score,
                risk_level=risk_level,
                contributing_factors=["See reasoning trace for detailed factor analysis"],
                business_impact=_business_impact_statement(risk_level, "", "target asset"),
            ),
            analyst_summary=text[-500:] if len(text) > 500 else text,
            reasoning_trace=trace,
        )

    # ── Rule-based triage (demo / fallback mode) ───────────────────────

    def _triage_rule_based(self, alert_id_or_json: str) -> TriageVerdict:
        """Deterministic triage that works without any LLM calls.

        This replicates the agent's six-step methodology using direct
        function calls to the same tool implementations.
        """
        reasoning: list[str] = []

        # ── STEP 1: Ingest ──────────────────────────────────────────────
        reasoning.append("STEP 1 — INGEST")
        alert = self._resolve_alert(alert_id_or_json)
        if alert is None:
            return TriageVerdict(
                alert_id=alert_id_or_json,
                verdict=Verdict.NEEDS_INVESTIGATION,
                confidence=0.0,
                risk_assessment=RiskAssessment(
                    score=50.0,
                    risk_level=RiskLevel.MEDIUM,
                    contributing_factors=["Alert could not be parsed"],
                    business_impact="Unknown — alert data unavailable.",
                ),
                analyst_summary=f"Could not parse or locate alert: {alert_id_or_json}",
                reasoning_trace=reasoning,
            )

        iocs = extract_iocs(alert)
        reasoning.append(
            f"  Parsed {alert.id}: type={alert.alert_type}, severity={alert.severity}, "
            f"IOCs: {sum(len(v) for v in iocs.values())} extracted"
        )

        # ── STEP 2: Threat Intel Enrichment ─────────────────────────────
        reasoning.append("STEP 2 — ENRICH (threat intelligence)")
        ti_results: list[ThreatIntelResult] = []
        max_mal_confidence = 0.0
        all_techniques: list[str] = []

        # Enrich IPs
        for ip in iocs.get("ips", [])[:5]:
            itype = _detect_indicator_type(ip)
            result = _lookup_simulated(ip, itype)
            ti_results.append(result)
            if result.is_malicious:
                max_mal_confidence = max(max_mal_confidence, result.abuse_confidence)
                all_techniques.extend(result.mitre_techniques)
                reasoning.append(
                    f"  {ip}: MALICIOUS (confidence {result.abuse_confidence}%, "
                    f"categories: {', '.join(result.threat_categories)})"
                )
            else:
                reasoning.append(f"  {ip}: benign / not in threat feeds")

        # Enrich domains
        for domain in iocs.get("domains", [])[:5]:
            result = _lookup_simulated(domain, "domain")
            ti_results.append(result)
            if result.is_malicious:
                max_mal_confidence = max(max_mal_confidence, result.abuse_confidence)
                all_techniques.extend(result.mitre_techniques)
                reasoning.append(
                    f"  {domain}: MALICIOUS (confidence {result.abuse_confidence}%)"
                )

        # Enrich hashes
        for h in iocs.get("hashes", [])[:3]:
            result = _lookup_simulated(h, "hash")
            ti_results.append(result)
            if result.is_malicious:
                max_mal_confidence = max(max_mal_confidence, result.abuse_confidence)
                all_techniques.extend(result.mitre_techniques)
                reasoning.append(
                    f"  {h[:16]}...: MALICIOUS ({', '.join(result.threat_categories)})"
                )

        # ── STEP 3: Log Correlation ─────────────────────────────────────
        reasoning.append("STEP 3 — CORRELATE (log analysis)")
        search_ip = alert.source_ip or alert.dest_ip or ""
        search_user = alert.username or ""
        logs = _search_logs(
            ip=search_ip if search_ip else None,
            user=search_user if search_user else None,
        )
        patterns = _detect_patterns(logs) if logs else ["No related logs found"]
        for p in patterns:
            reasoning.append(f"  {p}")

        # ── STEP 4: Risk Scoring ────────────────────────────────────────
        reasoning.append("STEP 4 — SCORE (multi-factor risk)")
        sev_val = alert.severity if isinstance(alert.severity, str) else alert.severity.value
        at_val = alert.alert_type if isinstance(alert.alert_type, str) else alert.alert_type.value

        sev_scores = {"LOW": 20.0, "MEDIUM": 50.0, "HIGH": 80.0, "CRITICAL": 100.0}
        sev_score = sev_scores.get(sev_val, 50.0)
        ti_score = max_mal_confidence
        asset_score, asset_label = _asset_criticality_score(alert.dest_ip)
        temp_score, temp_reason = _temporal_anomaly_score(alert.timestamp)
        freq_score, freq_reason = _frequency_score(at_val)

        factors: list[str] = []
        breakdown: dict[str, float] = {}

        ws = sev_score * WEIGHT_SEVERITY
        breakdown["severity"] = ws
        factors.append(f"Severity ({sev_val}): {sev_score:.0f}/100 × 30% = {ws:.1f}")

        wt = ti_score * WEIGHT_THREAT_INTEL
        breakdown["threat_intel"] = wt
        factors.append(f"Threat intel: {ti_score:.0f}/100 × 25% = {wt:.1f}")

        wa = asset_score * WEIGHT_ASSET_CRITICALITY
        breakdown["asset_criticality"] = wa
        factors.append(f"Asset criticality ({asset_label}): {asset_score:.0f}/100 × 20% = {wa:.1f}")

        wte = temp_score * WEIGHT_TEMPORAL
        breakdown["temporal"] = wte
        factors.append(f"Temporal ({temp_reason}): {temp_score:.0f}/100 × 15% = {wte:.1f}")

        wf = freq_score * WEIGHT_FREQUENCY
        breakdown["frequency"] = wf
        factors.append(f"Frequency ({freq_reason}): {freq_score:.0f}/100 × 10% = {wf:.1f}")

        total_score = round(min(max(ws + wt + wa + wte + wf, 0.0), 100.0), 1)
        risk_level = _score_to_risk_level(total_score)
        impact = _business_impact_statement(risk_level, at_val, asset_label)

        reasoning.append(f"  Composite score: {total_score}/100 → {risk_level.value}")

        risk_assessment = RiskAssessment(
            score=total_score,
            risk_level=risk_level,
            contributing_factors=factors,
            business_impact=impact,
            factor_breakdown=breakdown,
        )

        # ── STEP 5: Verdict Determination ───────────────────────────────
        reasoning.append("STEP 5 — VERDICT")
        verdict, confidence = self._determine_verdict(
            alert, ti_results, patterns, total_score
        )
        reasoning.append(f"  {verdict.value} (confidence {confidence:.0%})")

        # ── STEP 6: Remediation ─────────────────────────────────────────
        reasoning.append("STEP 6 — REMEDIATE")
        remediation_actions = self._build_remediation(at_val, risk_level)
        reasoning.append(f"  Generated {len(remediation_actions)} remediation actions")

        # ── Build summary ───────────────────────────────────────────────
        summary = self._build_summary(
            alert, verdict, confidence, total_score, risk_level,
            ti_results, patterns, all_techniques,
        )

        if self.verbose:
            for line in reasoning:
                print(line)

        return TriageVerdict(
            alert_id=alert.id,
            verdict=verdict,
            confidence=confidence,
            risk_assessment=risk_assessment,
            threat_intel_results=ti_results,
            recommended_actions=remediation_actions,
            analyst_summary=summary,
            reasoning_trace=reasoning,
        )

    # ── Verdict determination heuristics ────────────────────────────────

    @staticmethod
    def _determine_verdict(
        alert: SecurityAlert,
        ti_results: list[ThreatIntelResult],
        log_patterns: list[str],
        risk_score: float,
    ) -> tuple[Verdict, float]:
        """Rule-based verdict logic."""
        malicious_count = sum(1 for t in ti_results if t.is_malicious)
        high_conf_malicious = any(
            t.abuse_confidence >= 80 for t in ti_results if t.is_malicious
        )
        has_attack_pattern = any(
            kw in " ".join(log_patterns).upper()
            for kw in [
                "BRUTE FORCE PATTERN",
                "LATERAL MOVEMENT",
                "DATA EXFILTRATION",
                "C2 BEACONING",
                "RANSOMWARE",
                "CREDENTIAL HARVESTING",
                "DNS TUNNELING",
                "PRIVILEGE ESCALATION",
            ]
        )
        has_benign_pattern = any(
            kw in " ".join(log_patterns).upper()
            for kw in [
                "SCHEDULED",
                "VULNERABILITY SCAN",
                "LEGITIMATE",
                "NO SIGNIFICANT",
            ]
        )

        sev_val = alert.severity if isinstance(alert.severity, str) else alert.severity.value

        # ── Decision tree ───────────────────────────────────────────────
        # Strong true-positive indicators
        if high_conf_malicious and has_attack_pattern and risk_score >= 60:
            return Verdict.TRUE_POSITIVE, min(0.95, 0.70 + risk_score / 500)

        if malicious_count >= 2 and risk_score >= 70:
            return Verdict.TRUE_POSITIVE, 0.90

        if has_attack_pattern and risk_score >= 65:
            return Verdict.TRUE_POSITIVE, 0.85

        # Strong false-positive indicators
        if has_benign_pattern and not malicious_count and risk_score < 40:
            return Verdict.FALSE_POSITIVE, 0.92

        if not malicious_count and risk_score < 30:
            return Verdict.FALSE_POSITIVE, 0.80

        # Moderate signals
        if malicious_count and risk_score >= 50:
            return Verdict.TRUE_POSITIVE, 0.75

        if risk_score >= 50 or malicious_count:
            return Verdict.NEEDS_INVESTIGATION, 0.60

        if sev_val in ("HIGH", "CRITICAL") and risk_score >= 40:
            return Verdict.NEEDS_INVESTIGATION, 0.55

        # Default: low-risk, no indicators
        if risk_score < 35:
            return Verdict.FALSE_POSITIVE, 0.70

        return Verdict.NEEDS_INVESTIGATION, 0.50

    # ── Remediation builder ─────────────────────────────────────────────

    @staticmethod
    def _build_remediation(
        alert_type: str, risk_level: RiskLevel
    ) -> list[RemediationAction]:
        """Build remediation actions from the playbook module."""
        from src.tools.remediation import _PLAYBOOKS, _get_risk_tier

        tier = _get_risk_tier(
            risk_level.value if hasattr(risk_level, "value") else risk_level
        )
        playbook = _PLAYBOOKS.get(alert_type.upper(), {}).get(tier, [])
        if not playbook:
            playbook = [
                {
                    "priority": 1,
                    "action_type": "monitoring",
                    "description": f"Investigate {alert_type} alert manually",
                    "automated": False,
                    "estimated_time": "30 minutes",
                    "nist_phase": "Detection",
                },
            ]
        return [RemediationAction(**a) for a in playbook]

    # ── Summary builder ─────────────────────────────────────────────────

    @staticmethod
    def _build_summary(
        alert: SecurityAlert,
        verdict: Verdict,
        confidence: float,
        risk_score: float,
        risk_level: RiskLevel,
        ti_results: list[ThreatIntelResult],
        patterns: list[str],
        techniques: list[str],
    ) -> str:
        """Generate a concise analyst summary."""
        v = verdict.value if hasattr(verdict, "value") else verdict
        rl = risk_level.value if hasattr(risk_level, "value") else risk_level
        at = alert.alert_type if isinstance(alert.alert_type, str) else alert.alert_type.value

        malicious = [t for t in ti_results if t.is_malicious]
        mal_summary = (
            f"{len(malicious)} malicious indicator(s) identified"
            if malicious
            else "no known-malicious indicators"
        )

        technique_str = ""
        if techniques:
            unique_techs = sorted(set(techniques))[:5]
            technique_str = f" MITRE ATT&CK: {', '.join(unique_techs)}."

        pattern_highlights = [
            p for p in patterns if "No significant" not in p
        ][:2]
        pattern_str = ""
        if pattern_highlights:
            pattern_str = " Log analysis: " + "; ".join(
                p.split(":")[0] if ":" in p else p for p in pattern_highlights
            ) + "."

        return (
            f"{at} alert {alert.id} classified as {v} with {confidence:.0%} confidence. "
            f"Risk score {risk_score:.0f}/100 ({rl}), {mal_summary}.{technique_str}{pattern_str}"
        )

    # ── Alert resolution helper ─────────────────────────────────────────

    @staticmethod
    def _resolve_alert(alert_id_or_json: str) -> Optional[SecurityAlert]:
        """Resolve an alert ID or JSON string into a SecurityAlert."""
        alerts = _load_sample_alerts()

        # Direct ID match
        if alert_id_or_json.strip() in alerts:
            return alerts[alert_id_or_json.strip()]

        # Fuzzy ID match
        clean = alert_id_or_json.strip().upper()
        for aid, a in alerts.items():
            if clean in aid.upper():
                return a

        # JSON parse
        try:
            data = json.loads(alert_id_or_json)
            if isinstance(data, dict):
                return SecurityAlert(**data)
        except (json.JSONDecodeError, Exception):
            pass

        return None
