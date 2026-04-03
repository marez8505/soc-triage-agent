"""LangChain tools for the SOC Triage Agent."""
from src.tools.alert_ingest import ingest_alert
from src.tools.threat_intel import lookup_threat_intel
from src.tools.risk_scorer import calculate_risk_score
from src.tools.remediation import generate_remediation
from src.tools.log_analyzer import analyze_logs

ALL_TOOLS = [
    ingest_alert,
    lookup_threat_intel,
    calculate_risk_score,
    generate_remediation,
    analyze_logs,
]

__all__ = [
    "ingest_alert",
    "lookup_threat_intel",
    "calculate_risk_score",
    "generate_remediation",
    "analyze_logs",
    "ALL_TOOLS",
]
