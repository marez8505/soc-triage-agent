# SOC Triage Agent

**An AI-powered Security Operations Center triage system built on IBM watsonx.ai Granite models.**

> Submitted for the IBM SkillsBuild Innovation Lab — Enterprise-Ready Agentic AI

---

## Overview

SOC Triage Agent is an agentic AI system that automatically triages security alerts from a simulated SIEM environment. It enriches alerts with threat intelligence, correlates related log activity, performs multi-factor risk scoring, and recommends remediation actions — all powered by IBM watsonx.ai Granite models via a LangGraph ReAct agent.

The system addresses a critical real-world challenge: **SOC analysts face hundreds of alerts per shift**, most of which are false positives. This agent automates the initial triage process, enabling analysts to focus on confirmed threats.

### Key Capabilities

- **Agentic Reasoning** — Uses LangGraph's ReAct pattern for autonomous, multi-step triage decisions
- **Threat Intelligence Enrichment** — Queries indicators against known-malicious databases with MITRE ATT&CK mapping
- **Log Correlation** — Analyzes related SIEM logs to identify attack patterns (brute-force, lateral movement, C2 beaconing, DNS tunneling)
- **Multi-Factor Risk Scoring** — Weighted composite scoring: severity (30%), threat intel (25%), asset criticality (20%), temporal anomaly (15%), alert frequency (10%)
- **NIST-Aligned Remediation** — Generates prioritized playbooks mapped to the NIST Incident Response lifecycle
- **Dual Mode** — Full LLM-powered triage with watsonx.ai, or a complete rule-based fallback that works without API credentials

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     SOC TRIAGE AGENT                            │
│                                                                 │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │              IBM watsonx.ai Granite LLM                  │   │
│  │         (via LangChain ChatWatsonx + LangGraph)          │   │
│  └──────────────────┬───────────────────────────────────────┘   │
│                     │ ReAct Agent Loop                          │
│  ┌──────────┬───────┴───────┬──────────────┬──────────────┐    │
│  │  INGEST  │  THREAT INTEL │  LOG ANALYZE │  RISK SCORE  │    │
│  │          │               │              │              │    │
│  │ Parse    │ IP/Domain/    │ Pattern      │ Multi-factor │    │
│  │ alert &  │ Hash lookup   │ detection &  │ weighted     │    │
│  │ extract  │ MITRE ATT&CK  │ log          │ scoring      │    │
│  │ IOCs     │ mapping       │ correlation  │ engine       │    │
│  └──────────┴───────────────┴──────────────┴──────────────┘    │
│                     │                                           │
│  ┌──────────────────┴───────────────────────────────────────┐   │
│  │                   REMEDIATION                             │   │
│  │  NIST IR-aligned playbooks · Automated + manual actions   │   │
│  └───────────────────────────────────────────────────────────┘   │
│                     │                                           │
│  ┌──────────────────┴───────────────────────────────────────┐   │
│  │               TRIAGE VERDICT                              │   │
│  │  TRUE_POSITIVE / FALSE_POSITIVE / NEEDS_INVESTIGATION     │   │
│  │  + confidence score, risk assessment, analyst summary     │   │
│  └───────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

### Agentic Workflow (6-Step Methodology)

| Step | Tool | Purpose |
|------|------|---------|
| 1. INGEST | `ingest_alert` | Parse alert, extract IOCs (IPs, domains, hashes, URLs) |
| 2. ENRICH | `lookup_threat_intel` | Query threat feeds, map to MITRE ATT&CK |
| 3. CORRELATE | `analyze_logs` | Search SIEM logs for related activity and attack patterns |
| 4. SCORE | `calculate_risk_score` | Compute weighted multi-factor risk score (0-100) |
| 5. VERDICT | Agent reasoning | Determine TRUE_POSITIVE, FALSE_POSITIVE, or NEEDS_INVESTIGATION |
| 6. REMEDIATE | `generate_remediation` | Generate NIST IR-aligned response playbook |

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| **LLM** | IBM Granite via watsonx.ai |
| **Agent Framework** | LangGraph (ReAct pattern) |
| **LLM Integration** | LangChain + langchain-ibm (`ChatWatsonx`) |
| **Data Validation** | Pydantic v2 |
| **CLI Interface** | Rich (terminal UI) |
| **Testing** | pytest (53 tests) |
| **Language** | Python 3.11+ |

---

## Quick Start

### Prerequisites

- Python 3.11 or later
- (Optional) IBM watsonx.ai API key and project ID

### Installation

```bash
# Clone the repository
git clone https://github.com/marez8505/soc-triage-agent.git
cd soc-triage-agent

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Configuration (Optional — for LLM mode)

```bash
cp .env.example .env
# Edit .env with your IBM watsonx.ai credentials:
#   WATSONX_API_KEY=your_key
#   WATSONX_PROJECT_ID=your_project_id
#   WATSONX_URL=https://us-south.ml.cloud.ibm.com
```

### Run the Demo

```bash
# Demo mode (no API key required — uses intelligent rule-based triage)
python demo.py --mode demo --all

# Triage a specific alert
python demo.py --mode demo --alert-id ALERT-003 --verbose

# List all available sample alerts
python demo.py --list

# Full LLM mode with IBM watsonx.ai Granite (requires .env configuration)
python demo.py --mode watsonx --all
```

### Run Tests

```bash
python -m pytest tests/ -v
# All 53 tests pass without any API credentials
```

---

## Project Structure

```
soc-triage-agent/
├── config/
│   └── settings.py               # Configuration (env vars, model params)
├── src/
│   ├── agent/
│   │   ├── soc_agent.py          # Main orchestrator (LangGraph + fallback)
│   │   └── prompts.py            # SOC analyst persona & few-shot examples
│   ├── tools/
│   │   ├── alert_ingest.py       # Alert parsing & IOC extraction
│   │   ├── threat_intel.py       # Threat intel (simulated + live APIs)
│   │   ├── risk_scorer.py        # Multi-factor weighted risk scoring
│   │   ├── remediation.py        # NIST IR-aligned playbook generation
│   │   └── log_analyzer.py       # Log correlation & pattern detection
│   ├── models/
│   │   └── schemas.py            # Pydantic models (6 models, 4 enums)
│   └── utils/
│       └── formatters.py         # Rich terminal output formatting
├── data/
│   └── sample_alerts.json        # 22 realistic SIEM alerts
├── tests/
│   ├── test_tools.py             # Tool unit tests (33 tests)
│   └── test_agent.py             # Agent integration tests (20 tests)
├── notebooks/
│   └── demo.ipynb                # Jupyter notebook walkthrough
├── demo.py                       # CLI demo with Rich terminal UI
├── requirements.txt
├── setup.py
├── .env.example
└── .gitignore
```

---

## Sample Alerts

The project includes 22 realistic SIEM alerts covering diverse attack scenarios:

| Category | Examples |
|----------|----------|
| **Phishing** | Malicious email attachment, credential harvesting link |
| **Brute Force** | SSH password spraying, RDP dictionary attack |
| **Ransomware** | File encryption patterns, shadow copy deletion |
| **Data Exfiltration** | Large outbound transfer to C2, DNS tunneling |
| **Lateral Movement** | Internal RDP hop, pass-the-hash |
| **Privilege Escalation** | Unauthorized admin creation, sudo abuse |
| **False Positives** | Legitimate admin activity, scheduled vulnerability scans |
| **Policy Violations** | Unauthorized USB device, shadow IT usage |

---

## Design Decisions

### Why Agentic (not a fixed pipeline)?

A fixed pipeline processes every alert identically. An agentic approach lets the LLM reason about which tools to invoke and in what order based on the specific alert context. For example:
- A phishing alert triggers deep threat-intel lookup on the sender domain
- A brute-force alert focuses on log correlation for failed login patterns
- A policy violation may skip threat-intel entirely

### Why IBM watsonx.ai Granite?

- **Enterprise-optimized** — Granite models are designed for business applications including cybersecurity analysis
- **Transparent** — IBM publishes training data provenance and model cards
- **Cost-efficient** — Granite 3.0 8B delivers strong performance at low inference cost
- **Safety-first** — Granite Guardian models provide built-in content safety

### Why dual mode (LLM + rule-based)?

The rule-based fallback ensures the project is immediately demonstrable without any API credentials. It exercises the exact same tool implementations as the LLM path, making it a faithful representation of the agentic workflow.

---

## Frameworks Referenced

- [MITRE ATT&CK](https://attack.mitre.org/) — Adversary technique classification
- [NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r3/final) — Incident Response lifecycle
- [AbuseIPDB](https://www.abuseipdb.com/) — IP reputation (optional live integration)
- [VirusTotal](https://www.virustotal.com/) — Multi-engine malware analysis (optional live integration)

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Author

Edward Marez — [GitHub @marez8505](https://github.com/marez8505)

Built with IBM watsonx.ai, LangChain, LangGraph, and Python.
