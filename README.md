# AAPA — Autonomous AI Pentest Agent

> **⚠️ For authorized security testing only. Never use against systems you don't own or have explicit written permission to test.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![OpenAI GPT-4o](https://img.shields.io/badge/AI-GPT--4o-green)](https://openai.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

AAPA is a CLI-first AI-powered pentest assistant that automates reconnaissance,
vulnerability analysis, and attack path generation using GPT-4o.

---

## Features

- **Reconnaissance** — DNS records, subdomain enumeration, port scanning, tech fingerprinting, SSL analysis, HTTP header analysis, interesting path detection
- **AI Vulnerability Analysis** — GPT-4o analyzes recon data and suggests OWASP-aligned findings with severity, CVSS estimates, and remediation
- **Attack Path Generation** — Generates realistic attack chains with MITRE ATT&CK mappings
- **Report Generation** — Produces structured JSON + Markdown reports

---

## Installation

### Requirements
- Python 3.10 or higher (developed on 3.13)
- OpenAI API key

### Setup

```bash
# 1. Clone the repository
git clone https://github.com/asadjonkrinj/aapa.git
cd aapa

# 2. Create virtual environment
python -m venv venv
source venv/bin/activate       # Linux/macOS
# venv\Scripts\activate        # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure API key
cp .env.example .env
# Edit .env and add your OPENAI_API_KEY
```

---

## Usage

```bash
# Full scan (recon + AI analysis + report)
python main.py --target example.com

# Recon only (no OpenAI required)
python main.py --target example.com --mode recon

# Custom output filename
python main.py --target example.com --output my_pentest_report

# Extended port scan
python main.py --target example.com --ports top100

# Skip legal disclaimer prompt (for automation)
python main.py --target example.com --no-disclaimer

# JSON report only
python main.py --target example.com --json-only
```

### Options

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--target` | `-t` | required | Target domain or IP |
| `--output` | `-o` | `aapa_report` | Output filename (no extension) |
| `--mode` | `-m` | `full` | `recon`, `analyze`, or `full` |
| `--ports` | `-p` | `common` | `common`, `top100`, or `all` |
| `--no-disclaimer` | | False | Skip legal disclaimer |
| `--json-only` | | False | JSON report only |

---

## Output

Two files are generated:

- **`aapa_report.json`** — Machine-readable full report with all raw data
- **`aapa_report.md`** — Human-readable Markdown report

### Report Sections
1. Executive Summary
2. Reconnaissance Results (IP, ports, subdomains, tech, SSL, headers)
3. Vulnerability Findings (severity, description, evidence, remediation)
4. Attack Paths (chained attack scenarios with MITRE ATT&CK)
5. Priority Targets & Quick Wins
6. Pentest Roadmap (6-phase checklist)

---

## Project Structure

```
aapa/
├── main.py                  # CLI entry point (click)
├── config.py                # Constants: port lists, wordlists, fingerprints
├── .env.example             # Environment template
├── requirements.txt
├── agents/
│   ├── orchestrator.py      # Pipeline coordinator
│   ├── recon.py             # DNS, ports, HTTP, SSL, path discovery
│   ├── analyzer.py          # GPT-4o vulnerability analysis
│   └── attack_path.py       # GPT-4o attack path + roadmap generation
├── utils/
│   ├── report.py            # JSON + Markdown report builder
│   └── banner.py            # ASCII banner + legal disclaimer
└── tests/
    └── test_recon.py        # Basic unit tests
```

---

## Scan Phases

```
CLI Input
    │
    ▼
Phase 1 — Reconnaissance
    ├── DNS record lookup (A, MX, NS, TXT, CNAME, SOA)
    ├── Subdomain enumeration (passive wordlist, ~60 entries)
    ├── Port scanning (concurrent, configurable scope)
    ├── Tech fingerprinting (25+ technologies)
    ├── HTTP header analysis + security header audit
    ├── SSL certificate inspection
    ├── robots.txt + sitemap detection
    └── Interesting path discovery (30+ common paths)
    │
    ▼
Phase 2 — AI Vulnerability Analysis (GPT-4o)
    └── Structured findings: severity, CVSS, evidence, remediation
    │
    ▼
Phase 3 — Attack Path Generation (GPT-4o)
    └── Chained attack scenarios + MITRE ATT&CK mapping
    │
    ▼
Phase 4 — Report Generation
    ├── aapa_report.json (full machine-readable)
    └── aapa_report.md  (human-readable)
```

---

## Legal

This tool is for **authorized security testing only**.

- Never run against systems without explicit written authorization
- All findings are suggestions — verify with a qualified security professional
- Authors accept no liability for misuse

---

## License

MIT License — see [LICENSE](LICENSE)
# aapa
