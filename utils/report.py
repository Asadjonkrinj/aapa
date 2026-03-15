"""
AAPA Report Generator
Produces JSON and Markdown reports from scan results.
"""

import json
from datetime import datetime
from pathlib import Path
from rich.console import Console
from rich.table import Table

console = Console()

SEVERITY_EMOJI = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
    "info":     "🔵",
}

SEVERITY_COLOR = {
    "critical": "bold red",
    "high":     "bold orange3",
    "medium":   "bold yellow",
    "low":      "bold green",
    "info":     "bold cyan",
}


def generate_report(recon: dict, analysis: dict, attack_data: dict,
                    output: str, json_only: bool = False):
    """Generate JSON and optionally Markdown report."""
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    full_report = {
        "meta": {
            "tool":      "AAPA - Autonomous AI Pentest Agent",
            "version":   "0.1.0",
            "timestamp": timestamp,
            "target":    recon.get("target", "unknown"),
        },
        "recon":         recon,
        "analysis":      analysis,
        "attack_paths":  attack_data.get("attack_paths",    []),
        "roadmap":       attack_data.get("roadmap",         []),
        "priority_targets": attack_data.get("priority_targets", []),
        "quick_wins":    attack_data.get("quick_wins",      []),
    }

    # Write JSON
    json_path = f"{output}.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(full_report, f, indent=2, ensure_ascii=False)
    console.print(f"  [green]✓[/] JSON report: {json_path}")

    # Write Markdown
    if not json_only:
        md_path = f"{output}.md"
        md = _build_markdown(recon, analysis, attack_data, timestamp)
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(md)
        console.print(f"  [green]✓[/] Markdown report: {md_path}")

    # Print CLI summary table
    _print_summary_table(analysis, attack_data)


def _build_markdown(recon: dict, analysis: dict, attack_data: dict, timestamp: str) -> str:
    target   = recon.get("target", "unknown")
    score    = analysis.get("risk_score", 0)
    findings = analysis.get("findings", [])
    paths    = attack_data.get("attack_paths", [])
    roadmap  = attack_data.get("roadmap",     [])

    score_bar = "█" * score + "░" * (10 - score)

    md = f"""# AAPA Pentest Report

| Field | Value |
|-------|-------|
| **Target** | `{target}` |
| **Generated** | {timestamp} |
| **Tool** | AAPA v0.1 - Autonomous AI Pentest Agent |
| **Risk Score** | {score}/10 `[{score_bar}]` |
| **Total Findings** | {len(findings)} |

> ⚠️ **Legal Notice:** This report is for authorized security testing only.
> Unauthorized use of this tool or report content against systems without
> explicit written permission is illegal. The authors assume no liability.

---

## Executive Summary

{analysis.get('summary', 'No summary available.')}

---

## 1. Reconnaissance Results

### Target Information

| Property | Value |
|----------|-------|
| IP Address | `{recon.get('ip', 'N/A')}` |
| Reverse DNS | `{recon.get('reverse_dns', 'N/A')}` |
| HTTP Status | `{recon.get('status_code', 'N/A')}` |
| Page Title | {recon.get('title', 'N/A')} |

### Open Ports & Services

| Port | Service |
|------|---------|
"""
    port_services = recon.get("port_services", {})
    for port in sorted(recon.get("open_ports", [])):
        service = port_services.get(port, "Unknown")
        md += f"| `{port}` | {service} |\n"

    if not recon.get("open_ports"):
        md += "| — | No open ports detected |\n"

    md += "\n### Subdomains Found\n\n"
    subs = recon.get("subdomains", [])
    if subs:
        for sub in subs:
            md += f"- `{sub}`\n"
    else:
        md += "_No subdomains found_\n"

    md += "\n### Technology Stack\n\n"
    tech = recon.get("tech_stack", {})
    if tech:
        md += "| Technology | Detected |\n|------------|----------|\n"
        for k, v in tech.items():
            md += f"| {k} | {v} |\n"
    else:
        md += "_No technology detected_\n"

    md += "\n### Security Headers\n\n"
    missing = recon.get("missing_headers", [])
    if missing:
        md += "**Missing security headers:**\n\n"
        for h in missing:
            md += f"- ❌ `{h}`\n"
    else:
        md += "✅ All common security headers present\n"

    ssl = recon.get("ssl_info", {})
    if ssl and not ssl.get("error"):
        md += f"""
### SSL Certificate

| Property | Value |
|----------|-------|
| Subject | `{ssl.get('subject', 'N/A')}` |
| Issuer | `{ssl.get('issuer', 'N/A')}` |
| Valid From | {ssl.get('not_before', 'N/A')} |
| Valid Until | {ssl.get('not_after', 'N/A')} |
| Expired | {'⚠️ YES' if ssl.get('expired') else '✅ No'} |
"""

    dns_records = recon.get("dns_records", {})
    if dns_records:
        md += "\n### DNS Records\n\n"
        md += "| Type | Records |\n|------|----------|\n"
        for rtype, values in dns_records.items():
            vals = ", ".join(str(v) for v in values[:3])
            md += f"| {rtype} | `{vals}` |\n"

    interesting = recon.get("interesting_paths", [])
    if interesting:
        md += "\n### Interesting Paths Found\n\n"
        for path in interesting:
            md += f"- `{path}`\n"

    robots = recon.get("robots_txt")
    if robots:
        md += "\n### robots.txt\n\n```\n"
        md += robots[:1000]
        md += "\n```\n"

    # ── FINDINGS ─────────────────────────────────────────────────────────────
    md += "\n---\n\n## 2. Vulnerability Findings\n\n"

    if not findings:
        md += "_No findings from AI analysis (API key not configured or no issues found)_\n"
    else:
        # Summary table
        md += "### Finding Summary\n\n"
        md += "| ID | Severity | Title | CVSS |\n|----|----------|-------|------|\n"
        for f in findings:
            sev   = f.get("severity", "info").upper()
            emoji = SEVERITY_EMOJI.get(f.get("severity", "info"), "")
            md += (f"| {f.get('id','?')} | {emoji} {sev} | "
                   f"{f.get('title','?')} | {f.get('cvss_estimate', 0.0)} |\n")

        md += "\n### Detailed Findings\n"

        for f in findings:
            sev   = f.get("severity", "info")
            emoji = SEVERITY_EMOJI.get(sev, "")
            md += f"""
---

#### {f.get('id','?')} — {f.get('title','?')}

**Severity:** {emoji} `{sev.upper()}` | **Category:** {f.get('category','N/A')} | **CVSS:** {f.get('cvss_estimate', 0.0)}

**Description:**
{f.get('description', 'N/A')}

**Evidence:**
> {f.get('evidence', 'N/A')}

**CVE Reference:** `{f.get('cve_related', 'N/A')}`

**Remediation:**
{f.get('remediation', 'N/A')}
"""
            refs = f.get("references", [])
            if refs:
                md += "\n**References:**\n"
                for ref in refs:
                    md += f"- {ref}\n"

    # ── ATTACK PATHS ──────────────────────────────────────────────────────────
    md += "\n---\n\n## 3. Attack Paths\n\n"
    if not paths:
        md += "_No attack paths generated_\n"
    else:
        for ap in paths:
            likelihood = ap.get("likelihood", "medium")
            impact     = ap.get("impact",     "medium")
            md += f"""
### {ap.get('id','?')} — {ap.get('name','?')}

| Property | Value |
|----------|-------|
| **Goal** | {ap.get('goal','N/A')} |
| **Likelihood** | `{likelihood.upper()}` |
| **Impact** | `{impact.upper()}` |
| **MITRE Techniques** | {', '.join(f'`{t}`' for t in ap.get('mitre_techniques', [])) or 'N/A'} |
| **Related Findings** | {', '.join(ap.get('related_findings', [])) or 'N/A'} |

**Prerequisites:**
"""
            for prereq in ap.get("prerequisites", []):
                md += f"- {prereq}\n"

            md += "\n**Attack Steps:**\n"
            for step in ap.get("steps", []):
                md += f"{step}\n\n"

            hints = ap.get("detection_hints", [])
            if hints:
                md += "**Detection Hints (Blue Team):**\n"
                for hint in hints:
                    md += f"- {hint}\n"

    # ── PRIORITY TARGETS ──────────────────────────────────────────────────────
    priority = attack_data.get("priority_targets", [])
    quick    = attack_data.get("quick_wins",       [])

    if priority or quick:
        md += "\n---\n\n## 4. Prioritized Testing\n\n"
        if priority:
            md += "### Priority Targets\n\n"
            for item in priority:
                md += f"- {item}\n"
        if quick:
            md += "\n### Quick Wins\n\n"
            for item in quick:
                md += f"- {item}\n"

    # ── ROADMAP ───────────────────────────────────────────────────────────────
    md += "\n---\n\n## 5. Pentest Roadmap\n\n"
    for phase in roadmap:
        md += f"\n### {phase.get('phase','Phase')}\n"
        desc = phase.get("description","")
        if desc:
            md += f"_{desc}_\n\n"
        for task in phase.get("tasks", []):
            md += f"- [ ] {task}\n"

    # ── FOOTER ────────────────────────────────────────────────────────────────
    md += f"""
---

## Disclaimer

This report was generated by AAPA (Autonomous AI Pentest Agent) for **educational and authorized
security testing purposes only**. All findings are suggestions based on automated analysis and
should be verified by a qualified security professional before any remediation actions are taken.

AI-generated vulnerability findings may contain false positives. This tool does not perform
actual exploitation — all findings are based on recon data analysis and AI reasoning.

**Generated by AAPA v0.1** | {timestamp}
"""
    return md


def _print_summary_table(analysis: dict, attack_data: dict):
    """Print a rich summary table to the terminal."""
    findings = analysis.get("findings", [])
    paths    = attack_data.get("attack_paths", [])
    score    = analysis.get("risk_score", 0)

    table = Table(title="AAPA Scan Summary", show_header=True,
                  header_style="bold cyan", border_style="cyan")
    table.add_column("Metric",        style="bold white", min_width=20)
    table.add_column("Value",         justify="center",   min_width=10)
    table.add_column("Detail",        style="dim",        min_width=25)

    color = "red" if score >= 7 else "yellow" if score >= 4 else "green"
    table.add_row("Risk Score",
                  f"[bold {color}]{score}/10[/]",
                  "█" * score + "░" * (10 - score))

    table.add_row("Total Findings",
                  str(len(findings)), "")

    for sev in ("critical", "high", "medium", "low", "info"):
        count = sum(1 for f in findings if f.get("severity") == sev)
        if count:
            emoji = SEVERITY_EMOJI.get(sev, "")
            clr   = SEVERITY_COLOR.get(sev, "white")
            table.add_row(f"  {emoji} {sev.capitalize()}",
                          f"[{clr}]{count}[/]", "")

    table.add_row("Attack Paths", str(len(paths)), "")

    console.print("\n")
    console.print(table)
