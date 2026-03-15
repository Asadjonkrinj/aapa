"""
AAPA Attack Path Generator
Primary:  GPT-4o
Fallback: Rule-based attack chain generator (no API needed)
"""

import json
import os
from openai import OpenAI, RateLimitError, AuthenticationError, APIError
from rich.console import Console

console = Console()

SYSTEM_PROMPT = """You are an expert red team operator.
Based on the vulnerability findings, generate realistic attack paths and pentest roadmap.
Output ONLY valid JSON — no markdown, no code fences.

OUTPUT FORMAT:
{
  "attack_paths": [
    {
      "id": "AP001",
      "name": "Attack path name",
      "goal": "What attacker achieves",
      "likelihood": "high|medium|low",
      "impact": "critical|high|medium|low",
      "prerequisites": ["What attacker needs"],
      "steps": ["1. Step one", "2. Step two"],
      "mitre_techniques": ["T1190"],
      "related_findings": ["F001"],
      "detection_hints": ["Blue team detection tip"]
    }
  ],
  "roadmap": [
    {"phase": "1 - Pre-Engagement", "description": "...", "tasks": ["task1"]},
    {"phase": "2 - Reconnaissance", "description": "...", "tasks": ["task1"]},
    {"phase": "3 - Vulnerability Analysis", "description": "...", "tasks": ["task1"]},
    {"phase": "4 - Exploitation", "description": "...", "tasks": ["task1"]},
    {"phase": "5 - Post-Exploitation", "description": "...", "tasks": ["task1"]},
    {"phase": "6 - Reporting", "description": "...", "tasks": ["task1"]}
  ],
  "priority_targets": ["Top priority test 1"],
  "quick_wins": ["Easy high-impact test 1"]
}"""

# ── Pre-built attack chains mapped to finding IDs ────────────────────────────
ATTACK_CHAIN_TEMPLATES = {
    "db_admin_panel": {
        "trigger_titles": ["phpmyadmin", "adminer"],
        "id": "AP-DB-01",
        "name": "Database Admin Panel → Full DB Compromise",
        "goal": "Full database read/write access and potential RCE via SQL",
        "likelihood": "high",
        "impact": "critical",
        "prerequisites": ["Network access to target (already have — it's public)"],
        "steps": [
            "1. Access phpMyAdmin/Adminer panel at discovered URL",
            "2. Attempt credential brute-force (admin/admin, root/root, root/<blank>)",
            "3. Try credential stuffing with leaked credential lists",
            "4. On login: enumerate all databases and tables",
            "5. Extract user table — harvest password hashes",
            "6. Test for MySQL FILE privilege: SELECT ... INTO OUTFILE for webshell write",
            "7. Use phpMyAdmin SQL tab to execute OS commands via UDF if available",
        ],
        "mitre_techniques": ["T1190", "T1078", "T1110.004", "T1059.004"],
        "detection_hints": [
            "Monitor for repeated failed login attempts to /phpmyadmin",
            "Alert on SQL UNION SELECT statements in web logs",
            "Watch for outbound connections from database server",
        ],
    },
    "admin_panel": {
        "trigger_titles": ["admin login", "admin panel"],
        "id": "AP-ADMIN-01",
        "name": "Admin Panel Brute-Force → Application Takeover",
        "goal": "Admin account compromise and full application control",
        "likelihood": "high",
        "impact": "critical",
        "prerequisites": ["Discovered admin panel URL"],
        "steps": [
            "1. Navigate to exposed admin login panel",
            "2. Fingerprint the CMS/framework from login page",
            "3. Try default credentials for identified framework",
            "4. Launch credential brute-force with tools (Hydra, Burp Intruder)",
            "5. Check for password reset weaknesses or predictable tokens",
            "6. On access: enumerate users, settings, file upload functionality",
            "7. Attempt file upload for webshell if functionality exists",
            "8. Escalate to OS-level access via webshell",
        ],
        "mitre_techniques": ["T1078", "T1110", "T1190", "T1505.003"],
        "detection_hints": [
            "Rate limit and alert on >10 failed logins per minute",
            "Log and review all admin panel logins",
            "Alert on file uploads with executable extensions",
        ],
    },
    "backup_file": {
        "trigger_titles": ["backup file", "backup"],
        "id": "AP-BACKUP-01",
        "name": "Backup File Download → Credential Harvest → Full Compromise",
        "goal": "Extract credentials from backup, then pivot to full system access",
        "likelihood": "critical",
        "impact": "critical",
        "prerequisites": ["HTTP access to target"],
        "steps": [
            "1. Download exposed backup.zip / backup.sql from discovered URL",
            "2. Extract and parse backup for credentials (database, admin, API keys)",
            "3. Try extracted DB credentials against exposed phpMyAdmin/MySQL port",
            "4. Try admin credentials against web admin panels",
            "5. Try credentials against SSH (port 22 if open)",
            "6. Use found API keys to access third-party services",
            "7. Look for hardcoded secrets, internal hostnames, infrastructure details",
        ],
        "mitre_techniques": ["T1552.001", "T1078", "T1110"],
        "detection_hints": [
            "Alert on downloads of .zip/.sql files from web root",
            "Monitor for authentication attempts using credentials from backup",
        ],
    },
    "actuator": {
        "trigger_titles": ["actuator", "spring boot"],
        "id": "AP-ACT-01",
        "name": "Spring Actuator /env → Secret Extraction → Full Compromise",
        "goal": "Extract all application secrets from /actuator/env",
        "likelihood": "high",
        "impact": "critical",
        "prerequisites": ["HTTP access to actuator endpoints"],
        "steps": [
            "1. GET /actuator/env — dumps ALL environment variables",
            "2. Parse response for: DB_PASSWORD, SECRET_KEY, AWS_SECRET, API_KEY",
            "3. GET /actuator/mappings — enumerate all API routes",
            "4. GET /actuator/beans — enumerate all Spring beans for deeper analysis",
            "5. Use extracted DB credentials against database",
            "6. Use AWS/cloud credentials to access cloud resources",
            "7. Test /actuator/restart or /actuator/shutdown if enabled",
        ],
        "mitre_techniques": ["T1552.001", "T1078", "T1190"],
        "detection_hints": [
            "Alert on HTTP GET requests to /actuator/env from external IPs",
            "Monitor for credential use from unusual locations after env exposure",
        ],
    },
    "ssh_exposed": {
        "trigger_titles": ["ssh exposed"],
        "id": "AP-SSH-01",
        "name": "SSH Brute-Force → Server Shell Access",
        "goal": "Remote shell access to the server",
        "likelihood": "medium",
        "impact": "critical",
        "prerequisites": ["Port 22 open (confirmed)"],
        "steps": [
            "1. Enumerate SSH version for known vulnerabilities",
            "2. Try default credentials: root/root, root/toor, admin/admin",
            "3. Launch dictionary attack with Hydra/Medusa",
            "4. If key-based auth: attempt to find leaked private keys in backup/git",
            "5. Check for username enumeration via timing attack",
            "6. On access: enumerate system, escalate privileges",
            "7. Establish persistence via authorized_keys or cron job",
        ],
        "mitre_techniques": ["T1110.001", "T1078", "T1021.004", "T1098.004"],
        "detection_hints": [
            "Alert on >5 failed SSH attempts from same IP",
            "Monitor for SSH logins from unusual geolocations",
            "Log all SSH key additions to authorized_keys",
        ],
    },
    "api_swagger": {
        "trigger_titles": ["swagger", "api documentation"],
        "id": "AP-API-01",
        "name": "API Documentation Reconnaissance → API Abuse",
        "goal": "Map all API endpoints and test for IDOR, auth bypass, injection",
        "likelihood": "high",
        "impact": "high",
        "prerequisites": ["Access to Swagger UI or OpenAPI spec"],
        "steps": [
            "1. Download full OpenAPI spec from /api/swagger.json or /v2/api-docs",
            "2. Import spec into Burp Suite / Postman for automated testing",
            "3. Test all unauthenticated endpoints for data leakage",
            "4. Test authenticated endpoints for IDOR (change user IDs in requests)",
            "5. Test for mass assignment vulnerabilities (send extra JSON fields)",
            "6. Fuzz string parameters for SQL injection and XSS",
            "7. Test for rate limiting absence on sensitive operations",
        ],
        "mitre_techniques": ["T1190", "T1078"],
        "detection_hints": [
            "Monitor for sequential ID enumeration in API requests",
            "Alert on high request rates to API endpoints",
        ],
    },
    "config_php": {
        "trigger_titles": ["php configuration", "config.php", "wp-config"],
        "id": "AP-CONFIG-01",
        "name": "PHP Config Exposure → Database Takeover",
        "goal": "Extract DB credentials and compromise database",
        "likelihood": "critical",
        "impact": "critical",
        "prerequisites": ["HTTP access to target"],
        "steps": [
            "1. Download exposed config.php / wp-config.php",
            "2. Extract DB_HOST, DB_USER, DB_PASSWORD, DB_NAME",
            "3. Extract secret keys / salts / API keys",
            "4. Connect to database using extracted credentials",
            "5. If DB accessible externally: direct connection",
            "6. If not: use phpMyAdmin (also exposed) with found credentials",
            "7. Dump all tables, extract user credentials, escalate",
        ],
        "mitre_techniques": ["T1552.001", "T1078"],
        "detection_hints": [
            "Alert on HTTP 200 responses from config.php files",
            "Monitor for DB connections from unexpected IPs",
        ],
    },
}


def generate_attack_paths(analysis: dict, target: str = "") -> dict:
    """Try GPT-4o, fallback to rule-based attack chain builder."""
    api_key = os.getenv("OPENAI_API_KEY", "").strip()

    if api_key and analysis.get("findings"):
        result = _try_openai(analysis, target, api_key)
        if result is not None:
            return result
        console.print("  [yellow]⚡ Using built-in attack chain templates...[/]")
    else:
        if not analysis.get("findings"):
            console.print("  [yellow]No findings — generating default roadmap.[/]")
        else:
            console.print("  [yellow]No API key — using built-in attack chain templates.[/]")

    return _rule_based_paths(analysis, target)


def _try_openai(analysis: dict, target: str, api_key: str):
    client = OpenAI(api_key=api_key)
    user_message = (
        f"Target: {target}\nRisk Score: {analysis.get('risk_score', 0)}/10\n\n"
        f"FINDINGS:\n{json.dumps(analysis.get('findings', []), indent=2)}\n\n"
        f"Generate realistic attack paths and pentest roadmap."
    )

    console.print("  [cyan]Generating attack paths via GPT-4o...[/]")

    try:
        response = client.chat.completions.create(
            model=os.getenv("OPENAI_MODEL", "gpt-4o"),
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": user_message},
            ],
            response_format={"type": "json_object"},
            temperature=0.3,
            max_tokens=3000,
            timeout=60,
        )
    except (RateLimitError, AuthenticationError, APIError, Exception) as e:
        console.print(f"  [red]✗ GPT-4o unavailable: {type(e).__name__}[/]")
        return None

    raw = response.choices[0].message.content
    try:
        result = json.loads(raw)
    except json.JSONDecodeError:
        return None

    return _normalize_result(result)


def _rule_based_paths(analysis: dict, target: str) -> dict:
    """Build attack paths from findings using pre-defined templates."""
    findings     = analysis.get("findings", [])
    attack_paths = []
    seen_ids     = set()

    for finding in findings:
        title_lower = finding.get("title", "").lower()
        fid         = finding.get("id", "")

        for key, template in ATTACK_CHAIN_TEMPLATES.items():
            if template["id"] in seen_ids:
                continue
            for trigger in template["trigger_titles"]:
                if trigger in title_lower:
                    ap = dict(template)
                    ap.pop("trigger_titles", None)
                    ap["related_findings"] = [fid]
                    attack_paths.append(ap)
                    seen_ids.add(template["id"])
                    break

    # Generic path if nothing matched but we have critical/high findings
    if not attack_paths:
        critical_high = [f for f in findings if f.get("severity") in ("critical", "high")]
        if critical_high:
            attack_paths.append({
                "id": "AP-GEN-01",
                "name": "Multi-Vector Attack via Identified Vulnerabilities",
                "goal": "Exploit identified misconfigurations for unauthorized access",
                "likelihood": "high",
                "impact": "high",
                "prerequisites": ["Network access to target"],
                "steps": [
                    f"1. Verify finding: {critical_high[0].get('title', 'Top finding')}",
                    "2. Gather additional intelligence on exploitability",
                    "3. Attempt exploitation in controlled manner",
                    "4. Document evidence and impact",
                    "5. Escalate privileges if initial access obtained",
                ],
                "mitre_techniques": ["T1190", "T1078"],
                "related_findings": [f.get("id") for f in critical_high[:3]],
                "detection_hints": ["Monitor for unusual access patterns"],
            })

    # Build priority targets and quick wins from findings
    critical = [f for f in findings if f.get("severity") == "critical"]
    high     = [f for f in findings if f.get("severity") == "high"]

    priority_targets = [f.get("title") for f in (critical + high)[:5]]
    quick_wins = []

    # Quick wins based on what was found
    titles_lower = " ".join(f.get("title", "").lower() for f in findings)
    if "phpmyadmin" in titles_lower or "adminer" in titles_lower:
        quick_wins.append("Try default credentials on database admin panel (admin:admin, root:root)")
    if "backup" in titles_lower:
        quick_wins.append("Download and analyze the exposed backup file for credentials")
    if "actuator" in titles_lower:
        quick_wins.append("GET /actuator/env to extract all environment variables and secrets")
    if "swagger" in titles_lower or "api doc" in titles_lower:
        quick_wins.append("Download OpenAPI spec and test unauthenticated endpoints for IDOR")
    if "config.php" in titles_lower or "wp-config" in titles_lower:
        quick_wins.append("Download exposed PHP config file to extract database credentials")
    if "ssh" in titles_lower:
        quick_wins.append("Test SSH with default credentials (root:root, admin:admin)")
    if "admin" in titles_lower:
        quick_wins.append("Try default credentials on admin panel")

    console.print(f"  [green]✓ Generated {len(attack_paths)} attack paths[/]")

    return {
        "attack_paths":     attack_paths,
        "roadmap":          _build_roadmap(target, findings),
        "priority_targets": priority_targets,
        "quick_wins":       quick_wins,
    }


def _build_roadmap(target: str, findings: list) -> list:
    critical_titles = [f.get("title") for f in findings if f.get("severity") == "critical"]
    high_titles     = [f.get("title") for f in findings if f.get("severity") == "high"]

    return [
        {
            "phase": "1 - Pre-Engagement",
            "description": "Authorization, scoping, and setup",
            "tasks": [
                f"Obtain written authorization to test {target}",
                "Define scope and rules of engagement",
                "Setup isolated testing environment (VM/VPN)",
                "Install required tools: Burp Suite, Hydra, sqlmap, nmap",
                "Create evidence collection folder structure",
            ],
        },
        {
            "phase": "2 - Reconnaissance",
            "description": "Deep reconnaissance beyond initial AAPA scan",
            "tasks": [
                "Run full nmap scan: nmap -sV -sC -A -p- " + target,
                "Google dorking: site:" + target + " filetype:sql OR filetype:env",
                "Check Shodan/Censys for historical exposure data",
                "Enumerate all discovered subdomains for additional attack surface",
                "Run gobuster/dirsearch for additional hidden paths",
                "Check Wayback Machine for historical content",
            ],
        },
        {
            "phase": "3 - Vulnerability Analysis",
            "description": "Verify and prioritize identified findings",
            "tasks": (
                [f"VERIFY CRITICAL: {t}" for t in critical_titles[:3]] +
                [f"VERIFY HIGH: {t}" for t in high_titles[:3]] +
                [
                    "Test for SQL injection on all input fields",
                    "Test for XSS in reflected parameters",
                    "Check all authentication mechanisms for weaknesses",
                    "Verify SSL/TLS configuration with testssl.sh",
                ]
            ),
        },
        {
            "phase": "4 - Exploitation",
            "description": "Controlled exploitation of confirmed vulnerabilities",
            "tasks": [
                "Exploit critical findings first (highest impact)",
                "Document every step with screenshots and request/response logs",
                "Test for privilege escalation after initial access",
                "Test lateral movement potential within the environment",
                "Verify actual impact (data accessible, commands executable)",
                "Do NOT disrupt services or modify production data",
            ],
        },
        {
            "phase": "5 - Post-Exploitation",
            "description": "Demonstrate business impact",
            "tasks": [
                "Document what data is accessible (PII, credentials, secrets)",
                "Test for persistence mechanisms (verify, do not install)",
                "Map internal network if access permits",
                "Document complete attack chain from initial access to goal",
                "Clean up any test artifacts created during testing",
            ],
        },
        {
            "phase": "6 - Reporting",
            "description": "Document findings and present remediation",
            "tasks": [
                "Complete AAPA report review and supplement with manual findings",
                "Write executive summary for non-technical stakeholders",
                "Prioritize remediation: Critical → High → Medium → Low",
                "Provide specific remediation steps for each finding",
                "Schedule remediation verification re-test",
                "Present findings to development and security teams",
            ],
        },
    ]


def _normalize_result(result: dict) -> dict:
    result.setdefault("attack_paths",     [])
    result.setdefault("roadmap",          [])
    result.setdefault("priority_targets", [])
    result.setdefault("quick_wins",       [])

    for i, ap in enumerate(result["attack_paths"]):
        ap.setdefault("id",               f"AP{i+1:03d}")
        ap.setdefault("name",             f"Attack Path {i+1}")
        ap.setdefault("goal",             "Unknown")
        ap.setdefault("likelihood",       "medium")
        ap.setdefault("impact",           "medium")
        ap.setdefault("prerequisites",    [])
        ap.setdefault("steps",            [])
        ap.setdefault("mitre_techniques", [])
        ap.setdefault("related_findings", [])
        ap.setdefault("detection_hints",  [])

    return result
