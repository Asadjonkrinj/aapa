"""
AAPA AI Analyzer
Primary:  GPT-4o analysis via OpenAI API
Fallback: Rule-based static analysis engine (works WITHOUT API key / quota)
"""

import json
import os
import re
from openai import OpenAI, RateLimitError, AuthenticationError, APIError
from rich.console import Console

console = Console()

SYSTEM_PROMPT = """You are an expert penetration tester with 15+ years of experience.
Analyze the provided recon data and identify security vulnerabilities.
Output ONLY valid JSON — no markdown, no explanation, no code fences.
Severity: critical / high / medium / low / info

OUTPUT FORMAT (strict JSON):
{
  "findings": [
    {
      "id": "F001",
      "title": "Short descriptive title",
      "severity": "critical|high|medium|low|info",
      "category": "OWASP category",
      "description": "Detailed description",
      "evidence": "What in recon data supports this",
      "cve_related": "CVE-XXXX-XXXX or N/A",
      "cvss_estimate": 0.0,
      "remediation": "Specific remediation steps",
      "references": ["URL"]
    }
  ],
  "risk_score": 0,
  "summary": "Executive summary paragraph",
  "methodology": "Analysis approach"
}"""

RULE_DB = {
    "path_rules": [
        {
            "match": ["/phpmyadmin", "/adminer.php"],
            "statuses": [200],
            "id": "F-PATH-01",
            "title": "Exposed Database Admin Panel (phpMyAdmin / Adminer)",
            "severity": "critical",
            "category": "A05:2021 – Security Misconfiguration",
            "description": (
                "A database administration interface is publicly accessible. "
                "phpMyAdmin/Adminer provide direct SQL access and are frequent targets for "
                "brute-force and credential-stuffing attacks leading to full database compromise."
            ),
            "cve_related": "CVE-2020-5504",
            "cvss_estimate": 9.8,
            "remediation": (
                "1. Restrict access to specific IPs via firewall/nginx.\n"
                "2. Move to a non-standard path.\n"
                "3. Enable two-factor authentication.\n"
                "4. Use SSH tunneling instead of public access."
            ),
            "references": ["https://owasp.org/www-project-top-ten/"],
        },
        {
            "match": ["/admin", "/admin/login", "/administrator"],
            "statuses": [200],
            "id": "F-PATH-02",
            "title": "Exposed Admin Login Panel",
            "severity": "high",
            "category": "A05:2021 – Security Misconfiguration",
            "description": (
                "An administrative login panel is publicly accessible. "
                "This exposes the application to brute-force attacks, credential stuffing, "
                "and authentication bypass vulnerabilities."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 7.5,
            "remediation": (
                "1. Restrict admin access to trusted IP ranges.\n"
                "2. Implement rate limiting and account lockout.\n"
                "3. Enforce MFA on all admin accounts.\n"
                "4. Move admin to a non-public subdomain."
            ),
            "references": ["https://owasp.org/www-community/attacks/Brute_force_attack"],
        },
        {
            "match": ["/backup.zip", "/backup.sql", "/backup.tar.gz"],
            "statuses": [200, 301],
            "id": "F-PATH-03",
            "title": "Exposed Backup File (Critical Data Leak Risk)",
            "severity": "critical",
            "category": "A02:2021 – Cryptographic Failures",
            "description": (
                "A backup archive or SQL dump is accessible from the web. "
                "This may contain full database dumps, source code, credentials, "
                "and configuration secrets — a complete compromise of all data."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 9.1,
            "remediation": (
                "1. Remove backup files from the web root immediately.\n"
                "2. Store backups on a separate, non-public storage system.\n"
                "3. Audit what data was exposed and rotate all credentials.\n"
                "4. Check server logs for unauthorized access."
            ),
            "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
        },
        {
            "match": ["/actuator", "/actuator/env", "/actuator/health"],
            "statuses": [200],
            "id": "F-PATH-04",
            "title": "Exposed Spring Boot Actuator Endpoints",
            "severity": "critical",
            "category": "A05:2021 – Security Misconfiguration",
            "description": (
                "Spring Boot Actuator endpoints are publicly accessible. "
                "The /env endpoint exposes ALL environment variables including API keys, "
                "database passwords, and secrets. /actuator/health discloses infrastructure details."
            ),
            "cve_related": "CVE-2022-22965",
            "cvss_estimate": 9.8,
            "remediation": (
                "1. Disable actuator endpoints or restrict to localhost only.\n"
                "2. In application.properties: management.endpoints.web.exposure.include=health\n"
                "3. Add Spring Security authentication for actuator endpoints.\n"
                "4. Immediately rotate all credentials that may have been exposed."
            ),
            "references": [
                "https://spring.io/security/cve-2022-22965",
                "https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html",
            ],
        },
        {
            "match": ["/swagger-ui.html", "/v2/api-docs", "/api/swagger.json", "/api/docs"],
            "statuses": [200, 301],
            "id": "F-PATH-05",
            "title": "Exposed API Documentation (Swagger / OpenAPI)",
            "severity": "medium",
            "category": "A05:2021 – Security Misconfiguration",
            "description": (
                "API documentation is publicly accessible, revealing all API endpoints, "
                "parameters, authentication methods, and data models — reducing attack effort significantly."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 5.3,
            "remediation": (
                "1. Disable Swagger/API docs in production.\n"
                "2. Restrict docs to authenticated users only if needed.\n"
                "3. Remove sensitive endpoint details from public docs."
            ),
            "references": ["https://owasp.org/www-project-api-security/"],
        },
        {
            "match": ["/.env"],
            "statuses": [200, 403],
            "id": "F-PATH-06",
            "title": "Exposed .env Configuration File",
            "severity": "high",
            "category": "A02:2021 – Cryptographic Failures",
            "description": (
                "The .env file was detected (403 = file exists but restricted). "
                "If accessible, it would expose database credentials, API keys, and secrets. "
                "A 403 response confirms the file exists on the server."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 7.5,
            "remediation": (
                "1. Move .env outside the web root entirely.\n"
                "2. Add nginx rule: location ~ /\\.env { deny all; }\n"
                "3. Use environment-level secrets management (Vault, AWS Secrets Manager)."
            ),
            "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
        },
        {
            "match": ["/.git/HEAD", "/.git"],
            "statuses": [200, 403],
            "id": "F-PATH-07",
            "title": "Exposed .git Directory (Source Code Disclosure)",
            "severity": "high",
            "category": "A05:2021 – Security Misconfiguration",
            "description": (
                "The .git directory is detectable (403 = exists but restricted). "
                "If objects are accessible, the entire source code history including "
                "previously committed credentials can be reconstructed."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 7.5,
            "remediation": (
                "1. Block .git in nginx: location ~ /\\.git { deny all; }\n"
                "2. Never deploy with .git in the web root.\n"
                "3. Use CI/CD pipelines that deploy only built artifacts.\n"
                "4. Audit git history for committed credentials."
            ),
            "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
        },
        {
            "match": ["/config.php", "/wp-config.php"],
            "statuses": [200],
            "id": "F-PATH-08",
            "title": "Exposed PHP Configuration File",
            "severity": "critical",
            "category": "A02:2021 – Cryptographic Failures",
            "description": (
                "A PHP configuration file returned HTTP 200. These files contain database "
                "credentials, secret keys, and API tokens in plaintext — direct credential disclosure."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 9.8,
            "remediation": (
                "1. Move config files outside the web root immediately.\n"
                "2. Rotate all credentials in the exposed files.\n"
                "3. Add nginx deny rules for .php config files.\n"
                "4. Review server logs for prior unauthorized access."
            ),
            "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
        },
        {
            "match": ["/server-status", "/server-info"],
            "statuses": [200],
            "id": "F-PATH-09",
            "title": "Exposed Apache Server Status Page",
            "severity": "medium",
            "category": "A05:2021 – Security Misconfiguration",
            "description": (
                "Apache server-status/server-info is public. Reveals active connections, "
                "request URLs (may contain tokens/passwords), server version, loaded modules, "
                "and internal network information."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 5.3,
            "remediation": (
                "1. Restrict to localhost: Require local\n"
                "2. Disable mod_status/mod_info in Apache config if not needed."
            ),
            "references": ["https://httpd.apache.org/docs/2.4/mod/mod_status.html"],
        },
        {
            "match": ["/crossdomain.xml", "/clientaccesspolicy.xml"],
            "statuses": [200],
            "id": "F-PATH-10",
            "title": "Permissive Cross-Domain Policy File",
            "severity": "medium",
            "category": "A01:2021 – Broken Access Control",
            "description": (
                "A cross-domain policy file is present. Wildcard (*) policies allow any domain "
                "to make cross-origin requests, enabling CSRF and data theft attacks."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 5.0,
            "remediation": (
                "1. Review for wildcard (*) entries.\n"
                "2. Restrict to trusted origins only.\n"
                "3. Remove if Flash/Silverlight are not used."
            ),
            "references": ["https://owasp.org/www-community/vulnerabilities/Insecure_Crossdomain_Policy"],
        },
    ],
    "port_rules": [
        {
            "ports": [22],
            "id": "F-PORT-01",
            "title": "SSH Exposed on Public Internet (Port 22)",
            "severity": "medium",
            "category": "A05:2021 – Security Misconfiguration",
            "description": (
                "SSH is accessible on port 22 from the internet. Exposes the service to "
                "brute-force attacks, credential stuffing, and SSH vulnerability exploitation."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 5.9,
            "remediation": (
                "1. Restrict SSH to specific IPs via firewall.\n"
                "2. Disable password auth; use SSH keys only.\n"
                "3. Change to a non-standard port.\n"
                "4. Install fail2ban.\n"
                "5. Set PermitRootLogin no."
            ),
            "references": ["https://www.ssh.com/academy/ssh/security"],
        },
        {
            "ports": [23],
            "id": "F-PORT-02",
            "title": "Telnet Port Open (Cleartext Protocol)",
            "severity": "critical",
            "category": "A02:2021 – Cryptographic Failures",
            "description": "Telnet (port 23) transmits credentials and data in cleartext.",
            "cve_related": "N/A",
            "cvss_estimate": 9.8,
            "remediation": "Disable Telnet. Replace with SSH.",
            "references": [],
        },
        {
            "ports": [3306],
            "id": "F-PORT-03",
            "title": "MySQL Database Exposed to Internet",
            "severity": "critical",
            "category": "A05:2021 – Security Misconfiguration",
            "description": "MySQL (port 3306) is publicly accessible. Allows direct database brute-force.",
            "cve_related": "N/A",
            "cvss_estimate": 9.1,
            "remediation": "Bind MySQL to 127.0.0.1. Block port 3306 via firewall.",
            "references": [],
        },
        {
            "ports": [6379],
            "id": "F-PORT-05",
            "title": "Redis Exposed to Internet (No Auth by Default)",
            "severity": "critical",
            "category": "A05:2021 – Security Misconfiguration",
            "description": "Redis (6379) is public. No auth by default. Used in major ransomware campaigns.",
            "cve_related": "CVE-2022-0543",
            "cvss_estimate": 10.0,
            "remediation": "Bind to 127.0.0.1. Set requirepass. Firewall block 6379.",
            "references": ["https://redis.io/docs/management/security/"],
        },
        {
            "ports": [27017],
            "id": "F-PORT-06",
            "title": "MongoDB Exposed to Internet",
            "severity": "critical",
            "category": "A05:2021 – Security Misconfiguration",
            "description": "MongoDB (27017) is public. Unauthenticated instances led to billions of records stolen.",
            "cve_related": "N/A",
            "cvss_estimate": 10.0,
            "remediation": "Enable MongoDB auth. Bind to localhost. Firewall block 27017.",
            "references": [],
        },
        {
            "ports": [3389],
            "id": "F-PORT-07",
            "title": "RDP Exposed to Internet",
            "severity": "critical",
            "category": "A05:2021 – Security Misconfiguration",
            "description": "RDP (3389) is public. Primary ransomware initial access vector (BlueKeep, DejaBlue).",
            "cve_related": "CVE-2019-0708",
            "cvss_estimate": 9.8,
            "remediation": "Never expose RDP to internet. Use VPN. Enable NLA. Patch Windows.",
            "references": [],
        },
        {
            "ports": [21],
            "id": "F-PORT-08",
            "title": "FTP Service Exposed (Cleartext File Transfer)",
            "severity": "high",
            "category": "A02:2021 – Cryptographic Failures",
            "description": "FTP (21) transmits credentials and files in cleartext.",
            "cve_related": "N/A",
            "cvss_estimate": 7.5,
            "remediation": "Replace FTP with SFTP (SSH) or FTPS.",
            "references": [],
        },
    ],
    "tech_rules": [
        {
            "tech": ["WordPress"],
            "id": "F-TECH-01",
            "title": "WordPress CMS Detected — Common Attack Surface",
            "severity": "info",
            "category": "A06:2021 – Vulnerable and Outdated Components",
            "description": (
                "WordPress plugins/themes are the primary web compromise vector. "
                "xmlrpc.php and wp-login.php are commonly targeted."
            ),
            "cve_related": "N/A",
            "cvss_estimate": 0.0,
            "remediation": (
                "1. Keep core, plugins, themes updated.\n"
                "2. Disable xmlrpc.php if not needed.\n"
                "3. Use Wordfence or similar security plugin.\n"
                "4. Limit login attempts."
            ),
            "references": ["https://wordpress.org/support/article/hardening-wordpress/"],
        },
    ],
    "header_rules": [
        {
            "header": "Strict-Transport-Security",
            "id": "F-HDR-01",
            "title": "Missing HSTS Header",
            "severity": "medium",
            "category": "A05:2021 – Security Misconfiguration",
            "description": "Without HSTS, browsers may connect over HTTP exposing users to SSL stripping attacks.",
            "cve_related": "N/A",
            "cvss_estimate": 4.3,
            "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
        },
        {
            "header": "Content-Security-Policy",
            "id": "F-HDR-02",
            "title": "Missing Content Security Policy (CSP)",
            "severity": "medium",
            "category": "A03:2021 – Injection",
            "description": "No CSP header. Primary defense against XSS is absent — injected scripts execute freely.",
            "cve_related": "N/A",
            "cvss_estimate": 4.3,
            "remediation": "Set: Content-Security-Policy: default-src 'self'; script-src 'self'",
            "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
        },
        {
            "header": "X-Frame-Options",
            "id": "F-HDR-03",
            "title": "Missing X-Frame-Options (Clickjacking Risk)",
            "severity": "medium",
            "category": "A05:2021 – Security Misconfiguration",
            "description": "Without X-Frame-Options, the page can be iframed enabling clickjacking attacks.",
            "cve_related": "N/A",
            "cvss_estimate": 4.3,
            "remediation": "Add: X-Frame-Options: DENY",
            "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"],
        },
        {
            "header": "X-Content-Type-Options",
            "id": "F-HDR-04",
            "title": "Missing X-Content-Type-Options",
            "severity": "low",
            "category": "A05:2021 – Security Misconfiguration",
            "description": "Without nosniff, browsers may MIME-sniff responses executing uploaded content.",
            "cve_related": "N/A",
            "cvss_estimate": 3.1,
            "remediation": "Add: X-Content-Type-Options: nosniff",
            "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"],
        },
    ],
    "ssl_rules": [
        {
            "condition": "expired",
            "id": "F-SSL-01",
            "title": "SSL Certificate Expired",
            "severity": "high",
            "category": "A02:2021 – Cryptographic Failures",
            "description": "SSL certificate is expired. Browsers show security warnings; trust is broken.",
            "cve_related": "N/A",
            "cvss_estimate": 7.5,
            "remediation": "Renew SSL certificate. Use Let's Encrypt for auto-renewal.",
            "references": [],
        },
    ],
}


def analyze_target(recon_data: dict, target: str) -> dict:
    """Try GPT-4o first. On any API failure → auto-fallback to rule engine."""
    api_key = os.getenv("OPENAI_API_KEY", "").strip()

    if api_key:
        result = _try_openai(recon_data, target, api_key)
        if result is not None:
            return result
        console.print("  [yellow]⚡ Switching to built-in rule-based analysis engine...[/]")
    else:
        console.print("  [yellow]No API key — using built-in rule-based engine.[/]")

    return _rule_based_analysis(recon_data, target)


def _try_openai(recon_data: dict, target: str, api_key: str):
    """Returns result dict on success, None on any failure. No dangling spinner."""
    client = OpenAI(api_key=api_key)
    recon_summary = _build_recon_summary(recon_data, target)
    user_message = (
        f"Analyze this target and provide security findings:\n\n"
        f"TARGET: {target}\n\nRECON DATA:\n{recon_summary}\n\n"
        f"Provide comprehensive pentest findings."
    )

    console.print("  [cyan]Contacting GPT-4o...[/]")

    try:
        response = client.chat.completions.create(
            model=os.getenv("OPENAI_MODEL", "gpt-4o"),
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": user_message},
            ],
            response_format={"type": "json_object"},
            temperature=0.2,
            max_tokens=4000,
            timeout=60,
        )
    except RateLimitError as e:
        console.print(f"  [red]✗ OpenAI quota exceeded (429). Switching to rule engine.[/]")
        return None
    except AuthenticationError:
        console.print(f"  [red]✗ OpenAI authentication failed. Check API key.[/]")
        return None
    except APIError as e:
        console.print(f"  [red]✗ OpenAI API error: {e}[/]")
        return None
    except Exception as e:
        console.print(f"  [red]✗ Unexpected error: {e}[/]")
        return None

    raw = response.choices[0].message.content
    try:
        result = json.loads(raw)
    except json.JSONDecodeError as e:
        console.print(f"  [red]✗ GPT-4o returned invalid JSON: {e}[/]")
        return None

    result = _normalize_result(result)
    usage  = response.usage
    console.print(
        f"  [dim]Tokens: {usage.prompt_tokens} + {usage.completion_tokens}[/]"
    )
    console.print("  [green]✓ GPT-4o analysis complete[/]")
    return result


def _rule_based_analysis(recon_data: dict, target: str) -> dict:
    """Deterministic analysis — no API needed."""
    console.print("  [bold cyan]🔍 Rule-based engine running...[/]")

    findings = []
    seen_ids  = set()

    open_ports        = recon_data.get("open_ports",        [])
    missing_headers   = recon_data.get("missing_headers",   [])
    tech_stack        = recon_data.get("tech_stack",        {})
    ssl_info          = recon_data.get("ssl_info",          {})
    insecure_cookies  = recon_data.get("insecure_cookies",  False)

    # PATH RULES
    for rule in RULE_DB["path_rules"]:
        for path_str in recon_data.get("interesting_paths", []):
            path_lower   = path_str.lower()
            status_code  = _extract_status(path_str)
            for keyword in rule["match"]:
                if keyword.lower() in path_lower and status_code in rule["statuses"]:
                    if rule["id"] not in seen_ids:
                        findings.append(_make_finding(
                            rule, evidence=f"Found during recon: {path_str}"
                        ))
                        seen_ids.add(rule["id"])
                    break

    # PORT RULES
    for rule in RULE_DB["port_rules"]:
        for port in rule["ports"]:
            if port in open_ports and rule["id"] not in seen_ids:
                findings.append(_make_finding(
                    rule, evidence=f"Port {port} open and accessible from internet"
                ))
                seen_ids.add(rule["id"])

    # HEADER RULES
    for rule in RULE_DB["header_rules"]:
        if rule["header"] in missing_headers and rule["id"] not in seen_ids:
            findings.append(_make_finding(
                rule, evidence=f"Header '{rule['header']}' absent in HTTP response"
            ))
            seen_ids.add(rule["id"])

    # TECH RULES
    for rule in RULE_DB["tech_rules"]:
        for tech in rule["tech"]:
            if tech in tech_stack and rule["id"] not in seen_ids:
                findings.append(_make_finding(
                    rule, evidence=f"{tech} detected in HTTP response"
                ))
                seen_ids.add(rule["id"])

    # SSL RULES
    if ssl_info.get("expired") and "F-SSL-01" not in seen_ids:
        rule = next(r for r in RULE_DB["ssl_rules"] if r["condition"] == "expired")
        findings.append(_make_finding(
            rule, evidence=f"notAfter: {ssl_info.get('not_after', 'unknown')}"
        ))
        seen_ids.add("F-SSL-01")

    # COOKIE RULES
    if insecure_cookies and "F-COOKIE-01" not in seen_ids:
        findings.append({
            "id":            "F-COOKIE-01",
            "title":         "Insecure Session Cookies (Missing HttpOnly / Secure Flags)",
            "severity":      "medium",
            "category":      "A02:2021 – Cryptographic Failures",
            "description":   (
                "Session cookies set without HttpOnly and/or Secure flags. "
                "Without HttpOnly: cookie theft via XSS. Without Secure: sent over HTTP."
            ),
            "evidence":      "Set-Cookie header missing HttpOnly or Secure attribute",
            "cve_related":   "N/A",
            "cvss_estimate": 5.4,
            "remediation":   "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict",
            "references":    ["https://owasp.org/www-community/controls/SecureCookieAttribute"],
        })
        seen_ids.add("F-COOKIE-01")

    # Re-index sequentially
    findings = _sort_findings(findings)
    for i, f in enumerate(findings):
        f["id"] = f"F{i+1:03d}"

    risk_score = _calculate_risk_score(findings)
    summary    = _build_summary(findings, risk_score, target)

    console.print(
        f"  [green]✓ Rule engine:[/] {len(findings)} findings | "
        f"Risk: {risk_score}/10"
    )

    return {
        "findings":    findings,
        "risk_score":  risk_score,
        "summary":     summary,
        "methodology": (
            "Rule-based static analysis of recon data. "
            "Findings based on exposed paths, open ports, missing security headers, "
            "SSL config, and tech stack fingerprinting."
        ),
    }


def _extract_status(path_str: str) -> int:
    m = re.search(r'\[(\d{3})\]', path_str)
    return int(m.group(1)) if m else 0


def _make_finding(rule: dict, evidence: str) -> dict:
    return {
        "id":            rule["id"],
        "title":         rule["title"],
        "severity":      rule["severity"],
        "category":      rule["category"],
        "description":   rule["description"],
        "evidence":      evidence,
        "cve_related":   rule.get("cve_related", "N/A"),
        "cvss_estimate": rule.get("cvss_estimate", 0.0),
        "remediation":   rule["remediation"],
        "references":    rule.get("references", []),
    }


def _sort_findings(findings: list) -> list:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(findings, key=lambda f: order.get(f.get("severity", "info"), 5))


def _calculate_risk_score(findings: list) -> int:
    if not findings:
        return 0
    weights = {"critical": 10, "high": 7, "medium": 5, "low": 2, "info": 0}
    scores  = [weights.get(f.get("severity", "low"), 2) for f in findings]
    score   = max(scores) * 0.6 + (sum(scores) / len(scores)) * 0.4
    return max(0, min(10, round(score)))


def _build_summary(findings: list, risk_score: int, target: str) -> str:
    sev_label = (
        "CRITICAL — immediate action required" if risk_score >= 9 else
        "HIGH — urgent remediation needed"     if risk_score >= 7 else
        "MEDIUM — remediation recommended"     if risk_score >= 4 else
        "LOW — minor issues found"
    )
    top = [f.get("title", "") for f in findings[:3]
           if f.get("severity") in ("critical", "high")]
    return (
        f"Analysis of {target} identified {len(findings)} security findings "
        f"with overall risk score {risk_score}/10 ({sev_label}). "
        f"Key concerns: {', '.join(top)}. "
        f"Immediate remediation recommended for all critical and high findings."
    )


def _build_recon_summary(recon: dict, target: str) -> str:
    lines = [
        f"IP:              {recon.get('ip', 'unknown')}",
        f"Open Ports:      {recon.get('open_ports', [])}",
        f"Port Services:   {recon.get('port_services', {})}",
        f"Subdomains:      {recon.get('subdomains', [])}",
        f"Tech Stack:      {recon.get('tech_stack', {})}",
        f"Missing Headers: {recon.get('missing_headers', [])}",
        f"SSL Info:        {recon.get('ssl_info', {})}",
        f"Interesting Paths: {recon.get('interesting_paths', [])}",
        f"DNS Records:     {recon.get('dns_records', {})}",
    ]
    if recon.get("robots_txt"):
        lines.append(f"\nrobots.txt:\n{recon['robots_txt'][:500]}")
    return "\n".join(lines)


def _normalize_result(result: dict) -> dict:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    result.setdefault("findings", [])
    result.setdefault("summary", "GPT-4o analysis complete.")
    result.setdefault("methodology", "GPT-4o + OWASP Top 10.")
    if "risk_score" not in result:
        result["risk_score"] = _calculate_risk_score(result["findings"])
    result["risk_score"] = max(0, min(10, int(result["risk_score"])))
    for i, f in enumerate(result["findings"]):
        f.setdefault("id",           f"F{i+1:03d}")
        f.setdefault("title",        "Unnamed")
        f.setdefault("severity",     "medium")
        f.setdefault("category",     "Uncategorized")
        f.setdefault("description",  "N/A")
        f.setdefault("evidence",     "N/A")
        f.setdefault("cve_related",  "N/A")
        f.setdefault("cvss_estimate", 0.0)
        f.setdefault("remediation",  "N/A")
        f.setdefault("references",   [])
        sev = f["severity"].lower().strip()
        f["severity"] = sev if sev in order else "medium"
    result["findings"].sort(key=lambda f: order.get(f.get("severity", "info"), 5))
    return result
