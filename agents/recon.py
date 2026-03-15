"""
AAPA Recon Engine v2
────────────────────
1. DNS records + reverse DNS
2. Subdomain enumeration
3. Port scanning
4. HTTP response analysis + tech stack detection
5. Tech-specific path scanning (no false positives)
6. SSL certificate inspection
7. robots.txt / sitemap

Key improvement: path scanning now uses tech_paths.py
which first detects the tech stack, then scans ONLY the
paths relevant to that tech. Each path has a content-aware
confirm function to eliminate false positives from SPA catch-all.
"""

import socket
import ssl
import hashlib
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

import httpx
import dns.resolver
import dns.reversename
from rich.console import Console
from rich.progress import (
    Progress, SpinnerColumn, BarColumn,
    TextColumn, TaskProgressColumn, TimeRemainingColumn
)

from config import (
    SUBDOMAIN_WORDLIST, PORTS_SCOPE,
    SECURITY_HEADERS_CHECK, SOCKET_TIMEOUT, HTTP_TIMEOUT, DNS_TIMEOUT
)
from tech_paths import TECH_FINGERPRINTS, get_paths_for_tech, make_spa_checker

console = Console()


# ─────────────────────────────────────────────────────────────────────────────
def run_recon(target: str, port_scope: str = "common") -> dict:
    console.print(f"[cyan]Target:[/] {target}")

    results = {
        "target":             target,
        "ip":                 None,
        "reverse_dns":        None,
        "subdomains":         [],
        "open_ports":         [],
        "port_services":      {},
        "tech_stack":         {},
        "http_headers":       {},
        "missing_headers":    [],
        "ssl_info":           {},
        "robots_txt":         None,
        "sitemap":            False,
        "interesting_paths":  [],
        "insecure_cookies":   False,
        "cookies":            [],
        "status_code":        None,
        "title":              None,
        "dns_records":        {},
        "scan_time":          datetime.utcnow().isoformat() + "Z",
    }

    # 1. Resolve IP
    results["ip"] = _resolve_ip(target)
    if results["ip"]:
        console.print(f"  [green]✓[/] IP resolved: {results['ip']}")
        results["reverse_dns"] = _reverse_dns(results["ip"])
    else:
        console.print(f"  [red]✗[/] Could not resolve {target}")

    # 2. DNS records
    results["dns_records"] = _get_dns_records(target)
    console.print(f"  [green]✓[/] DNS records: {list(results['dns_records'].keys())}")

    # 3. Subdomain enum
    results["subdomains"] = _enum_subdomains(target)
    console.print(f"  [green]✓[/] Subdomains found: {len(results['subdomains'])}")

    # 4. Port scan
    ports_to_scan = PORTS_SCOPE.get(port_scope, PORTS_SCOPE["common"])
    results["open_ports"], results["port_services"] = _scan_ports(
        results["ip"] or target, ports_to_scan
    )
    console.print(f"  [green]✓[/] Open ports: {results['open_ports']}")

    # 5. HTTP analysis + tech detection (must come before path scan)
    root_response, http_data = _analyze_http(target)
    results.update(http_data)

    tech_names = list(results["tech_stack"].keys())
    console.print(
        f"  [green]✓[/] HTTP {results['status_code']} | "
        f"Tech detected: {tech_names[:8]}"
    )
    if results["missing_headers"]:
        console.print(f"  [yellow]![/] Missing security headers: {results['missing_headers']}")

    # 6. SSL
    if 443 in results["open_ports"]:
        results["ssl_info"] = _get_ssl_info(target)
        console.print(f"  [green]✓[/] SSL info collected")

    # 7. Tech-specific path scanning
    results["interesting_paths"] = _smart_path_scan(
        target, results["tech_stack"], root_response
    )

    # 8. robots.txt
    results["robots_txt"] = _fetch_robots(target)
    if results["robots_txt"]:
        console.print(f"  [green]✓[/] robots.txt found")

    return results


# ─── HELPERS ─────────────────────────────────────────────────────────────────

def _resolve_ip(target: str) -> Optional[str]:
    try:
        return socket.gethostbyname(target)
    except Exception:
        return None


def _reverse_dns(ip: str) -> Optional[str]:
    try:
        rev = dns.reversename.from_address(ip)
        return str(dns.resolver.resolve(rev, "PTR")[0])
    except Exception:
        return None


def _get_dns_records(domain: str) -> dict:
    records = {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
        try:
            records[rtype] = [str(r) for r in resolver.resolve(domain, rtype)]
        except Exception:
            pass
    return records


def _enum_subdomains(domain: str) -> list:
    found = []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT

    def check(sub: str) -> Optional[str]:
        fqdn = f"{sub}.{domain}"
        try:
            resolver.resolve(fqdn, "A")
            return fqdn
        except Exception:
            return None

    with Progress(
        SpinnerColumn(), TextColumn("[cyan]Enumerating subdomains..."),
        BarColumn(), TaskProgressColumn(), console=console
    ) as progress:
        task = progress.add_task("", total=len(SUBDOMAIN_WORDLIST))
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(check, s): s for s in SUBDOMAIN_WORDLIST}
            for future in as_completed(futures):
                r = future.result()
                if r:
                    found.append(r)
                progress.advance(task)
    return sorted(found)


def _scan_ports(host: str, ports: list) -> tuple:
    open_ports, port_services = [], {}

    def check_port(port: int) -> Optional[tuple]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(SOCKET_TIMEOUT)
            if s.connect_ex((host, port)) == 0:
                s.close()
                return port, _identify_service(port)
            s.close()
        except Exception:
            pass
        return None

    with Progress(
        SpinnerColumn(), TextColumn("[cyan]Scanning ports..."),
        BarColumn(), TaskProgressColumn(), TimeRemainingColumn(),
        console=console
    ) as progress:
        task = progress.add_task("", total=len(ports))
        with ThreadPoolExecutor(max_workers=30) as executor:
            futures = {executor.submit(check_port, p): p for p in ports}
            for future in as_completed(futures):
                r = future.result()
                if r:
                    open_ports.append(r[0])
                    port_services[r[0]] = r[1]
                progress.advance(task)

    return sorted(open_ports), port_services


def _identify_service(port: int) -> str:
    return {
        21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
        80:"HTTP", 110:"POP3", 135:"MSRPC", 139:"NetBIOS",
        143:"IMAP", 443:"HTTPS", 445:"SMB", 465:"SMTPS",
        587:"SMTP", 993:"IMAPS", 995:"POP3S", 1433:"MSSQL",
        1521:"Oracle", 3306:"MySQL", 3389:"RDP", 5432:"PostgreSQL",
        5900:"VNC", 6379:"Redis", 8080:"HTTP-Alt", 8443:"HTTPS-Alt",
        8888:"HTTP-Alt", 27017:"MongoDB",
    }.get(port, "Unknown")


def _detect_tech(response, body: str, headers_lower: dict) -> dict:
    """
    Detect tech stack from HTTP response.
    Returns dict like {'React': True, 'Next.js': True, 'Nginx': True}
    """
    detected = {}
    body_lower = body.lower()
    cookies_str = " ".join(response.cookies.keys()).lower()

    for tech, sigs in TECH_FINGERPRINTS.items():
        # Check headers
        for h_sig in sigs.get("headers", []):
            k, _, v = h_sig.partition(": ")
            k = k.lower()
            if k in headers_lower:
                if not v or v.lower() in headers_lower[k].lower():
                    detected[tech] = True
                    break

        if tech in detected:
            continue

        # Check body
        for b_sig in sigs.get("body", []):
            if b_sig.lower() in body_lower:
                detected[tech] = True
                break

        if tech in detected:
            continue

        # Check cookies
        for c_sig in sigs.get("cookies", []):
            if c_sig.lower() in cookies_str:
                detected[tech] = True
                break

    return detected


def _analyze_http(target: str) -> tuple:
    """Returns (root_response, data_dict)."""
    data = {
        "tech_stack":       {},
        "http_headers":     {},
        "missing_headers":  [],
        "status_code":      None,
        "title":            None,
        "cookies":          [],
        "insecure_cookies": False,
    }

    response = None
    for scheme in ("https", "http"):
        try:
            response = httpx.get(
                f"{scheme}://{target}",
                timeout=HTTP_TIMEOUT,
                follow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)"},
                verify=False,
            )
            break
        except Exception:
            continue

    if not response:
        return None, data

    headers_lower = {k.lower(): v for k, v in response.headers.items()}
    body          = response.text
    data["http_headers"] = dict(response.headers)
    data["status_code"]  = response.status_code

    # Title
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if m:
        data["title"] = m.group(1).strip()[:120]

    # Tech detection
    data["tech_stack"] = _detect_tech(response, body, headers_lower)

    # Also add server header as tech
    if "server" in headers_lower:
        data["tech_stack"]["Server"] = headers_lower["server"]

    # Missing security headers
    data["missing_headers"] = [
        h for h in SECURITY_HEADERS_CHECK
        if h.lower() not in headers_lower
    ]

    # Cookies
    data["cookies"] = list(response.cookies.keys())
    raw_sc = response.headers.get("set-cookie", "")
    data["insecure_cookies"] = bool(raw_sc) and (
        "httponly" not in raw_sc.lower() or "secure" not in raw_sc.lower()
    )

    return response, data


def _get_ssl_info(target: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        with ctx.wrap_socket(socket.socket(), server_hostname=target) as s:
            s.settimeout(5)
            s.connect((target, 443))
            cert = s.getpeercert()

        not_after  = cert.get("notAfter",  "Unknown")
        not_before = cert.get("notBefore", "Unknown")
        subject    = dict(x[0] for x in cert.get("subject",  []))
        issuer     = dict(x[0] for x in cert.get("issuer",   []))
        san        = [v for t, v in cert.get("subjectAltName", [])]

        expired = False
        try:
            exp     = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            expired = exp < datetime.utcnow()
        except Exception:
            pass

        return {
            "subject":    subject.get("commonName",       "Unknown"),
            "issuer":     issuer.get("organizationName",  "Unknown"),
            "not_before": not_before,
            "not_after":  not_after,
            "expired":    expired,
            "san":        san[:20],
        }
    except Exception as e:
        return {"error": str(e)}


def _smart_path_scan(target: str, tech_stack: dict, root_response) -> list:
    """
    1. Build SPA fallback checker from root response.
    2. Get tech-specific paths from tech_paths.py.
    3. For each path: fetch → run confirm_fn → report if real.
    """
    is_spa_fallback = make_spa_checker(root_response)

    # Build path list based on detected tech
    path_entries = get_paths_for_tech(tech_stack)

    tech_list = [t for t in tech_stack if t not in ("Server", "Nginx", "Apache", "IIS", "Caddy")]
    console.print(
        f"  [cyan]Smart path scan:[/] {len(path_entries)} paths for "
        f"tech: {tech_list or ['generic']}"
    )

    found = []

    def check(entry: tuple) -> Optional[str]:
        path, confirm_fn, report_403, description = entry

        for scheme in ("https", "http"):
            try:
                r = httpx.get(
                    f"{scheme}://{target}{path}",
                    timeout=5,
                    follow_redirects=False,
                    verify=False,
                    headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)"},
                )
                status = r.status_code

                # 401/403: file/path EXISTS but access is blocked
                if status in (401, 403) and report_403:
                    return f"{path} [{status}] — {description}"

                # 200: run content-aware confirm
                if status == 200:
                    # Reject SPA fallback unless confirm_fn explicitly handles it
                    if is_spa_fallback(r):
                        # Try confirm_fn anyway — it might detect real content
                        try:
                            if confirm_fn(r, path):
                                return f"{path} [200] — {description}"
                        except Exception:
                            pass
                        return None  # SPA fallback, skip

                    # Not a fallback — run confirm
                    try:
                        if confirm_fn(r, path):
                            return f"{path} [200] — {description}"
                    except Exception:
                        pass
                    return None

                # 301/302: redirect — check if it leads to something real
                if status in (301, 302):
                    loc = r.headers.get("location", "")
                    if loc and (
                        "login" in loc.lower() or
                        "admin" in loc.lower() or
                        "dashboard" in loc.lower()
                    ):
                        return f"{path} [{status}→login] — {description}"
                return None

            except Exception:
                continue

        return None

    with Progress(
        SpinnerColumn(),
        TextColumn("[cyan]Checking tech-specific paths..."),
        BarColumn(), TaskProgressColumn(),
        console=console
    ) as progress:
        task = progress.add_task("", total=len(path_entries))
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {executor.submit(check, e): e for e in path_entries}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)
                progress.advance(task)

    found = sorted(found)

    if found:
        console.print(f"  [yellow]![/] Confirmed findings ({len(found)}):")
        for f in found:
            console.print(f"    [red]•[/] {f}")
    else:
        console.print(f"  [green]✓[/] No sensitive paths confirmed")

    return found


def _fetch_robots(target: str) -> Optional[str]:
    for scheme in ("https", "http"):
        try:
            r = httpx.get(
                f"{scheme}://{target}/robots.txt",
                timeout=5, follow_redirects=True, verify=False,
                headers={"User-Agent": "Mozilla/5.0"}
            )
            if r.status_code == 200 and "user-agent" in r.text.lower():
                return r.text[:2000]
        except Exception:
            pass
    return None