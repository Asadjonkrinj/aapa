"""
AAPA Configuration
All constants, port lists, and settings in one place.
"""

import os

# ─── API ────────────────────────────────────────────────────────────────────
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL   = os.getenv("OPENAI_MODEL", "gpt-4o")
OPENAI_TIMEOUT = 60  # seconds

# ─── PORT LISTS ─────────────────────────────────────────────────────────────
PORTS_COMMON = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900,
    6379, 8080, 8443, 8888, 27017
]

PORTS_TOP100 = [
    1, 3, 7, 9, 13, 17, 19, 21, 22, 23, 25, 26, 37, 53, 79, 80,
    81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199,
    389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
    554, 587, 631, 646, 873, 990, 993, 995, 1080, 1099, 1433, 1521,
    1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128,
    3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6646, 6666, 7070,
    7937, 7938, 8080, 8443, 8888, 9100, 9999, 10000, 27017, 32768,
    49152, 49153, 49154, 49155, 49156, 49157
]

PORTS_SCOPE = {
    "common": PORTS_COMMON,
    "top100": PORTS_TOP100,
    "all": list(range(1, 1025))  # Well-known ports only (fast)
}

# ─── SUBDOMAIN WORDLIST ──────────────────────────────────────────────────────
SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail",
    "admin", "administrator", "portal", "panel", "dashboard",
    "api", "api-v1", "api-v2", "rest", "graphql",
    "dev", "development", "staging", "stage", "test", "testing", "uat",
    "prod", "production", "app", "apps", "application",
    "vpn", "remote", "citrix", "rdp",
    "blog", "shop", "store", "cdn", "static", "assets", "media",
    "db", "database", "mysql", "postgres", "redis", "mongo",
    "backup", "bak", "old", "new", "secure", "ssl",
    "m", "mobile", "beta", "alpha", "internal", "intranet",
    "ns1", "ns2", "dns1", "dns2", "mx", "mx1", "mx2",
    "helpdesk", "support", "wiki", "docs", "git", "gitlab", "jenkins",
    "jira", "confluence", "sonar", "monitor", "grafana", "kibana"
]

# ─── HTTP TECH FINGERPRINTS ──────────────────────────────────────────────────
TECH_FINGERPRINTS = {
    # CMS
    "WordPress":   ["wp-content", "wp-includes", "wp-json", "xmlrpc.php"],
    "Drupal":      ["Drupal.settings", "/sites/default/files", "drupal.js"],
    "Joomla":      ["Joomla!", "/components/com_", "/modules/mod_"],
    "Magento":     ["Mage.Cookies", "/skin/frontend/", "var BLANK_URL"],
    "Shopify":     ["cdn.shopify.com", "Shopify.theme"],
    # Frameworks
    "Laravel":     ["laravel_session", "Laravel", "X-Laravel-Token"],
    "Django":      ["csrfmiddlewaretoken", "django", "djdt"],
    "Rails":       ["X-Runtime", "_rails_session", "action_dispatch"],
    "Express":     ["X-Powered-By: Express"],
    "Spring":      ["X-Application-Context", "spring"],
    "ASP.NET":     ["X-Powered-By: ASP.NET", "ASP.NET_SessionId", "__VIEWSTATE"],
    # Servers
    "Apache":      ["Apache"],
    "Nginx":       ["nginx"],
    "IIS":         ["IIS", "Microsoft-IIS"],
    "Tomcat":      ["Apache-Coyote", "JSESSIONID"],
    # JS Frameworks
    "React":       ["react", "_reactFiber", "__REACT_DEVTOOLS"],
    "Angular":     ["ng-version", "angular", "ng-"],
    "Vue.js":      ["__vue__", "Vue.js"],
    # Databases (exposed)
    "phpMyAdmin":  ["phpMyAdmin", "pma_"],
    "Adminer":     ["adminer.php"],
}

# ─── SECURITY HEADERS ────────────────────────────────────────────────────────
SECURITY_HEADERS_CHECK = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-XSS-Protection",
]

# ─── SCAN SETTINGS ───────────────────────────────────────────────────────────
SOCKET_TIMEOUT   = 0.8   # seconds per port
HTTP_TIMEOUT     = 8     # seconds per HTTP request
DNS_TIMEOUT      = 3     # seconds per DNS query
MAX_SUBDOMAINS   = 50    # limit for passive enum
