"""
AAPA Tech-Specific Path Database
─────────────────────────────────
Har bir texnologiya uchun:
  1. detect_fn  — texnologiyani HTTP response'dan aniqlash funksiyasi
  2. paths      — o'sha texnologiyaga xos tekshiriladigan yo'llar
  3. confirm_fn — yo'l haqiqatan topilganini tasdiqlash (false-positive filtr)

Mantiq:
  detect_fn(response) → True  →  texnologiya aniqlandi
  paths               →  tekshiriladigan yo'llar ro'yxati
  confirm_fn(r, path) → True  →  haqiqiy finding (SPA fallback emas)
"""

import hashlib
import re
from typing import Optional, Callable


# ════════════════════════════════════════════════════════════════════════════
# UNIVERSAL SPA FALLBACK DETECTOR
# ════════════════════════════════════════════════════════════════════════════

def make_spa_checker(root_response):
    """
    Returns a function that returns True if a response is
    just the SPA's index.html served as a catch-all.
    Works for React, Next.js, Vue, Angular, Svelte, Remix, Astro, etc.
    """
    if root_response is None:
        return lambda r: False

    root_hash = hashlib.md5(root_response.content).hexdigest()
    root_size = len(root_response.content)
    root_ct   = root_response.headers.get("content-type", "")

    def is_spa_fallback(r) -> bool:
        # Exact same body
        if hashlib.md5(r.content).hexdigest() == root_hash:
            return True
        # HTML content-type + size within 3% of root = almost certainly fallback
        ct = r.headers.get("content-type", "")
        if "text/html" in ct and "text/html" in root_ct and root_size > 0:
            diff = abs(len(r.content) - root_size) / root_size
            if diff < 0.03:
                return True
        return False

    return is_spa_fallback


# ════════════════════════════════════════════════════════════════════════════
# TECH DETECTION FINGERPRINTS  (used in _analyze_http)
# ════════════════════════════════════════════════════════════════════════════

TECH_FINGERPRINTS = {
    # ── Frontend SPA frameworks ───────────────────────────────────────────
    "React": {
        "headers": [],
        "body":    ["react", "_reactFiber", "__REACT_DEVTOOLS", "react-dom",
                    "data-reactroot", "data-reactid", "__react"],
        "cookies": [],
    },
    "Next.js": {
        "headers": ["x-powered-by: next.js"],
        "body":    ["__NEXT_DATA__", "_next/static", "_next/chunks",
                    "next/dist", "__nextjs", "/_next/"],
        "cookies": ["__next"],
    },
    "Nuxt.js": {
        "headers": ["x-powered-by: nuxt"],
        "body":    ["__NUXT__", "_nuxt/", "nuxt.js", "nuxt-link"],
        "cookies": [],
    },
    "Vue.js": {
        "headers": [],
        "body":    ["__vue__", "Vue.js", "vue-router", "v-app", "data-v-",
                    "vuex", "vue@", "/vue.min.js"],
        "cookies": [],
    },
    "Angular": {
        "headers": [],
        "body":    ["ng-version", "angular", "ng-app", "ng-controller",
                    "ng-model", "ng-scope", "angular.min.js", "zone.js"],
        "cookies": [],
    },
    "Svelte": {
        "headers": [],
        "body":    ["__svelte", "svelte/", "SvelteKit", "_svelte_self"],
        "cookies": [],
    },
    "Remix": {
        "headers": [],
        "body":    ["__remixContext", "__remixRouteModules", "remix-island"],
        "cookies": ["__remix"],
    },
    "Gatsby": {
        "headers": [],
        "body":    ["gatsby-", "___gatsby", "__GATSBY"],
        "cookies": [],
    },
    "Astro": {
        "headers": [],
        "body":    ["astro-island", "astro:", "@astro"],
        "cookies": [],
    },
    # ── Backend frameworks ────────────────────────────────────────────────
    "Laravel": {
        "headers": ["x-powered-by: php", "x-laravel-token"],
        "body":    ["laravel_session", "Laravel", "Illuminate\\"],
        "cookies": ["laravel_session", "XSRF-TOKEN"],
    },
    "Django": {
        "headers": [],
        "body":    ["csrfmiddlewaretoken", "django", "djdt"],
        "cookies": ["csrftoken", "sessionid", "django"],
    },
    "FastAPI": {
        "headers": [],
        "body":    ['"openapi":', "fastapi", "/redoc", "/docs#/"],
        "cookies": [],
    },
    "Flask": {
        "headers": [],
        "body":    ["Flask", "Werkzeug", "flask"],
        "cookies": ["session"],  # Flask default session cookie
    },
    "Express.js": {
        "headers": ["x-powered-by: express"],
        "body":    [],
        "cookies": ["connect.sid"],
    },
    "Spring Boot": {
        "headers": ["x-application-context"],
        "body":    ["spring", "springframework", "Whitelabel Error Page",
                    "Spring Boot", "actuator"],
        "cookies": ["JSESSIONID"],
    },
    "ASP.NET": {
        "headers": ["x-powered-by: asp.net", "x-aspnet-version",
                    "x-aspnetmvc-version"],
        "body":    ["__VIEWSTATE", "__EVENTVALIDATION", "ASP.NET",
                    "asp.net", "/ScriptResource.axd"],
        "cookies": ["ASP.NET_SessionId", ".ASPXAUTH", ".AspNetCore"],
    },
    "Ruby on Rails": {
        "headers": ["x-runtime"],
        "body":    ["action_dispatch", "_rails_session", "csrf-param",
                    "csrf-token"],
        "cookies": ["_session_id", "_rails_session"],
    },
    "Symfony": {
        "headers": ["x-debug-token"],
        "body":    ["Symfony", "_symfony_", "symfony2_debug"],
        "cookies": ["SYMFONY"],
    },
    "CodeIgniter": {
        "headers": [],
        "body":    ["ci_session", "CodeIgniter"],
        "cookies": ["ci_session"],
    },
    "Yii": {
        "headers": [],
        "body":    ["yii", "YII_CSRF_TOKEN"],
        "cookies": ["PHPSESSID", "YII_CSRF_TOKEN"],
    },
    "Go / Gin / Echo": {
        "headers": ["server: gin", "server: echo"],
        "body":    [],
        "cookies": [],
    },
    "Strapi": {
        "headers": [],
        "body":    ["strapi", "Strapi CMS"],
        "cookies": [],
    },
    # ── CMS ───────────────────────────────────────────────────────────────
    "WordPress": {
        "headers": [],
        "body":    ["wp-content", "wp-includes", "wp-json", "xmlrpc.php",
                    "/wp-login.php", "wp-embed.min.js"],
        "cookies": ["wordpress_", "wp-settings", "PHPSESSID"],
    },
    "Drupal": {
        "headers": ["x-generator: drupal"],
        "body":    ["Drupal.settings", "/sites/default/files", "drupal.js",
                    "Drupal 7", "Drupal 9", "/drupal/"],
        "cookies": ["SESS", "SESSion"],
    },
    "Joomla": {
        "headers": [],
        "body":    ["Joomla!", "/components/com_", "/modules/mod_",
                    "/media/jui/", "joomla"],
        "cookies": [],
    },
    "Ghost": {
        "headers": [],
        "body":    ["ghost-url", "ghost/api", "ghost.io"],
        "cookies": [],
    },
    "Directus": {
        "headers": [],
        "body":    ["directus", "Directus"],
        "cookies": [],
    },
    # ── E-commerce ────────────────────────────────────────────────────────
    "Magento": {
        "headers": [],
        "body":    ["Mage.Cookies", "/skin/frontend/", "Magento",
                    "mage/cookies", "var BLANK_URL"],
        "cookies": ["frontend", "adminhtml", "PHPSESSID"],
    },
    "Shopify": {
        "headers": [],
        "body":    ["cdn.shopify.com", "Shopify.theme", "shopify"],
        "cookies": ["_shopify_y", "cart"],
    },
    "WooCommerce": {
        "headers": [],
        "body":    ["woocommerce", "WooCommerce", "wc-"],
        "cookies": ["woocommerce_cart_hash"],
    },
    "PrestaShop": {
        "headers": [],
        "body":    ["prestashop", "PrestaShop", "/modules/ps_"],
        "cookies": ["PrestaShop"],
    },
    "OpenCart": {
        "headers": [],
        "body":    ["opencart", "OpenCart", "catalog/view/theme"],
        "cookies": ["currency", "PHPSESSID"],
    },
    # ── Servers ───────────────────────────────────────────────────────────
    "Nginx": {
        "headers": ["server: nginx"],
        "body":    [],
        "cookies": [],
    },
    "Apache": {
        "headers": ["server: apache"],
        "body":    [],
        "cookies": [],
    },
    "IIS": {
        "headers": ["server: iis", "server: microsoft-iis",
                    "x-powered-by: asp.net"],
        "body":    [],
        "cookies": [],
    },
    "Tomcat": {
        "headers": ["server: apache-coyote"],
        "body":    ["Apache Tomcat", "Tomcat"],
        "cookies": ["JSESSIONID"],
    },
    "Caddy": {
        "headers": ["server: caddy"],
        "body":    [],
        "cookies": [],
    },
    # ── API / Backend services ────────────────────────────────────────────
    "GraphQL": {
        "headers": [],
        "body":    ["__typename", "graphql", "GraphQL", "/graphql"],
        "cookies": [],
    },
    "Elasticsearch": {
        "headers": [],
        "body":    ['"cluster_name"', '"version"', '"lucene_version"'],
        "cookies": [],
    },
}


# ════════════════════════════════════════════════════════════════════════════
# TECH-SPECIFIC PATH TABLES
# Each entry: (path, confirm_fn, report_403, description)
# ════════════════════════════════════════════════════════════════════════════

def _body_contains(r, keywords: list) -> bool:
    body = r.text.lower() if hasattr(r, 'text') else ""
    return any(k.lower() in body for k in keywords)

def _is_json(r) -> bool:
    ct = r.headers.get("content-type", "")
    return "application/json" in ct

def _is_binary(r, magic: bytes) -> bool:
    return r.content[:len(magic)] == magic

def _not_html(r) -> bool:
    ct = r.headers.get("content-type", "")
    return "text/html" not in ct


TECH_PATH_DB = {

    # ── React (plain CRA / Vite) ──────────────────────────────────────────
    "React": [
        ("/static/js/main.chunk.js",   lambda r, _: "webpackChunkName" in r.text or "React" in r.text, False, "Exposed React bundle (webpack source maps?)"),
        ("/.env",                       lambda r, _: _body_contains(r, ["REACT_APP_", "VITE_", "DB_", "API_KEY"]), True,  "Exposed .env (React env vars)"),
        ("/env.js",                     lambda r, _: _body_contains(r, ["REACT_APP", "API", "BASE_URL", "window.env"]), False, "Exposed runtime env config"),
        ("/config.js",                  lambda r, _: _body_contains(r, ["API", "BASE_URL", "endpoint", "apiKey"]), False, "Exposed JS config file"),
        ("/api/",                       lambda r, _: _is_json(r) or _body_contains(r, ['"data"', '"error"', '"message"']), False, "API endpoint exposed"),
    ],

    # ── Next.js ───────────────────────────────────────────────────────────
    "Next.js": [
        ("/_next/static/chunks/pages/_app.js", lambda r, _: "webpackChunk" in r.text or "next" in r.text.lower(), False, "Next.js app bundle"),
        ("/api/auth/session",          lambda r, _: _is_json(r) or _body_contains(r, ["user", "token", "session"]), False, "NextAuth session endpoint"),
        ("/api/auth/providers",        lambda r, _: _is_json(r), False, "NextAuth providers exposed"),
        ("/.env.local",                lambda r, _: _body_contains(r, ["NEXTAUTH", "DATABASE_URL", "SECRET", "API_KEY", "NEXT_PUBLIC_"]), True, "Next.js .env.local"),
        ("/.env.production",           lambda r, _: _body_contains(r, ["DATABASE_URL", "SECRET", "API_KEY", "NEXT_"]), True, "Next.js production env"),
        ("/api/graphql",               lambda r, _: _is_json(r) or _body_contains(r, ["__typename", "query", "mutation"]), False, "GraphQL endpoint"),
        ("/api/trpc",                  lambda r, _: _is_json(r) or _body_contains(r, ["procedure", "router"]), False, "tRPC endpoint exposed"),
        ("/_next/image",               lambda r, _: r.status_code == 400 and _body_contains(r, ["url"]), False, "Next.js Image Optimization API"),
        ("/sitemap.xml",               lambda r, _: _body_contains(r, ["<urlset", "<loc>"]), False, "Sitemap (enumerates routes)"),
    ],

    # ── Nuxt.js ───────────────────────────────────────────────────────────
    "Nuxt.js": [
        ("/_nuxt/",                    lambda r, _: r.status_code in (200, 403), False, "Nuxt.js static assets"),
        ("/api/",                      lambda r, _: _is_json(r), False, "Nuxt API route"),
        ("/.env",                      lambda r, _: _body_contains(r, ["NUXT_", "DATABASE", "SECRET"]), True, "Nuxt .env file"),
        ("/server/api/",               lambda r, _: _is_json(r), False, "Nuxt server API"),
    ],

    # ── Vue.js ────────────────────────────────────────────────────────────
    "Vue.js": [
        ("/js/app.js",                 lambda r, _: "Vue" in r.text or "webpack" in r.text, False, "Vue app bundle"),
        ("/.env",                      lambda r, _: _body_contains(r, ["VUE_APP_", "VITE_", "API_URL"]), True, "Vue .env vars"),
        ("/config/",                   lambda r, _: _is_json(r) or _body_contains(r, ["config", "api", "base"]), False, "Config endpoint"),
        ("/api/",                      lambda r, _: _is_json(r), False, "API endpoint"),
    ],

    # ── Angular ───────────────────────────────────────────────────────────
    "Angular": [
        ("/assets/config.json",        lambda r, _: _is_json(r) and _body_contains(r, ["api", "endpoint", "url", "key"]), False, "Angular config JSON"),
        ("/assets/settings.json",      lambda r, _: _is_json(r), False, "Angular settings JSON"),
        ("/main.js",                   lambda r, _: "angular" in r.text.lower() or "NgModule" in r.text, False, "Angular main bundle"),
        ("/.env",                      lambda r, _: _body_contains(r, ["API_URL", "BASE_URL", "SECRET"]), True, ".env file"),
    ],

    # ── Laravel ───────────────────────────────────────────────────────────
    "Laravel": [
        ("/.env",                      lambda r, _: _body_contains(r, ["APP_KEY", "DB_PASSWORD", "MAIL_PASSWORD", "APP_ENV"]), True,  "Laravel .env — APP_KEY, DB_PASSWORD exposed"),
        ("/storage/logs/laravel.log",  lambda r, _: _body_contains(r, ["[", "Exception", "Error", "Stack trace", "local.ERROR"]), False, "Laravel log file exposed"),
        ("/vendor/",                   lambda r, _: r.status_code == 403 or _body_contains(r, ["composer", "vendor"]), True,  "Vendor directory accessible"),
        ("/telescope",                 lambda r, _: _body_contains(r, ["telescope", "Laravel Telescope", "requests"]), False, "Laravel Telescope exposed"),
        ("/horizon",                   lambda r, _: _body_contains(r, ["Horizon", "horizon", "queues"]), False, "Laravel Horizon dashboard exposed"),
        ("/api/",                      lambda r, _: _is_json(r), False, "Laravel API endpoint"),
        ("/phpinfo.php",               lambda r, _: _body_contains(r, ["PHP Version", "phpinfo()", "php.ini"]), False, "phpinfo() exposed"),
        ("/debug",                     lambda r, _: _body_contains(r, ["debug", "stack", "Exception", "trace"]), False, "Debug page exposed"),
        ("/.git/HEAD",                 lambda r, _: b"ref: refs/heads/" in r.content or (len(r.content) == 41), True, ".git directory exposed"),
        ("/wp-config.php",             lambda r, _: _body_contains(r, ["DB_", "define(", "table_prefix"]), False, "WordPress config exposed"),
        ("/config.php",                lambda r, _: _body_contains(r, ["DB_", "password", "database", "<?php"]), False, "PHP config exposed"),
        ("/phpmyadmin",                lambda r, _: _body_contains(r, ["phpmyadmin", "pma_", "sql"]), False, "phpMyAdmin exposed"),
        ("/adminer.php",               lambda r, _: _body_contains(r, ["adminer", "login", "database"]), False, "Adminer exposed"),
        ("/backup.zip",                lambda r, _: r.content[:2] == b"PK" or "zip" in r.headers.get("content-type",""), False, "Backup archive exposed"),
        ("/backup.sql",                lambda r, _: _body_contains(r, ["CREATE TABLE", "INSERT INTO", "mysqldump"]), False, "SQL dump exposed"),
    ],

    # ── Django ────────────────────────────────────────────────────────────
    "Django": [
        ("/.env",                      lambda r, _: _body_contains(r, ["SECRET_KEY", "DATABASE_URL", "DEBUG", "ALLOWED_HOSTS"]), True, "Django .env"),
        ("/admin/",                    lambda r, _: _body_contains(r, ["Django administration", "Log in", "csrfmiddlewaretoken"]), False, "Django Admin panel"),
        ("/static/admin/",             lambda r, _: r.status_code in (200, 403), False, "Django static admin files"),
        ("/api/schema/",               lambda r, _: _is_json(r) or _body_contains(r, ["openapi", "paths", "components"]), False, "DRF schema endpoint"),
        ("/api/docs/",                 lambda r, _: _body_contains(r, ["swagger", "redoc", "api"]), False, "DRF docs exposed"),
        ("/__debug__/",                lambda r, _: _body_contains(r, ["djdt", "debug", "toolbar"]), False, "Django Debug Toolbar exposed"),
        ("/media/",                    lambda r, _: r.status_code == 200 and _not_html(r), False, "Django media files accessible"),
        ("/.git/HEAD",                 lambda r, _: b"ref: refs/heads/" in r.content, True, ".git exposed"),
        ("/settings.py",               lambda r, _: _body_contains(r, ["SECRET_KEY", "DATABASES", "INSTALLED_APPS"]), False, "settings.py exposed"),
    ],

    # ── FastAPI ───────────────────────────────────────────────────────────
    "FastAPI": [
        ("/docs",                      lambda r, _: _body_contains(r, ["swagger-ui", "fastapi", "openapi"]), False, "FastAPI Swagger UI exposed"),
        ("/redoc",                     lambda r, _: _body_contains(r, ["redoc", "ReDoc", "openapi"]), False, "FastAPI ReDoc exposed"),
        ("/openapi.json",              lambda r, _: _is_json(r) and _body_contains(r, ['"openapi"', '"paths"']), False, "FastAPI OpenAPI schema"),
        ("/.env",                      lambda r, _: _body_contains(r, ["DATABASE_URL", "SECRET", "API_KEY"]), True, ".env file"),
        ("/metrics",                   lambda r, _: _body_contains(r, ["# HELP", "# TYPE", "process_"]), False, "Prometheus metrics exposed"),
        ("/health",                    lambda r, _: _is_json(r) or _body_contains(r, ["status", "healthy", "ok"]), False, "Health endpoint (info disclosure)"),
    ],

    # ── Flask ─────────────────────────────────────────────────────────────
    "Flask": [
        ("/.env",                      lambda r, _: _body_contains(r, ["FLASK_", "SECRET_KEY", "DATABASE"]), True, "Flask .env"),
        ("/console",                   lambda r, _: _body_contains(r, ["Werkzeug", "console", "debugger", "PIN"]), False, "Werkzeug debug console (RCE!)"),
        ("/static/",                   lambda r, _: r.status_code == 200 and _not_html(r), False, "Flask static files"),
        ("/api/",                      lambda r, _: _is_json(r), False, "Flask API endpoint"),
        ("/.git/HEAD",                 lambda r, _: b"ref: refs/heads/" in r.content, True, ".git exposed"),
        ("/debug",                     lambda r, _: _body_contains(r, ["Werkzeug", "Traceback", "Exception"]), False, "Debug mode active"),
    ],

    # ── Express.js ────────────────────────────────────────────────────────
    "Express.js": [
        ("/.env",                      lambda r, _: _body_contains(r, ["PORT", "NODE_ENV", "DATABASE", "SECRET", "JWT"]), True, "Node.js .env"),
        ("/api/",                      lambda r, _: _is_json(r), False, "Express API"),
        ("/graphql",                   lambda r, _: _is_json(r) or _body_contains(r, ["__typename", "query"]), False, "GraphQL endpoint"),
        ("/metrics",                   lambda r, _: _body_contains(r, ["# HELP", "process_", "nodejs_"]), False, "Node.js metrics"),
        ("/.git/HEAD",                 lambda r, _: b"ref: refs/heads/" in r.content, True, ".git exposed"),
        ("/package.json",              lambda r, _: _is_json(r) and _body_contains(r, ['"name"', '"dependencies"', '"scripts"']), False, "package.json exposed"),
        ("/node_modules/",             lambda r, _: r.status_code in (200, 403), True,  "node_modules accessible"),
        ("/swagger",                   lambda r, _: _body_contains(r, ["swagger", "openapi"]), False, "Swagger exposed"),
    ],

    # ── Spring Boot ───────────────────────────────────────────────────────
    "Spring Boot": [
        ("/actuator",                  lambda r, _: _body_contains(r, ['"_links"', '"actuator"', '"health"']), False, "Spring Actuator exposed"),
        ("/actuator/env",              lambda r, _: _body_contains(r, ['"propertySources"', '"systemEnvironment"', '"activeProfiles"']), False, "Actuator /env — secrets exposed!"),
        ("/actuator/health",           lambda r, _: _is_json(r) and _body_contains(r, ['"status"', '"UP"', '"DOWN"']), False, "Actuator health"),
        ("/actuator/mappings",         lambda r, _: _is_json(r) and _body_contains(r, ['"dispatcherServlets"', '"mappings"']), False, "Actuator mappings — all routes"),
        ("/actuator/beans",            lambda r, _: _is_json(r) and _body_contains(r, ['"beans"', '"scope"', '"type"']), False, "Actuator beans — all Spring beans"),
        ("/actuator/loggers",          lambda r, _: _is_json(r) and _body_contains(r, ['"loggers"', '"level"']), False, "Actuator loggers"),
        ("/actuator/httptrace",        lambda r, _: _is_json(r) and _body_contains(r, ['"traces"', '"request"', '"response"']), False, "HTTP trace — request history"),
        ("/swagger-ui.html",           lambda r, _: _body_contains(r, ["swagger-ui", "swagger", "springfox"]), False, "Swagger UI exposed"),
        ("/v2/api-docs",               lambda r, _: _is_json(r) and _body_contains(r, ['"swagger"', '"paths"', '"info"']), False, "Swagger API docs"),
        ("/v3/api-docs",               lambda r, _: _is_json(r) and _body_contains(r, ['"openapi"', '"paths"']), False, "OpenAPI v3 docs"),
        ("/.env",                      lambda r, _: _body_contains(r, ["SPRING_", "DATABASE_URL", "DATASOURCE"]), True, "Spring .env"),
        ("/h2-console",                lambda r, _: _body_contains(r, ["H2 Console", "H2 Database", "JDBC"]), False, "H2 DB console exposed (RCE risk!)"),
    ],

    # ── ASP.NET ───────────────────────────────────────────────────────────
    "ASP.NET": [
        ("/elmah.axd",                 lambda r, _: _body_contains(r, ["ELMAH", "Error Log", "elmah"]), False, "ELMAH error log exposed"),
        ("/trace.axd",                 lambda r, _: _body_contains(r, ["Application Trace", "trace.axd"]), False, "ASP.NET trace exposed"),
        ("/web.config",                lambda r, _: _body_contains(r, ["connectionStrings", "appSettings", "system.web"]), False, "web.config exposed"),
        ("/App_Data/",                 lambda r, _: r.status_code in (200, 403), True, "App_Data directory"),
        ("/admin",                     lambda r, _: _body_contains(r, ["login", "password", "admin", "dashboard"]), False, "Admin panel"),
        ("/.git/HEAD",                 lambda r, _: b"ref: refs/heads/" in r.content, True, ".git exposed"),
        ("/swagger",                   lambda r, _: _body_contains(r, ["swagger-ui", "Swagger"]), False, "Swagger exposed"),
        ("/health",                    lambda r, _: _is_json(r) or _body_contains(r, ["Healthy", "Degraded", "Unhealthy"]), False, "Health endpoint"),
    ],

    # ── Ruby on Rails ─────────────────────────────────────────────────────
    "Ruby on Rails": [
        ("/.env",                      lambda r, _: _body_contains(r, ["SECRET_KEY_BASE", "DATABASE_URL", "RAILS_"]), True, "Rails .env"),
        ("/rails/info/properties",     lambda r, _: _body_contains(r, ["Rails version", "Ruby version", "RubyGems"]), False, "Rails info page exposed"),
        ("/rails/info/routes",         lambda r, _: _body_contains(r, ["GET", "POST", "PATH", "controller"]), False, "Rails routes exposed"),
        ("/admin",                     lambda r, _: _body_contains(r, ["login", "sign in", "admin"]), False, "Admin panel"),
        ("/sidekiq",                   lambda r, _: _body_contains(r, ["Sidekiq", "queues", "workers"]), False, "Sidekiq dashboard exposed"),
        ("/.git/HEAD",                 lambda r, _: b"ref: refs/heads/" in r.content, True, ".git exposed"),
        ("/api/v1/",                   lambda r, _: _is_json(r), False, "Rails API"),
    ],

    # ── WordPress ─────────────────────────────────────────────────────────
    "WordPress": [
        ("/wp-config.php",             lambda r, _: _body_contains(r, ["DB_", "define(", "table_prefix", "AUTH_KEY"]), False, "wp-config.php exposed — DB creds!"),
        ("/wp-login.php",              lambda r, _: _body_contains(r, ["wp-login", "log in", "username", "password"]), False, "WP login page"),
        ("/xmlrpc.php",                lambda r, _: _body_contains(r, ["XML-RPC", "xmlrpc", "methodCall"]), False, "xmlrpc.php enabled (brute-force vector)"),
        ("/wp-admin/",                 lambda r, _: _body_contains(r, ["dashboard", "admin", "wp-admin"]) or r.status_code == 302, False, "WP Admin panel"),
        ("/wp-json/wp/v2/users",       lambda r, _: _is_json(r) and _body_contains(r, ['"id"', '"name"', '"slug"']), False, "WP REST API users enumeration"),
        ("/wp-json/wp/v2/posts",       lambda r, _: _is_json(r), False, "WP REST API posts"),
        ("/.env",                      lambda r, _: _body_contains(r, ["DB_", "WP_", "SECRET"]), True, "WP .env"),
        ("/wp-content/debug.log",      lambda r, _: _body_contains(r, ["PHP", "Warning", "Fatal", "Error"]), False, "WP debug.log exposed"),
        ("/wp-content/uploads/",       lambda r, _: _body_contains(r, ["Index of", "Parent Directory", ".php"]), False, "WP uploads directory listing"),
        ("/wp-cron.php",               lambda r, _: r.status_code == 200 and len(r.content) < 100, False, "WP cron exposed"),
        ("/readme.html",               lambda r, _: _body_contains(r, ["WordPress", "Version"]), False, "WP readme (version disclosure)"),
        ("/license.txt",               lambda r, _: _body_contains(r, ["WordPress", "GNU"]), False, "WP license (version disclosure)"),
        ("/backup.zip",                lambda r, _: r.content[:2] == b"PK", False, "Backup archive"),
    ],

    # ── Drupal ────────────────────────────────────────────────────────────
    "Drupal": [
        ("/sites/default/settings.php",lambda r, _: _body_contains(r, ["database", "password", "drupal"]), False, "Drupal settings.php"),
        ("/admin/",                    lambda r, _: _body_contains(r, ["Drupal", "admin", "login"]), False, "Drupal admin"),
        ("/user/login",                lambda r, _: _body_contains(r, ["login", "username", "drupal"]), False, "Drupal login"),
        ("/CHANGELOG.txt",             lambda r, _: _body_contains(r, ["Drupal", "drupal"]), False, "Drupal CHANGELOG (version disclosure)"),
        ("/core/CHANGELOG.txt",        lambda r, _: _body_contains(r, ["Drupal"]), False, "Drupal core changelog"),
        ("/.env",                      lambda r, _: _body_contains(r, ["DATABASE", "DRUPAL_", "SECRET"]), True, ".env"),
    ],

    # ── Joomla ────────────────────────────────────────────────────────────
    "Joomla": [
        ("/administrator/",            lambda r, _: _body_contains(r, ["Joomla", "Administrator", "login"]), False, "Joomla admin"),
        ("/configuration.php",         lambda r, _: _body_contains(r, ["JConfig", "password", "secret"]), False, "Joomla config exposed"),
        ("/htaccess.txt",              lambda r, _: _body_contains(r, ["RewriteEngine", "Options"]), False, "Joomla htaccess (info disclosure)"),
        ("/README.txt",                lambda r, _: _body_contains(r, ["Joomla"]), False, "Joomla README (version disclosure)"),
        ("/.env",                      lambda r, _: _body_contains(r, ["DB_", "SECRET"]), True, ".env"),
    ],

    # ── Generic / always check ────────────────────────────────────────────
    "_always": [
        ("/.git/HEAD",                 lambda r, _: b"ref: refs/heads/" in r.content or (len(r.content) in range(39,43) and r.content.strip().isalnum()), True, ".git directory exposed"),
        ("/.env",                      lambda r, _: _body_contains(r, ["DB_", "SECRET", "API_KEY", "PASSWORD", "TOKEN", "DATABASE_URL"]), True, "Exposed .env file"),
        ("/backup.zip",                lambda r, _: r.content[:2] == b"PK" or "zip" in r.headers.get("content-type","").lower(), False, "Backup archive exposed"),
        ("/backup.sql",                lambda r, _: _body_contains(r, ["CREATE TABLE", "INSERT INTO", "mysqldump", "pg_dump"]), False, "SQL dump exposed"),
        ("/phpinfo.php",               lambda r, _: _body_contains(r, ["PHP Version", "phpinfo()"]), False, "phpinfo() exposed"),
        ("/server-status",             lambda r, _: _body_contains(r, ["Apache Server Status", "Server Version"]), False, "Apache server-status exposed"),
        ("/server-info",               lambda r, _: _body_contains(r, ["Apache Server Information", "Server Version"]), False, "Apache server-info exposed"),
        ("/crossdomain.xml",           lambda r, _: _body_contains(r, ["<cross-domain-policy", "allow-access-from"]), False, "Permissive crossdomain.xml"),
        ("/clientaccesspolicy.xml",    lambda r, _: _body_contains(r, ["access-policy", "allow-from"]), False, "Permissive clientaccesspolicy.xml"),
        ("/.DS_Store",                 lambda r, _: r.content[:4] == b"\x00\x00\x00\x01" or b"Bud1" in r.content[:8], False, "macOS .DS_Store exposed"),
        ("/composer.json",             lambda r, _: _is_json(r) and _body_contains(r, ['"require"', '"name"']), False, "composer.json exposed (PHP deps)"),
        ("/package.json",              lambda r, _: _is_json(r) and _body_contains(r, ['"name"', '"dependencies"']), False, "package.json exposed (Node deps)"),
        ("/Dockerfile",                lambda r, _: _body_contains(r, ["FROM ", "RUN ", "COPY ", "ENV "]), False, "Dockerfile exposed"),
        ("/docker-compose.yml",        lambda r, _: _body_contains(r, ["version:", "services:", "image:"]), False, "docker-compose.yml exposed"),
        ("/robots.txt",                lambda r, _: "disallow" in r.text.lower() and "/" in r.text, False, "robots.txt (route enumeration)"),
        ("/sitemap.xml",               lambda r, _: _body_contains(r, ["<urlset", "<loc>"]), False, "sitemap.xml (route enumeration)"),
        ("/admin",                     lambda r, _: (not _body_contains(r, ["404", "not found"])) and _body_contains(r, ["login","password","admin","dashboard","sign in"]), False, "Admin panel"),
        ("/phpmyadmin",                lambda r, _: _body_contains(r, ["phpmyadmin", "pma_", "SQL"]), False, "phpMyAdmin exposed"),
        ("/adminer.php",               lambda r, _: _body_contains(r, ["adminer", "Login", "database"]), False, "Adminer exposed"),
        ("/graphql",                   lambda r, _: _is_json(r) or _body_contains(r, ["__typename", "query", "mutation", "graphql"]), False, "GraphQL endpoint"),
        ("/metrics",                   lambda r, _: _body_contains(r, ["# HELP", "# TYPE", "process_"]), False, "Prometheus metrics exposed"),
    ],
}


def get_paths_for_tech(detected_techs: dict) -> list:
    """
    detected_techs: {'React': True, 'Next.js': True, 'Nginx': True, ...}
    Returns deduplicated list of (path, confirm_fn, report_403, description).
    _always paths are always included.
    """
    all_paths = {}  # path → (confirm_fn, report_403, description)

    # Always-check paths
    for entry in TECH_PATH_DB.get("_always", []):
        path = entry[0]
        all_paths[path] = (entry[1], entry[2], entry[3])

    # Tech-specific paths
    for tech in detected_techs:
        if tech in TECH_PATH_DB:
            for entry in TECH_PATH_DB[tech]:
                path = entry[0]
                if path not in all_paths:
                    all_paths[path] = (entry[1], entry[2], entry[3])

    # Return list of (path, confirm_fn, report_403, description)
    return [(path, fn, r403, desc) for path, (fn, r403, desc) in all_paths.items()]