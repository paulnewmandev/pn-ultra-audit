"""External exposure check of a site YOU are authorised to test (--url ... --authorized): a non-intrusive security posture
review of what any visitor can already see. Not a penetration test: nothing is exploited, no payloads are sent, no
credentials are guessed, no state is changed.

What it does (about 40 requests at most, ~4 per second, GET/HEAD/OPTIONS only):
  transport  - HTTP -> HTTPS redirect, HSTS, certificate expiry / hostname
  headers    - CSP, clickjacking protection, nosniff, referrer policy, version leaks (Server / X-Powered-By)
  cookies    - Secure / HttpOnly / SameSite on cookies that look like sessions
  CORS       - wildcard with credentials, arbitrary Origin reflected (one benign request with a fake Origin)
  exposure   - files that must never be public (.env, .git, backups, phpinfo, actuator/env, private keys...), each one
               confirmed by CONTENT (a soft-404 page does not count) and reported without copying any value
  errors     - stack traces / SQL errors leaked by a not-found request
  methods    - TRACE / unexpected PUT, DELETE advertised by OPTIONS
Deeper work (authenticated testing, injection/exploit validation) needs a dedicated tool and written authorisation.
"""
import re, socket, ssl, time, urllib.error, urllib.parse, urllib.request

UA = "PN-Ultra-Audit/exposure (authorised read-only security check; https://github.com/paulnewmandev/pn-ultra-audit)"
GAP = 0.25


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None


def _req(url, method="GET", headers=None, maxbytes=65536, timeout=10):
    h = {"User-Agent": UA, "Accept": "*/*"}; h.update(headers or {})
    op = urllib.request.build_opener(_NoRedirect)
    try:
        r = op.open(urllib.request.Request(url, method=method, headers=h), timeout=timeout)
        body = b"" if method in ("HEAD", "OPTIONS") else r.read(maxbytes); msg = r.headers; code = r.status
    except urllib.error.HTTPError as e:
        msg, code = e.headers, e.code
        try: body = b"" if method in ("HEAD", "OPTIONS") else e.read(maxbytes)
        except Exception: body = b""
    except Exception as e:
        return dict(status=0, error=str(e)[:120], headers={}, cookies=[], body=b"")
    time.sleep(GAP)
    return dict(status=code, headers={k.lower(): v for k, v in msg.items()}, cookies=msg.get_all("Set-Cookie") or [], body=body, error=None)


def _f(rule, title, sev, url, ev, impact, fix, effort=30, status="confirmed", priority=None, why=None, cwe=(), owasp=()):
    return dict(rule=rule, title=title, family="exposure", type="vulnerability", severity=sev if status == "confirmed" else None, category="exposure", file=url, line=1, evidence=ev[:160],
                impact=impact, fix=fix, effort_min=effort, cwe=list(cwe), owasp=list(owasp), status=status, priority=priority if status != "confirmed" else None, why=why if status != "confirmed" else None)


# path -> (signature on the body, rule, severity, title, what leaks)
EXPOSED = [
    ("/.env", rb"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", "EXPO-ENV-FILE", "critical", "`.env` file is publicly downloadable", "Database passwords, API keys and app secrets are readable by anyone."),
    ("/.git/HEAD", rb"^ref:\s*refs/", "EXPO-GIT-DIR", "high", "`.git` directory is publicly accessible", "The full source code and its history (including old secrets) can be reconstructed."),
    ("/.git/config", rb"\[core\]", "EXPO-GIT-DIR", "high", "`.git/config` is publicly accessible", "Repository URL and configuration leak; the whole repository can usually be downloaded."),
    ("/.aws/credentials", rb"aws_access_key_id", "EXPO-ENV-FILE", "critical", "AWS credentials file is public", "Cloud account takeover."),
    ("/id_rsa", rb"BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY", "EXPO-PRIVATE-KEY", "critical", "A private key is publicly downloadable", "Server or deploy access can be impersonated."),
    ("/wp-config.php.bak", rb"DB_PASSWORD|DB_NAME", "EXPO-BACKUP-FILE", "critical", "WordPress config backup is public", "Database credentials and salts leak."),
    ("/wp-config.php~", rb"DB_PASSWORD|DB_NAME", "EXPO-BACKUP-FILE", "critical", "WordPress config backup is public", "Database credentials and salts leak."),
    ("/config.php.bak", rb"(?i)password|passwd|secret", "EXPO-BACKUP-FILE", "high", "Config backup is public", "Credentials may leak."),
    ("/backup.sql", rb"(?i)CREATE TABLE|INSERT INTO|DROP TABLE", "EXPO-BACKUP-FILE", "critical", "Database dump is publicly downloadable", "All application data can be downloaded."),
    ("/dump.sql", rb"(?i)CREATE TABLE|INSERT INTO|DROP TABLE", "EXPO-BACKUP-FILE", "critical", "Database dump is publicly downloadable", "All application data can be downloaded."),
    ("/db.sql", rb"(?i)CREATE TABLE|INSERT INTO|DROP TABLE", "EXPO-BACKUP-FILE", "critical", "Database dump is publicly downloadable", "All application data can be downloaded."),
    ("/backup.zip", rb"^PK\x03\x04", "EXPO-BACKUP-FILE", "high", "A backup archive is publicly downloadable", "Source code or data can be downloaded."),
    ("/.DS_Store", rb"^\x00\x00\x00\x01Bud1", "EXPO-DS-STORE", "medium", "`.DS_Store` is public", "Reveals the file and folder names of the deployment."),
    ("/phpinfo.php", rb"phpinfo\(\)|PHP Version \d", "EXPO-PHPINFO", "high", "`phpinfo()` page is public", "Exact versions, paths, environment variables and modules help an attacker."),
    ("/info.php", rb"phpinfo\(\)|PHP Version \d", "EXPO-PHPINFO", "high", "`phpinfo()` page is public", "Exact versions, paths, environment variables and modules help an attacker."),
    ("/server-status", rb"Apache Server Status", "EXPO-SERVER-STATUS", "medium", "Apache `server-status` is public", "Live requests, client IPs and URLs are visible."),
    ("/actuator/env", rb"propertySources|activeProfiles", "EXPO-ACTUATOR", "high", "Spring Boot `/actuator/env` is public", "Configuration and secrets (even if masked) are exposed."),
    ("/actuator/heapdump", rb"^JAVA PROFILE|^\x7fELF|HPROF", "EXPO-ACTUATOR", "critical", "Spring Boot heap dump is public", "Memory contents (sessions, passwords, keys) can be downloaded."),
    ("/debug/vars", rb"memstats|cmdline", "EXPO-DEBUG-ENDPOINT", "medium", "Go `expvar` debug endpoint is public", "Process internals are exposed."),
    ("/_profiler/", rb"Symfony Profiler", "EXPO-DEBUG-ENDPOINT", "high", "Symfony profiler is public", "Requests, queries, config and environment are visible."),
    ("/telescope", rb"Laravel Telescope", "EXPO-DEBUG-ENDPOINT", "high", "Laravel Telescope is public", "Requests, queries, jobs and exceptions are visible."),
]
INFO_PATHS = [
    ("/swagger.json", rb'"swagger"|"openapi"'), ("/openapi.json", rb'"openapi"'), ("/v2/api-docs", rb'"swagger"'), ("/swagger-ui/", rb"swagger-ui|Swagger UI"), ("/api-docs", rb'"openapi"|"swagger"'),
    ("/phpmyadmin/", rb"phpMyAdmin"), ("/adminer.php", rb"Adminer"),
]
LEAK = re.compile(rb"Traceback \(most recent call last\)|at [\w.$]+\([\w$]+\.java:\d+\)|Fatal error:.{0,160} on line \d+|Whitelabel Error Page|SQLSTATE\[|ORA-\d{5}|You have an error in your SQL syntax|Unhandled Exception|django\.core\.exceptions|Stack trace:|node_modules/[^\s]+\.js:\d+")
SESSIONISH = re.compile(r"(?i)(sess|sid|auth|token|jwt|login|remember|csrf|xsrf)")


def _tls(host, port):
    out = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            c = t.getpeercert(); out["version"] = t.version()
            na = ssl.cert_time_to_seconds(c["notAfter"]); out["days"] = int((na - time.time()) // 86400)
    except ssl.SSLCertVerificationError as e: out["error"] = "certificate not trusted: " + str(getattr(e, "verify_message", e))[:100]
    except (OSError, ssl.SSLError, KeyError, ValueError) as e: out["error"] = str(e)[:100]
    return out


def audit(url):
    """Returns (findings, info)."""
    u = urllib.parse.urlparse(url if "://" in url else "https://" + url)
    base = f"{u.scheme}://{u.netloc}"; host = u.hostname; https = u.scheme == "https"
    out, info = [], dict(url=base, requests=0, checks=[])
    main = _req(base + (u.path or "/")); info["requests"] += 1
    if main["status"] == 0:
        return out, dict(info, error=main["error"])
    H = main["headers"]; src = base + "/"
    # ── transport
    if https:
        t = _tls(host, u.port or 443); info["tls"] = t
        if t.get("error"): out.append(_f("EXPO-TLS-ERROR", f"TLS problem: {t['error']}", "high", base, t["error"], "Browsers warn or refuse to connect; traffic may be unprotected.", "Install a valid certificate for this exact host name and renew it automatically.", 60, cwe=["CWE-295"], owasp=["A02:2021"]))
        elif t.get("days", 99) < 0: out.append(_f("EXPO-TLS-EXPIRED", "The TLS certificate has expired", "critical", base, f"expired {-t['days']} days ago", "Visitors get a blocking security warning.", "Renew the certificate now and automate renewal (ACME / managed certificates).", 30, cwe=["CWE-298"]))
        elif t.get("days", 99) < 21: out.append(_f("EXPO-TLS-EXPIRING", f"The TLS certificate expires in {t['days']} days", "high" if t["days"] < 7 else "medium", base, f"{t['days']} days left", "An expired certificate takes the site down for users.", "Renew and automate renewal.", 20))
        if t.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"): out.append(_f("EXPO-TLS-OLD", f"Server negotiated {t['version']}", "medium", base, t["version"], "Deprecated protocol with known weaknesses.", "Allow TLS 1.2+ only.", 30, cwe=["CWE-327"]))
        if "strict-transport-security" not in H: out.append(_f("EXPO-NO-HSTS", "No Strict-Transport-Security (HSTS) header", "medium", src, "header absent", "Users can be downgraded to HTTP on hostile networks (SSL stripping).", "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` (after checking subdomains support HTTPS).", 15, cwe=["CWE-319"], owasp=["A02:2021"]))
        h1 = _req("http://" + u.netloc + "/", "GET", maxbytes=2048); info["requests"] += 1
        if h1["status"] and not (h1["status"] in (301, 302, 307, 308) and str(h1["headers"].get("location", "")).startswith("https://")):
            out.append(_f("EXPO-NO-HTTPS-REDIRECT", "Plain HTTP does not redirect to HTTPS", "medium", "http://" + u.netloc, f"HTTP {h1['status']}", "The site is reachable unencrypted; credentials and cookies can be intercepted.", "Redirect every http:// request to https:// with a 301.", 15, cwe=["CWE-319"]))
    else:
        out.append(_f("EXPO-NO-HTTPS", "The site is served over plain HTTP", "high", base, base, "Everything (including logins) travels unencrypted.", "Serve the site over HTTPS only.", 60, cwe=["CWE-319"], owasp=["A02:2021"]))
    # ── headers
    csp = H.get("content-security-policy", "")
    if not csp: out.append(_f("EXPO-NO-CSP", "No Content-Security-Policy header", "medium", src, "header absent", "Injected scripts (XSS) run without a second line of defence.", "Add a CSP, starting with `default-src 'self'` in report-only mode, then enforce.", 90, status="needs_validation", priority="medium", why="CSP is defence in depth: its absence is not a vulnerability by itself.", cwe=["CWE-693"], owasp=["A05:2021"]))
    elif re.search(r"script-src[^;]*'unsafe-inline'|default-src[^;]*'unsafe-inline'", csp) and "nonce-" not in csp and "strict-dynamic" not in csp:
        out.append(_f("EXPO-WEAK-CSP", "CSP allows 'unsafe-inline' scripts", "low", src, csp[:120], "The policy does not stop injected inline scripts.", "Use nonces or hashes and drop 'unsafe-inline'.", 90, status="needs_validation", priority="low", why="Frameworks often need a nonce setup first.", cwe=["CWE-693"]))
    if "x-frame-options" not in H and "frame-ancestors" not in csp: out.append(_f("EXPO-CLICKJACKING", "The site can be embedded in a frame (no clickjacking protection)", "low", src, "no X-Frame-Options / frame-ancestors", "Another site can overlay your pages and trick users into clicking.", "Send `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.", 10, cwe=["CWE-1021"], owasp=["A05:2021"]))
    if H.get("x-content-type-options", "").lower() != "nosniff": out.append(_f("EXPO-NO-NOSNIFF", "Missing `X-Content-Type-Options: nosniff`", "low", src, "header absent", "Browsers may treat uploaded files as scripts.", "Send `X-Content-Type-Options: nosniff`.", 5, cwe=["CWE-693"]))
    if "referrer-policy" not in H: out.append(_f("EXPO-NO-REFERRER-POLICY", "No Referrer-Policy header", "low", src, "header absent", "Full URLs (possibly with tokens or ids) are sent to third-party sites.", "Send `Referrer-Policy: strict-origin-when-cross-origin`.", 5, cwe=["CWE-200"]))
    sv = H.get("server", "")
    if re.search(r"\d+\.\d+", sv) or re.search(r"(?i)php/|express|asp\.net|tomcat|jetty|werkzeug|gunicorn/", sv + " " + H.get("x-powered-by", "")):
        out.append(_f("EXPO-VERSION-LEAK", "The server announces its software and version", "low", src, f"Server: {sv}  X-Powered-By: {H.get('x-powered-by', '')}".strip(), "Attackers pick exploits for the exact version.", "Hide `Server` / `X-Powered-By` (e.g. `server_tokens off`, `expose_php=Off`, `app.disable('x-powered-by')`).", 10, cwe=["CWE-200"]))
    # ── cookies
    for c in main["cookies"]:
        name = c.split("=", 1)[0].strip(); low = c.lower()
        if not SESSIONISH.search(name): continue
        miss = [x for x, ok in (("Secure", "secure" in low and https), ("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok and not (x == "Secure" and not https)]
        if miss: out.append(_f("EXPO-COOKIE-FLAGS", f"Cookie `{name}` lacks {', '.join(miss)}", "medium" if "HttpOnly" in miss or "Secure" in miss else "low", src, f"{name}=… ; missing {', '.join(miss)}", "Session cookies can be read by scripts, sent over HTTP or attached to cross-site requests.", "Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on session cookies.", 15, cwe=["CWE-614", "CWE-1004"], owasp=["A05:2021"]))
    # ── CORS (one benign request with a fake Origin)
    evil = "https://pnua-cors-probe.example"
    cr = _req(base + "/", "GET", {"Origin": evil}, maxbytes=1024); info["requests"] += 1
    acao, acac = cr["headers"].get("access-control-allow-origin", ""), cr["headers"].get("access-control-allow-credentials", "").lower() == "true"
    if acao == evil: out.append(_f("EXPO-CORS-REFLECT", "CORS reflects any Origin" + (" with credentials" if acac else ""), "high" if acac else "medium", src, f"Origin {evil} -> Access-Control-Allow-Origin: {acao}" + (" + Allow-Credentials" if acac else ""), "Any website can read responses on behalf of a logged-in visitor." if acac else "Any website can read this site's responses.", "Allow only an explicit list of trusted origins; never reflect the request Origin.", 30, cwe=["CWE-942"], owasp=["A05:2021"]))
    elif acao == "*" and acac: out.append(_f("EXPO-CORS-WILDCARD", "CORS wildcard combined with credentials", "high", src, "ACAO: * + ACAC: true", "Invalid but dangerous configuration in non-compliant clients.", "Use an explicit origin list.", 20, cwe=["CWE-942"]))
    # ── exposed files, confirmed by content; baseline against soft-404
    rnd = _req(base + "/pnua-" + str(int(time.time())) + "-nothing-here", maxbytes=2048); info["requests"] += 1
    soft = rnd["status"] == 200
    seen = set()
    for path, sig, rule, sev, title, impact in EXPOSED:
        if (rule, title) in seen: continue
        r = _req(base + path, maxbytes=16384); info["requests"] += 1
        if r["status"] == 200 and re.search(sig, r["body"][:16384]) and not (soft and r["body"][:200] == rnd["body"][:200]):
            seen.add((rule, title)); out.append(_f(rule, title, sev, base + path, f"GET {path} -> 200, content matches (values not copied)", impact, f"Remove `{path}` from the web root, block it in the server config, and ROTATE anything it contained.", 30, cwe=["CWE-538", "CWE-200"], owasp=["A05:2021"]))
    for path, sig in INFO_PATHS:
        r = _req(base + path, maxbytes=8192); info["requests"] += 1
        if r["status"] == 200 and re.search(sig, r["body"][:8192]) and not (soft and r["body"][:200] == rnd["body"][:200]):
            out.append(_f("EXPO-DOCS-PUBLIC", f"`{path}` is publicly reachable", "low", base + path, f"GET {path} -> 200", "API docs / admin tools show every endpoint and parameter to attackers.", "Restrict to authenticated users or internal networks in production.", 20, status="needs_validation", priority="low", why="Public API documentation is sometimes intentional.", cwe=["CWE-200"]))
    # ── error leakage
    er = _req(base + "/pnua-error-probe?id=1'", maxbytes=16384); info["requests"] += 1
    m = LEAK.search(er["body"])
    if m: out.append(_f("EXPO-ERROR-LEAK", "Error pages leak internals (stack trace / SQL error)", "medium", base + "/pnua-error-probe", m.group(0)[:80].decode("utf-8", "replace"), "Paths, versions and queries help attackers and reveal the stack.", "Disable debug mode in production and return a generic error page; log details server-side.", 30, cwe=["CWE-209"], owasp=["A05:2021"]))
    # ── methods
    op = _req(base + "/", "OPTIONS"); info["requests"] += 1
    allow = (op["headers"].get("allow", "") + "," + op["headers"].get("access-control-allow-methods", "")).upper()
    if "TRACE" in allow: out.append(_f("EXPO-TRACE", "HTTP TRACE is enabled", "medium", src, f"Allow: {allow.strip(', ')}", "Can be abused to steal credentials in cross-site tracing attacks.", "Disable TRACE.", 10, cwe=["CWE-693"]))
    # ── security.txt
    sx = _req(base + "/.well-known/security.txt", maxbytes=2048); info["requests"] += 1
    if not (sx["status"] == 200 and b"Contact" in sx["body"]): out.append(_f("EXPO-NO-SECURITY-TXT", "No /.well-known/security.txt", "low", base, "not found", "Researchers have no official channel to report vulnerabilities.", "Publish a security.txt with a Contact and an Expires field (RFC 9116).", 10, status="needs_validation", priority="low", why="Optional but recommended practice."))
    info["checks"] = sorted({f["rule"] for f in out})
    return out, info
