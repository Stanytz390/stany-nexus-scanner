import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

DEFAULT_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 8080, 8443]
REQUEST_TIMEOUT = 8
USER_AGENT = "StanyNexusScanner/1.0 (authorized-security-assessment)"

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content Security Policy",
    "x-content-type-options": "MIME sniffing protection",
    "x-frame-options": "Clickjacking protection",
    "referrer-policy": "Referrer policy",
    "permissions-policy": "Browser permissions policy",
}

def resolve_host(host):
    try:
        return sorted(set(x[4][0] for x in socket.getaddrinfo(
            host, None, type=socket.SOCK_STREAM
        )))
    except socket.gaierror:
        return []

def discover_subdomains(domain):
    """Passive Certificate Transparency lookup; results are suffix-validated."""
    url = "https://crt.sh/"
    try:
        response = requests.get(
            url, params={"q": f"%.{domain}", "output": "json"},
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": USER_AGENT},
        )
        response.raise_for_status()
        data = response.json()
    except (requests.RequestException, ValueError):
        return [domain]

    names = {domain}
    for item in data if isinstance(data, list) else []:
        for name in str(item.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name == domain or name.endswith("." + domain):
                if re.fullmatch(r"[a-z0-9.-]+", name):
                    names.add(name)
    return sorted(names)

def inspect_tls(host, port=443):
    result = {"checked": True, "available": False}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=host) as sock:
                cert = sock.getpeercert()
                expires = cert.get("notAfter")
                expiry_days = None
                if expires:
                    expiry = datetime.strptime(expires, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    expiry_days = (expiry - datetime.now(timezone.utc)).days
                result.update({
                    "available": True,
                    "protocol": sock.version(),
                    "cipher": sock.cipher()[0] if sock.cipher() else None,
                    "certificate_subject": cert.get("subject"),
                    "certificate_issuer": cert.get("issuer"),
                    "expires": expires,
                    "days_until_expiry": expiry_days,
                    "certificate_validated": True,
                })
    except Exception as exc:
        result["error"] = str(exc)
    return result

def scan_ports(host, ports):
    """Sequential connect checks against an explicit, small port list."""
    opened = []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                opened.append(port)
        except (OSError, socket.timeout):
            pass
        time.sleep(0.08)
    return opened

def inspect_http(host):
    candidates = [f"https://{host}/", f"http://{host}/"]
    last_error = None
    for url in candidates:
        try:
            response = requests.get(
                url, timeout=REQUEST_TIMEOUT, allow_redirects=True,
                verify=True, stream=True,
                headers={"User-Agent": USER_AGENT},
            )
            try:
                headers = {k.lower(): v for k, v in response.headers.items()}
                findings = []
                header_report = {}
                for key, label in SECURITY_HEADERS.items():
                    present = key in headers
                    header_report[key] = {
                        "present": present,
                        "label": label,
                        "value": headers.get(key),
                    }
                    if not present:
                        findings.append(f"Missing {label} header")

                cookies = []
                for cookie in response.cookies:
                    rest = getattr(cookie, "_rest", {}) or {}
                    cookies.append({
                        "name": cookie.name,
                        "secure": bool(cookie.secure),
                        "httponly": any(str(k).lower() == "httponly" for k in rest),
                        "samesite": next((v for k, v in rest.items() if str(k).lower() == "samesite"), None),
                    })

                sample = response.raw.read(256 * 1024, decode_content=True)
                html = sample.decode(response.encoding or "utf-8", errors="replace")
                tech = detect_technologies(headers, html)
                return {
                    "requested_url": url,
                    "final_url": response.url,
                    "status": response.status_code,
                    "redirect_count": len(response.history),
                    "content_type": headers.get("content-type"),
                    "server_header": headers.get("server"),
                    "headers": header_report,
                    "cookies": cookies,
                    "findings": findings,
                    "technologies": tech,
                }
            finally:
                response.close()
        except requests.RequestException as exc:
            last_error = str(exc)
    return {"error": last_error or "HTTP request failed", "findings": []}

def detect_technologies(headers, html):
    hints = []
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if server:
        hints.append("Server: " + server[:100])
    if powered:
        hints.append("X-Powered-By: " + powered[:100])

    patterns = [
        (r"wp-content|wp-includes", "WordPress"),
        (r"content=\"Drupal", "Drupal"),
        (r"Joomla!", "Joomla"),
        (r"__next", "Next.js"),
        (r"data-reactroot|react", "React (hint)"),
        (r"ng-version|ng-app", "Angular (hint)"),
        (r"laravel_session", "Laravel (cookie hint)"),
        (r"shopify", "Shopify (hint)"),
        (r"cdn\.cloudflare\.com|cf-ray", "Cloudflare (hint)"),
    ]
    haystack = html.lower() + "\n" + "\n".join(f"{k}:{v}" for k, v in headers.items()).lower()
    for pattern, name in patterns:
        if re.search(pattern.lower(), haystack, re.I) and name not in hints:
            hints.append(name)
    return hints

def extract_product_versions(technologies):
    """Only extract clear product/version strings; never infer a version."""
    products = []
    for hint in technologies:
        match = re.search(r"(?i)(nginx|apache|openresty|php|iis)[ /]([0-9]+(?:\.[0-9]+){1,3})", hint)
        if match:
            products.append({"product": match.group(1), "version": match.group(2)})
    return products

def lookup_nvd_cves(technologies):
    """Heuristic NVD keyword lookup; potential references only, not verified matches."""
    from urllib.parse import quote
    results = []
    queries = extract_product_versions(technologies)[:3]
    for item in queries:
        keyword = f"{item['product']} {item['version']}"
        try:
            response = requests.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"keywordSearch": keyword, "resultsPerPage": 5},
                timeout=12,
                headers={"User-Agent": USER_AGENT},
            )
            if response.status_code == 429:
                results.append({"query": keyword, "error": "NVD rate limit reached"})
                break
            response.raise_for_status()
            data = response.json()
            for entry in data.get("vulnerabilities", []):
                cve = entry.get("cve", {})
                descriptions = cve.get("descriptions", [])
                description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
                metrics = cve.get("metrics", {})
                score = None
                severity = None
                for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if metrics.get(metric_key):
                        metric = metrics[metric_key][0].get("cvssData", {})
                        score = metric.get("baseScore")
                        severity = metric.get("baseSeverity")
                        break
                results.append({
                    "query": keyword,
                    "cve_id": cve.get("id"),
                    "published": cve.get("published"),
                    "severity": severity,
                    "cvss_score": score,
                    "description": description[:500],
                    "url": "https://nvd.nist.gov/vuln/detail/" + str(cve.get("id")),
                    "match_type": "keyword candidate; verify product/CPE/version manually",
                })
            time.sleep(6.5)  # conservative public API pacing
        except requests.RequestException as exc:
            results.append({"query": keyword, "error": str(exc)})
            time.sleep(6.5)
    return results

def assess_host(host, ports, do_cve):
    ips = resolve_host(host)
    result = {
        "hostname": host,
        "resolved_ips": ips,
        "ports_open": [],
        "tls": {"checked": False},
        "http": {},
        "technologies": [],
        "cve_matches": [],
    }
    if not ips:
        result["error"] = "DNS did not resolve"
        return result

    result["ports_open"] = scan_ports(host, ports)
    if 443 in ports or 443 in result["ports_open"]:
        result["tls"] = inspect_tls(host, 443)

    result["http"] = inspect_http(host)
    result["technologies"] = result["http"].get("technologies", [])
    if do_cve and result["technologies"]:
        result["cve_matches"] = lookup_nvd_cves(result["technologies"])
    return result

def run_assessment(domain, ports, discover_subdomains_enabled=True, do_cve=True):
    hosts = discover_subdomains(domain) if discover_subdomains_enabled else [domain]
    # Always include the exact supplied domain.
    hosts = sorted(set(hosts) | {domain})
    report = {
        "tool": "STANY NEXUS SCANNER",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": {
            "domain": domain,
            "authorization_acknowledged": True,
            "ports_requested": ports,
            "method": "passive CT lookup, DNS resolution, limited TCP connects, HTTP/TLS inspection",
        },
        "subdomains": hosts,
        "hosts": [],
        "limitations": [
            "Certificate Transparency names may be historical or inactive.",
            "Open-port results are vantage-point dependent and do not prove a vulnerability.",
            "Technology fingerprints are hints and may be inaccurate.",
            "NVD keyword results are candidates, not verified affected-version/CPE matches.",
            "No exploitation, credential testing, brute force, or access-control bypass was performed.",
        ],
    }
    for index, host in enumerate(hosts):
        report["hosts"].append(assess_host(host, ports, do_cve))
        # Avoid hammering the target or public services.
        if index < len(hosts) - 1:
            time.sleep(0.5)
    return report
