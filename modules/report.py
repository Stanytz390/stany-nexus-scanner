import html
import json
from datetime import datetime, timezone
from pathlib import Path

REPORT_DIR = Path("reports")

def write_reports(report):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = REPORT_DIR / f"stany_nexus_scanner_{stamp}.json"
    html_path = REPORT_DIR / f"stany_nexus_scanner_{stamp}.html"

    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return str(json_path), str(html_path)

def render_html(report):
    esc = html.escape
    rows = []
    for host in report.get("hosts", []):
        http = host.get("http", {})
        tls = host.get("tls", {})
        rows.append(f"""
        <tr>
          <td>{esc(host.get('hostname', ''))}</td>
          <td>{esc(', '.join(host.get('resolved_ips', [])))}</td>
          <td>{esc(str(http.get('status', http.get('error', 'N/A'))))}</td>
          <td>{esc(str(tls.get('protocol', tls.get('error', 'N/A'))))}</td>
          <td>{esc(', '.join(map(str, host.get('ports_open', []))) or 'None detected')}</td>
          <td>{esc(', '.join(host.get('technologies', [])) or 'No hints')}</td>
        </tr>""")

    cve_rows = []
    for host in report.get("hosts", []):
        for cve in host.get("cve_matches", []):
            if cve.get("cve_id"):
                cve_rows.append(
                    "<tr><td>" + esc(host.get("hostname", "")) +
                    "</td><td><a href=\"" + esc(cve.get("url", ""), quote=True) +
                    "\">" + esc(cve.get("cve_id", "")) +
                    "</a></td><td>" + esc(str(cve.get("severity", "N/A"))) +
                    "</td><td>" + esc(str(cve.get("cvss_score", "N/A"))) +
                    "</td><td>" + esc(cve.get("description", "")) + "</td></tr>"
                )

    subdomains = "".join(f"<li>{esc(h)}</li>" for h in report.get("subdomains", []))
    limitations = "".join(f"<li>{esc(x)}</li>" for x in report.get("limitations", []))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>STANY NEXUS SCANNER Report</title>
<style>
:root {{ color-scheme: dark; }}
body {{ font: 15px system-ui, sans-serif; margin: 0; padding: 24px; background: #101216; color: #edf0f4; }}
main {{ max-width: 1200px; margin: auto; }}
h1,h2 {{ color: #e8c98b; }}
.panel {{ background: #191e26; border: 1px solid #343c48; border-radius: 12px; padding: 16px; margin: 16px 0; overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; min-width: 720px; }}
th,td {{ text-align: left; vertical-align: top; padding: 10px; border-bottom: 1px solid #343c48; }}
th {{ color: #e8c98b; }}
a {{ color: #9dcaff; }}
small {{ color: #aab3bf; }}
</style>
</head>
<body><main>
<h1>STANY NEXUS SCANNER</h1>
<p><b>Scope:</b> {esc(report.get('scope', {}).get('domain', ''))}<br>
<b>Generated:</b> {esc(report.get('generated_at', ''))}</p>
<div class="panel"><h2>Host summary</h2>
<table><thead><tr><th>Hostname</th><th>Resolved IPs</th><th>HTTP</th><th>TLS</th><th>Open ports</th><th>Technology hints</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>
<div class="panel"><h2>Discovered hostnames</h2><ul>{subdomains}</ul></div>
<div class="panel"><h2>Potential CVE references</h2>
<p><small>Keyword candidates only. Confirm exact product, version, CPE, configuration and vendor guidance before drawing conclusions.</small></p>
<table><thead><tr><th>Host</th><th>CVE</th><th>Severity</th><th>CVSS</th><th>Description</th></tr></thead>
<tbody>{''.join(cve_rows) or '<tr><td colspan="5">No potential CVE references returned.</td></tr>'}</tbody></table></div>
<div class="panel"><h2>Limitations</h2><ul>{limitations}</ul>
<p>No exploitation, credential testing, brute force, or access-control bypass was performed.</p></div>
</main></body></html>"""
