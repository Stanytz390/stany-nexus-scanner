#!/usr/bin/env python3
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from modules.scanner import run_assessment, DEFAULT_PORTS
from modules.report import write_reports

console = Console()

BANNER = r"""
     █████╗ ██╗  ██╗██╗ ██████╗ ███╗   ███╗
    ██╔══██╗╚██╗██╔╝██║██╔═══██╗████╗ ████║
    ███████║ ╚███╔╝ ██║██║   ██║██╔████╔██║
    ██╔══██║ ██╔██╗ ██║██║   ██║██║╚██╔╝██║
    ██║  ██║██╔╝ ██╗██║╚██████╔╝██║ ╚═╝ ██║
    ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═════╝ ╚═╝     ╚═╝
                  STANY NEXUS SCANNER
"""

def valid_domain(value: str) -> str:
    value = value.strip().lower()
    if "://" in value:
        parsed = urlparse(value)
        value = parsed.hostname or ""
    value = value.rstrip(".")
    if not value or len(value) > 253 or "/" in value or ":" in value:
        raise argparse.ArgumentTypeError("Enter one domain name, e.g. example.com")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise argparse.ArgumentTypeError("Invalid DNS domain name")
    return value

def main():
    parser = argparse.ArgumentParser(
        description="Low-impact web configuration assessment for authorized domains."
    )
    parser.add_argument("domain", type=valid_domain, help="One authorized domain, e.g. example.com")
    parser.add_argument("--authorized", action="store_true",
                        help="Acknowledge that you own this domain or have explicit permission.")
    parser.add_argument("--ports", default=",".join(map(str, DEFAULT_PORTS)),
                        help="Comma-separated TCP ports; maximum 12, default is a fixed common-port set.")
    parser.add_argument("--no-subdomains", action="store_true")
    parser.add_argument("--no-cve", action="store_true")
    args = parser.parse_args()

    if not args.authorized:
        parser.error("Scope acknowledgement required: add --authorized only for a domain you may assess.")

    try:
        ports = sorted(set(int(p.strip()) for p in args.ports.split(",") if p.strip()))
        if not ports or len(ports) > 12 or any(p < 1 or p > 65535 for p in ports):
            raise ValueError("Choose 1–12 valid TCP ports (1–65535).")
    except ValueError as exc:
        parser.error(f"Invalid --ports value: {exc}")

    console.print(Panel(BANNER, border_style="cyan"))
    console.print(f"[bold cyan]Authorized scope:[/bold cyan] {args.domain}")
    console.print("[yellow]Low-impact checks only; no exploitation or authentication attempts.[/yellow]")

    try:
        with console.status("[bold green]Inspecting scoped assets..."):
            report = run_assessment(
                args.domain,
                ports=ports,
                discover_subdomains_enabled=not args.no_subdomains,
                do_cve=not args.no_cve,
            )

        table = Table(title="Assessment Summary")
        table.add_column("Area", style="cyan")
        table.add_column("Result")
        table.add_row("Domain", report["scope"]["domain"])
        table.add_row("Subdomains discovered", str(len(report["subdomains"])))
        table.add_row("Hosts assessed", str(len(report["hosts"])))
        table.add_row("Open TCP ports", str(sum(len(h["ports_open"]) for h in report["hosts"])))
        table.add_row("Potential CVE references", str(sum(len(h.get("cve_matches", [])) for h in report["hosts"])))
        console.print(table)

        for host in report["hosts"]:
            console.print(f"\n[bold cyan]{host['hostname']}[/bold cyan]  {host.get('url', '')}")
            console.print(f"  HTTP: {host.get('http', {}).get('status', 'unavailable')}")
            console.print(f"  TLS: {host.get('tls', {}).get('protocol', 'not checked/unavailable')}")
            console.print(f"  Open ports: {', '.join(map(str, host['ports_open'])) or 'none detected'}")
            tech = host.get("technologies", [])
            console.print(f"  Technology hints: {', '.join(tech) or 'none'}")

        json_path, html_path = write_reports(report)
        console.print(Panel(
            f"JSON: {json_path}\nHTML: {html_path}",
            title="Reports saved",
            border_style="green"
        ))
        console.print("[dim]Potential findings require manual validation. No exploit tests were run.[/dim]")

    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped by operator.[/yellow]")
        sys.exit(130)
    except Exception as exc:
        console.print(f"\n[bold red]Assessment failed:[/bold red] {exc}")
        sys.exit(1)

if __name__ == "__main__":
    main()
