# STANY NEXUS SCANNER

A lightweight, low-impact web security configuration scanner designed to run on Android through Termux.

**Use only on domains you own or are explicitly authorized to assess.** The scanner requires an explicit `--authorized` acknowledgement and limits checks to one supplied domain and its in-scope subdomains.

## Features

- Passive subdomain discovery using public Certificate Transparency records (`crt.sh`)
- DNS resolution
- Conservative TCP checks against a small, configurable list of common ports
- HTTP security-header and cookie-flag inspection
- TLS certificate details, protocol and expiry checks
- Basic technology fingerprint hints
- Optional NVD CVE keyword candidates (not confirmed vulnerabilities)
- Timestamped JSON and standalone HTML reports

## Requirements

- Android device
- Termux (prefer the current F-Droid or GitHub release; avoid obsolete Play Store builds)
- Internet connection

## Install on Termux

### 1. Install Termux packages

Open Termux and run:

```bash
pkg update && pkg upgrade -y
pkg install python git unzip -y
```

### 2. Get the project

Clone the public repository:

```bash
git clone https://github.com/YOUR-GITHUB-USERNAME/stany-nexus-scanner.git
cd stany-nexus-scanner
```

Or download the ZIP from GitHub, extract it, and `cd` into the extracted folder.

### 3. Install Python dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Run a scan

Replace `example.com` with a domain you own or have written permission to assess:

```bash
python stany_nexus_scanner.py example.com --authorized
```

### Optional commands

Scan only selected common ports:

```bash
python stany_nexus_scanner.py example.com --authorized --ports 80,443,8080,8443
```

Skip passive subdomain discovery:

```bash
python stany_nexus_scanner.py example.com --authorized --no-subdomains
```

Skip NVD keyword lookups:

```bash
python stany_nexus_scanner.py example.com --authorized --no-cve
```

Show help:

```bash
python stany_nexus_scanner.py --help
```

## Reports

Each run creates two files inside `reports/`:

- `stany_nexus_scanner_YYYYMMDD_HHMMSS.json`
- `stany_nexus_scanner_YYYYMMDD_HHMMSS.html`

Open the HTML report with your Android browser or inspect the JSON report in Termux.

## Safety and scope limits

- Assess only assets covered by your permission and rules of engagement.
- Certificate Transparency may reveal old, inactive, or third-party hostnames. Confirm each hostname is in scope before scanning it.
- TCP checks are sequential, low-rate connection checks; they do not exploit services.
- Technology fingerprints are hints and can be wrong.
- NVD keyword results are possible candidates, not proof that a product/version is affected. Verify the exact product, version, CPE, configuration and vendor advisory.
- No exploitation, credential attacks, brute force, stealth, persistence, or access-control bypass is implemented.

## Troubleshooting

**`ModuleNotFoundError`**  
Run `pip install -r requirements.txt` from the project directory.

**DNS or connection errors**  
Check internet access, DNS settings and whether the target allows connections from your network.

**NVD returns no CVEs**  
The scanner only queries clear product/version strings exposed in technology hints. No result does not mean the software is vulnerability-free.

## Open source

Released under the MIT License. Contributions are welcome. Please keep changes low-impact and preserve the authorization/scope safeguards.
