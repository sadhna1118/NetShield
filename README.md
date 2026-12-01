# NetShield – Network Vulnerability Assessment & Penetration Testing (Network VAPT)

[![Live Preview](https://img.shields.io/badge/Live%20Preview-Open%20NetShield%20SOC-06b6d4?style=for-the-badge&logo=render&logoColor=white)](https://netshield-o7f8.onrender.com)

> **Live Demo:** [**Launch NetShield SOC Dashboard**](https://netshield-o7f8.onrender.com)
> *(Deployed in **Cloud Sandbox Mode** locked strictly to `127.0.0.1` so public visitors can safely test live self-auditing without probing external or cloud internal networks. On Render's free tier, the first visit may take ~30–50s if the instance is waking from idle sleep.)*

**NetShield** is a defensive, security-hardened Network Vulnerability Assessment platform built for authorized localhost and isolated lab environments. It integrates **Nmap / python-nmap**, a **pure-Python safe TCP fallback**, **NVD CVE API v2.0 + curated CVE rules**, **SQLite**, **Flask + Waitress**, an **interactive dark SOC dashboard**, and **PDF / CSV vulnerability reporting**.

> **Ethical Usage Notice:** NetShield is strictly restricted to `localhost` (`127.0.0.0/8`) and RFC1918 private lab networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, max `/24`) in local lab mode, and strictly to `127.0.0.1` in Cloud Sandbox Mode. Public IPs, external domains, cloud metadata ranges (`169.254.0.0/16`), and destructive exploit modules are blocked by design.

---

## How NetShield Works (Step-by-Step Working Mechanism)

1. **Authorization & Zero-Trust Scope Gate (`scanner/validators.py`):**
   - Before running any scan, the operator must check the explicit authorization box (`authorization_confirmed`).
   - Target input is stripped of shell/flag characters, parsed with Python `ipaddress.IPv4Network`, and checked against strict allowlists (`127.0.0.1` only in Cloud Sandbox Mode; loopback + RFC1918 up to `/24` in local lab mode). Public IPs, URLs, and `169.254.0.0/16` metadata addresses are blocked and logged as `TARGET_BLOCKED`.
2. **Thread-Safe Orchestration (`scanner/orchestrator.py`):**
   - A mutex lock (`_SCAN_EXECUTION_LOCK`) and per-IP sliding-window rate limiter prevent overlapping scans or scan-flood abuse.
3. **Module 1 – Network Discovery (`scanner/network_discovery.py`):**
   - Runs `nmap -sn` (or bounded safe TCP reachability probes if Nmap CLI is unavailable) to detect live hosts, hostnames, MAC/vendor info, and round-trip latency.
4. **Module 2 – Port Scanning (`scanner/port_scanner.py`):**
   - Runs non-privileged TCP Connect scans (`nmap -sT -Pn` or socket connect fallback) to classify ports as `open`, `closed`, or `filtered` and tags exposure categories (Web, Remote Admin, Database, Legacy Plaintext).
5. **Module 3 – Service & Version Detection (`scanner/service_detection.py`):**
   - Uses `nmap -sV` (or passive greeting / minimal HTTP `HEAD` banner reading) to identify running services, product names, and version numbers.
6. **Modules 4, 5 & 8 – Evidence-First Vulnerability & Remediation Engine (`scanner/vulnerability_assessment.py`):**
   - **Never marks a port vulnerable just because it is open.**
   - Separates findings into three confidence tiers:
     - **Confirmed Misconfiguration:** Verified unencrypted legacy protocols (e.g., Telnet or cleartext FTP confirmed by banner/probe).
     - **Potential Risk (Version Match):** Matched only when **both** concrete `product` and `version` match curated CVE ranges or NVD API v2.0 entries (cached in SQLite).
     - **Informational:** Open ports without confirmed misconfiguration or CVE version matches.
   - Assigns severity (`Critical`, `High`, `Medium`, `Low`, `Informational`) with explicit justification and a 5-part remediation playbook (meaning, danger, impact, fix steps, verification steps).
7. **SOC Dashboard & Hardened Exports (`app.py`, `templates/`, `reports/`):**
   - Stores results in SQLite via parameterized queries, visualizes severity and top open ports on interactive HTML5 Canvas charts, and exports XML-escaped ReportLab **PDF reports** and CWE-1236 formula-safe **CSV files**.

---

## Architecture Diagram

```mermaid
flowchart LR
    U["Authorized Operator (Web SOC UI)"] --> W["Flask / Waitress WSGI + ProxyFix"]
    W --> V["Zero-Trust Validator (Allowlist + CSRF + Rate Limit + Auth Gate)"]
    V --> O["Scan Orchestrator (Mutex + Audit Logger)"]
    O --> M1["Module 1: Network Discovery"]
    O --> M2["Module 2: Port Scanner"]
    O --> M3["Module 3: Service Detection"]
    M1 & M2 & M3 --> N["Nmap CLI (python-nmap) / Python TCP Fallback"]
    M3 --> M4["Module 4 & 5: CVE & Risk Engine (NVD API v2.0 + Local Cache)"]
    M4 --> DB["SQLite (Parameterized Queries)"]
    DB --> R["Module 7: ReportLab PDF & CWE-1236 Safe CSV"]
    DB --> W
```

---

## Core Modules

1. **Network Discovery (`scanner/network_discovery.py`)** – Identifies live devices, hostnames, MAC/vendor metadata, and round-trip latency.
2. **Port Scanner (`scanner/port_scanner.py`)** – Classifies `open`, `closed`, and `filtered` ports with exposure categories.
3. **Service Detection (`scanner/service_detection.py`)** – Fingerprints running services, product names, versions, and banner evidence.
4. **Vulnerability Assessment (`scanner/vulnerability_assessment.py`)** – Maps verified product + version pairs to curated CVEs and NVD API v2.0 (never flags a port vulnerable merely because it is open).
5. **Risk Classification & Remediation** – Classifies findings (`Critical`, `High`, `Medium`, `Low`, `Informational`), states confidence (`Confirmed Misconfiguration` vs `Potential Risk (Version Match)` vs `Informational`), and provides 5-part remediation & verification steps.
6. **Dark SOC Dashboard (`templates/`, `static/`)** – 8-page dashboard with interactive HTML5 Canvas charts, live table filters, scan history, and audit log viewer.
7. **PDF & CSV Reporting (`reports/`)** – Professional multi-section ReportLab PDF reports and formula-injection-safe CSV exports.

---

## Security Hardening Controls

- **Target Allowlist & SSRF Protection:** Strict IPv4 parsing blocking public IPs, URLs, external hostnames, `0.0.0.0/8`, `169.254.0.0/16`, and oversized CIDRs.
- **No Shell Execution:** Zero `shell=True`, strict character allowlists, and fixed internal Nmap flag profiles.
- **Web App Hardening:** Session-bound HMAC CSRF tokens, `Origin`/`Referer` validation, sliding-window rate limiting (`429`), strict `Content-Security-Policy` (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, Jinja2 autoescaping, and zero `innerHTML` on untrusted banners.
- **Database & Export Safety:** Parameterized SQLite queries, CWE-117 log sanitization, ReportLab XML escaping, and CWE-1236 CSV formula escaping.

---

## Quick Start (Windows 11 PowerShell)

```powershell
cd "C:\path\to\NetShield"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Optional but recommended for full Nmap -sV fingerprinting:
winget install --id Insecure.Nmap -e

# Run automated verification suite:
python -m pytest -v

# Start hardened WSGI server (http://127.0.0.1:5000):
python serve.py
```

---

## Free Cloud Deployment (Render.com)

NetShield includes a hardened [Dockerfile](Dockerfile) (non-root container with Nmap preinstalled) and [render.yaml](render.yaml) Blueprint for free-tier deployment on Render:

- **Cloud Sandbox Safety:** `NETSHIELD_PUBLIC_MODE=1` locks scanning strictly to `127.0.0.1` / `localhost` so public visitors cannot scan cloud provider internal networks (`10/8`, `172.16/12`, `192.168/16`), disables scan deletion, and seeds a safe sample baseline on startup.
- **Reverse Proxy Hardening:** `NETSHIELD_TRUST_PROXY=1` enables Werkzeug `ProxyFix` for accurate per-client rate limiting and HTTPS `Origin` / `Referer` validation.
- **Health Check:** `/healthz` returns HTTP `200`.

See [documentation/installation.md](documentation/installation.md) and [documentation/methodology.md](documentation/methodology.md) for detailed instructions.

---

## Resume-Ready Project Description

> **NetShield – Network Vulnerability Assessment & Penetration Testing Platform (Python, Flask, Nmap, SQLite, ReportLab)**
> - Built a modular defensive Network VAPT platform capable of authorized host discovery, TCP port state analysis, service/version fingerprinting, and automated CVE intelligence mapping via NVD API v2.0 with local SQLite caching.
> - Engineered a strict zero-trust validation layer enforcing RFC1918/loopback target allowlisting, SSRF/cloud-metadata blocking, command-injection prevention, CSRF protection, strict CSP headers, and CWE-1236-safe CSV/PDF reporting.
> - Designed a multi-page dark SOC dashboard with interactive HTML5 Canvas telemetry charts, confidence-separated risk scoring (`Confirmed Misconfiguration` vs `Potential Risk`), and 5-part remediation playbooks verified by 38 automated `pytest` security and integration tests.

---

## Interview Questions & Answers

1. **Q: Why should a VAPT tool never mark a port vulnerable just because it is open?**
   **A:** An open port only indicates an active listener (attack surface), not a confirmed flaw. False positives waste engineering time. NetShield separates `Informational` port exposure from `Confirmed Misconfiguration` (e.g., verified plaintext Telnet/FTP banner) and `Potential Risk (Version Match)` (concrete product + version matched against NVD/curated CVEs, reminding analysts to verify OS vendor backports).
2. **Q: How does NetShield prevent Command Injection and SSRF when wrapping Nmap?**
   **A:** User targets are restricted to `[a-zA-Z0-9./]` without leading flags, parsed via Python's `ipaddress.IPv4Network`, checked against explicit loopback/RFC1918 allowlists and SSRF-blocked ranges (`169.254.0.0/16`, `0.0.0.0/8`), and passed to `python-nmap` without `shell=True` using strictly internal flag profiles.
3. **Q: Why is `Content-Security-Policy: script-src 'self'` combined with zero `innerHTML` important in a scanner UI?**
   **A:** A scanned target's service banner (such as an HTTP `Server` header) is untrusted external input. If rendered unsafely, a malicious banner containing `<script>` could trigger Stored XSS in the SOC analyst's browser. Jinja2 autoescaping, DOM `textContent`, ReportLab XML escaping, and strict CSP prevent banner-based XSS.
4. **Q: What is CSV Formula Injection (CWE-1236) and how does NetShield stop it?**
   **A:** If a captured service banner starts with `=`, `+`, `-`, or `@`, opening the CSV in Excel can execute spreadsheet formulas. NetShield prefixes leading formula characters with a single quote (`'`) before exporting.
