# NetShield Network VAPT Methodology & Security Architecture

## 1. Ethical Rules & Scope Enforcement

NetShield strictly enforces authorized, non-destructive security assessment:
1. **Explicit Authorization Gate:** Every scan requires an explicit confirmation flag (`authorization_confirmed`).
2. **Allowlist-Only Targets:** Only `localhost` (`127.0.0.0/8`) and RFC1918 private lab ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) up to `/24` (max 256 hosts) are accepted.
3. **SSRF & Special-Range Blocking:** Public routable IPs, external domains/URLs, `0.0.0.0/8`, `100.64.0.0/10`, `169.254.0.0/16` (cloud metadata), and multicast ranges are blocked before any socket or Nmap process is invoked.
4. **Zero Exploitation:** NetShield never runs Metasploit exploit modules, brute-force attacks, or destructive Nmap NSE scripts.

## 2. Four-Stage Assessment Pipeline

1. **Module 1 – Network Discovery (`scanner/network_discovery.py`)**
   - Identifies reachable lab hosts (`nmap -sn` or bounded TCP probe fallback), hostnames, and MAC/vendor metadata.
2. **Module 2 – Port Scanning (`scanner/port_scanner.py`)**
   - Enumerates `open`, `closed`, and `filtered` TCP states (`nmap -sT -Pn` or socket connect fallback) and maps ports into exposure categories (Remote Admin, Web, Database, File Sharing, Plaintext Legacy).
3. **Module 3 – Service & Version Detection (`scanner/service_detection.py`)**
   - Uses `nmap -sV --version-intensity 5` (or non-intrusive greeting / HTTP `HEAD` banner parsing) to identify service product and version strings.
4. **Module 4, 5 & 8 – Vulnerability Assessment, Risk Classification & Remediation (`scanner/vulnerability_assessment.py`)**
   - **Confirmed Misconfiguration:** Flagged only when verified service/banner evidence proves unencrypted legacy services (e.g., Telnet, cleartext FTP) or non-loopback unencrypted HTTP exposure.
   - **Potential Risk (Version Match):** Flagged only when **both** product and concrete version match curated version boundaries or NVD CVE API v2.0 entries (with local SQLite caching).
   - **Informational:** Open ports without confirmed misconfigurations or CVE version matches are strictly labeled Informational so port exposure is never falsely presented as a confirmed vulnerability.

## 3. Application Hardening (Defense-in-Depth)

No software is literally "100% hackproof", so NetShield applies defense-in-depth across every layer:
- **Command Injection Prevention:** Zero `shell=True`; strict target/port regex + `ipaddress` parsing; predefined Nmap argument profiles only.
- **SQL Injection Prevention:** 100% parameterized SQLite queries (`?`) with `PRAGMA foreign_keys = ON`.
- **CSRF & XSS Defense:** Per-session HMAC-compared CSRF tokens on all state-changing endpoints, Jinja2 autoescaping, zero `innerHTML` on untrusted banners, and strict `Content-Security-Policy` (`default-src 'self'`).
- **Export Hardening:** CSV Formula Injection neutralization (CWE-1236) and XML character escaping in ReportLab PDF generation.
- **Audit Logging:** Rotating file log (`logs/netshield_audit.log`) and SQLite `audit_logs` table with CR/LF log-injection stripping (CWE-117).
