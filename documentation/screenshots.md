# NetShield Visual Walkthrough & Lab Verification Checklist

Once NetShield is running on `http://127.0.0.1:5000`, you can capture portfolio screenshots across the 8 SOC pages:

1. **Dashboard (`/`)** – Shows KPI cards, Severity Donut Chart, Top Open Ports Bar Chart, Recent Scan History, and Security Audit Log.
2. **Network Discovery (`/discovery`)** – Displays active hosts discovered in the authorized localhost or RFC1918 lab range.
3. **Port Scanner (`/ports`)** – Shows `open`, `closed`, and `filtered` ports alongside exposure categories.
4. **Service Detection (`/services`)** – Shows identified service names, products, versions, and banner evidence.
5. **Vulnerability Assessment (`/vulnerabilities`)** – Shows severity badges (`Critical` to `Informational`), confidence labels (`Confirmed Misconfiguration` vs `Potential Risk (Version Match)`), CVE references, and expandable 5-part remediation steps.
6. **Scan History (`/history`)** – Lists authorized scans and blocked target attempts in the Security Audit Log.
7. **Reports (`/reports`)** – Downloads the multi-section ReportLab PDF VAPT Report and CWE-1236-safe CSV Export.
8. **About Project (`/about`)** – Displays ethical scope charter, security hardening checklist, and Windows Nmap installation status.
