"""CSV report exporter with CSV Formula Injection (CWE-1236) sanitization."""

from __future__ import annotations

import csv
import io
from typing import Any

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula triggers in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return f"'{text}"
    return text


def generate_csv_report_bytes(scan_detail: dict[str, Any]) -> bytes:
    """Export findings (or open ports when no findings exist) as safe UTF-8 CSV."""
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    writer.writerow(
        [
            "Scan ID",
            "Scan Type",
            "Target",
            "Timestamp",
            "Host IP",
            "Port",
            "Protocol",
            "Service",
            "Detected Version",
            "Finding Title",
            "Severity",
            "Confidence",
            "CVE ID",
            "CVSS Score",
            "Severity Reason",
            "Evidence",
            "Issue Meaning",
            "Why Dangerous",
            "Potential Impact",
            "Remediation Steps",
            "Verification Steps",
        ]
    )

    vulns = scan_detail.get("vulnerabilities") or []
    if vulns:
        for v in vulns:
            writer.writerow(
                [
                    sanitize_csv_cell(scan_detail["id"]),
                    sanitize_csv_cell(scan_detail["scan_type"]),
                    sanitize_csv_cell(scan_detail["normalized_target"]),
                    sanitize_csv_cell(scan_detail.get("started_at", "")),
                    sanitize_csv_cell(v.get("ip_address", "")),
                    sanitize_csv_cell(v.get("port_number", "")),
                    sanitize_csv_cell(v.get("protocol", "")),
                    sanitize_csv_cell(v.get("service_name", "")),
                    sanitize_csv_cell(v.get("detected_version", "")),
                    sanitize_csv_cell(v.get("title", "")),
                    sanitize_csv_cell(v.get("severity", "")),
                    sanitize_csv_cell(v.get("confidence", "")),
                    sanitize_csv_cell(v.get("cve_id", "")),
                    sanitize_csv_cell(v.get("cvss_score", "")),
                    sanitize_csv_cell(v.get("severity_reason", "")),
                    sanitize_csv_cell(v.get("evidence", "")),
                    sanitize_csv_cell(v.get("issue_meaning", "")),
                    sanitize_csv_cell(v.get("why_dangerous", "")),
                    sanitize_csv_cell(v.get("potential_impact", "")),
                    sanitize_csv_cell(v.get("remediation_steps", "")),
                    sanitize_csv_cell(v.get("verification_steps", "")),
                ]
            )
    else:
        for p in scan_detail.get("ports") or []:
            writer.writerow(
                [
                    sanitize_csv_cell(scan_detail["id"]),
                    sanitize_csv_cell(scan_detail["scan_type"]),
                    sanitize_csv_cell(scan_detail["normalized_target"]),
                    sanitize_csv_cell(scan_detail.get("started_at", "")),
                    sanitize_csv_cell(p.get("ip_address", "")),
                    sanitize_csv_cell(p.get("port_number", "")),
                    sanitize_csv_cell(p.get("protocol", "")),
                    sanitize_csv_cell(p.get("service_name", "")),
                    sanitize_csv_cell(f"{p.get('product', '')} {p.get('version', '')}".strip()),
                    sanitize_csv_cell(f"Port {p.get('state', '')}"),
                    sanitize_csv_cell("Informational"),
                    sanitize_csv_cell("Port Scan Observation"),
                    "",
                    "",
                    "Port scan observation only.",
                    sanitize_csv_cell(p.get("banner") or p.get("extra_info") or ""),
                    sanitize_csv_cell(p.get("risk_note", "")),
                    "",
                    "",
                    "",
                    "",
                ]
            )

    return output.getvalue().encode("utf-8-sig")
