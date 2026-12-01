"""Database repository functions using strictly parameterized SQL queries."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import config
from database.db import db_session

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Informational")


def utc_now_iso() -> str:
    """Return current UTC timestamp in clean ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _sanitize_log_text(value: str | None, max_len: int = 400) -> str:
    """Strip CR/LF control characters to prevent log injection (CWE-117)."""
    if not value:
        return ""
    cleaned = value.replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return cleaned[:max_len]


def _get_file_audit_logger() -> logging.Logger:
    logger = logging.getLogger("netshield.audit")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    logger.propagate = False
    log_path = Path(config.AUDIT_LOG_PATH)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        log_path, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
    )
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger


def record_audit_event(
    event_type: str,
    message: str,
    target: str = "",
    actor: str = "local-operator",
    db_path: str | Path | None = None,
) -> None:
    """Persist security and scan audit trail in SQLite and rotating log file."""
    safe_event = _sanitize_log_text(event_type, 64)
    safe_target = _sanitize_log_text(target, 128)
    safe_message = _sanitize_log_text(message, 500)
    safe_actor = _sanitize_log_text(actor, 64) or "local-operator"
    timestamp = utc_now_iso()

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, event_type, target, message, actor)
            VALUES (?, ?, ?, ?, ?)
            """,
            (timestamp, safe_event, safe_target, safe_message, safe_actor),
        )

    _get_file_audit_logger().info(
        "event=%s actor=%s target=%s msg=%s",
        safe_event,
        safe_actor,
        safe_target or "-",
        safe_message,
    )


def create_scan_record(
    *,
    scan_type: str,
    target_input: str,
    normalized_target: str,
    scope_label: str,
    port_spec: str,
    engine_used: str,
    authorization_confirmed: bool,
    authorized_by: str = "local-operator",
    db_path: str | Path | None = None,
) -> int:
    """Insert a new scan record and return its integer ID."""
    started_at = utc_now_iso()
    with db_session(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                scan_type, target_input, normalized_target, scope_label,
                port_spec, engine_used, authorization_confirmed, authorized_by,
                status, started_at, summary_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, '{}')
            """,
            (
                scan_type,
                target_input,
                normalized_target,
                scope_label,
                port_spec,
                engine_used,
                1 if authorization_confirmed else 0,
                _sanitize_log_text(authorized_by, 64) or "local-operator",
                started_at,
            ),
        )
        return int(cursor.lastrowid)


def complete_scan_record(
    scan_id: int,
    *,
    status: str,
    summary: dict[str, Any],
    error_message: str = "",
    db_path: str | Path | None = None,
) -> None:
    """Mark a scan completed or failed and store its summary counts."""
    with db_session(db_path) as conn:
        conn.execute(
            """
            UPDATE scans
            SET status = ?, completed_at = ?, summary_json = ?, error_message = ?
            WHERE id = ?
            """,
            (
                status,
                utc_now_iso(),
                json.dumps(summary),
                error_message[:500] if error_message else None,
                scan_id,
            ),
        )


def save_scan_findings(
    scan_id: int,
    hosts: list[dict[str, Any]],
    ports: list[dict[str, Any]],
    vulnerabilities: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist discovered hosts, ports, and vulnerability findings atomically."""
    severity_counts = {sev: 0 for sev in SEVERITY_ORDER}
    open_ports_count = 0
    services_count = 0

    with db_session(db_path) as conn:
        host_id_by_ip: dict[str, int] = {}
        for host in hosts:
            cursor = conn.execute(
                """
                INSERT INTO hosts (
                    scan_id, ip_address, hostname, mac_address, vendor,
                    status, latency_ms, os_guess
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    host["ip_address"],
                    host.get("hostname", ""),
                    host.get("mac_address", ""),
                    host.get("vendor", ""),
                    host.get("status", "up"),
                    host.get("latency_ms"),
                    host.get("os_guess", ""),
                ),
            )
            host_id_by_ip[host["ip_address"]] = int(cursor.lastrowid)

        port_id_by_key: dict[tuple[str, int, str], int] = {}
        for port in ports:
            ip = port["ip_address"]
            host_id = host_id_by_ip.get(ip)
            if host_id is None:
                cursor = conn.execute(
                    """
                    INSERT INTO hosts (scan_id, ip_address, status)
                    VALUES (?, ?, 'up')
                    """,
                    (scan_id, ip),
                )
                host_id = int(cursor.lastrowid)
                host_id_by_ip[ip] = host_id

            if port.get("state") == "open":
                open_ports_count += 1
            if port.get("service_name") or port.get("product"):
                services_count += 1

            cursor = conn.execute(
                """
                INSERT INTO ports (
                    scan_id, host_id, ip_address, port_number, protocol, state,
                    service_name, product, version, extra_info, banner,
                    exposure_category, risk_note
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    host_id,
                    ip,
                    int(port["port_number"]),
                    port.get("protocol", "tcp"),
                    port.get("state", "open"),
                    port.get("service_name", ""),
                    port.get("product", ""),
                    port.get("version", ""),
                    port.get("extra_info", ""),
                    port.get("banner", "")[:300],
                    port.get("exposure_category", "General"),
                    port.get("risk_note", ""),
                ),
            )
            port_key = (ip, int(port["port_number"]), port.get("protocol", "tcp"))
            port_id_by_key[port_key] = int(cursor.lastrowid)

        for vuln in vulnerabilities:
            sev = vuln.get("severity", "Informational")
            if sev not in severity_counts:
                sev = "Informational"
            severity_counts[sev] += 1

            ip = vuln["ip_address"]
            port_num = vuln.get("port_number")
            proto = vuln.get("protocol", "tcp")
            host_id = host_id_by_ip.get(ip)
            port_id = (
                port_id_by_key.get((ip, int(port_num), proto))
                if port_num is not None
                else None
            )

            conn.execute(
                """
                INSERT INTO vulnerabilities (
                    scan_id, host_id, port_id, ip_address, port_number, protocol,
                    service_name, detected_version, title, cve_id, cvss_score,
                    severity, confidence, severity_reason, evidence,
                    issue_meaning, why_dangerous, potential_impact,
                    remediation_steps, verification_steps, reference_url
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    host_id,
                    port_id,
                    ip,
                    int(port_num) if port_num is not None else None,
                    proto,
                    vuln.get("service_name", ""),
                    vuln.get("detected_version", ""),
                    vuln["title"],
                    vuln.get("cve_id", ""),
                    vuln.get("cvss_score"),
                    sev,
                    vuln.get("confidence", "Informational"),
                    vuln["severity_reason"],
                    vuln["evidence"],
                    vuln["issue_meaning"],
                    vuln["why_dangerous"],
                    vuln["potential_impact"],
                    vuln["remediation_steps"],
                    vuln["verification_steps"],
                    vuln.get("reference_url", ""),
                ),
            )

    summary = {
        "total_hosts": len(host_id_by_ip),
        "active_hosts": sum(1 for h in hosts if h.get("status") == "up"),
        "open_ports": open_ports_count,
        "total_ports_checked": len(ports),
        "services_detected": services_count,
        "total_findings": len(vulnerabilities),
        "actionable_findings": sum(
            severity_counts[s] for s in ("Critical", "High", "Medium", "Low")
        ),
        "severity_counts": severity_counts,
    }
    return summary


def list_scans(limit: int = 50, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Fetch scan history ordered newest-first."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    results = []
    for row in rows:
        item = dict(row)
        try:
            item["summary"] = json.loads(item.get("summary_json") or "{}")
        except json.JSONDecodeError:
            item["summary"] = {}
        results.append(item)
    return results


def get_scan_detail(
    scan_id: int, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Return full details for a single scan including hosts, ports, and findings."""
    with db_session(db_path) as conn:
        scan_row = conn.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if not scan_row:
            return None

        hosts = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM hosts WHERE scan_id = ? ORDER BY ip_address",
                (scan_id,),
            ).fetchall()
        ]
        ports = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM ports WHERE scan_id = ? ORDER BY ip_address, port_number",
                (scan_id,),
            ).fetchall()
        ]
        vulnerabilities = [
            dict(r)
            for r in conn.execute(
                """
                SELECT * FROM vulnerabilities
                WHERE scan_id = ?
                ORDER BY CASE severity
                    WHEN 'Critical' THEN 1
                    WHEN 'High' THEN 2
                    WHEN 'Medium' THEN 3
                    WHEN 'Low' THEN 4
                    ELSE 5
                END, port_number
                """,
                (scan_id,),
            ).fetchall()
        ]

    scan = dict(scan_row)
    try:
        scan["summary"] = json.loads(scan.get("summary_json") or "{}")
    except json.JSONDecodeError:
        scan["summary"] = {}
    scan["hosts"] = hosts
    scan["ports"] = ports
    scan["vulnerabilities"] = vulnerabilities
    return scan


def get_dashboard_metrics(
    scan_id: int | None = None, db_path: str | Path | None = None
) -> dict[str, Any]:
    """Aggregate dashboard metrics across the selected or latest completed scan."""
    scans = list_scans(limit=25, db_path=db_path)
    selected_scan = None

    if scan_id is not None:
        selected_scan = get_scan_detail(scan_id, db_path=db_path)
    else:
        for s in scans:
            if s["status"] == "completed":
                selected_scan = get_scan_detail(s["id"], db_path=db_path)
                break
        if selected_scan is None and scans:
            selected_scan = get_scan_detail(scans[0]["id"], db_path=db_path)

    with db_session(db_path) as conn:
        audit_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 12"
            ).fetchall()
        ]

    if selected_scan:
        summary = selected_scan.get("summary") or {}
        severity_counts = summary.get(
            "severity_counts", {sev: 0 for sev in SEVERITY_ORDER}
        )
        port_counts: dict[str, int] = {}
        for port in selected_scan.get("ports", []):
            if port.get("state") == "open":
                label = f"{port['port_number']}/{port['protocol']} ({port.get('service_name') or 'unknown'})"
                port_counts[label] = port_counts.get(label, 0) + 1
        top_ports = sorted(port_counts.items(), key=lambda x: (-x[1], x[0]))[:8]
    else:
        summary = {
            "total_hosts": 0,
            "active_hosts": 0,
            "open_ports": 0,
            "services_detected": 0,
            "total_findings": 0,
            "actionable_findings": 0,
            "severity_counts": {sev: 0 for sev in SEVERITY_ORDER},
        }
        severity_counts = summary["severity_counts"]
        top_ports = []

    return {
        "selected_scan": selected_scan,
        "scans": scans,
        "summary": summary,
        "severity_counts": severity_counts,
        "top_ports": [{"label": lbl, "count": cnt} for lbl, cnt in top_ports],
        "audit_logs": audit_rows,
    }


def delete_scan_record(scan_id: int, db_path: str | Path | None = None) -> bool:
    """Delete a scan and cascading findings by integer ID."""
    with db_session(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0


def get_cached_cve(
    cache_key: str, max_age_hours: int = 24, db_path: str | Path | None = None
) -> list[dict[str, Any]] | None:
    """Return cached NVD CVE records if fresh."""
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT payload_json, cached_at FROM cve_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if not row:
            return None
        try:
            cached_dt = datetime.strptime(
                row["cached_at"], "%Y-%m-%d %H:%M:%S UTC"
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            return None
        age_hours = (datetime.now(timezone.utc) - cached_dt).total_seconds() / 3600.0
        if age_hours > max_age_hours:
            return None
        return json.loads(row["payload_json"])


def set_cached_cve(
    cache_key: str, payload: list[dict[str, Any]], db_path: str | Path | None = None
) -> None:
    """Store NVD CVE lookup results in SQLite cache."""
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO cve_cache (cache_key, payload_json, cached_at)
            VALUES (?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                payload_json = excluded.payload_json,
                cached_at = excluded.cached_at
            """,
            (cache_key, json.dumps(payload), utc_now_iso()),
        )
