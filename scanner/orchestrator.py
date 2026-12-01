"""Scan orchestration service enforcing concurrency limits, validation, and audit logs."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import config
from database.models import (
    complete_scan_record,
    create_scan_record,
    get_scan_detail,
    record_audit_event,
    save_scan_findings,
)
from scanner.network_discovery import discover_hosts
from scanner.port_scanner import scan_ports
from scanner.service_detection import detect_services
from scanner.validators import (
    ValidationError,
    require_authorization,
    validate_port_spec,
    validate_scan_type,
    validate_target,
)
from scanner.vulnerability_assessment import assess_vulnerabilities

_SCAN_EXECUTION_LOCK = threading.Lock()


class ScanBusyError(RuntimeError):
    """Raised when another scan is already running."""


def execute_authorized_scan(
    *,
    raw_target: str | None,
    raw_ports: str | None,
    scan_type: str | None,
    authorization_confirmed: object,
    enable_nvd_lookup: bool = config.ENABLE_NVD_LOOKUP_DEFAULT,
    public_demo_mode: bool | None = None,
    actor: str = "local-operator",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Validate inputs, execute the requested VAPT workflow, and persist results."""
    try:
        require_authorization(authorization_confirmed)
        validated_type = validate_scan_type(scan_type)
        target_spec = validate_target(raw_target, public_demo_mode=public_demo_mode)
        port_spec = validate_port_spec(raw_ports)
    except ValidationError as exc:
        record_audit_event(
            "TARGET_BLOCKED",
            f"Rejected scan request: {exc}",
            target=str(raw_target or ""),
            actor=actor,
            db_path=db_path,
        )
        raise

    if not _SCAN_EXECUTION_LOCK.acquire(blocking=False):
        raise ScanBusyError(
            "Another NetShield scan is currently in progress. Please wait for it to finish."
        )

    scan_id: int | None = None
    try:
        hosts: list[dict[str, Any]] = []
        ports: list[dict[str, Any]] = []
        vulns: list[dict[str, Any]] = []

        # Create initial scan record (engine updated once scan executes).
        scan_id = create_scan_record(
            scan_type=validated_type,
            target_input=target_spec.raw_input,
            normalized_target=target_spec.normalized_target,
            scope_label=target_spec.scope_label,
            port_spec=port_spec.raw_input,
            engine_used="pending",
            authorization_confirmed=True,
            authorized_by=actor,
            db_path=db_path,
        )
        record_audit_event(
            "SCAN_STARTED",
            f"Started {validated_type} scan on {target_spec.normalized_target} ({target_spec.scope_label}).",
            target=target_spec.normalized_target,
            actor=actor,
            db_path=db_path,
        )

        if validated_type == "discovery":
            hosts, engine_used = discover_hosts(target_spec)
        elif validated_type == "port_scan":
            hosts, ports, engine_used = scan_ports(target_spec, port_spec)
        elif validated_type == "service_detection":
            hosts, ports, engine_used = detect_services(target_spec, port_spec)
        else:  # full_vapt
            hosts, ports, engine_used = detect_services(target_spec, port_spec)
            vulns = assess_vulnerabilities(
                ports,
                enable_nvd_lookup=enable_nvd_lookup,
                db_path=db_path,
            )

        # Update actual engine used on scan record.
        from database.db import db_session

        with db_session(db_path) as conn:
            conn.execute(
                "UPDATE scans SET engine_used = ? WHERE id = ?",
                (engine_used, scan_id),
            )

        summary = save_scan_findings(scan_id, hosts, ports, vulns, db_path=db_path)
        summary["engine_used"] = engine_used
        summary["nvd_lookup_enabled"] = bool(enable_nvd_lookup)
        complete_scan_record(
            scan_id, status="completed", summary=summary, db_path=db_path
        )
        record_audit_event(
            "SCAN_COMPLETED",
            (
                f"Completed scan #{scan_id} ({validated_type}) via {engine_used}: "
                f"{summary['active_hosts']} hosts, {summary['open_ports']} open ports, "
                f"{summary['actionable_findings']} actionable findings."
            ),
            target=target_spec.normalized_target,
            actor=actor,
            db_path=db_path,
        )
        detail = get_scan_detail(scan_id, db_path=db_path)
        assert detail is not None
        return detail
    except Exception as exc:
        if scan_id is not None:
            complete_scan_record(
                scan_id,
                status="failed",
                summary={},
                error_message="Scan execution encountered a safe error; check audit log.",
                db_path=db_path,
            )
        record_audit_event(
            "SCAN_FAILED",
            f"Scan #{scan_id or '-'} failed: {type(exc).__name__}",
            target=target_spec.normalized_target,
            actor=actor,
            db_path=db_path,
        )
        raise
    finally:
        _SCAN_EXECUTION_LOCK.release()
