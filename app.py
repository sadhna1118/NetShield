"""NetShield – Authorized Network VAPT Flask Application."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from database.db import init_db
from database.models import (
    complete_scan_record,
    create_scan_record,
    delete_scan_record,
    get_dashboard_metrics,
    get_scan_detail,
    list_scans,
    record_audit_event,
    save_scan_findings,
)
from reports.csv_exporter import generate_csv_report_bytes
from reports.pdf_generator import generate_pdf_report_bytes
from scanner.nmap_helper import get_nmap_status
from scanner.orchestrator import ScanBusyError, execute_authorized_scan
from scanner.validators import ValidationError

ALLOWED_SEVERITY_FILTERS = frozenset(
    {"ALL", "Critical", "High", "Medium", "Low", "Informational"}
)


def _get_or_create_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _validate_csrf_token() -> bool:
    expected = session.get("_csrf_token", "")
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if not provided and request.is_json:
        raw_json = request.get_json(silent=True)
        if isinstance(raw_json, dict):
            provided = str(raw_json.get("csrf_token", ""))
    return bool(expected and provided and hmac.compare_digest(expected, str(provided)))


def _is_same_origin() -> bool:
    """Defense-in-depth Origin/Referer check on state-changing requests."""
    origin = request.headers.get("Origin")
    target_host = urlparse(request.host_url)
    if origin:
        parsed_origin = urlparse(origin)
        return (
            parsed_origin.scheme == target_host.scheme
            and parsed_origin.netloc == target_host.netloc
        )
    referer = request.headers.get("Referer")
    if referer:
        parsed_ref = urlparse(referer)
        return (
            parsed_ref.scheme == target_host.scheme
            and parsed_ref.netloc == target_host.netloc
        )
    return True


def _parse_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "on", "yes"}
    return default


def _seed_public_demo_baseline(db_path: str) -> None:
    """Seed one transparent sample baseline scan when starting fresh in Public Demo Mode."""
    if list_scans(limit=1, db_path=db_path):
        return

    scan_id = create_scan_record(
        scan_type="full_vapt",
        target_input="127.0.0.1",
        normalized_target="127.0.0.1",
        scope_label="Sample Lab Baseline (Demo Mode)",
        port_spec="common",
        engine_used="demo_baseline",
        authorization_confirmed=True,
        authorized_by="demo-seed",
        db_path=db_path,
    )
    hosts = [
        {
            "ip_address": "127.0.0.1",
            "hostname": "demo-sandbox.local",
            "mac_address": "",
            "vendor": "Cloud Sandbox Loopback",
            "status": "up",
            "latency_ms": 0.3,
            "os_guess": "Linux Container",
        }
    ]
    ports = [
        {
            "ip_address": "127.0.0.1",
            "port_number": 22,
            "protocol": "tcp",
            "state": "open",
            "service_name": "ssh",
            "product": "OpenSSH",
            "version": "8.9p1",
            "extra_info": "demo-sample",
            "banner": "SSH-2.0-OpenSSH_8.9p1",
            "exposure_category": "Remote Administration",
            "risk_note": "SSH remote shell; verify patch status and key-based authentication.",
        },
        {
            "ip_address": "127.0.0.1",
            "port_number": 80,
            "protocol": "tcp",
            "state": "open",
            "service_name": "http",
            "product": "nginx",
            "version": "1.24.0",
            "extra_info": "demo-sample",
            "banner": "Server: nginx/1.24.0",
            "exposure_category": "Web Application",
            "risk_note": "Web service port; verify TLS configuration and server patch version.",
        },
        {
            "ip_address": "127.0.0.1",
            "port_number": 5000,
            "protocol": "tcp",
            "state": "open",
            "service_name": "http",
            "product": "NetShield",
            "version": "1.0.0",
            "extra_info": "demo-sample",
            "banner": "Server: NetShield",
            "exposure_category": "Web / Dev Service",
            "risk_note": "Active NetShield SOC web application listener.",
        },
    ]
    from scanner.vulnerability_assessment import assess_vulnerabilities

    vulns = assess_vulnerabilities(ports, enable_nvd_lookup=False, db_path=db_path)
    summary = save_scan_findings(scan_id, hosts, ports, vulns, db_path=db_path)
    summary["engine_used"] = "demo_baseline"
    complete_scan_record(scan_id, status="completed", summary=summary, db_path=db_path)
    record_audit_event(
        "DEMO_SEEDED",
        "Initialized sample lab baseline scan for Public Cloud Demo Mode.",
        target="127.0.0.1",
        actor="system",
        db_path=db_path,
    )


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the hardened NetShield Flask application."""
    app = Flask(__name__)
    app.config.from_object(config.Config)
    if test_config:
        app.config.update(test_config)

    if app.config.get("TRUST_PROXY"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    # Ensure runtime directories and SQLite tables exist.
    Path(app.config["DATABASE_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config["AUDIT_LOG_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    init_db(app.config["DATABASE_PATH"])

    if app.config.get("PUBLIC_DEMO_MODE") and not app.config.get("TESTING"):
        _seed_public_demo_baseline(app.config["DATABASE_PATH"])

    # Per-app sliding-window rate limiter state for scan endpoints.
    rate_lock = threading.Lock()
    scan_rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    def _check_scan_rate_limit() -> bool:
        limit = int(app.config.get("SCAN_RATE_LIMIT_COUNT", 15))
        window = int(app.config.get("SCAN_RATE_LIMIT_WINDOW_SEC", 60))
        if limit <= 0:
            return True
        client_key = request.remote_addr or "127.0.0.1"
        now = time.monotonic()
        with rate_lock:
            bucket = scan_rate_buckets[client_key]
            while bucket and (now - bucket[0]) > window:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        status = get_nmap_status()
        # Omit local filesystem path from template globals to avoid leaking OS usernames/dirs.
        safe_status = {
            "available": status["available"],
            "version": status["version"],
            "engine_label": status["engine_label"],
        }
        return {
            "app_name": app.config["APP_NAME"],
            "app_version": app.config["APP_VERSION"],
            "csrf_token": _get_or_create_csrf_token,
            "nmap_status": safe_status,
            "default_target": config.DEFAULT_TARGET,
            "public_demo_mode": bool(app.config.get("PUBLIC_DEMO_MODE", False)),
        }

    @app.before_request
    def enforce_csrf_and_origin() -> Any:
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if not _is_same_origin() or not _validate_csrf_token():
                record_audit_event(
                    "AUTH_REJECTED",
                    f"Blocked request failing CSRF/Origin check on {request.path}.",
                    db_path=app.config["DATABASE_PATH"],
                )
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Invalid or missing CSRF token or origin."}), 403
                abort(403)
        return None

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def _selected_scan_id() -> int | None:
        raw = request.args.get("scan_id", "").strip()
        if raw.isdigit():
            return int(raw)
        return None

    @app.get("/healthz")
    def healthz() -> tuple[Response, int]:
        return jsonify({"status": "ok"}), 200

    # ------------------------------------------------------------------
    # 8 Required UI Pages
    # ------------------------------------------------------------------
    @app.get("/")
    def dashboard() -> str:
        metrics = get_dashboard_metrics(
            scan_id=_selected_scan_id(), db_path=app.config["DATABASE_PATH"]
        )
        return render_template("dashboard.html", active_page="dashboard", metrics=metrics)

    @app.get("/discovery")
    def discovery_page() -> str:
        metrics = get_dashboard_metrics(
            scan_id=_selected_scan_id(), db_path=app.config["DATABASE_PATH"]
        )
        return render_template("discovery.html", active_page="discovery", metrics=metrics)

    @app.get("/ports")
    def ports_page() -> str:
        metrics = get_dashboard_metrics(
            scan_id=_selected_scan_id(), db_path=app.config["DATABASE_PATH"]
        )
        return render_template("ports.html", active_page="ports", metrics=metrics)

    @app.get("/services")
    def services_page() -> str:
        metrics = get_dashboard_metrics(
            scan_id=_selected_scan_id(), db_path=app.config["DATABASE_PATH"]
        )
        return render_template("services.html", active_page="services", metrics=metrics)

    @app.get("/vulnerabilities")
    def vulnerabilities_page() -> str:
        metrics = get_dashboard_metrics(
            scan_id=_selected_scan_id(), db_path=app.config["DATABASE_PATH"]
        )
        raw_filter = request.args.get("severity", "ALL").strip()
        severity_filter = raw_filter if raw_filter in ALLOWED_SEVERITY_FILTERS else "ALL"
        return render_template(
            "vulnerabilities.html",
            active_page="vulnerabilities",
            metrics=metrics,
            severity_filter=severity_filter,
        )

    @app.get("/history")
    def history_page() -> str:
        scans = list_scans(limit=100, db_path=app.config["DATABASE_PATH"])
        metrics = get_dashboard_metrics(db_path=app.config["DATABASE_PATH"])
        return render_template(
            "history.html",
            active_page="history",
            scans=scans,
            audit_logs=metrics["audit_logs"],
        )

    @app.get("/reports")
    def reports_page() -> str:
        scans = [
            s
            for s in list_scans(limit=50, db_path=app.config["DATABASE_PATH"])
            if s["status"] == "completed"
        ]
        selected_id = _selected_scan_id()
        selected_scan = None
        if selected_id:
            selected_scan = get_scan_detail(
                selected_id, db_path=app.config["DATABASE_PATH"]
            )
        elif scans:
            selected_scan = get_scan_detail(
                scans[0]["id"], db_path=app.config["DATABASE_PATH"]
            )
        return render_template(
            "reports.html",
            active_page="reports",
            scans=scans,
            selected_scan=selected_scan,
        )

    @app.get("/about")
    def about_page() -> str:
        return render_template("about.html", active_page="about")

    # ------------------------------------------------------------------
    # Scan Execution & API Endpoints
    # ------------------------------------------------------------------
    @app.post("/scan/run")
    def run_scan_form() -> Response:
        redirect_target = request.form.get("next_page", "dashboard")
        allowed_pages = {
            "dashboard",
            "discovery_page",
            "ports_page",
            "services_page",
            "vulnerabilities_page",
        }
        endpoint = redirect_target if redirect_target in allowed_pages else "dashboard"

        if not _check_scan_rate_limit():
            record_audit_event(
                "RATE_LIMIT_TRIGGERED",
                "Rate limit exceeded on HTML scan endpoint.",
                db_path=app.config["DATABASE_PATH"],
            )
            flash("Rate limit reached. Wait a few seconds before launching another scan.", "warning")
            return redirect(url_for(endpoint))

        try:
            detail = execute_authorized_scan(
                raw_target=request.form.get("target"),
                raw_ports=request.form.get("ports"),
                scan_type=request.form.get("scan_type"),
                authorization_confirmed=request.form.get("authorization_confirmed"),
                enable_nvd_lookup=request.form.get("enable_nvd") == "on",
                public_demo_mode=bool(app.config.get("PUBLIC_DEMO_MODE", False)),
                db_path=app.config["DATABASE_PATH"],
            )
            flash(
                f"Scan #{detail['id']} completed on {detail['normalized_target']} "
                f"({detail['summary'].get('open_ports', 0)} open ports, "
                f"{detail['summary'].get('actionable_findings', 0)} actionable findings).",
                "success",
            )
            return redirect(url_for(endpoint, scan_id=detail["id"]))
        except (ValidationError, ScanBusyError) as exc:
            flash(str(exc), "danger")
            return redirect(url_for(endpoint))
        except Exception:
            flash(
                "An internal error occurred during scanning. Details were recorded in the audit log.",
                "danger",
            )
            return redirect(url_for(endpoint))

    @app.post("/api/scan")
    def api_run_scan() -> tuple[Response, int] | Response:
        if not _check_scan_rate_limit():
            record_audit_event(
                "RATE_LIMIT_TRIGGERED",
                "Rate limit exceeded on API scan endpoint.",
                db_path=app.config["DATABASE_PATH"],
            )
            return jsonify({"status": "error", "error": "Rate limit exceeded. Please wait briefly."}), 429

        raw_json = request.get_json(silent=True)
        if not isinstance(raw_json, dict):
            return jsonify({"status": "error", "error": "Request body must be a JSON object."}), 400

        try:
            detail = execute_authorized_scan(
                raw_target=raw_json.get("target"),
                raw_ports=raw_json.get("ports"),
                scan_type=raw_json.get("scan_type"),
                authorization_confirmed=raw_json.get("authorization_confirmed"),
                enable_nvd_lookup=_parse_bool(raw_json.get("enable_nvd"), default=True),
                public_demo_mode=bool(app.config.get("PUBLIC_DEMO_MODE", False)),
                db_path=app.config["DATABASE_PATH"],
            )
            return jsonify({"status": "ok", "scan": detail}), 200
        except ValidationError as exc:
            return jsonify({"status": "error", "error": str(exc)}), 400
        except ScanBusyError as exc:
            return jsonify({"status": "error", "error": str(exc)}), 409
        except Exception:
            return (
                jsonify(
                    {
                        "status": "error",
                        "error": "Scan execution failed safely. Check audit logs.",
                    }
                ),
                500,
            )

    @app.get("/api/metrics")
    def api_metrics() -> Response:
        metrics = get_dashboard_metrics(
            scan_id=_selected_scan_id(), db_path=app.config["DATABASE_PATH"]
        )
        selected = metrics["selected_scan"]
        return jsonify(
            {
                "scan_id": selected["id"] if selected else None,
                "summary": metrics["summary"],
                "severity_counts": metrics["severity_counts"],
                "top_ports": metrics["top_ports"],
            }
        )

    @app.post("/history/<int:scan_id>/delete")
    def delete_scan(scan_id: int) -> Response:
        if app.config.get("PUBLIC_DEMO_MODE"):
            record_audit_event(
                "DELETE_BLOCKED",
                f"Blocked deletion of scan #{scan_id} in Public Demo Mode.",
                db_path=app.config["DATABASE_PATH"],
            )
            flash("Deleting scan history is disabled in Public Cloud Demo Mode.", "warning")
            return redirect(url_for("history_page"))

        deleted = delete_scan_record(scan_id, db_path=app.config["DATABASE_PATH"])
        if deleted:
            record_audit_event(
                "SCAN_DELETED",
                f"Deleted scan record #{scan_id}.",
                db_path=app.config["DATABASE_PATH"],
            )
            flash(f"Scan #{scan_id} removed from history.", "info")
        else:
            flash(f"Scan #{scan_id} was not found.", "warning")
        return redirect(url_for("history_page"))

    @app.get("/reports/<int:scan_id>/pdf")
    def download_pdf_report(scan_id: int) -> Response:
        scan_detail = get_scan_detail(scan_id, db_path=app.config["DATABASE_PATH"])
        if not scan_detail:
            abort(404)
        pdf_bytes = generate_pdf_report_bytes(scan_detail)
        record_audit_event(
            "REPORT_EXPORTED",
            f"Exported PDF vulnerability report for scan #{scan_id}.",
            target=scan_detail["normalized_target"],
            db_path=app.config["DATABASE_PATH"],
        )
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="netshield_report_{scan_id}.pdf"'
            },
        )

    @app.get("/reports/<int:scan_id>/csv")
    def download_csv_report(scan_id: int) -> Response:
        scan_detail = get_scan_detail(scan_id, db_path=app.config["DATABASE_PATH"])
        if not scan_detail:
            abort(404)
        csv_bytes = generate_csv_report_bytes(scan_detail)
        record_audit_event(
            "REPORT_EXPORTED",
            f"Exported CSV findings report for scan #{scan_id}.",
            target=scan_detail["normalized_target"],
            db_path=app.config["DATABASE_PATH"],
        )
        return Response(
            csv_bytes,
            mimetype="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="netshield_findings_{scan_id}.csv"'
            },
        )

    # ------------------------------------------------------------------
    # Safe Error Handlers (Never expose stack traces)
    # ------------------------------------------------------------------
    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    @app.errorhandler(429)
    @app.errorhandler(500)
    def handle_http_error(error: Any) -> tuple[Any, int]:
        code = getattr(error, "code", 500) or 500
        messages = {
            400: "The request was rejected due to invalid input.",
            403: "Forbidden: security token or origin validation failed.",
            404: "The requested scan or page was not found.",
            405: "HTTP method is not allowed on this endpoint.",
            413: "Request payload exceeds the 1 MB safety limit.",
            429: "Too many requests. Please wait briefly before retrying.",
            500: "An internal server error occurred safely.",
        }
        msg = messages.get(code, "Request could not be processed.")
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "error": msg}), code
        return (
            render_template(
                "error.html",
                active_page="",
                status_code=code,
                message=msg,
            ),
            code,
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=False,
    )
