"""Integration tests for Flask hardening, reports, and live localhost lab scan."""

import http.server
import re
import socketserver
import threading

import pytest

from app import create_app
from reports.csv_exporter import generate_csv_report_bytes, sanitize_csv_cell
from reports.pdf_generator import generate_pdf_report_bytes
from scanner.orchestrator import execute_authorized_scan


class _LabHandler(http.server.BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    sys_version = ""

    def do_HEAD(self):  # noqa: N802
        self.send_response(200)
        self.end_headers()

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"NetShield Local Test Target")

    def log_message(self, format, *args):  # noqa: A002
        return


@pytest.fixture()
def client(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / "netshield_test.db"),
            "AUDIT_LOG_PATH": str(tmp_path / "audit.log"),
        }
    )
    with app.test_client() as test_client:
        yield test_client, app


def _extract_csrf(html_bytes: bytes) -> str:
    match = re.search(rb'name="csrf_token" value="([^"]+)"', html_bytes)
    assert match is not None
    return match.group(1).decode("utf-8")


def test_all_eight_pages_render_with_security_headers(client):
    test_client, _ = client
    routes = [
        "/",
        "/discovery",
        "/ports",
        "/services",
        "/vulnerabilities",
        "/history",
        "/reports",
        "/about",
    ]
    for route in routes:
        resp = test_client.get(route)
        assert resp.status_code == 200
        assert "Content-Security-Policy" in resp.headers
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"


def test_csrf_and_public_ip_blocking_on_api(client):
    test_client, _ = client

    # Missing CSRF token -> 403 on both API and HTML form routes
    unauth = test_client.post("/api/scan", json={"target": "127.0.0.1"})
    assert unauth.status_code == 403

    unauth_form = test_client.post("/scan/run", data={"target": "127.0.0.1"})
    assert unauth_form.status_code == 403

    home = test_client.get("/")
    csrf = _extract_csrf(home.data)

    # Public IP blocked even with valid CSRF and checkbox -> 400
    blocked = test_client.post(
        "/api/scan",
        headers={"X-CSRF-Token": csrf},
        json={
            "target": "8.8.8.8",
            "ports": "80",
            "scan_type": "port_scan",
            "authorization_confirmed": True,
        },
    )
    assert blocked.status_code == 400
    assert "outside authorized lab boundaries" in blocked.get_json()["error"]


def test_waitress_wsgi_entrypoint_imports_cleanly():
    import serve

    assert serve.app is not None
    assert callable(serve.serve)


def test_csv_formula_injection_and_pdf_xml_safety():
    assert sanitize_csv_cell("=CMD|'/C calc'!A0") == "'=CMD|'/C calc'!A0"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"

    fake_scan = {
        "id": 99,
        "scan_type": "full_vapt",
        "normalized_target": "127.0.0.1",
        "scope_label": "Localhost Loopback",
        "authorized_by": "pytest",
        "engine_used": "python_fallback",
        "started_at": "2026-12-01 10:00:00 UTC",
        "completed_at": "2026-12-01 10:00:05 UTC",
        "status": "completed",
        "summary": {
            "active_hosts": 1,
            "open_ports": 1,
            "services_detected": 1,
            "severity_counts": {
                "Critical": 0,
                "High": 0,
                "Medium": 1,
                "Low": 0,
                "Informational": 0,
            },
        },
        "hosts": [{"ip_address": "127.0.0.1", "hostname": "localhost", "status": "up"}],
        "ports": [
            {
                "ip_address": "127.0.0.1",
                "port_number": 8080,
                "protocol": "tcp",
                "state": "open",
                "service_name": "http",
                "product": "nginx",
                "version": "1.24.0",
                "exposure_category": "Web Application",
            }
        ],
        "vulnerabilities": [
            {
                "ip_address": "127.0.0.1",
                "port_number": 8080,
                "protocol": "tcp",
                "service_name": "http",
                "detected_version": "nginx 1.24.0",
                "title": "=Alert <script>alert(1)</script> & Test",
                "cve_id": "CVE-2024-7347",
                "cvss_score": 5.3,
                "severity": "Medium",
                "confidence": "Potential Risk (Version Match)",
                "severity_reason": "Matched version < 1.26.1",
                "evidence": "=Banner <tag>",
                "issue_meaning": "Test meaning",
                "why_dangerous": "Test danger",
                "potential_impact": "Test impact",
                "remediation_steps": "Upgrade nginx",
                "verification_steps": "Re-scan",
            }
        ],
    }

    pdf_bytes = generate_pdf_report_bytes(fake_scan)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000

    csv_bytes = generate_csv_report_bytes(fake_scan)
    csv_text = csv_bytes.decode("utf-8-sig")
    assert "'=Alert <script>alert(1)</script> & Test" in csv_text
    assert "'=Banner <tag>" in csv_text


def test_live_localhost_lab_scan_end_to_end(client):
    test_client, app = client

    with socketserver.TCPServer(("127.0.0.1", 0), _LabHandler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            detail = execute_authorized_scan(
                raw_target="127.0.0.1",
                raw_ports=str(port),
                scan_type="full_vapt",
                authorization_confirmed=True,
                enable_nvd_lookup=False,
                db_path=app.config["DATABASE_PATH"],
            )
        finally:
            httpd.shutdown()

    assert detail["status"] == "completed"
    assert detail["summary"]["active_hosts"] == 1
    assert detail["summary"]["open_ports"] == 1

    pdf_resp = test_client.get(f"/reports/{detail['id']}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF-")

    csv_resp = test_client.get(f"/reports/{detail['id']}/csv")
    assert csv_resp.status_code == 200
    assert b"nginx" in csv_resp.data
