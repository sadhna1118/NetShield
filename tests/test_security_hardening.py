"""Automated security hardening, confidentiality, and anti-leak verification tests."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import config
from app import create_app
from database.models import create_scan_record, save_scan_findings


@pytest.fixture()
def hardened_client(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / "sec_test.db"),
            "AUDIT_LOG_PATH": str(tmp_path / "sec_audit.log"),
            "SCAN_RATE_LIMIT_COUNT": 3,
            "SCAN_RATE_LIMIT_WINDOW_SEC": 60,
        }
    )
    with app.test_client() as client:
        yield client, app


def _get_csrf(client) -> str:
    resp = client.get("/")
    match = re.search(rb'<meta name="csrf-token" content="([^"]+)"', resp.data)
    assert match is not None
    return match.group(1).decode("utf-8")


def test_no_inline_scripts_or_inline_styles_and_no_local_paths_leaked(hardened_client):
    client, _ = hardened_client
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
    user_home_fragment = str(Path.home())

    for route in routes:
        resp = client.get(route)
        assert resp.status_code == 200
        html = resp.data.decode("utf-8")

        # Strict CSP verification: no inline <script> blocks or style="" attributes.
        assert not re.search(r"<script(?![^>]*\bsrc=)", html, re.I), f"Inline script found on {route}"
        assert 'style="' not in html.lower(), f"Inline style attribute found on {route}"

        # Confidentiality check: never leak local OS home directory or secret key.
        assert user_home_fragment not in html, f"Local user path leaked on {route}"
        assert "NETSHIELD_SECRET_KEY" not in html
        assert config.Config.SECRET_KEY not in html

        # Hardening headers check
        assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
        assert resp.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
        assert resp.headers.get("X-Permitted-Cross-Domain-Policies") == "none"


def test_malformed_json_and_cross_origin_rejected(hardened_client):
    client, _ = hardened_client
    csrf = _get_csrf(client)

    # Non-dict JSON payloads must return 400 cleanly, never 500
    for bad_payload in ([1, 2, 3], "not-an-object", 12345):
        resp = client.post(
            "/api/scan",
            headers={"X-CSRF-Token": csrf},
            json=bad_payload,
        )
        assert resp.status_code == 400
        assert resp.get_json()["status"] == "error"

    # Cross-origin POST blocked with 403 even if CSRF is supplied
    evil_origin = client.post(
        "/api/scan",
        headers={
            "X-CSRF-Token": csrf,
            "Origin": "https://evil.example.com",
        },
        json={"target": "127.0.0.1", "authorization_confirmed": True},
    )
    assert evil_origin.status_code == 403


def test_banner_xss_payload_escaped_in_html_and_api(hardened_client):
    client, app = hardened_client
    db_path = app.config["DATABASE_PATH"]

    scan_id = create_scan_record(
        scan_type="full_vapt",
        target_input="127.0.0.1",
        normalized_target="127.0.0.1",
        scope_label="Localhost Loopback",
        port_spec="8080",
        engine_used="python_fallback",
        authorization_confirmed=True,
        db_path=db_path,
    )
    xss_banner = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    save_scan_findings(
        scan_id,
        hosts=[{"ip_address": "127.0.0.1", "hostname": "localhost", "status": "up"}],
        ports=[
            {
                "ip_address": "127.0.0.1",
                "port_number": 8080,
                "protocol": "tcp",
                "state": "open",
                "service_name": "http",
                "product": "LabServer",
                "version": "1.0",
                "banner": xss_banner,
                "exposure_category": "Web Application",
            }
        ],
        vulnerabilities=[
            {
                "ip_address": "127.0.0.1",
                "port_number": 8080,
                "protocol": "tcp",
                "service_name": "http",
                "detected_version": "LabServer 1.0",
                "title": f"Banner Probe {xss_banner}",
                "severity": "Informational",
                "confidence": "Informational",
                "severity_reason": "Test escaping",
                "evidence": xss_banner,
                "issue_meaning": "Test",
                "why_dangerous": "Test",
                "potential_impact": "Test",
                "remediation_steps": "None",
                "verification_steps": "None",
            }
        ],
        db_path=db_path,
    )

    svc_resp = client.get(f"/services?scan_id={scan_id}")
    vuln_resp = client.get(f"/vulnerabilities?scan_id={scan_id}")
    assert b"<script>alert" not in svc_resp.data
    assert b"&lt;script&gt;alert" in svc_resp.data
    assert b"<script>alert" not in vuln_resp.data
    assert b"&lt;script&gt;alert" in vuln_resp.data


def test_rate_limit_and_path_traversal_protection(hardened_client):
    client, _ = hardened_client
    csrf = _get_csrf(client)

    # Path traversal attempts must not leak files
    assert client.get("/reports/../../config.py/pdf").status_code == 404
    assert client.get("/static/../config.py").status_code == 404
    assert client.get("/static/../.netshield_secret").status_code == 404

    # Exceed configured limit of 3 scan requests per window
    for _ in range(3):
        r = client.post(
            "/api/scan",
            headers={"X-CSRF-Token": csrf},
            json={"target": "8.8.8.8", "authorization_confirmed": True},
        )
        assert r.status_code == 400

    throttled = client.post(
        "/api/scan",
        headers={"X-CSRF-Token": csrf},
        json={"target": "127.0.0.1", "authorization_confirmed": True},
    )
    assert throttled.status_code == 429


def test_source_files_contain_no_hardcoded_secrets_or_shell_true():
    project_root = Path(__file__).resolve().parent.parent
    checked_files = list(project_root.glob("*.py")) + list((project_root / "scanner").glob("*.py")) + list((project_root / "database").glob("*.py")) + list((project_root / "reports").glob("*.py"))
    for py_file in checked_files:
        content = py_file.read_text(encoding="utf-8")
        assert "shell=True" not in content, f"shell=True forbidden in {py_file}"
        assert not re.search(r'(?i)(api_key|password|secret_key)\s*=\s*["\'][A-Za-z0-9+/=_-]{12,}["\']', content), (
            f"Potential hardcoded credential in {py_file}"
        )


def test_healthz_and_public_demo_mode_sandbox_restrictions(tmp_path):
    app = create_app(
        {
            "TESTING": False,
            "PUBLIC_DEMO_MODE": True,
            "TRUST_PROXY": True,
            "SESSION_COOKIE_SECURE": False,
            "DATABASE_PATH": str(tmp_path / "cloud_demo.db"),
            "AUDIT_LOG_PATH": str(tmp_path / "cloud_audit.log"),
        }
    )
    with app.test_client() as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.get_json() == {"status": "ok"}

        home = client.get("/")
        assert home.status_code == 200
        assert b"Cloud Sandbox: 127.0.0.1 Only" in home.data
        assert b"demo-sandbox.local" in client.get("/discovery").data

        match = re.search(rb'<meta name="csrf-token" content="([^"]+)"', home.data)
        assert match is not None
        csrf = match.group(1).decode("utf-8")

        # RFC1918 cloud internal targets must be blocked in Public Demo Mode even with Proxy HTTPS
        for blocked_ip in ("10.0.0.1", "172.16.0.5", "192.168.1.1", "127.0.0.0/24"):
            resp = client.post(
                "/api/scan",
                headers={
                    "X-CSRF-Token": csrf,
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "netshield.example.com",
                    "Origin": "https://netshield.example.com",
                },
                json={
                    "target": blocked_ip,
                    "ports": "80",
                    "scan_type": "port_scan",
                    "authorization_confirmed": True,
                },
            )
            assert resp.status_code == 400
            assert "Cloud Demo Sandbox Mode" in resp.get_json()["error"]

        # Deletion must be blocked in Public Demo Mode
        del_resp = client.post(
            "/history/1/delete",
            data={"csrf_token": csrf},
            headers={
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "netshield.example.com",
                "Origin": "https://netshield.example.com",
            },
            follow_redirects=True,
        )
        assert del_resp.status_code == 200
        assert b"disabled in Public Cloud Demo Mode" in del_resp.data
        assert b"127.0.0.1" in client.get("/history").data
