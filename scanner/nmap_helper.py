"""Shared Nmap detection, safe socket fallback, and port classification helpers."""

from __future__ import annotations

import re
import shutil
import socket
from pathlib import Path
from typing import Any

import nmap

import config

# Exposure categories for Module 2 & Module 3 reporting.
_PORT_EXPOSURE_MAP: dict[int, tuple[str, str]] = {
    21: ("Legacy / Plaintext Protocol", "FTP transfers credentials and data unencrypted unless FTPS/SFTP is enforced."),
    22: ("Remote Administration", "SSH provides remote shell access; requires key-based auth and patched server."),
    23: ("Legacy / Plaintext Protocol", "Telnet transmits all traffic and credentials in plaintext."),
    25: ("Mail Service", "SMTP service; open relays or unencrypted auth can pose abuse risks."),
    53: ("Infrastructure / Naming", "DNS service; misconfigured recursion or zone transfers expose internal details."),
    80: ("Web Application", "Unencrypted HTTP web service; sensitive traffic lacks TLS encryption."),
    110: ("Legacy / Plaintext Protocol", "POP3 mail retrieval without TLS exposes credentials."),
    135: ("Windows RPC / Management", "Microsoft RPC endpoint mapper; avoid exposing beyond trusted local networks."),
    139: ("File & Directory Sharing", "NetBIOS session service; legacy Windows file sharing surface."),
    143: ("Legacy / Plaintext Protocol", "IMAP mail service without TLS exposes credentials."),
    443: ("Web Application (TLS)", "HTTPS web service; check TLS cipher configuration and application patches."),
    445: ("File & Directory Sharing", "SMB service; high-value lateral movement target if unpatched or misconfigured."),
    1433: ("Database Service", "Microsoft SQL Server port; should not be exposed to untrusted networks."),
    1521: ("Database Service", "Oracle Database listener; restrict access strictly to application subnets."),
    3306: ("Database Service", "MySQL/MariaDB port; restrict binding to localhost or trusted network."),
    3389: ("Remote Administration", "RDP remote desktop; restrict via firewall/VPN and enforce NLA + MFA."),
    5000: ("Web / Dev Service", "Common development web or Flask application port."),
    5432: ("Database Service", "PostgreSQL database port; enforce host-based auth and TLS."),
    5900: ("Remote Administration", "VNC remote display; often lacks strong encryption unless tunneled."),
    6379: ("Database / Cache Service", "Redis in-memory store; dangerous if exposed without authentication and bind restriction."),
    8000: ("Web / Dev Service", "Alternate HTTP web/API service port."),
    8080: ("Web / Proxy Service", "Alternate HTTP/Tomcat/proxy web port."),
    8443: ("Web Application (TLS)", "Alternate HTTPS service port."),
    27017: ("Database Service", "MongoDB database port; enforce authentication and localhost/private binding."),
}

_BANNER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenSSH", re.compile(r"OpenSSH[_\s/]([0-9]+\.[0-9]+(?:p[0-9]+)?)", re.I)),
    ("Apache httpd", re.compile(r"Apache(?:/|\s)([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("nginx", re.compile(r"nginx/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("Werkzeug", re.compile(r"Werkzeug/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("Waitress", re.compile(r"waitress(?:/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?", re.I)),
    ("Microsoft-IIS", re.compile(r"Microsoft-IIS/([0-9]+\.[0-9]+)", re.I)),
    ("vsFTPd", re.compile(r"vsFTPd\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("ProFTPD", re.compile(r"ProFTPD\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?[a-z]?)", re.I)),
    ("Postfix", re.compile(r"Postfix", re.I)),
    ("Python", re.compile(r"Python/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
)


def find_nmap_executable() -> str | None:
    """Locate the Nmap CLI executable in PATH or standard Windows directories."""
    on_path = shutil.which("nmap")
    if on_path:
        return on_path

    for candidate in config.WINDOWS_NMAP_CANDIDATES:
        if Path(candidate).is_file():
            return str(candidate)
    return None


def get_nmap_status() -> dict[str, Any]:
    """Return structured availability and version details for Nmap."""
    exe = find_nmap_executable()
    if not exe:
        return {
            "available": False,
            "path": None,
            "version": None,
            "engine_label": "Pure-Python Safe Fallback (Nmap CLI not found)",
        }

    try:
        scanner = create_port_scanner(exe)
        ver = scanner.nmap_version()
        version_str = f"{ver[0]}.{ver[1]}" if ver else "unknown"
        return {
            "available": True,
            "path": exe,
            "version": version_str,
            "engine_label": f"Nmap {version_str}",
        }
    except nmap.PortScannerError:
        return {
            "available": False,
            "path": exe,
            "version": None,
            "engine_label": "Pure-Python Safe Fallback (Nmap initialization failed)",
        }


def create_port_scanner(nmap_path: str | None = None) -> nmap.PortScanner:
    """Instantiate python-nmap PortScanner using detected executable path."""
    exe = nmap_path or find_nmap_executable()
    if exe:
        return nmap.PortScanner(nmap_search_path=(exe, "nmap"))
    return nmap.PortScanner()


def categorize_port(port_number: int, service_name: str = "") -> tuple[str, str]:
    """Classify a port's exposure category and general security context."""
    if port_number in _PORT_EXPOSURE_MAP:
        return _PORT_EXPOSURE_MAP[port_number]

    svc = (service_name or "").lower()
    if any(k in svc for k in ("http", "www", "ssl")):
        return ("Web Application", "Web service port; verify TLS usage and web server patch status.")
    if any(k in svc for k in ("sql", "mongo", "redis", "postgres", "oracle")):
        return ("Database Service", "Database service should be firewalled from untrusted subnets.")
    if any(k in svc for k in ("ssh", "rdp", "vnc", "telnet", "winrm")):
        return ("Remote Administration", "Administrative interface; enforce strong auth and network restriction.")
    if port_number < 1024:
        return ("Well-Known System Port", "Privileged system port; verify service necessity and patch level.")
    return ("Registered / Custom Port", "Application or custom listener; verify business need and access controls.")


def guess_iana_service(port_number: int, protocol: str = "tcp") -> str:
    """Safely look up standard IANA port service name (unverified)."""
    try:
        return socket.getservbyport(port_number, protocol)
    except OSError:
        return ""


def probe_tcp_port(ip_address: str, port_number: int, timeout: float | None = None) -> str:
    """Check whether a TCP port is open, closed, or filtered using a safe connect."""
    conn_timeout = timeout or config.SOCKET_CONNECT_TIMEOUT
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(conn_timeout)
    try:
        err = sock.connect_ex((ip_address, port_number))
        if err == 0:
            return "open"
        # Windows WSAECONNREFUSED (10061) or POSIX ECONNREFUSED (111)
        if err in (10061, 111, 61):
            return "closed"
        if err in (10060, 110, 60):
            return "filtered"
        return "closed"
    except socket.timeout:
        return "filtered"
    except OSError:
        return "filtered"
    finally:
        sock.close()


def _parse_http_server_banner(raw_banner: str) -> str:
    for line in raw_banner.splitlines():
        if line.lower().startswith("server:"):
            server_val = line.split(":", 1)[1].strip()
            return f"Server: {server_val}"
    return raw_banner.splitlines()[0].strip() if raw_banner.splitlines() else ""


def safe_read_banner(ip_address: str, port_number: int, service_hint: str = "") -> dict[str, str]:
    """Perform a minimal, non-intrusive banner read on an open TCP port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.6)
    raw_banner = ""
    detected_service = service_hint
    product = ""
    version = ""

    def _send_http_head(conn: socket.socket) -> tuple[str, str]:
        req = (
            f"HEAD / HTTP/1.0\r\n"
            f"Host: {ip_address}\r\n"
            f"User-Agent: NetShield-VAPT-Audit\r\n\r\n"
        )
        conn.sendall(req.encode("ascii", errors="ignore"))
        resp_bytes = conn.recv(1024)
        resp_text = resp_bytes.decode("utf-8", errors="replace")
        if resp_text.startswith("HTTP/"):
            return "http", _parse_http_server_banner(resp_text)
        return "", ""

    try:
        sock.connect((ip_address, port_number))
        http_ports = {80, 3000, 5000, 8000, 8080, 8443, 8888, 9000}
        if port_number in http_ports or "http" in service_hint.lower():
            svc, parsed = _send_http_head(sock)
            if svc:
                detected_service = svc
                raw_banner = parsed
        else:
            # Passive banner read for greeting protocols (SSH, FTP, SMTP, etc.)
            try:
                raw_bytes = sock.recv(512)
                raw_banner = raw_bytes.decode("utf-8", errors="replace").strip()
                if raw_banner.startswith("SSH-"):
                    detected_service = "ssh"
                elif raw_banner.startswith("220") and "ftp" in raw_banner.lower():
                    detected_service = "ftp"
                elif raw_banner.startswith("220") and ("smtp" in raw_banner.lower() or "esmtp" in raw_banner.lower()):
                    detected_service = "smtp"
            except socket.timeout:
                # Server did not speak first; probe safely with minimal HTTP HEAD.
                svc, parsed = _send_http_head(sock)
                if svc:
                    detected_service = svc
                    raw_banner = parsed
    except OSError:
        raw_banner = ""
    finally:
        sock.close()

    clean_banner = " ".join(raw_banner.split())[:240]
    for prod_name, regex in _BANNER_PATTERNS:
        match = regex.search(clean_banner)
        if match:
            product = prod_name
            if match.lastindex:
                version = match.group(1)
            break

    return {
        "service_name": detected_service,
        "product": product,
        "version": version,
        "banner": clean_banner,
    }
