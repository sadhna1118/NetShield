"""Centralized, security-hardened configuration for NetShield."""

from __future__ import annotations

import ipaddress
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "database" / "netshield.db"
LOG_DIR = BASE_DIR / "logs"
AUDIT_LOG_PATH = LOG_DIR / "netshield_audit.log"
REPORTS_OUTPUT_DIR = BASE_DIR / "reports" / "generated"
SECRET_FILE_PATH = BASE_DIR / ".netshield_secret"


def load_or_create_secret_key() -> str:
    """Return a strong runtime secret key without hardcoding credentials in source."""
    env_key = os.environ.get("NETSHIELD_SECRET_KEY", "").strip()
    if len(env_key) >= 32:
        return env_key

    if SECRET_FILE_PATH.exists():
        stored = SECRET_FILE_PATH.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored

    generated = secrets.token_hex(32)
    SECRET_FILE_PATH.write_text(generated, encoding="utf-8")
    try:
        os.chmod(SECRET_FILE_PATH, 0o600)
    except OSError:
        pass
    return generated


# Ethical and network-scope enforcement: ONLY loopback and RFC1918 lab ranges.
ALLOWED_LAB_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

# Explicitly deny special/SSRF-sensitive blocks even if overlapping helper checks.
BLOCKED_SPECIAL_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

DEFAULT_TARGET = "127.0.0.1"
MAX_CIDR_HOSTS = 256
MAX_PORTS_PER_SCAN = 1024
SCAN_TIMEOUT_SECONDS = 120
SOCKET_CONNECT_TIMEOUT = 0.6

# Curated top common lab/service ports for fast safe checks.
COMMON_LAB_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1433, 1521, 3306, 3389, 5000, 5432, 5900, 6379,
    8000, 8080, 8443, 9000, 27017,
)

# Common Windows installation paths for Nmap when not yet added to PATH.
WINDOWS_NMAP_CANDIDATES: tuple[Path, ...] = (
    Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
    Path(r"C:\Program Files\Nmap\nmap.exe"),
)

# Vulnerability intelligence settings.
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_REQUEST_TIMEOUT = 8
NVD_CACHE_TTL_HOURS = 24
ENABLE_NVD_LOOKUP_DEFAULT = True


IS_RENDER = os.environ.get("RENDER", "").strip().lower() == "true"


def is_public_demo_mode() -> bool:
    """Return True when deployed publicly so scanning locks strictly to 127.0.0.1."""
    default_val = "1" if IS_RENDER else "0"
    return os.environ.get("NETSHIELD_PUBLIC_MODE", default_val).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


class Config:
    """Flask application configuration with strict secure defaults."""

    APP_NAME = "NetShield"
    APP_VERSION = "1.0.0"
    SECRET_KEY = load_or_create_secret_key()
    HOST = os.environ.get("NETSHIELD_HOST") or ("0.0.0.0" if IS_RENDER else "127.0.0.1")
    PORT = int(os.environ.get("PORT") or os.environ.get("NETSHIELD_PORT") or "5000")
    DEBUG = False
    PUBLIC_DEMO_MODE = is_public_demo_mode()
    TRUST_PROXY = os.environ.get("NETSHIELD_TRUST_PROXY", "1" if IS_RENDER else "0").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("NETSHIELD_HTTPS", "1" if IS_RENDER else "0") == "1"
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB request limit
    PROPAGATE_EXCEPTIONS = False
    SCAN_RATE_LIMIT_COUNT = 15
    SCAN_RATE_LIMIT_WINDOW_SEC = 60

    DATABASE_PATH = str(DATABASE_PATH)
    AUDIT_LOG_PATH = str(AUDIT_LOG_PATH)
    REPORTS_OUTPUT_DIR = str(REPORTS_OUTPUT_DIR)
