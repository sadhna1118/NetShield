"""Strict target, authorization, and scan input validation (Zero-Trust gate)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

import config

ALLOWED_SCAN_TYPES = frozenset(
    {"discovery", "port_scan", "service_detection", "full_vapt"}
)

PORT_PRESETS: dict[str, tuple[int, ...]] = {
    "common": config.COMMON_LAB_PORTS,
    "web": (80, 443, 3000, 5000, 8000, 8080, 8443, 8888),
    "database": (1433, 1521, 3306, 5432, 6379, 9200, 27017),
    "admin": (21, 22, 23, 135, 139, 445, 3389, 5900, 5985, 5986),
}

_TARGET_CHARS_RE = re.compile(r"^[a-zA-Z0-9./]+$")
_CUSTOM_PORTS_RE = re.compile(r"^[0-9,\-]+$")


class ValidationError(ValueError):
    """Raised when user input violates ethical scope or security constraints."""


@dataclass(frozen=True)
class TargetSpec:
    """Validated and canonicalized scan target."""

    raw_input: str
    normalized_target: str
    is_cidr: bool
    host_count: int
    scope_label: str
    expanded_hosts: tuple[str, ...]


@dataclass(frozen=True)
class PortSpec:
    """Validated and canonicalized port specification."""

    raw_input: str
    canonical_spec: str
    ports: tuple[int, ...]


def require_authorization(confirmed: object) -> bool:
    """Ensure explicit user confirmation of authorization before any scan."""
    if isinstance(confirmed, bool):
        if confirmed:
            return True
    elif isinstance(confirmed, str):
        if confirmed.strip().lower() in {"true", "1", "on", "yes"}:
            return True
    elif isinstance(confirmed, int) and confirmed == 1:
        return True

    raise ValidationError(
        "Authorization confirmation is required. Confirm that you own or have "
        "written permission to test the target lab host/network."
    )


def validate_scan_type(scan_type: str | None) -> str:
    """Allow only predefined scan modes."""
    cleaned = (scan_type or "full_vapt").strip().lower()
    if cleaned not in ALLOWED_SCAN_TYPES:
        raise ValidationError(
            f"Unsupported scan type '{cleaned}'. Allowed values: "
            f"{', '.join(sorted(ALLOWED_SCAN_TYPES))}."
        )
    return cleaned


def _is_address_in_allowed_lab(addr: ipaddress.IPv4Address) -> bool:
    for blocked in config.BLOCKED_SPECIAL_NETWORKS:
        if addr in blocked:
            return False
    return any(addr in allowed for allowed in config.ALLOWED_LAB_NETWORKS)


def validate_target(
    raw_target: str | None,
    *,
    public_demo_mode: bool | None = None,
) -> TargetSpec:
    """Validate and restrict target strictly to loopback or RFC1918 lab ranges."""
    demo_mode = (
        config.is_public_demo_mode() if public_demo_mode is None else bool(public_demo_mode)
    )
    candidate = (raw_target or "").strip()
    if not candidate:
        candidate = config.DEFAULT_TARGET

    if len(candidate) > 64:
        raise ValidationError("Target input exceeds maximum allowed length (64 chars).")

    if candidate.startswith("-") or not _TARGET_CHARS_RE.match(candidate):
        raise ValidationError(
            "Invalid target format. Enter 'localhost', a private IPv4 address "
            "(e.g. 127.0.0.1 or 192.168.56.10), or a small private CIDR (max /24)."
        )

    lowered = candidate.lower()
    if lowered == "localhost":
        normalized_input = "127.0.0.1"
    else:
        normalized_input = candidate

    try:
        network = ipaddress.ip_network(normalized_input, strict=False)
    except ValueError as exc:
        raise ValidationError(
            "Target must be 'localhost', a valid IPv4 address, or a valid IPv4 CIDR "
            "(arbitrary external hostnames and URLs are blocked to prevent unauthorized scanning)."
        ) from exc

    if not isinstance(network, ipaddress.IPv4Network):
        raise ValidationError("Only IPv4 loopback and RFC1918 private lab targets are supported.")

    if demo_mode and str(network) != "127.0.0.1/32":
        raise ValidationError(
            "Cloud Demo Sandbox Mode is active: only '127.0.0.1' / 'localhost' self-checks "
            "are allowed on public hosting to prevent scanning cloud provider internal networks."
        )

    if network.num_addresses > config.MAX_CIDR_HOSTS:
        raise ValidationError(
            f"Target range too large ({network.num_addresses} addresses). "
            f"Maximum allowed scope is /24 ({config.MAX_CIDR_HOSTS} addresses)."
        )

    # Check both boundaries and ensure entire network fits inside an approved lab block.
    for blocked in config.BLOCKED_SPECIAL_NETWORKS:
        if network.overlaps(blocked):
            raise ValidationError(
                f"Target '{network}' overlaps restricted special/metadata range '{blocked}'."
            )

    in_approved_range = any(
        network.subnet_of(allowed) for allowed in config.ALLOWED_LAB_NETWORKS
    )
    if not in_approved_range:
        raise ValidationError(
            f"Target '{candidate}' is outside authorized lab boundaries. "
            "Public IPs and external networks are strictly blocked; use localhost "
            "(127.0.0.0/8) or RFC1918 private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)."
        )

    if network.prefixlen == 32:
        addr = network.network_address
        if not _is_address_in_allowed_lab(addr):
            raise ValidationError(f"Address '{addr}' is not permitted.")
        expanded = (str(addr),)
        normalized = str(addr)
        is_cidr = False
    else:
        hosts = [str(ip) for ip in network.hosts() if _is_address_in_allowed_lab(ip)]
        if not hosts:
            hosts = [str(network.network_address)]
        expanded = tuple(hosts)
        normalized = str(network)
        is_cidr = True

    if network.subnet_of(ipaddress.IPv4Network("127.0.0.0/8")):
        scope_label = "Localhost Loopback"
    else:
        scope_label = "Authorized Private Lab Network"

    return TargetSpec(
        raw_input=candidate,
        normalized_target=normalized,
        is_cidr=is_cidr,
        host_count=len(expanded),
        scope_label=scope_label,
        expanded_hosts=expanded,
    )


def validate_port_spec(raw_ports: str | None) -> PortSpec:
    """Validate port presets or bounded numeric port expressions."""
    candidate = (raw_ports or "").strip().lower()
    if not candidate:
        candidate = "common"

    if candidate in PORT_PRESETS:
        ports = tuple(sorted(set(PORT_PRESETS[candidate])))
        canonical = ",".join(str(p) for p in ports)
        return PortSpec(raw_input=candidate, canonical_spec=canonical, ports=ports)

    if len(candidate) > 256 or not _CUSTOM_PORTS_RE.match(candidate):
        raise ValidationError(
            "Invalid port specification. Use a preset ('common', 'web', 'database', 'admin') "
            "or numeric ports/ranges like '22,80,443' or '1-1024'."
        )

    port_set: set[int] = set()
    for token in candidate.split(","):
        token = token.strip()
        if not token:
            raise ValidationError("Empty port token in port list.")
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                raise ValidationError(f"Invalid port range '{token}'.")
            start_p, end_p = int(parts[0]), int(parts[1])
            if start_p < 1 or end_p > 65535 or start_p > end_p:
                raise ValidationError(
                    f"Port range '{token}' must satisfy 1 <= start <= end <= 65535."
                )
            if (end_p - start_p + 1) + len(port_set) > config.MAX_PORTS_PER_SCAN:
                raise ValidationError(
                    f"Port selection exceeds maximum allowed limit ({config.MAX_PORTS_PER_SCAN} ports)."
                )
            port_set.update(range(start_p, end_p + 1))
        else:
            if not token.isdigit():
                raise ValidationError(f"Invalid port number '{token}'.")
            port_num = int(token)
            if port_num < 1 or port_num > 65535:
                raise ValidationError(f"Port {port_num} must be between 1 and 65535.")
            port_set.add(port_num)
            if len(port_set) > config.MAX_PORTS_PER_SCAN:
                raise ValidationError(
                    f"Port selection exceeds maximum allowed limit ({config.MAX_PORTS_PER_SCAN} ports)."
                )

    sorted_ports = tuple(sorted(port_set))
    return PortSpec(
        raw_input=candidate,
        canonical_spec=",".join(str(p) for p in sorted_ports),
        ports=sorted_ports,
    )
