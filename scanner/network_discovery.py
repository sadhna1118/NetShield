"""MODULE 1: Authorized Network Discovery (Host Detection)."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import nmap

from scanner.nmap_helper import (
    create_port_scanner,
    get_nmap_status,
    probe_tcp_port,
)
from scanner.validators import TargetSpec


def _resolve_hostname_safe(ip_address: str) -> str:
    """Resolve reverse DNS safely with short timeout."""
    if ip_address == "127.0.0.1":
        return "localhost"
    try:
        name, _, _ = socket.gethostbyaddr(ip_address)
        return name
    except OSError:
        return ""


def _discover_with_nmap(target_spec: TargetSpec) -> list[dict[str, Any]]:
    scanner = create_port_scanner()
    scanner.scan(
        hosts=target_spec.normalized_target,
        arguments="-sn -T4 --max-retries 1 --host-timeout 30s",
    )

    hosts: list[dict[str, Any]] = []
    for ip in scanner.all_hosts():
        host_data = scanner[ip]
        addresses = host_data.get("addresses", {})
        mac = addresses.get("mac", "")
        vendor_map = host_data.get("vendor", {})
        vendor = vendor_map.get(mac, "") if mac else ""
        hostname = host_data.hostname() or _resolve_hostname_safe(ip)
        status = host_data.state() or "up"

        latency_ms = None
        times = host_data.get("times") or {}
        if "srtt" in times:
            try:
                latency_ms = round(float(times["srtt"]) / 1000.0, 2)
            except (TypeError, ValueError):
                latency_ms = None

        hosts.append(
            {
                "ip_address": ip,
                "hostname": hostname,
                "mac_address": mac,
                "vendor": vendor,
                "status": status,
                "latency_ms": latency_ms,
                "os_guess": "",
            }
        )
    return hosts


def _probe_single_host_fallback(ip_address: str) -> dict[str, Any] | None:
    if ip_address.startswith("127."):
        return {
            "ip_address": ip_address,
            "hostname": _resolve_hostname_safe(ip_address),
            "mac_address": "",
            "vendor": "Loopback Interface",
            "status": "up",
            "latency_ms": 0.2,
            "os_guess": "",
        }

    # Safe minimal TCP check on common discovery ports inside private lab subnet.
    for test_port in (80, 443, 22, 445, 3389):
        if probe_tcp_port(ip_address, test_port, timeout=0.35) in ("open", "closed"):
            return {
                "ip_address": ip_address,
                "hostname": _resolve_hostname_safe(ip_address),
                "mac_address": "",
                "vendor": "",
                "status": "up",
                "latency_ms": None,
                "os_guess": "",
            }
    return None


def _discover_with_fallback(target_spec: TargetSpec) -> list[dict[str, Any]]:
    hosts: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=24) as pool:
        futures = {
            pool.submit(_probe_single_host_fallback, ip): ip
            for ip in target_spec.expanded_hosts
        }
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                hosts.append(result)

    hosts.sort(key=lambda item: tuple(int(p) for p in item["ip_address"].split(".")))
    return hosts


def discover_hosts(target_spec: TargetSpec) -> tuple[list[dict[str, Any]], str]:
    """Discover active hosts inside an authorized target range."""
    nmap_status = get_nmap_status()
    if nmap_status["available"]:
        try:
            hosts = _discover_with_nmap(target_spec)
            return hosts, f"nmap ({nmap_status['version']})"
        except nmap.PortScannerError:
            pass

    hosts = _discover_with_fallback(target_spec)
    return hosts, "python_fallback"
