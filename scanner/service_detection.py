"""MODULE 3: Service & Version Detection (Safe Banner & Service Fingerprinting)."""

from __future__ import annotations

from typing import Any

import nmap

from scanner.nmap_helper import (
    categorize_port,
    create_port_scanner,
    get_nmap_status,
    safe_read_banner,
)
from scanner.port_scanner import scan_ports as run_port_scan
from scanner.validators import PortSpec, TargetSpec


def _detect_services_with_nmap(
    target_spec: TargetSpec, port_spec: PortSpec
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    scanner = create_port_scanner()
    scanner.scan(
        hosts=target_spec.normalized_target,
        ports=port_spec.canonical_spec,
        arguments="-sT -sV --version-intensity 5 -Pn -T4 --max-retries 2 --host-timeout 90s",
    )

    hosts: list[dict[str, Any]] = []
    ports: list[dict[str, Any]] = []

    for ip in scanner.all_hosts():
        host_data = scanner[ip]
        addresses = host_data.get("addresses", {})
        mac = addresses.get("mac", "")
        vendor = host_data.get("vendor", {}).get(mac, "") if mac else ""
        hosts.append(
            {
                "ip_address": ip,
                "hostname": host_data.hostname() or ("localhost" if ip == "127.0.0.1" else ""),
                "mac_address": mac,
                "vendor": vendor,
                "status": host_data.state() or "up",
                "latency_ms": None,
                "os_guess": "",
            }
        )

        for proto in host_data.all_protocols():
            for port_num in sorted(host_data[proto].keys()):
                entry = host_data[proto][port_num]
                service_name = entry.get("name", "")
                product = entry.get("product", "")
                version = entry.get("version", "")
                extrainfo = entry.get("extrainfo", "")
                cpe = entry.get("cpe", "")
                conf = int(entry.get("conf", "0") or 0)
                banner = " ".join(
                    part for part in (product, version, extrainfo) if part
                ).strip()
                if not banner and conf >= 5 and service_name:
                    banner = f"nmap-service-probe:{service_name} (conf={conf})"
                category, note = categorize_port(port_num, service_name)

                ports.append(
                    {
                        "ip_address": ip,
                        "port_number": int(port_num),
                        "protocol": proto,
                        "state": entry.get("state", "unknown"),
                        "service_name": service_name,
                        "product": product,
                        "version": version,
                        "extra_info": cpe or extrainfo or ("iana-port-guess" if conf < 5 else "probed"),
                        "banner": banner,
                        "exposure_category": category,
                        "risk_note": note,
                    }
                )

    return hosts, ports


def _detect_services_with_fallback(
    target_spec: TargetSpec, port_spec: PortSpec
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    hosts, ports, _ = run_port_scan(target_spec, port_spec)
    for item in ports:
        if item["state"] == "open":
            banner_info = safe_read_banner(
                item["ip_address"],
                item["port_number"],
                item.get("service_name", ""),
            )
            if banner_info["service_name"]:
                item["service_name"] = banner_info["service_name"]
            item["product"] = banner_info["product"]
            item["version"] = banner_info["version"]
            item["banner"] = banner_info["banner"]
            category, note = categorize_port(
                item["port_number"], item["service_name"]
            )
            item["exposure_category"] = category
            item["risk_note"] = note

    return hosts, ports


def detect_services(
    target_spec: TargetSpec, port_spec: PortSpec
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """Identify running services and versions on open ports safely."""
    nmap_status = get_nmap_status()
    if nmap_status["available"]:
        try:
            hosts, ports = _detect_services_with_nmap(target_spec, port_spec)
            return hosts, ports, f"nmap ({nmap_status['version']})"
        except nmap.PortScannerError:
            pass

    hosts, ports = _detect_services_with_fallback(target_spec, port_spec)
    return hosts, ports, "python_fallback"
