"""MODULE 2: Authorized Port Scanner (Open, Closed, Filtered State Detection)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import nmap

from scanner.nmap_helper import (
    categorize_port,
    create_port_scanner,
    get_nmap_status,
    guess_iana_service,
    probe_tcp_port,
)
from scanner.validators import PortSpec, TargetSpec


def _scan_ports_with_nmap(
    target_spec: TargetSpec, port_spec: PortSpec
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    scanner = create_port_scanner()
    scanner.scan(
        hosts=target_spec.normalized_target,
        ports=port_spec.canonical_spec,
        arguments="-sT -Pn -T4 --max-retries 2 --host-timeout 60s",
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
                state = entry.get("state", "unknown")
                service_name = entry.get("name", "")
                category, note = categorize_port(port_num, service_name)
                ports.append(
                    {
                        "ip_address": ip,
                        "port_number": int(port_num),
                        "protocol": proto,
                        "state": state,
                        "service_name": service_name,
                        "product": "",
                        "version": "",
                        "extra_info": "iana-port-guess" if service_name else entry.get("reason", ""),
                        "banner": "",
                        "exposure_category": category,
                        "risk_note": note,
                    }
                )

    return hosts, ports


def _scan_ports_with_fallback(
    target_spec: TargetSpec, port_spec: PortSpec
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    hosts: list[dict[str, Any]] = []
    ports: list[dict[str, Any]] = []

    tasks: list[tuple[str, int]] = [
        (ip, p) for ip in target_spec.expanded_hosts for p in port_spec.ports
    ]
    results_by_ip: dict[str, list[dict[str, Any]]] = {
        ip: [] for ip in target_spec.expanded_hosts
    }

    with ThreadPoolExecutor(max_workers=24) as pool:
        future_map = {
            pool.submit(probe_tcp_port, ip, port_num): (ip, port_num)
            for ip, port_num in tasks
        }
        for future in as_completed(future_map):
            ip, port_num = future_map[future]
            state = future.result()
            iana_guess = guess_iana_service(port_num, "tcp")
            category, note = categorize_port(port_num, iana_guess)
            results_by_ip[ip].append(
                {
                    "ip_address": ip,
                    "port_number": port_num,
                    "protocol": "tcp",
                    "state": state,
                    "service_name": iana_guess if state == "open" else "",
                    "product": "",
                    "version": "",
                    "extra_info": "iana-port-guess" if (state == "open" and iana_guess) else "",
                    "banner": "",
                    "exposure_category": category,
                    "risk_note": note,
                }
            )

    for ip in target_spec.expanded_hosts:
        host_ports = sorted(results_by_ip[ip], key=lambda x: x["port_number"])
        any_responsive = any(p["state"] in ("open", "closed") for p in host_ports)
        if ip.startswith("127.") or any_responsive:
            hosts.append(
                {
                    "ip_address": ip,
                    "hostname": "localhost" if ip == "127.0.0.1" else "",
                    "mac_address": "",
                    "vendor": "Loopback Interface" if ip.startswith("127.") else "",
                    "status": "up",
                    "latency_ms": None,
                    "os_guess": "",
                }
            )
            # Keep all open/filtered ports plus a clean sample of closed ports when single-host.
            for p_item in host_ports:
                if p_item["state"] in ("open", "filtered") or not target_spec.is_cidr:
                    ports.append(p_item)

    return hosts, ports


def scan_ports(
    target_spec: TargetSpec, port_spec: PortSpec
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """Scan authorized target ports safely using Nmap or Python TCP fallback."""
    nmap_status = get_nmap_status()
    if nmap_status["available"]:
        try:
            hosts, ports = _scan_ports_with_nmap(target_spec, port_spec)
            return hosts, ports, f"nmap ({nmap_status['version']})"
        except nmap.PortScannerError:
            pass

    hosts, ports = _scan_ports_with_fallback(target_spec, port_spec)
    return hosts, ports, "python_fallback"
