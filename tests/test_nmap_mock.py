"""Unit tests for Nmap scanner wrappers using mocked python-nmap responses."""

from unittest.mock import MagicMock, patch

from scanner.network_discovery import discover_hosts
from scanner.port_scanner import scan_ports
from scanner.service_detection import detect_services
from scanner.validators import validate_port_spec, validate_target


class _FakeHost(dict):
    def __init__(self, hostname_val: str, state_val: str, data: dict):
        super().__init__(data)
        self._hostname = hostname_val
        self._state = state_val

    def hostname(self):
        return self._hostname

    def state(self):
        return self._state

    def all_protocols(self):
        return ["tcp"] if "tcp" in self else []


def test_nmap_discovery_port_and_service_parsing():
    fake_host = _FakeHost(
        "lab-vm.local",
        "up",
        {
            "addresses": {"ipv4": "192.168.56.101", "mac": "08:00:27:11:22:33"},
            "vendor": {"08:00:27:11:22:33": "Oracle VirtualBox"},
            "times": {"srtt": "4200"},
            "tcp": {
                22: {
                    "state": "open",
                    "name": "ssh",
                    "product": "OpenSSH",
                    "version": "8.9p1",
                    "extrainfo": "Ubuntu Linux",
                    "cpe": "cpe:/a:openbsd:openssh:8.9p1",
                    "conf": "10",
                    "reason": "syn-ack",
                },
                80: {
                    "state": "open",
                    "name": "http",
                    "product": "Apache httpd",
                    "version": "2.4.58",
                    "extrainfo": "(Ubuntu)",
                    "cpe": "cpe:/a:apache:http_server:2.4.58",
                    "conf": "10",
                    "reason": "syn-ack",
                },
            },
        },
    )

    mock_scanner = MagicMock()
    mock_scanner.all_hosts.return_value = ["192.168.56.101"]
    mock_scanner.__getitem__.return_value = fake_host

    target = validate_target("192.168.56.101")
    ports = validate_port_spec("22,80")
    status_ok = {"available": True, "path": "nmap", "version": "7.95", "engine_label": "Nmap 7.95"}

    with (
        patch("scanner.network_discovery.get_nmap_status", return_value=status_ok),
        patch("scanner.network_discovery.create_port_scanner", return_value=mock_scanner),
    ):
        hosts, engine = discover_hosts(target)
        assert engine == "nmap (7.95)"
        assert hosts[0]["vendor"] == "Oracle VirtualBox"
        assert hosts[0]["latency_ms"] == 4.2

    with (
        patch("scanner.port_scanner.get_nmap_status", return_value=status_ok),
        patch("scanner.port_scanner.create_port_scanner", return_value=mock_scanner),
    ):
        _, port_rows, _ = scan_ports(target, ports)
        assert len(port_rows) == 2
        assert port_rows[0]["exposure_category"] == "Remote Administration"

    with (
        patch("scanner.service_detection.get_nmap_status", return_value=status_ok),
        patch("scanner.service_detection.create_port_scanner", return_value=mock_scanner),
    ):
        _, svc_rows, _ = detect_services(target, ports)
        assert svc_rows[0]["product"] == "OpenSSH"
        assert svc_rows[0]["version"] == "8.9p1"
        assert svc_rows[1]["product"] == "Apache httpd"
