"""Tests for NetShield ethical scope validation and input sanitization."""

import pytest

from scanner.validators import (
    ValidationError,
    require_authorization,
    validate_port_spec,
    validate_scan_type,
    validate_target,
)


def test_authorization_requires_explicit_confirmation():
    assert require_authorization(True) is True
    assert require_authorization("on") is True
    assert require_authorization("true") is True

    for bad in (False, None, "", "false", "0", "no", 0):
        with pytest.raises(ValidationError):
            require_authorization(bad)


def test_validate_target_allows_localhost_and_rfc1918():
    loc = validate_target("localhost")
    assert loc.normalized_target == "127.0.0.1"
    assert loc.scope_label == "Localhost Loopback"
    assert loc.expanded_hosts == ("127.0.0.1",)

    lab = validate_target("192.168.56.10")
    assert lab.normalized_target == "192.168.56.10"
    assert lab.scope_label == "Authorized Private Lab Network"

    cidr = validate_target("10.10.20.0/29")
    assert cidr.is_cidr is True
    assert cidr.host_count == 6


@pytest.mark.parametrize(
    "bad_target",
    [
        "8.8.8.8",
        "1.1.1.1/32",
        "scanme.nmap.org",
        "https://127.0.0.1",
        "169.254.169.254",
        "169.254.0.0/16",
        "0.0.0.0",
        "224.0.0.1",
        "192.168.0.0/16",
        "127.0.0.1; whoami",
        "-sS 127.0.0.1",
        "127.0.0.1 --script=vuln",
    ],
)
def test_validate_target_blocks_public_ssrf_and_injection(bad_target):
    with pytest.raises(ValidationError):
        validate_target(bad_target)


def test_validate_port_spec_accepts_presets_and_bounded_ranges():
    preset = validate_port_spec("web")
    assert 80 in preset.ports and 443 in preset.ports

    custom = validate_port_spec("443,22,80-82")
    assert custom.ports == (22, 80, 81, 82, 443)
    assert custom.canonical_spec == "22,80,81,82,443"


@pytest.mark.parametrize(
    "bad_ports",
    [
        "0",
        "65536",
        "100-50",
        "1-2000",
        "80 --script=http-enum",
        "abc",
    ],
)
def test_validate_port_spec_rejects_invalid_or_oversized(bad_ports):
    with pytest.raises(ValidationError):
        validate_port_spec(bad_ports)


def test_validate_scan_type():
    assert validate_scan_type("full_vapt") == "full_vapt"
    assert validate_scan_type("discovery") == "discovery"
    with pytest.raises(ValidationError):
        validate_scan_type("exploit_all")
