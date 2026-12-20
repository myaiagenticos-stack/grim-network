"""Built-in scan profiles for GRIM Network Intelligence Engine.

A profile is a plain dict of scan options consumed by the scanner/CLI/MCP
layers. ``ports`` uses the same spec syntax as the CLI port parser
(``top100``, ``1-1024``, ``22,80,443`` ...).
"""
from __future__ import annotations

import copy
from typing import Any

PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "description": "Fast top-100 TCP scan, no banner grabbing.",
        "ports": "top100",
        "udp": False,
        "banner": False,
        "discovery_only": False,
        "timeout": 0.8,
        "concurrency": 200,
    },
    "standard": {
        "description": "TCP 1-1024 with service banner detection.",
        "ports": "1-1024",
        "udp": False,
        "banner": True,
        "discovery_only": False,
        "timeout": 1.0,
        "concurrency": 200,
    },
    "full": {
        "description": "All 65535 TCP ports with banner detection (slow).",
        "ports": "1-65535",
        "udp": False,
        "banner": True,
        "discovery_only": False,
        "timeout": 1.5,
        "concurrency": 500,
    },
    "udp": {
        "description": "Common UDP services (DNS, DHCP, NTP, SNMP, SIP...).",
        "ports": "53,67,68,69,123,161,500,514,520,1194,1900,5060,5353",
        "udp": True,
        "banner": False,
        "discovery_only": False,
        "timeout": 2.0,
        "concurrency": 100,
    },
    "discovery": {
        "description": "Host discovery only, no port scan (nmap -sn style).",
        "ports": "",
        "udp": False,
        "banner": False,
        "discovery_only": True,
        "timeout": 1.0,
        "concurrency": 200,
    },
    "service": {
        "description": "Top-100 TCP with deep service/banner fingerprinting.",
        "ports": "top100",
        "udp": False,
        "banner": True,
        "discovery_only": False,
        "timeout": 1.5,
        "concurrency": 100,
    },
}


def get_profile(name: str) -> dict[str, Any]:
    """Return a copy of profile ``name`` (mutating it is safe)."""
    try:
        return copy.deepcopy(PROFILES[name])
    except KeyError:
        raise KeyError(
            f"unknown profile {name!r}; available: {', '.join(sorted(PROFILES))}"
        ) from None


def list_profiles() -> list[dict[str, Any]]:
    """All profiles as dicts with a ``name`` field, sorted by name."""
    return [{"name": name, **copy.deepcopy(PROFILES[name])}
            for name in sorted(PROFILES)]
