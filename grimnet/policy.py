"""Scope / authorization policy for GRIM Network Intelligence Engine.

Rules (enforced before any packet is sent):
- Loopback, private (RFC1918), link-local and unspecified targets are
  allowed without extra authorization: they are the operator's own lab.
- Public (globally routable) targets require authorized=True, i.e. the
  operator explicitly asserts they own the target or have written
  permission to test it.
- Host count is capped so a typo'd /8 cannot turn into a mass scan.
- Hostnames are resolved once here; every resolved address is checked,
  so a public name pointing at a public IP cannot slip through as
  "just a hostname", and vice versa.
No stealth, evasion or exploitation logic lives here or anywhere else.
"""
from __future__ import annotations

import ipaddress
import socket

MAX_HOSTS = 1024


def _classify(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_private:  # RFC1918 + CGNAT + documentation ranges etc.
        return "private"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved or ip.is_unspecified:
        return "reserved"
    return "public"


def _expand(spec: str, cap: int) -> tuple[list[str], str | None]:
    """Expand one target spec to IPs. Returns (ips, error)."""
    spec = spec.strip()
    if not spec:
        return [], "empty target"
    # CIDR
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError as exc:
            return [], f"invalid network {spec!r}: {exc}"
        if net.num_addresses > cap:
            return [], (f"{spec} expands to {net.num_addresses} hosts, "
                        f"over the {cap}-host cap")
        hosts = list(net.hosts()) or [net.network_address]
        return [str(h) for h in hosts], None
    # Last-octet range a.b.c.1-254
    if "-" in spec and spec.count(".") == 3:
        base, _, rng = spec.rpartition(".")
        lo_s, _, hi_s = rng.partition("-")
        try:
            lo, hi = int(lo_s), int(hi_s)
            ipaddress.IPv4Address(f"{base}.0")
        except ValueError:
            return [], f"invalid range target {spec!r}"
        if not (0 <= lo <= hi <= 255):
            return [], f"invalid range target {spec!r}"
        if hi - lo + 1 > cap:
            return [], f"{spec} expands over the {cap}-host cap"
        return [f"{base}.{i}" for i in range(lo, hi + 1)], None
    # Plain IP
    try:
        return [str(ipaddress.ip_address(spec))], None
    except ValueError:
        pass
    # Hostname: resolve and check every answer.
    try:
        infos = socket.getaddrinfo(spec, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        return [], f"cannot resolve {spec!r}: {exc}"
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        return [], f"cannot resolve {spec!r}: no addresses"
    return ips, None


def validate_scope(targets: list[str], authorized: bool = False,
                   max_hosts: int = MAX_HOSTS) -> dict:
    """Validate a target list against the authorization policy.

    Returns {ok, errors, warnings, targets} where targets is the flat,
    de-duplicated list of concrete IPs that may be scanned (empty when
    ok is False, so a caller cannot accidentally scan a rejected scope).
    """
    errors: list[str] = []
    warnings: list[str] = []
    resolved: list[str] = []

    if not targets:
        return {"ok": False, "errors": ["no targets given"],
                "warnings": [], "targets": []}

    for spec in targets:
        ips, err = _expand(str(spec), max_hosts)
        if err:
            errors.append(err)
            continue
        for ip_s in ips:
            ip = ipaddress.ip_address(ip_s)
            kind = _classify(ip)
            if kind == "multicast":
                errors.append(f"{spec} -> {ip_s}: multicast targets are not scannable")
            elif kind == "reserved":
                errors.append(f"{spec} -> {ip_s}: reserved/unspecified address")
            elif kind == "public" and not authorized:
                errors.append(
                    f"{spec} -> {ip_s}: public target requires explicit "
                    "authorization (authorized=True / --authorized); only "
                    "scan systems you own or have written permission to test")
            elif kind == "public":
                warnings.append(f"{spec} -> {ip_s}: public target, "
                                "operator asserted authorization")
                resolved.append(ip_s)
            else:
                resolved.append(ip_s)

    # De-duplicate, preserve order.
    seen: set[str] = set()
    unique = [t for t in resolved if not (t in seen or seen.add(t))]
    if len(unique) > max_hosts:
        errors.append(f"scope expands to {len(unique)} hosts, "
                      f"over the {max_hosts}-host cap")

    ok = not errors
    return {"ok": ok, "errors": errors, "warnings": warnings,
            "targets": unique if ok else []}
