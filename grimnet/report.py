"""Report rendering + ndiff-style comparison for GRIM Network.

Input is the normalized result schema::

    {job_id, engine, target_spec, started_at, finished_at,
     hosts: [{host, hostname, state,
              os_guess: {name, confidence, basis} | None,
              ports: [{port, protocol, state, service, product,
                       version, banner, latency_ms}]}]}

Formats: JSON, nmaprun-like XML, grepable (-oG style), normal (-oN style).
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET

__all__ = ["to_json", "to_xml", "to_grepable", "to_normal", "compare"]


def _hosts(result) -> list:
    return (result or {}).get("hosts") or []


def _version_str(port: dict) -> str:
    parts = [port.get("product"), port.get("version")]
    return " ".join(str(p) for p in parts if p)


def to_json(result) -> str:
    return json.dumps(result, indent=2, sort_keys=False, default=str) + "\n"


def to_xml(result) -> str:
    """Render an nmaprun-like XML document (well-formed, escaped)."""
    root = ET.Element("nmaprun", {
        "scanner": "grimnet",
        "engine": str(result.get("engine") or ""),
        "args": str(result.get("target_spec") or ""),
        "job_id": str(result.get("job_id") or ""),
        "startstr": str(result.get("started_at") or ""),
    })
    for host in _hosts(result):
        host_el = ET.SubElement(root, "host")
        ET.SubElement(host_el, "status", {"state": str(host.get("state") or "unknown")})
        addr = str(host.get("host") or "")
        addrtype = "ipv6" if ":" in addr else "ipv4"
        ET.SubElement(host_el, "address", {"addr": addr, "addrtype": addrtype})
        if host.get("hostname"):
            hostnames_el = ET.SubElement(host_el, "hostnames")
            ET.SubElement(hostnames_el, "hostname",
                          {"name": str(host["hostname"]), "type": "user"})
        ports_el = ET.SubElement(host_el, "ports")
        for port in host.get("ports") or []:
            port_el = ET.SubElement(ports_el, "port", {
                "protocol": str(port.get("protocol") or "tcp"),
                "portid": str(port.get("port")),
            })
            ET.SubElement(port_el, "state", {"state": str(port.get("state") or "unknown")})
            svc_attrs = {"name": str(port.get("service") or "unknown")}
            if port.get("product"):
                svc_attrs["product"] = str(port["product"])
            if port.get("version"):
                svc_attrs["version"] = str(port["version"])
            if port.get("banner"):
                svc_attrs["banner"] = str(port["banner"])
            ET.SubElement(port_el, "service", svc_attrs)
        os_guess = host.get("os_guess")
        if os_guess:
            os_el = ET.SubElement(host_el, "os")
            ET.SubElement(os_el, "osmatch", {
                "name": str(os_guess.get("name") or ""),
                "accuracy": str(os_guess.get("confidence") or 0),
                "basis": str(os_guess.get("basis") or ""),
            })
    runstats_el = ET.SubElement(root, "runstats")
    ET.SubElement(runstats_el, "finished",
                  {"timestr": str(result.get("finished_at") or "")})
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def to_grepable(result) -> str:
    """Render -oG style grepable output, one line per host."""
    lines = [
        "# GRIM Network grepable output — engine: %s — target: %s"
        % (result.get("engine") or "?", result.get("target_spec") or "?")
    ]
    for host in _hosts(result):
        addr = host.get("host") or ""
        hostname = host.get("hostname") or ""
        state = (host.get("state") or "unknown").capitalize()
        lines.append(f"Host: {addr} ({hostname})\tStatus: {state}")
        port_entries = []
        for port in host.get("ports") or []:
            version = _version_str(port).replace("/", " ")
            port_entries.append(
                "%s/%s/%s//%s//%s/" % (
                    port.get("port"), port.get("state") or "unknown",
                    port.get("protocol") or "tcp",
                    port.get("service") or "", version,
                )
            )
        if port_entries:
            lines.append(
                f"Host: {addr} ({hostname})\tPorts: " + ", ".join(port_entries)
            )
        os_guess = host.get("os_guess")
        if os_guess and os_guess.get("name"):
            lines.append(
                f"Host: {addr} ({hostname})\tOS: {os_guess['name']} "
                f"(confidence {os_guess.get('confidence')}%)"
            )
    return "\n".join(lines) + "\n"


def to_normal(result) -> str:
    """Render human-readable normal output, nmap -oN style."""
    lines = [
        "GRIM Network Intelligence Engine — scan report",
        "Engine: %s   Target: %s" % (result.get("engine") or "?",
                                     result.get("target_spec") or "?"),
    ]
    if result.get("started_at"):
        lines.append(f"Started: {result['started_at']}")
    lines.append("")
    hosts = _hosts(result)
    if not hosts:
        lines.append("No hosts in result.")
    for host in hosts:
        addr = host.get("host") or "?"
        hostname = host.get("hostname")
        label = f"{hostname} ({addr})" if hostname else str(addr)
        lines.append(f"GRIM scan report for {label}")
        state = (host.get("state") or "unknown").lower()
        lines.append("Host is up." if state == "up" else f"Host state: {state}.")
        os_guess = host.get("os_guess")
        if os_guess and os_guess.get("name"):
            lines.append(
                "OS guess: %s (%s%% confidence, basis: %s)"
                % (os_guess["name"], os_guess.get("confidence"),
                   os_guess.get("basis") or "unknown")
            )
        ports = host.get("ports") or []
        if ports:
            rows = []
            for port in sorted(ports, key=lambda p: (p.get("port") or 0,
                                                     p.get("protocol") or "")):
                rows.append((
                    f"{port.get('port')}/{port.get('protocol') or 'tcp'}",
                    str(port.get("state") or "unknown"),
                    str(port.get("service") or "unknown"),
                    _version_str(port),
                ))
            widths = [max(len(r[i]) for r in rows + [("PORT", "STATE", "SERVICE", "VERSION")])
                      for i in range(4)]
            header = ("PORT", "STATE", "SERVICE", "VERSION")
            lines.append("  ".join(header[i].ljust(widths[i]) for i in range(4)).rstrip())
            for row in rows:
                lines.append("  ".join(row[i].ljust(widths[i]) for i in range(4)).rstrip())
        else:
            lines.append("No ports reported.")
        lines.append("")
    if result.get("finished_at"):
        lines.append(f"Finished: {result['finished_at']}")
    return "\n".join(lines).rstrip() + "\n"


def compare(a, b) -> dict:
    """ndiff-style comparison of two normalized results (a = old, b = new)."""
    hosts_a = {h.get("host"): h for h in _hosts(a)}
    hosts_b = {h.get("host"): h for h in _hosts(b)}
    added = sorted(h for h in hosts_b if h not in hosts_a)
    removed = sorted(h for h in hosts_a if h not in hosts_b)

    port_changes = []
    for host in sorted(set(hosts_a) & set(hosts_b)):
        ports_a = {(p.get("port"), p.get("protocol") or "tcp"): p.get("state")
                   for p in hosts_a[host].get("ports") or []}
        ports_b = {(p.get("port"), p.get("protocol") or "tcp"): p.get("state")
                   for p in hosts_b[host].get("ports") or []}
        for key in sorted(set(ports_a) | set(ports_b),
                          key=lambda k: (k[0] or 0, k[1])):
            old, new = ports_a.get(key), ports_b.get(key)
            if old != new:
                port_changes.append({
                    "host": host,
                    "port": key[0],
                    "protocol": key[1],
                    "from": old,
                    "to": new,
                })
    return {
        "added_hosts": added,
        "removed_hosts": removed,
        "port_changes": port_changes,
    }
