"""Nmap adapter for GRIM Network Intelligence Engine.

Hybrid-engine rule: upstream Nmap is integrated through this explicit
adapter only. No Nmap source is bundled; the system ``nmap`` binary is
invoked with an argument array (never a shell), its XML output is parsed
and normalized into the GRIM result schema, and provenance is recorded
via ``engine='nmap-adapter'``.

Normalized schema::

    {job_id, engine, target_spec, started_at, finished_at,
     hosts: [{host, hostname, state,
              os_guess: {name, confidence, basis} | None,
              ports: [{port, protocol, state, service, product,
                       version, banner, latency_ms}]}]}
"""
from __future__ import annotations

import re
import shutil
import subprocess
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

__all__ = ["available", "run_nmap", "traceroute", "parse_nmap_xml"]

_PORTS_RE = re.compile(r"^[0-9][0-9,\-]*$")
_TARGET_RE = re.compile(r"^[A-Za-z0-9._\-:/\[\]]+$")


def _iso(epoch: str | None) -> str | None:
    if not epoch:
        return None
    try:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def available() -> dict:
    """Report whether a system nmap binary is present, and its version."""
    path = shutil.which("nmap")
    if not path:
        return {"installed": False, "path": None, "version": None}
    version = None
    try:
        proc = subprocess.run(
            [path, "--version"], capture_output=True, text=True, timeout=10
        )
        first = (proc.stdout or "").splitlines()
        if first:
            m = re.search(r"(\d+\.\d+(?:\.\d+)?)", first[0])
            version = m.group(1) if m else first[0].strip()
    except (OSError, subprocess.TimeoutExpired):
        version = None
    return {"installed": True, "path": path, "version": version}


def _validate(targets, ports) -> list[str]:
    if isinstance(targets, str):
        targets = [targets]
    targets = [str(t).strip() for t in targets if str(t).strip()]
    if not targets:
        raise ValueError("at least one target is required")
    for t in targets:
        # Block option injection: a target must never look like a flag.
        if t.startswith("-") or not _TARGET_RE.match(t):
            raise ValueError(f"invalid target: {t!r}")
    if ports is not None:
        ports = str(ports).strip()
        if ports and not _PORTS_RE.match(ports):
            raise ValueError(f"invalid port specification: {ports!r}")
    return targets


def parse_nmap_xml(xml_text: str, target_spec: str = "") -> dict:
    """Parse ``nmap -oX -`` output into the normalized GRIM schema."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise RuntimeError(f"could not parse nmap XML output: {exc}") from exc

    hosts = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.get("state", "unknown") if status_el is not None else "unknown"

        address = None
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") in ("ipv4", "ipv6"):
                address = addr_el.get("addr")
                break
            if address is None:
                address = addr_el.get("addr")

        hostname = None
        hn_el = host_el.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.get("name")

        ports = []
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            svc_el = port_el.find("service")
            version = None
            product = None
            service = None
            banner = None
            if svc_el is not None:
                service = svc_el.get("name")
                product = svc_el.get("product")
                version = svc_el.get("version")
                extra = svc_el.get("extrainfo")
                if extra:
                    version = f"{version} ({extra})" if version else extra
                banner = svc_el.get("ostype") or None
            try:
                port_num = int(port_el.get("portid", "0"))
            except ValueError:
                continue
            ports.append({
                "port": port_num,
                "protocol": port_el.get("protocol", "tcp"),
                "state": state_el.get("state", "unknown") if state_el is not None else "unknown",
                "service": service,
                "product": product,
                "version": version,
                "banner": banner,
                "latency_ms": None,
            })

        os_guess = None
        osmatch_el = host_el.find("os/osmatch")
        if osmatch_el is not None and osmatch_el.get("name"):
            try:
                confidence = int(osmatch_el.get("accuracy", "0"))
            except ValueError:
                confidence = 0
            os_guess = {
                "name": osmatch_el.get("name"),
                "confidence": confidence,
                "basis": "nmap osmatch",
            }

        hosts.append({
            "host": address,
            "hostname": hostname,
            "state": state,
            "os_guess": os_guess,
            "ports": ports,
        })

    finished_el = root.find("runstats/finished")
    return {
        "job_id": uuid.uuid4().hex,
        "engine": "nmap-adapter",
        "target_spec": target_spec or root.get("args", ""),
        "started_at": _iso(root.get("start")),
        "finished_at": _iso(finished_el.get("time")) if finished_el is not None else None,
        "hosts": hosts,
    }


def run_nmap(targets, ports=None, udp=False, service=False,
             os_detect=False, timeout=300) -> dict:
    """Run system nmap via argument array and return normalized results.

    Raises RuntimeError if nmap is absent, times out, or fails;
    ValueError for invalid targets/ports (option-injection guard).
    """
    info = available()
    if not info["installed"]:
        raise RuntimeError(
            "nmap is not installed on this system; the nmap-adapter engine "
            "is unavailable. Install nmap (e.g. 'sudo apt install nmap') or "
            "use the native engine."
        )
    target_list = _validate(targets, ports)

    args = [info["path"], "-oX", "-"]
    if udp:
        args.append("-sU")
    if service:
        args.append("-sV")
    if os_detect:
        args.append("-O")
    if ports:
        args += ["-p", str(ports).strip()]
    args += target_list

    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"nmap timed out after {timeout}s") from exc
    except OSError as exc:
        raise RuntimeError(f"failed to execute nmap: {exc}") from exc

    if proc.returncode != 0 and not proc.stdout.strip():
        detail = (proc.stderr or "").strip().splitlines()
        raise RuntimeError(
            "nmap failed (exit %d): %s" % (proc.returncode, detail[-1] if detail else "no output")
        )
    return parse_nmap_xml(proc.stdout, target_spec=" ".join(target_list))


def traceroute(host, timeout=60) -> dict:
    """Traceroute via system traceroute/tracepath if present.

    Returns {supported: False, reason} honestly when no tool exists —
    never fabricates hops.
    """
    host = str(host).strip()
    if not host or host.startswith("-") or not _TARGET_RE.match(host):
        raise ValueError(f"invalid host: {host!r}")

    tool = shutil.which("traceroute")
    if tool:
        args = [tool, "-n", "-w", "2", "-q", "1", "-m", "30", host]
        name = "traceroute"
    else:
        tool = shutil.which("tracepath")
        if not tool:
            return {
                "supported": False,
                "host": host,
                "reason": "neither 'traceroute' nor 'tracepath' is installed",
                "hops": [],
            }
        args = [tool, "-n", host]
        name = "tracepath"

    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"supported": True, "tool": name, "host": host,
                "reason": f"{name} timed out after {timeout}s", "hops": []}
    except OSError as exc:
        return {"supported": False, "host": host,
                "reason": f"failed to execute {name}: {exc}", "hops": []}

    hops = []
    for line in (proc.stdout or "").splitlines():
        m = re.match(r"\s*(\d+)[\s:]+(\S+)(?:\s+([\d.]+)\s*ms)?", line)
        if not m or m.group(2) in ("traceroute", "to"):
            continue
        hops.append({
            "hop": int(m.group(1)),
            "address": None if m.group(2) == "*" else m.group(2),
            "latency_ms": float(m.group(3)) if m.group(3) else None,
            "raw": line.strip(),
        })
    return {"supported": True, "tool": name, "host": host, "hops": hops,
            "raw": proc.stdout}
