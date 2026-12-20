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

# ---------------------------------------------------------------------------
# Full existing-Nmap control layer (v0.2): GRIM does NOT reimplement Nmap.
# It exposes the user's installed Nmap — every scan type, NSE, OS/service
# detection, timing, discovery — to agents via MCP/API + CLI, with an
# allowlist validator so agents get full power without shell/file abuse.
# ---------------------------------------------------------------------------
import glob as _glob
import os as _os

# Flags taking no value (full Nmap surface: discovery/scan/service/os/nse/misc)
_NO_VALUE = {
    "-sL","-sn","-Pn","-n","-R","-PE","-PP","-PM","-PR","--disable-arp-ping",
    "--traceroute","--resolve-all","--unique","--randomize-hosts",
    "-sS","-sT","-sA","-sW","-sM","-sU","-sN","-sF","-sX","-sY","-sZ","-sO",
    "-sV","--version-light","--version-all","--version-trace","--allports",
    "-O","--osscan-limit","--osscan-guess","--fuzzy","-A","-sC","-6","-4",
    "-F","-r","--open","--reason","--packet-trace","--iflist","-v","-vv","-vvv",
    "-d","-dd","--send-eth","--send-ip","--privileged","--unprivileged",
    "--defeat-rst-ratelimit","--defeat-icmp-ratelimit","--discovery-ignore-rst",
    "--system-dns","--noninteractive","-T0","-T1","-T2","-T3","-T4","-T5",
}
# Flags taking one value (validated by pattern below)
_VALUE = {
    "-PS","-PA","-PU","-PY","-PO","-p","--exclude-ports","--top-ports",
    "--port-ratio","--version-intensity","--max-os-tries","--script",
    "--script-args","--script-timeout","--scanflags","-sI","-b",
    "--min-hostgroup","--max-hostgroup","--min-parallelism","--max-parallelism",
    "--min-rtt-timeout","--max-rtt-timeout","--initial-rtt-timeout",
    "--max-retries","--host-timeout","--scan-delay","--max-scan-delay",
    "--min-rate","--max-rate","--exclude","--dns-servers","--ttl",
    "--source-port","-g","-e","--mtu","--data-length","--stats-every",
}
# Never agent-accessible: file read/write, spoofing/decoys, proxies, datadir
_BLOCKED = {"-oN","-oX","-oG","-oS","-oA","-iL","--excludefile","--datadir",
            "--servicedb","--versiondb","-D","-S","--spoof-mac","--proxies",
            "--script-args-file","--resume","--stylesheet","--ip-options",
            "--data","--data-string","-f","--badsum","--adler32","--route-dst"}
_DANGEROUS_CATEGORIES = {"dos","exploit","brute","fuzzer","malware","intrusive"}

def validate_nmap_args(args: list[str]) -> list[str]:
    """Validate agent-supplied Nmap args against allowlist. Returns clean list.
    Raises ValueError on anything blocked/unknown — no shell, no file IO."""
    import re as _re
    out, i = [], 0
    while i < len(args):
        a = str(args[i])
        flag, eq, inline = a.partition("=")
        if flag in _BLOCKED or a in _BLOCKED:
            raise ValueError(f"blocked Nmap option for agent control: {flag}")
        if a in _NO_VALUE:
            out.append(a); i += 1; continue
        # combined short flags like -sV -O already separate; -PS443 style:
        m = _re.match(r"^(-P[S A U Y O]|--script|-p|-T)(.+)$", a.replace(" ", ""))
        base = None
        for cand in sorted(_VALUE, key=len, reverse=True):
            if a == cand or a.startswith(cand + "=") or (len(cand) <= 3 and a.startswith(cand) and len(a) > len(cand)):
                base = cand; break
        if base is None:
            raise ValueError(f"unknown/not-allowlisted Nmap option: {a}")
        if eq:
            value = inline
        elif a != base:
            value = a[len(base):]
        else:
            i += 1
            if i >= len(args):
                raise ValueError(f"option {base} needs a value")
            value = str(args[i])
        if not _re.fullmatch(r"[A-Za-z0-9_,.:/\-+*()| ]{1,512}", value) or ".." in value:
            raise ValueError(f"unsafe value for {base}: {value!r}")
        if base == "--script":
            cats = set(_re.split(r"[,() ]+", value.lower()))
            bad = cats & _DANGEROUS_CATEGORIES
            if bad and _os.environ.get("GRIMNET_ALLOW_DANGEROUS_SCRIPTS") != "1":
                raise ValueError(f"script categories {sorted(bad)} need GRIMNET_ALLOW_DANGEROUS_SCRIPTS=1 (admin)")
            if "/" in value or value.endswith(".nse"):
                raise ValueError("script file paths not allowed; use names/categories")
        out += [base, value] if base.startswith("--") or base in ("-p","-g","-e") else [base + value]
        i += 1
    return out

def ecosystem() -> dict:
    """Installed Nmap ecosystem: nmap/ncat/nping/ndiff/zenmap + NSE inventory."""
    import shutil as _sh
    tools = {}
    for name in ("nmap", "ncat", "nping", "ndiff", "zenmap"):
        path = _sh.which(name)
        version = None
        if path:
            try:
                r = subprocess.run([path, "--version"], capture_output=True,
                                   text=True, timeout=10)
                version = (r.stdout or r.stderr).strip().splitlines()[0][:120]
            except Exception:
                version = None
        tools[name] = {"installed": bool(path), "path": path, "version": version}
    scripts = []
    for d in ("/usr/share/nmap/scripts", "/usr/local/share/nmap/scripts",
              _os.path.expanduser("~/.nmap/scripts")):
        scripts += _glob.glob(_os.path.join(d, "*.nse"))
    tools["nse"] = {"script_count": len(scripts),
                    "categories": ["auth","broadcast","brute","default","discovery",
                                   "dos","exploit","external","fuzzer","info",
                                   "intrusive","malware","safe","version","vuln"]}
    tools["grim_role"] = "MCP/API control layer over existing installed Nmap; no reimplementation, no bundled Nmap (NPSL)"
    return tools

def list_nse_scripts(search: str = "", limit: int = 100) -> dict:
    names = []
    for d in ("/usr/share/nmap/scripts", "/usr/local/share/nmap/scripts"):
        names += [_os.path.basename(p)[:-4] for p in _glob.glob(_os.path.join(d, "*.nse"))]
    names = sorted(set(names))
    if search:
        names = [n for n in names if search.lower() in n.lower()]
    return {"count": len(names), "scripts": names[:limit],
            "note": None if names else "Nmap not installed or scripts dir not found"}

def run_nmap_full(targets, args=None, timeout=600) -> dict:
    """Run installed Nmap with full allowlisted options; normalized result.
    This is the complete Nmap — all scan types, -sV, -O, NSE, timing — via GRIM."""
    info = available()
    if not info.get("installed"):
        raise RuntimeError("Nmap is not installed on this system. Install it "
                           "(e.g. sudo apt install nmap on Zorin/Ubuntu/Debian); "
                           "GRIM controls your existing Nmap, it does not bundle it.")
    clean_targets = _validate(list(targets), None)
    clean_args = validate_nmap_args(list(args or []))
    cmd = [info["path"], "-oX", "-"] + clean_args + clean_targets
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"nmap timed out after {timeout}s")
    if not r.stdout.strip():
        raise RuntimeError(f"nmap produced no XML (exit {r.returncode}): {r.stderr.strip()[:500]}")
    result = parse_nmap_xml(r.stdout, " ".join(clean_targets))
    result["engine"] = "nmap-full"
    result["command"] = cmd
    result["nmap_version"] = info.get("version")
    return result
