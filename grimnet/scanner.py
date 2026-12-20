"""Native scanning engine (stdlib only, no root, no raw sockets).

Honest capability statement:
- TCP: full connect() scan. open / closed (RST) / filtered (timeout or
  unreachable). This is Nmap -sT semantics, NOT SYN stealth (-sS needs
  raw sockets + privileges; the nmap adapter covers that when nmap is
  installed). No evasion features, by design.
- UDP: connected-datagram probe with a service-appropriate payload.
  Reply -> open, ICMP port-unreachable (ConnectionRefusedError on a
  connected UDP socket, Linux) -> closed, silence -> open|filtered
  (exactly Nmap's classification for that evidence).
- Service/version: banner grab + regex fingerprinting for common
  protocols. A guess, labelled as such; not Nmap's probe database.
- OS: TTL heuristic from ICMP echo reply only, low confidence, clearly
  labelled. Not Nmap -O fingerprinting.
- Discovery: ICMP echo via the system ping binary (argument array,
  never a shell) and/or TCP ping to common ports.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone

from . import __version__
from .policy import _expand as _expand_target  # shared target expansion

# ---------------------------------------------------------------- ports

SERVICE_NAMES: dict[str, int] = {
    "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53,
    "dns": 53, "dhcp": 67, "tftp": 69, "http": 80, "kerberos": 88,
    "pop3": 110, "ntp": 123, "netbios-ns": 137, "netbios-ssn": 139,
    "imap": 143, "snmp": 161, "ldap": 389, "https": 443,
    "microsoft-ds": 445, "smb": 445, "syslog": 514, "ldaps": 636,
    "imaps": 993, "pop3s": 995, "openvpn": 1194, "mssql": 1433,
    "oracle": 1521, "pptp": 1723, "nfs": 2049, "mysql": 3306,
    "rdp": 3389, "ms-wbt-server": 3389, "postgresql": 5432,
    "postgres": 5432, "vnc": 5900, "redis": 6379, "http-proxy": 8080,
    "https-alt": 8443, "mongodb": 27017, "memcached": 11211,
    "elasticsearch": 9200, "docker": 2375, "kubernetes": 6443,
}
_PORT_SERVICE = {v: k for k, v in SERVICE_NAMES.items()}
_PORT_SERVICE.update({53: "domain", 445: "microsoft-ds", 5432: "postgresql",
                      3389: "ms-wbt-server"})

# Most-common ports, roughly Nmap frequency order (top-100 style list).
TOP_PORTS: list[int] = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306,
    8080, 1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465,
    548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000,
    32768, 554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666,
    646, 5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800, 106, 2121,
    1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543, 544, 5101,
    144, 7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432,
    1900, 3986, 13, 1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717,
    4899, 9100, 119, 37, 1000, 3001, 5001, 6310, 6311,
]

_DISCOVERY_TCP_PORTS = [80, 443, 22, 445, 3389, 8080]


def parse_ports(spec: str | None) -> list[int]:
    """Parse '22,80,8000-8010,https' / 'top100' / 'top1000' / '-' (all)."""
    if spec is None or str(spec).strip() == "":
        return list(TOP_PORTS)
    spec = str(spec).strip().lower()
    if spec == "-":
        return list(range(1, 65536))
    if spec in ("top100", "top-100", "fast", "-f"):
        return list(TOP_PORTS[:100])
    if spec.startswith("top"):
        n = int(spec[3:].lstrip("-") or "100")
        if n <= len(TOP_PORTS):
            return list(TOP_PORTS[:n])
        extra = [p for p in range(1, 10000) if p not in set(TOP_PORTS)]
        return (list(TOP_PORTS) + extra)[:n]
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if part in SERVICE_NAMES:
            ports.append(SERVICE_NAMES[part])
        elif "-" in part and not part.startswith("-"):
            lo_s, _, hi_s = part.partition("-")
            lo, hi = int(lo_s), int(hi_s)
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"invalid port range {part!r}")
            ports.extend(range(lo, hi + 1))
        else:
            p = int(part)  # ValueError propagates: caller reports it
            if not 1 <= p <= 65535:
                raise ValueError(f"port out of range: {p}")
            ports.append(p)
    seen: set[int] = set()
    return [p for p in ports if not (p in seen or seen.add(p))]


def parse_targets(spec: str, max_hosts: int = 256) -> list[str]:
    """Parse IP / CIDR / hostname / a.b.c.1-254 (comma or space separated)."""
    out: list[str] = []
    for part in re.split(r"[,\s]+", str(spec).strip()):
        if not part:
            continue
        ips, err = _expand_target(part, max_hosts)
        if err:
            raise ValueError(err)
        out.extend(ips)
    seen: set[str] = set()
    unique = [t for t in out if not (t in seen or seen.add(t))]
    if len(unique) > max_hosts:
        raise ValueError(f"{spec!r} expands to {len(unique)} hosts, "
                         f"over max_hosts={max_hosts}")
    if not unique:
        raise ValueError(f"no targets parsed from {spec!r}")
    return unique


# ------------------------------------------------------- fingerprinting

# (regex, service, product-template, version-group) over the banner text.
_BANNER_RULES: list[tuple[re.Pattern, str, str, int | None]] = [
    (re.compile(r"^SSH-[\d.]+-OpenSSH[_-]([\w.]+)", re.I), "ssh", "OpenSSH", 1),
    (re.compile(r"^SSH-[\d.]+-(\S+)", re.I), "ssh", r"\1", None),
    (re.compile(r"^HTTP/[\d.]+ \d+.*?\r?\nServer:\s*([^\r\n]+)", re.I | re.S),
     "http", r"\1", None),
    (re.compile(r"^HTTP/[\d.]+ \d+", re.I), "http", "", None),
    (re.compile(r"^220[ -].*FTP", re.I | re.S), "ftp", "", None),
    (re.compile(r"^220[ -](\S+) (?:E?SMTP|Microsoft)", re.I), "smtp", r"\1", None),
    (re.compile(r"^220[ -].*SMTP", re.I | re.S), "smtp", "", None),
    (re.compile(r"^\+OK.*(?:POP3|Dovecot|Cyrus)", re.I | re.S), "pop3", "", None),
    (re.compile(r"^\* OK.*IMAP", re.I | re.S), "imap", "", None),
    (re.compile(r"([\d]+\.[\d]+\.[\d]+)[\w.-]*\x00.*mysql", re.I | re.S),
     "mysql", "MySQL", 1),
    (re.compile(r"PostgreSQL ([\d.]+)", re.I), "postgresql", "PostgreSQL", 1),
    (re.compile(r"-ERR.*Redis|redis_version:([\d.]+)", re.I | re.S),
     "redis", "Redis", 1),
    (re.compile(r"MongoDB|ismaster", re.I), "mongodb", "MongoDB", None),
    (re.compile(r"^-ERR|\+PONG", re.I), "redis", "Redis", None),
]

# Probe sent when a service does not speak first.
_PROBES: dict[int, bytes] = {
    80: b"HEAD / HTTP/1.0\r\nHost: grimnet\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: grimnet\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\nHost: grimnet\r\n\r\n",
    8443: b"HEAD / HTTP/1.0\r\nHost: grimnet\r\n\r\n",
    443: b"HEAD / HTTP/1.0\r\nHost: grimnet\r\n\r\n",
    6379: b"PING\r\n",
    11211: b"version\r\n",
    5432: b"",  # postgres speaks only after startup msg; banner stays empty
}


def _fingerprint(port: int, banner: str) -> tuple[str, str, str]:
    """Return (service, product, version) best guess from a banner."""
    for rx, service, product, vgroup in _BANNER_RULES:
        m = rx.search(banner)
        if m:
            prod = m.expand(product) if "\\" in product else product
            version = ""
            if vgroup and m.lastindex and m.lastindex >= vgroup:
                version = m.group(vgroup) or ""
            # Split "nginx/1.24.0" style product strings.
            vm = re.match(r"^([\w .+-]+?)/([\d][\w.]*)$", prod.strip())
            if vm and not version:
                prod, version = vm.group(1).strip(), vm.group(2)
            return service, prod.strip(), version
    return _PORT_SERVICE.get(port, "unknown"), "", ""


def _clean_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace")
    text = "".join(c if c.isprintable() or c in "\r\n\t" else "." for c in text)
    return text.strip()[:512]


# ------------------------------------------------------------------ TCP

async def _tcp_port(host: str, port: int, timeout: float,
                    banner: bool, sem: asyncio.Semaphore) -> dict:
    async with sem:
        start = time.perf_counter()
        state, raw = "filtered", b""
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout)
            state = "open"
            if banner:
                # Generic HTTP probe fallback (like Nmap's NULL/GenericLines
                # probes): harmless to most services, elicits HTTP banners
                # on non-standard ports. Speak-first services already
                # answered in the read-first window below.
                probe = _PROBES.get(port, b"HEAD / HTTP/1.0\r\n"
                                          b"Host: grimnet\r\n\r\n")
                # Services that speak first (ssh/ftp/smtp) answer with no
                # probe; HTTP-like ports need one. Read-first briefly,
                # then probe, then read again. (The first timeout must
                # not abort the probe — hence the nested try.)
                try:
                    raw = await asyncio.wait_for(reader.read(1024),
                                                 min(timeout, 0.6))
                except (asyncio.TimeoutError, ConnectionError, OSError):
                    raw = b""
                if not raw and probe:
                    try:
                        writer.write(probe)
                        await writer.drain()
                        raw = await asyncio.wait_for(reader.read(1024), timeout)
                    except (asyncio.TimeoutError, ConnectionError, OSError):
                        raw = b""
        except ConnectionRefusedError:
            state = "closed"
        except (asyncio.TimeoutError, TimeoutError):
            state = "filtered"
        except OSError:
            state = "filtered"  # unreachable / reset during connect
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        latency = round((time.perf_counter() - start) * 1000, 2)
        text = _clean_banner(raw) if state == "open" else ""
        service, product, version = _fingerprint(port, text)
        return {"port": port, "protocol": "tcp", "state": state,
                "service": service, "product": product, "version": version,
                "banner": text, "latency_ms": latency}


# ------------------------------------------------------------------ UDP

_UDP_PAYLOADS: dict[int, bytes] = {
    # Minimal DNS query for "." NS
    53: bytes.fromhex("1234010000010000000000000000020001"),
    123: b"\x1b" + b"\x00" * 47,                    # NTP client
    161: bytes.fromhex("302902010104067075626c6963a01c0204020"
                       "304050201000201003010"),    # SNMPv1 get sysDescr-ish
    137: bytes.fromhex("a2480000000100000000000020434b414141414141"
                       "414141414141414141414141414141414141414141"
                       "410000210001"),             # NetBIOS name query
    69: b"\x00\x01grimnet\x00octet\x00",           # TFTP RRQ
    500: b"\x00" * 28,                             # ISAKMP-ish
}


def _udp_port_sync(host: str, port: int, timeout: float) -> dict:
    start = time.perf_counter()
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    state, raw = "open|filtered", b""
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.send(_UDP_PAYLOADS.get(port, b"\x00"))
        try:
            raw = sock.recv(2048)
            state = "open"
        except ConnectionRefusedError:
            state = "closed"   # ICMP port-unreachable (Linux connected UDP)
        except (socket.timeout, TimeoutError):
            state = "open|filtered"
    except OSError:
        state = "filtered"
    finally:
        sock.close()
    latency = round((time.perf_counter() - start) * 1000, 2)
    text = _clean_banner(raw) if state == "open" else ""
    service, product, version = _fingerprint(port, text)
    if port == 53 and state == "open":
        service = "domain"
    return {"port": port, "protocol": "udp", "state": state,
            "service": service, "product": product, "version": version,
            "banner": text, "latency_ms": latency}


# ------------------------------------------------------------- discovery

def _ping(host: str, timeout: float = 1.0) -> tuple[bool, int | None]:
    """ICMP echo via system ping (arg array). Returns (alive, ttl)."""
    exe = shutil.which("ping")
    if not exe:
        return False, None
    wait = max(1, int(timeout + 0.5))
    try:
        proc = subprocess.run(
            [exe, "-c", "1", "-W", str(wait), "-n", host],
            capture_output=True, text=True, timeout=wait + 2)
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    if proc.returncode != 0:
        return False, None
    m = re.search(r"ttl[= ](\d+)", proc.stdout, re.I)
    return True, int(m.group(1)) if m else None


def _os_guess_from_ttl(ttl: int | None) -> dict | None:
    if ttl is None:
        return None
    # Initial TTLs: Linux/Android 64, Windows 128, network gear 255.
    # Observed TTL only decreases with hops, so nearest-above is the guess.
    if ttl <= 64:
        name = "Linux/Unix-like (initial TTL 64)"
    elif ttl <= 128:
        name = "Windows-like (initial TTL 128)"
    else:
        name = "Network-device-like (initial TTL 255)"
    return {"name": name, "confidence": "low",
            "basis": f"ICMP reply TTL={ttl} heuristic only — not OS "
                     "fingerprinting; use nmap adapter -O for real detection"}


async def _tcp_ping(host: str, timeout: float) -> bool:
    for port in _DISCOVERY_TCP_PORTS:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout)
            writer.close()
            return True
        except ConnectionRefusedError:
            return True  # RST proves the host is up
        except (asyncio.TimeoutError, OSError):
            continue
    return False


# ------------------------------------------------------------------ scan

async def scan_host(host: str, ports: list[int], udp: bool = False,
                    banner: bool = True, timeout: float = 1.0,
                    concurrency: int = 200) -> dict:
    sem = asyncio.Semaphore(max(1, concurrency))
    tasks = [_tcp_port(host, p, timeout, banner, sem) for p in ports]
    results = list(await asyncio.gather(*tasks)) if tasks else []
    if udp:
        loop = asyncio.get_running_loop()
        udp_results = await asyncio.gather(*(
            loop.run_in_executor(None, _udp_port_sync, host, p, timeout)
            for p in ports))
        results.extend(udp_results)
    results.sort(key=lambda r: (r["protocol"], r["port"]))
    hostname = ""
    try:
        hostname = socket.gethostbyaddr(host)[0]
    except (socket.herror, socket.gaierror, OSError):
        hostname = ""
    up = any(r["state"] in ("open", "closed") for r in results)
    return {"host": host, "hostname": hostname,
            "state": "up" if up else "unknown",
            "os_guess": None, "ports": results}


def scan(targets: list[str], ports: list[int], udp: bool = False,
         banner: bool = True, timeout: float = 1.0, concurrency: int = 200,
         discovery_only: bool = False,
         target_spec: str | None = None) -> dict:
    """Synchronous scan over concrete IPs -> normalized result dict.

    Caller must run policy.validate_scope first; scan() trusts its input
    list (already-validated IPs) and never widens it.
    """
    started = datetime.now(timezone.utc)
    hosts: list[dict] = []

    async def _run() -> None:
        for host in targets:
            alive, ttl = _ping(host, timeout)
            if discovery_only:
                if not alive:
                    alive = await _tcp_ping(host, timeout)
                hostname = ""
                try:
                    hostname = socket.gethostbyaddr(host)[0]
                except (socket.herror, socket.gaierror, OSError):
                    pass
                hosts.append({"host": host, "hostname": hostname,
                              "state": "up" if alive else "down",
                              "os_guess": _os_guess_from_ttl(ttl),
                              "ports": []})
                continue
            entry = await scan_host(host, ports, udp=udp, banner=banner,
                                    timeout=timeout,
                                    concurrency=concurrency)
            if alive:
                entry["state"] = "up"
            entry["os_guess"] = _os_guess_from_ttl(ttl)
            hosts.append(entry)

    asyncio.run(_run())
    return {
        "job_id": uuid.uuid4().hex[:16],
        "engine": f"grimnet-native/{__version__} (tcp-connect"
                  f"{'+udp-probe' if udp else ''})",
        "target_spec": target_spec or ",".join(targets),
        "started_at": started.isoformat(),
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "hosts": hosts,
    }


# ------------------------------------------------------------ diagnostics

def diagnostics() -> dict:
    interfaces: list[dict] = []
    try:
        for name, addrs in socket.if_nameindex():
            interfaces.append({"index": name, "name": addrs})
    except (OSError, AttributeError):
        pass
    local_ips: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = info[4][0]
            if ip not in local_ips:
                local_ips.append(ip)
    except (socket.gaierror, OSError):
        pass
    tools = {name: (shutil.which(name) or None)
             for name in ("nmap", "ncat", "nping", "ndiff",
                          "traceroute", "ping")}
    return {
        "grimnet_version": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "is_root": (os.geteuid() == 0) if hasattr(os, "geteuid") else False,
        "tools": tools,
        "nmap_available": tools["nmap"] is not None,
        "interfaces": interfaces,
        "local_ips": local_ips,
        "capabilities": {
            "tcp_connect_scan": True,
            "udp_probe_scan": True,
            "banner_fingerprint": True,
            "host_discovery": True,
            "raw_syn_scan": False,   # needs raw sockets; use nmap adapter
            "os_fingerprint": False,  # TTL heuristic only, labelled low
            "nse_scripts": False,     # adapter-only, trusted scripts
        },
    }
