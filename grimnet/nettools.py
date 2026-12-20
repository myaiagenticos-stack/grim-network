"""GRIM nettools — native Ncat/Nping/traceroute-class utilities.

Stdlib only. Real sockets, no shell (the one subprocess, ICMP ``ping``,
uses an argument array). Every function returns plain dicts/lists and
reports failure honestly in-band (``error``/``supported``/``reason``)
instead of fabricating results.

Honest capability notes:
- ``nping(mode="arp")`` sends a real raw ARP request via AF_PACKET when
  permitted (root/CAP_NET_RAW); otherwise it falls back to a passive
  /proc/net/arp cache lookup and says so in ``method``.
- ``traceroute_native`` uses UDP probes + raw ICMP reception when
  permitted; without raw-socket permission intermediate hops are not
  visible to a plain TCP socket, so the TCP fallback only proves the
  final hop and labels the rest unknown (``address: None``).
- ``dns_resolve`` speaks the DNS wire protocol itself to the resolver
  in /etc/resolv.conf; A/AAAA names present in /etc/hosts are answered
  from there first, mirroring NSS "files" behaviour (this is how
  ``localhost`` resolves).
"""

from __future__ import annotations

import errno
import fcntl
import ipaddress
import os
import re
import secrets
import select
import socket
import struct
import subprocess
import time

__all__ = [
    "ncat_connect", "ncat_listen", "nping", "traceroute_native",
    "interfaces", "routes", "reverse_dns", "dns_resolve",
]

_RECV_BUFSIZE = 65535


def _as_bytes(data) -> bytes:
    if data is None:
        return b""
    if isinstance(data, bytes):
        return data
    return str(data).encode("utf-8", "replace")


def _decode(data: bytes) -> str:
    return data.decode("utf-8", "replace")


# --------------------------------------------------------------------------
# Ncat-class connect / listen
# --------------------------------------------------------------------------

def ncat_connect(host, port, udp=False, timeout=5.0, data=None,
                 banner_window=None):
    """Connect to host:port (TCP or UDP), optionally send ``data``,
    then read whatever the peer sends back within a short window.

    Returns {connected, banner, sent, received, host, port, protocol,
    error}. ``banner``/``received`` are decoded text; byte counts are
    in ``sent_bytes``/``received_bytes``. A refused TCP connection is
    reported as connected=False with the OS error, never raised.
    """
    payload = _as_bytes(data)
    result = {"connected": False, "banner": "", "sent": "",
              "received": "", "sent_bytes": 0, "received_bytes": 0,
              "host": host, "port": int(port),
              "protocol": "udp" if udp else "tcp", "error": None}
    family = socket.AF_INET6 if ":" in str(host) else socket.AF_INET
    # Resolve hostnames properly (also picks the right family).
    try:
        infos = socket.getaddrinfo(host, int(port),
                                   type=socket.SOCK_DGRAM if udp
                                   else socket.SOCK_STREAM)
        family, _, _, _, sockaddr = infos[0]
    except OSError as exc:
        result["error"] = f"resolve failed: {exc}"
        return result
    sock = socket.socket(family,
                         socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        if udp:
            sock.connect(sockaddr)  # connected UDP: ICMP errors surface
        else:
            sock.connect(sockaddr)
        result["connected"] = True
        if payload:
            sock.sendall(payload)
            result["sent"] = _decode(payload)
            result["sent_bytes"] = len(payload)
        # Read banner/response. Speak-first services answer at once;
        # request/response services answer after our payload. A short
        # window keeps silent services from blocking for `timeout`.
        if banner_window is None:
            banner_window = min(float(timeout), 1.0 if payload else 2.0)
        sock.settimeout(banner_window)
        chunks = []
        try:
            while True:
                chunk = sock.recv(_RECV_BUFSIZE)
                if not chunk:
                    break
                chunks.append(chunk)
                if udp:
                    break  # one datagram is one message
                sock.settimeout(0.25)  # drain the rest quickly
        except (socket.timeout, TimeoutError):
            pass
        except ConnectionResetError:
            pass
        received = b"".join(chunks)
        result["received"] = _decode(received)
        result["banner"] = result["received"]
        result["received_bytes"] = len(received)
    except OSError as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        if isinstance(exc, ConnectionRefusedError):
            result["connected"] = False
    finally:
        sock.close()
    return result


def ncat_listen(port, udp=False, timeout=10.0, once=True,
                bind="127.0.0.1", reply=None):
    """Listen on bind:port and capture what a peer sends.

    Default bind is loopback only — pass bind="0.0.0.0" explicitly to
    expose the listener. With once=True (default) returns after the
    first peer/message; otherwise collects until ``timeout`` expires.
    Optional ``reply`` bytes/str are sent back to each peer.
    Returns {listened, peer, received, peers, port, protocol, error}.
    """
    result = {"listened": False, "peer": None, "received": "",
              "peers": [], "port": int(port), "bind": bind,
              "protocol": "udp" if udp else "tcp", "error": None}
    family = socket.AF_INET6 if ":" in str(bind) else socket.AF_INET
    sock = socket.socket(family,
                         socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    deadline = time.monotonic() + float(timeout)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind, int(port)))
        result["port"] = sock.getsockname()[1]
        if not udp:
            sock.listen(5)
        result["listened"] = True
        received_all = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                if udp:
                    data, peer = sock.recvfrom(_RECV_BUFSIZE)
                    if reply is not None:
                        sock.sendto(_as_bytes(reply), peer)
                    entry = {"peer": f"{peer[0]}:{peer[1]}",
                             "received": _decode(data),
                             "received_bytes": len(data)}
                else:
                    conn, peer = sock.accept()
                    with conn:
                        conn.settimeout(max(0.1, deadline
                                            - time.monotonic()))
                        chunks = []
                        try:
                            while True:
                                chunk = conn.recv(_RECV_BUFSIZE)
                                if not chunk:
                                    break
                                chunks.append(chunk)
                                conn.settimeout(0.25)
                        except (socket.timeout, TimeoutError,
                                ConnectionResetError):
                            pass
                        data = b"".join(chunks)
                        if reply is not None:
                            try:
                                conn.sendall(_as_bytes(reply))
                            except OSError:
                                pass
                    entry = {"peer": f"{peer[0]}:{peer[1]}",
                             "received": _decode(data),
                             "received_bytes": len(data)}
            except (socket.timeout, TimeoutError):
                break
            result["peers"].append(entry)
            received_all.append(entry["received"])
            if result["peer"] is None:
                result["peer"] = entry["peer"]
            if once:
                break
        result["received"] = "".join(received_all)
        if not result["peers"] and result["error"] is None:
            result["error"] = "timeout: no peer connected"
    except OSError as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        sock.close()
    return result


# --------------------------------------------------------------------------
# Nping-class probes
# --------------------------------------------------------------------------

def _rtt_stats(rtts):
    if not rtts:
        return {"min": None, "avg": None, "max": None}
    return {"min": round(min(rtts), 3),
            "avg": round(sum(rtts) / len(rtts), 3),
            "max": round(max(rtts), 3)}


def _nping_result(mode, host, sent, replies, method, error=None):
    rtts = [r["rtt_ms"] for r in replies if r.get("rtt_ms") is not None]
    received = len(replies)
    return {"mode": mode, "host": host, "method": method,
            "sent": sent, "received": received,
            "loss_pct": round(100.0 * (sent - received) / sent, 1)
            if sent else 100.0,
            "rtt_ms": _rtt_stats(rtts), "replies": replies,
            "error": error}


def _nping_tcp(host, port, count, timeout):
    replies = []
    for seq in range(count):
        family = socket.AF_INET6 if ":" in str(host) else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        start = time.monotonic()
        try:
            sock.connect((host, int(port)))
            state = "open"
        except ConnectionRefusedError:
            state = "closed"  # RST received: host answered
        except (socket.timeout, TimeoutError):
            state = None
        except OSError:
            state = None
        finally:
            sock.close()
        if state:
            replies.append({"seq": seq, "state": state, "port": int(port),
                            "rtt_ms": round((time.monotonic() - start)
                                            * 1000, 3)})
    return _nping_result("tcp", host, count, replies, "tcp-connect")


def _nping_udp(host, port, count, timeout):
    replies = []
    for seq in range(count):
        family = socket.AF_INET6 if ":" in str(host) else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        start = time.monotonic()
        state = None
        try:
            sock.connect((host, int(port)))
            sock.send(b"\x00" * 8)
            data = sock.recv(4096)
            state = "open"
            replies.append({"seq": seq, "state": state, "port": int(port),
                            "bytes": len(data),
                            "rtt_ms": round((time.monotonic() - start)
                                            * 1000, 3)})
        except ConnectionRefusedError:
            # ICMP port-unreachable delivered to connected UDP socket.
            replies.append({"seq": seq, "state": "closed",
                            "port": int(port),
                            "rtt_ms": round((time.monotonic() - start)
                                            * 1000, 3)})
        except (socket.timeout, TimeoutError, OSError):
            pass
        finally:
            sock.close()
    return _nping_result("udp", host, count, replies, "udp-probe")


def _nping_icmp(host, count, timeout):
    # Argument array, never shell. -W is per-reply wait (seconds, int
    # on iputils ping); round up so sub-second timeouts still wait.
    wait = max(1, int(timeout + 0.999))
    cmd = ["ping", "-c", str(int(count)), "-W", str(wait), str(host)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=count * wait + 5)
    except FileNotFoundError:
        return _nping_result("icmp", host, count, [], "ping-subprocess",
                             error="ping binary not found")
    except subprocess.TimeoutExpired:
        return _nping_result("icmp", host, count, [], "ping-subprocess",
                             error="ping subprocess timed out")
    out = proc.stdout + proc.stderr
    replies = []
    for m in re.finditer(r"bytes from ([^:]+):.*?time[=<]([\d.]+)\s*ms",
                         out):
        replies.append({"seq": len(replies), "from": m.group(1).strip(),
                        "rtt_ms": float(m.group(2))})
    if not replies and ("Operation not permitted" in out
                        or "Permission denied" in out
                        or "socket:" in out):
        return _nping_result(
            "icmp", host, count, [], "ping-subprocess",
            error="ICMP blocked in this environment: "
                  + out.strip().splitlines()[-1] if out.strip() else
                  "ICMP blocked in this environment")
    return _nping_result("icmp", host, count, replies, "ping-subprocess",
                         error=None if replies else
                         (out.strip().splitlines()[-1]
                          if out.strip() else "no replies"))


def _arp_cache_lookup(ip):
    try:
        with open("/proc/net/arp") as fh:
            lines = fh.read().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) >= 6 and parts[0] == ip and parts[3] != "00:00:00:00:00:00":
            return {"ip": parts[0], "mac": parts[3], "device": parts[5]}
    return None


def _default_iface_and_source(target_ip):
    iface = None
    for route in routes():
        if route["default"]:
            iface = route["iface"]
            break
    source = None
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect((target_ip, 53))
        source = probe.getsockname()[0]
        probe.close()
    except OSError:
        pass
    if iface is None:
        for entry in interfaces():
            if source and source in entry["addresses"]:
                iface = entry["name"]
                break
    return iface, source


def _nping_arp(host, count, timeout):
    try:
        target_ip = socket.gethostbyname(host)
    except OSError as exc:
        return _nping_result("arp", host, count, [], "arp",
                             error=f"resolve failed: {exc}")
    if ipaddress.ip_address(target_ip).is_loopback:
        entry = {"seq": 0, "ip": target_ip, "mac": None,
                 "note": "loopback: ARP not applicable, host is local",
                 "rtt_ms": 0.0}
        return _nping_result("arp", host, count, [entry] * count,
                             "arp-loopback")
    iface, source = _default_iface_and_source(target_ip)
    mac = None
    if iface:
        try:
            with open(f"/sys/class/net/{iface}/address") as fh:
                mac = fh.read().strip()
        except OSError:
            pass
    replies = []
    raw_error = None
    if iface and source and mac:
        try:
            src_mac = bytes(int(b, 16) for b in mac.split(":"))
            for seq in range(count):
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                     socket.htons(0x0806))
                try:
                    sock.bind((iface, 0))
                    sock.settimeout(timeout)
                    eth = b"\xff" * 6 + src_mac + struct.pack("!H", 0x0806)
                    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
                    arp += src_mac + socket.inet_aton(source)
                    arp += b"\x00" * 6 + socket.inet_aton(target_ip)
                    start = time.monotonic()
                    sock.send(eth + arp)
                    deadline = start + timeout
                    while time.monotonic() < deadline:
                        frame = sock.recv(1514)
                        if len(frame) < 42:
                            continue
                        if struct.unpack("!H", frame[12:14])[0] != 0x0806:
                            continue
                        opcode = struct.unpack("!H", frame[20:22])[0]
                        sender_ip = socket.inet_ntoa(frame[28:32])
                        if opcode == 2 and sender_ip == target_ip:
                            sender_mac = ":".join(
                                f"{b:02x}" for b in frame[22:28])
                            replies.append({
                                "seq": seq, "ip": sender_ip,
                                "mac": sender_mac, "device": iface,
                                "rtt_ms": round(
                                    (time.monotonic() - start) * 1000, 3)})
                            break
                finally:
                    sock.close()
            return _nping_result("arp", host, count, replies,
                                 "arp-raw-af-packet")
        except (PermissionError, OSError) as exc:
            raw_error = f"raw ARP not permitted ({exc})"
    # Passive fallback: kernel ARP cache. Honest about being passive.
    cached = _arp_cache_lookup(target_ip)
    if cached:
        replies = [{"seq": 0, "ip": cached["ip"], "mac": cached["mac"],
                    "device": cached["device"], "rtt_ms": None,
                    "note": "from kernel ARP cache, no probe sent"}]
    return _nping_result(
        "arp", host, count, replies, "arp-cache-passive",
        error=raw_error or ("target not in ARP cache"
                            if not cached else None))


def nping(host, mode="tcp", port=80, count=4, timeout=1.0):
    """Nping-class probe. Modes: tcp (connect timing; RST counts as a
    reply), udp, icmp (ping subprocess), arp (raw AF_PACKET, cache
    fallback). Returns {mode, host, method, sent, received, loss_pct,
    rtt_ms:{min,avg,max}, replies, error}."""
    mode = str(mode).lower()
    count = max(1, int(count))
    if mode == "tcp":
        return _nping_tcp(host, port, count, timeout)
    if mode == "udp":
        return _nping_udp(host, port, count, timeout)
    if mode == "icmp":
        return _nping_icmp(host, count, timeout)
    if mode == "arp":
        return _nping_arp(host, count, timeout)
    raise ValueError(f"unknown nping mode {mode!r}; "
                     "use tcp|udp|icmp|arp")


# --------------------------------------------------------------------------
# Traceroute
# --------------------------------------------------------------------------

def _reverse_one(ip):
    try:
        name = socket.getnameinfo((ip, 0), socket.NI_NAMEREQD)[0]
        return name if name != ip else None
    except OSError:
        return None


def traceroute_native(host, max_hops=30, timeout=1.0, port=33434,
                      resolve=True):
    """Traceroute via UDP probes with increasing IP_TTL, listening for
    ICMP time-exceeded / port-unreachable on a raw socket.

    Without raw-socket permission, falls back to TCP-connect probes
    with IP_TTL: intermediate routers' ICMP errors are not delivered
    to a plain TCP socket, so only the destination hop can be proven
    and earlier hops are reported with address=None. ``method`` and
    ``reason`` always state which path was used.
    """
    result = {"host": host, "hops": [], "method": None,
              "supported": True, "reason": None}
    try:
        target = socket.gethostbyname(host)
    except OSError as exc:
        result.update(supported=False, reason=f"resolve failed: {exc}")
        return result
    result["target"] = target

    # --- preferred: UDP probe + raw ICMP receive ---
    try:
        icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                             socket.IPPROTO_ICMP)
    except (PermissionError, OSError) as exc:
        icmp = None
        raw_reason = f"raw ICMP socket not permitted ({exc})"
    if icmp is not None:
        result["method"] = "udp-probe+raw-icmp"
        try:
            for hop in range(1, int(max_hops) + 1):
                probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                probe.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, hop)
                dest_port = int(port) + hop
                start = time.monotonic()
                probe.sendto(b"\x00" * 32, (target, dest_port))
                probe.close()
                icmp.settimeout(timeout)
                address, rtt, reached = None, None, False
                deadline = start + timeout
                while time.monotonic() < deadline:
                    try:
                        packet, addr = icmp.recvfrom(2048)
                    except (socket.timeout, TimeoutError):
                        break
                    if len(packet) < 28:
                        continue
                    ihl = (packet[0] & 0x0F) * 4
                    icmp_type = packet[ihl]
                    if icmp_type not in (3, 11):
                        continue
                    address = addr[0]
                    rtt = round((time.monotonic() - start) * 1000, 3)
                    reached = (icmp_type == 3) or address == target
                    break
                result["hops"].append({
                    "hop": hop, "address": address,
                    "hostname": _reverse_one(address)
                    if address and resolve else None,
                    "rtt_ms": rtt})
                if reached:
                    break
            return result
        finally:
            icmp.close()

    # --- fallback: TCP connect per TTL (destination proof only) ---
    result["method"] = "tcp-connect-ttl-fallback"
    result["reason"] = (raw_reason + "; intermediate hops invisible "
                        "without raw ICMP, only destination is proven")
    for hop in range(1, int(max_hops) + 1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, hop)
        sock.settimeout(timeout)
        start = time.monotonic()
        reached = False
        try:
            sock.connect((target, int(port)))
            reached = True
        except ConnectionRefusedError:
            reached = True  # RST from destination itself
        except (socket.timeout, TimeoutError, OSError):
            reached = False
        finally:
            sock.close()
        if reached:
            result["hops"].append({
                "hop": hop, "address": target,
                "hostname": _reverse_one(target) if resolve else None,
                "rtt_ms": round((time.monotonic() - start) * 1000, 3)})
            break
        result["hops"].append({"hop": hop, "address": None,
                               "hostname": None, "rtt_ms": None})
    return result


# --------------------------------------------------------------------------
# Interfaces / routes / reverse DNS
# --------------------------------------------------------------------------

def _iface_ipv4(name):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = struct.pack("256s", name[:15].encode())
        res = fcntl.ioctl(sock.fileno(), 0x8915, packed)  # SIOCGIFADDR
        return socket.inet_ntoa(res[20:24])
    except OSError:
        return None
    finally:
        sock.close()


def interfaces():
    """List network interfaces: [{name, addresses, mac, mtu, up}].
    Names from /proc/net/dev, IPv4 via SIOCGIFADDR ioctl, IPv6 from
    /proc/net/if_inet6, MAC/MTU/state from /sys/class/net."""
    names = []
    try:
        with open("/proc/net/dev") as fh:
            for line in fh.read().splitlines()[2:]:
                if ":" in line:
                    names.append(line.split(":")[0].strip())
    except OSError:
        pass
    if not names:
        names = [name for _, name in socket.if_nameindex()]
    ipv6 = {}
    try:
        with open("/proc/net/if_inet6") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 6:
                    addr = str(ipaddress.IPv6Address(
                        bytes.fromhex(parts[0])))
                    ipv6.setdefault(parts[5], []).append(addr)
    except OSError:
        pass
    out = []
    for name in names:
        addresses = []
        v4 = _iface_ipv4(name)
        if v4:
            addresses.append(v4)
        addresses.extend(ipv6.get(name, []))
        mac = mtu = up = None
        for attr in ("address", "mtu", "operstate"):
            try:
                with open(f"/sys/class/net/{name}/{attr}") as fh:
                    value = fh.read().strip()
            except OSError:
                continue
            if attr == "address":
                mac = value
            elif attr == "mtu":
                mtu = int(value) if value.isdigit() else None
            else:
                up = value == "up"
        out.append({"name": name, "addresses": addresses,
                    "mac": mac, "mtu": mtu, "up": up})
    return out


def _hex_to_ipv4(hexstr):
    return socket.inet_ntoa(struct.pack("<I", int(hexstr, 16)))


def routes():
    """Parse /proc/net/route: [{iface, destination, gateway, mask,
    metric, flags, default}]."""
    out = []
    try:
        with open("/proc/net/route") as fh:
            lines = fh.read().splitlines()[1:]
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if len(parts) < 8:
            continue
        iface, dest, gateway, flags, _, _, metric, mask = parts[:8]
        try:
            entry = {"iface": iface,
                     "destination": _hex_to_ipv4(dest),
                     "gateway": _hex_to_ipv4(gateway),
                     "mask": _hex_to_ipv4(mask),
                     "metric": int(metric),
                     "flags": int(flags, 16)}
        except (ValueError, OSError):
            continue
        entry["default"] = (entry["destination"] == "0.0.0.0"
                            and entry["mask"] == "0.0.0.0")
        out.append(entry)
    return out


def reverse_dns(hosts):
    """PTR-style reverse lookup via the system resolver.
    Returns {host: hostname-or-None}."""
    out = {}
    for host in hosts:
        out[host] = _reverse_one(host)
    return out


# --------------------------------------------------------------------------
# DNS wire client
# --------------------------------------------------------------------------

_DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
              "MX": 15, "TXT": 16, "AAAA": 28}
_DNS_RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
              4: "NOTIMP", 5: "REFUSED"}


def _system_resolver():
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    if ":" not in parts[1]:  # prefer IPv4 transport
                        return parts[1]
    except OSError:
        pass
    return "127.0.0.53"


def _hosts_file_lookup(name, record):
    want_v6 = record == "AAAA"
    found = []
    try:
        with open("/etc/hosts") as fh:
            for line in fh:
                line = line.split("#")[0].split()
                if len(line) < 2 or name.lower() not in \
                        [h.lower() for h in line[1:]]:
                    continue
                is_v6 = ":" in line[0]
                if is_v6 == want_v6:
                    found.append(line[0])
    except OSError:
        pass
    return found


def _encode_qname(name):
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _decode_name(packet, offset):
    labels, jumped, next_offset = [], False, offset
    seen = set()
    while True:
        if offset >= len(packet) or offset in seen:
            raise ValueError("malformed DNS name")
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack("!H", packet[offset:offset + 2])[0] \
                & 0x3FFF
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        labels.append(packet[offset + 1:offset + 1 + length]
                      .decode("utf-8", "replace"))
        offset += 1 + length
    return ".".join(labels), next_offset


def _format_rdata(packet, offset, rdlen, rtype):
    end = offset + rdlen
    if rtype == 1 and rdlen == 4:
        return socket.inet_ntoa(packet[offset:end])
    if rtype == 28 and rdlen == 16:
        return socket.inet_ntop(socket.AF_INET6, packet[offset:end])
    if rtype in (2, 5, 12):  # NS / CNAME / PTR
        return _decode_name(packet, offset)[0]
    if rtype == 15:  # MX
        pref = struct.unpack("!H", packet[offset:offset + 2])[0]
        return f"{pref} {_decode_name(packet, offset + 2)[0]}"
    if rtype == 16:  # TXT: sequence of length-prefixed strings
        parts, pos = [], offset
        while pos < end:
            ln = packet[pos]
            parts.append(packet[pos + 1:pos + 1 + ln]
                         .decode("utf-8", "replace"))
            pos += 1 + ln
        return "".join(parts)
    if rtype == 6:  # SOA
        mname, pos = _decode_name(packet, offset)
        rname, pos = _decode_name(packet, pos)
        serial, refresh, retry, expire, minimum = struct.unpack(
            "!IIIII", packet[pos:pos + 20])
        return (f"{mname} {rname} {serial} {refresh} {retry} "
                f"{expire} {minimum}")
    return packet[offset:end].hex()


def dns_resolve(name, record="A", server=None, timeout=3.0):
    """Resolve ``name`` for record type A/AAAA/MX/TXT/NS/CNAME/SOA/PTR
    using an own DNS wire-format query to the system resolver (or
    ``server``). PTR accepts a bare IP and builds the reverse name.
    A/AAAA hits in /etc/hosts are answered locally (NSS files).
    Returns a list of strings; raises ValueError on bad record type,
    OSError/TimeoutError on transport failure, and returns [] on
    NXDOMAIN/no-data."""
    record = str(record).upper()
    if record not in _DNS_TYPES:
        raise ValueError(f"unsupported record {record!r}; "
                         f"use {'|'.join(sorted(_DNS_TYPES))}")
    qname = str(name).rstrip(".")
    if record == "PTR":
        try:
            qname = ipaddress.ip_address(qname).reverse_pointer
        except ValueError:
            pass  # already a reverse name
    if record in ("A", "AAAA") and server is None:
        local = _hosts_file_lookup(qname, record)
        if local:
            return local
    resolver = server or _system_resolver()
    qtype = _DNS_TYPES[record]
    txid = secrets.randbits(16)
    query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD set
    query += _encode_qname(qname) + struct.pack("!HH", qtype, 1)

    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (resolver, 53))
        packet, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    if len(packet) < 12:
        raise OSError("short DNS response")
    rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if rid != txid:
        raise OSError("DNS response ID mismatch")
    rcode = flags & 0x000F
    if rcode == 3:
        return []
    if rcode != 0:
        raise OSError(f"DNS error {_DNS_RCODE.get(rcode, rcode)} "
                      f"from {resolver}")
    if flags & 0x0200:  # TC: retry over TCP
        with socket.create_connection((resolver, 53),
                                      timeout=timeout) as tcp:
            tcp.sendall(struct.pack("!H", len(query)) + query)
            header = tcp.recv(2)
            length = struct.unpack("!H", header)[0]
            packet = b""
            while len(packet) < length:
                chunk = tcp.recv(length - len(packet))
                if not chunk:
                    break
                packet += chunk
        _, _, qd, an, _, _ = struct.unpack("!HHHHHH", packet[:12])
    offset = 12
    for _ in range(qd):
        _, offset = _decode_name(packet, offset)
        offset += 4
    answers = []
    for _ in range(an):
        _, offset = _decode_name(packet, offset)
        rtype, _, _, rdlen = struct.unpack(
            "!HHIH", packet[offset:offset + 10])
        offset += 10
        if rtype == qtype:
            answers.append(_format_rdata(packet, offset, rdlen, rtype))
        offset += rdlen
    return answers
