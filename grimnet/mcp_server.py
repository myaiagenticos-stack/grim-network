"""GRIM Network Intelligence Engine — MCP server (stdlib only).

Dual-era MCP:
  * Modern 2026-07-28: ``server/discover`` + stateless tools/list & tools/call,
    no handshake required.
  * Legacy fallback: ``initialize`` (echoes a supported protocolVersion among
    2025-06-18 / 2025-11-25 / 2025-03-26) + ``notifications/initialized``.

Transports: stdio (newline-delimited JSON-RPC 2.0) and authenticated
Streamable-HTTP-style single POST /mcp endpoint (Bearer token, Origin
validation, per-IP rate limit). No shell tool is exposed, ever.

Policy: public targets require BOTH ``authorized=true`` in the tool arguments
AND env ``GRIMNET_ALLOW_PUBLIC=1``. Every tools/call is audit-logged.
"""
from __future__ import annotations

import hmac
import inspect
import ipaddress
import json
import os
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

SERVER_NAME = "grim-network"
SERVER_VERSION = "0.2.0"
MODERN_VERSION = "2026-07-28"
LEGACY_VERSIONS = ("2025-06-18", "2025-11-25", "2025-03-26")
SUPPORTED_VERSIONS = [MODERN_VERSION, *LEGACY_VERSIONS]
MAX_HOSTS = 64
MAX_PORTS = 1024
RATE_LIMIT = 60          # requests …
RATE_WINDOW = 60.0       # … per minute per IP

# --------------------------------------------------------------------------- #
# Tool catalogue
# --------------------------------------------------------------------------- #
_STR = {"type": "string"}
_BOOL = {"type": "boolean"}
_INT = {"type": "integer"}

def _schema(props: dict, required: list[str] | None = None) -> dict:
    s = {"type": "object", "properties": props, "additionalProperties": False}
    if required:
        s["required"] = required
    return s

SCAN_TYPES = ["connect", "syn", "ack", "window", "maimon", "null", "fin",
              "xmas", "udp", "ip-protocol", "sctp-init", "sctp-cookie",
              "idle", "ftp-bounce"]
_SCAN_PROPS = {
    "target": _STR, "targets": {"type": "array", "items": _STR},
    "ports": _STR, "profile": _STR,
    "engine": {"type": "string", "enum": ["native", "nmap", "raw"]},
    "scan_type": {"type": "string", "enum": SCAN_TYPES},
    "script": _STR, "version_intensity": {"type": "integer", "minimum": 0, "maximum": 9},
    "traceroute": _BOOL,
    "udp": _BOOL, "service_detection": _BOOL, "os_guess": _BOOL,
    "timeout": {"type": "number"}, "authorized": _BOOL,
}
_TGT = {"target": _STR, "targets": {"type": "array", "items": _STR},
        "authorized": _BOOL}

TOOLS: list[dict] = [
    {"name": "get_capabilities", "description": "Engine capabilities, supported MCP versions, limits and policy.",
     "inputSchema": _schema({})},
    {"name": "get_module_inventory", "description": "All modules with origin/provenance and status.",
     "inputSchema": _schema({})},
    {"name": "get_module_status", "description": "Status of one module (or all when omitted).",
     "inputSchema": _schema({"module": _STR})},
    {"name": "get_system_diagnostics", "description": "Host/network diagnostics (interfaces, privileges, nmap adapter).",
     "inputSchema": _schema({})},
    {"name": "list_scan_profiles", "description": "List saved scan profiles.",
     "inputSchema": _schema({})},
    {"name": "validate_target_scope", "description": "Validate targets against scope policy without scanning.",
     "inputSchema": _schema({"target": _STR, "targets": {"type": "array", "items": _STR},
                             "authorized": _BOOL})},
    {"name": "create_scan_job", "description": "Create a pending scan job (does not run it).",
     "inputSchema": _schema(dict(_SCAN_PROPS))},
    {"name": "start_scan_job", "description": "Run a scan job synchronously (bounded hosts/ports); pass job_id or scan args.",
     "inputSchema": _schema({**_SCAN_PROPS, "job_id": _STR})},
    {"name": "get_scan_status", "description": "Status of a scan job.",
     "inputSchema": _schema({"job_id": _STR}, ["job_id"])},
    {"name": "cancel_scan_job", "description": "Cancel a pending job. Running jobs are synchronous and cannot be cancelled mid-scan.",
     "inputSchema": _schema({"job_id": _STR}, ["job_id"])},
    {"name": "get_scan_results", "description": "Results of a finished scan job.",
     "inputSchema": _schema({"job_id": _STR}, ["job_id"])},
    {"name": "compare_scan_results", "description": "Diff two finished scan jobs (ndiff-style).",
     "inputSchema": _schema({"job_id_a": _STR, "job_id_b": _STR}, ["job_id_a", "job_id_b"])},
    {"name": "export_scan_report", "description": "Export a job report as json, xml or normal text.",
     "inputSchema": _schema({"job_id": _STR,
                             "format": {"type": "string", "enum": ["json", "xml", "normal"]}},
                            ["job_id"])},
    {"name": "get_audit_log", "description": "Recent audit records for MCP tool calls.",
     "inputSchema": _schema({"limit": _INT})},
    {"name": "list_scripts", "description": "List NSE-style scripts (name, categories, description).",
     "inputSchema": _schema({"category": _STR})},
    {"name": "run_scripts", "description": "Run trusted scripts against target (policy-gated).",
     "inputSchema": _schema({**_TGT, "script": _STR, "ports": _STR,
                             "script_args": {"type": "object"}}, ["script"])},
    {"name": "identify_service", "description": "Deep service/version identification on host:port.",
     "inputSchema": _schema({**_TGT, "port": _INT, "ports": _STR,
                             "version_intensity": {"type": "integer", "minimum": 0, "maximum": 9}})},
    {"name": "os_fingerprint", "description": "OS fingerprinting for target (policy-gated).",
     "inputSchema": _schema(dict(_TGT))},
    {"name": "nping", "description": "Nping-style probes (count bounded, policy-gated).",
     "inputSchema": _schema({**_TGT, "port": _INT, "count": _INT,
                             "protocol": {"type": "string", "enum": ["tcp", "udp", "icmp"]}})},
    {"name": "traceroute", "description": "Native traceroute to target (policy-gated).",
     "inputSchema": _schema({**_TGT, "max_hops": _INT})},
    {"name": "ncat_connect", "description": "Ncat-style bounded connect/send/receive (policy-gated, data <=4096 chars).",
     "inputSchema": _schema({**_TGT, "port": _INT, "data": _STR,
                             "protocol": {"type": "string", "enum": ["tcp", "udp"]},
                             "timeout": {"type": "number"}}, ["port"])},
    {"name": "list_interfaces", "description": "Local network interfaces and addresses.",
     "inputSchema": _schema({})},
    {"name": "list_routes", "description": "Local routing table.",
     "inputSchema": _schema({})},
    {"name": "reverse_dns", "description": "Reverse DNS lookup for an IP/host.",
     "inputSchema": _schema({**_TGT})},
    {"name": "raw_scan", "description": "Raw packet scan (SYN/ACK/FIN/Xmas/NULL/etc; needs privileges, honest PermissionError).",
     "inputSchema": _schema({**_TGT, "ports": _STR,
                             "scan_type": {"type": "string", "enum": SCAN_TYPES},
                             "timeout": {"type": "number"}})},
    {"name": "nmap_scan", "description": "FULL existing Nmap via GRIM: any allowlisted Nmap options (all scan types -sS/-sU/-sA..., -sV, -O, --script categories, timing, discovery). Args list e.g. ['-sS','-sV','-O','--script','default']. Policy-gated, no shell/file/spoof options.",
     "inputSchema": _schema({"targets": {"type": "array", "items": {"type": "string"}},
                             "args": {"type": "array", "items": {"type": "string"}},
                             "authorized": {"type": "boolean"},
                             "timeout": {"type": "number"}}, ["targets"])},
    {"name": "nmap_ecosystem", "description": "Installed Nmap ecosystem status: nmap/ncat/nping/ndiff/zenmap versions + NSE script count/categories.",
     "inputSchema": _schema({})},
    {"name": "list_nse_scripts", "description": "List/search installed NSE scripts by name substring.",
     "inputSchema": _schema({"search": {"type": "string"}, "limit": {"type": "integer"}})},
]
_TOOL_NAMES = {t["name"] for t in TOOLS}

_MODULES = [
    {"name": "native-scanner", "origin": "native", "status": "implemented"},
    {"name": "host-discovery", "origin": "native", "status": "implemented"},
    {"name": "service-detection", "origin": "native", "status": "implemented"},
    {"name": "policy-engine", "origin": "native", "status": "implemented"},
    {"name": "job-store", "origin": "native", "status": "implemented"},
    {"name": "nmap-adapter", "origin": "upstream-adapter", "status": "optional"},
    {"name": "mcp-server", "origin": "native", "status": "implemented"},
    {"name": "raw-engine", "origin": "native", "status": "implemented", "module": "raw_engine"},
    {"name": "fingerprint", "origin": "native", "status": "implemented", "module": "fingerprint"},
    {"name": "scripting", "origin": "native", "status": "implemented", "module": "scripting"},
    {"name": "nettools", "origin": "native", "status": "implemented", "module": "nettools"},
]

# Agent roles: GRIMNET_AGENT_ROLE=readonly|scanner|admin (default scanner).
_READONLY_DENIED = {"create_scan_job", "start_scan_job", "run_scripts",
                    "ncat_connect", "raw_scan", "nmap_scan"}

def _role() -> str:
    r = os.environ.get("GRIMNET_AGENT_ROLE", "scanner").strip().lower()
    return r if r in ("readonly", "scanner", "admin") else "readonly"

def _module_status() -> list[dict]:
    out = []
    for m in _MODULES:
        mod = m.get("module")
        status = m["status"]
        if mod and _sibling(mod) is None:
            status = "unavailable"
        out.append({**m, "status": status})
    return out

# --------------------------------------------------------------------------- #
# Sibling access (lazy + signature-flexible; siblings are parallel-written)
# --------------------------------------------------------------------------- #
def _sibling(name: str):
    try:
        from importlib import import_module
        return import_module(f"grimnet.{name}")
    except Exception:
        try:
            from importlib import import_module
            return import_module(name)
        except Exception:
            return None

def _call(fn, pool: dict, positional=()):
    """Call fn passing only the kwargs its signature accepts (or all if **kw)."""
    if fn is None:
        raise RuntimeError("required grimnet component unavailable")
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return fn(*positional)
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(**pool)
    kw = {k: v for k, v in pool.items() if k in params}
    if kw or not positional:
        return fn(**kw)
    return fn(*positional)

def _sibling_call(mod_name: str, fn_name: str, pool: dict, positional=()):
    mod = _sibling(mod_name)
    fn = getattr(mod, fn_name, None) if mod is not None else None
    if fn is None:
        raise RuntimeError(f"{mod_name}.{fn_name} unavailable in this build")
    result = _call(fn, pool, positional)
    if inspect.isawaitable(result):
        import asyncio
        result = asyncio.run(result)
    return _jsonable(result)

def _jsonable(obj):
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_jsonable(v) for v in obj]
    if hasattr(obj, "to_dict"):
        return _jsonable(obj.to_dict())
    if hasattr(obj, "__dict__"):
        return _jsonable(vars(obj))
    return str(obj)

# --------------------------------------------------------------------------- #
# State
# --------------------------------------------------------------------------- #
_JOBS: dict[str, dict] = {}
_AUDIT: list[dict] = []
_LOCK = threading.Lock()
_DEFAULT_STORE = None

def _store(store=None):
    global _DEFAULT_STORE
    if store is not None:
        return store
    if _DEFAULT_STORE is None:
        mod = _sibling("store")
        if mod is not None and hasattr(mod, "Store"):
            try:
                _DEFAULT_STORE = mod.Store()
            except Exception:
                _DEFAULT_STORE = False
        else:
            _DEFAULT_STORE = False
    return _DEFAULT_STORE or None

def _audit(store, tool: str, args: dict, ok: bool, detail: str = "") -> None:
    rec = {"ts": time.time(), "actor": "mcp", "tool": tool, "ok": ok,
           "detail": detail, "targets": _targets_of(args)}
    with _LOCK:
        _AUDIT.append(rec)
        del _AUDIT[:-1000]
    st = _store(store)
    if st is not None and hasattr(st, "audit"):
        try:
            _call(st.audit, {**rec, "action": tool, "event": tool,
                             "message": detail, "success": ok}, (tool, detail))
        except Exception:
            pass  # in-memory audit above remains authoritative for MCP

# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #
def _targets_of(args: dict) -> list[str]:
    out = []
    if args.get("target"):
        out.append(str(args["target"]))
    for t in args.get("targets") or []:
        out.append(str(t))
    return out

def _is_public(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return True  # hostname: treat as public until resolved otherwise
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified)

def _check_scope(args: dict) -> dict:
    """Returns validated scope dict or raises ValueError with the reason."""
    targets = _targets_of(args)
    if not targets:
        raise ValueError("no target supplied")
    authorized = bool(args.get("authorized"))
    policy = _sibling("policy")
    result = {"ok": True, "errors": [], "warnings": [], "targets": targets}
    if policy is not None and hasattr(policy, "validate_scope"):
        result = _jsonable(_call(policy.validate_scope,
                                 {"targets": targets, "target": targets[0],
                                  "authorized": authorized}, (targets, authorized)))
        if isinstance(result, bool):
            result = {"ok": result, "errors": [], "warnings": [], "targets": targets}
    if not result.get("ok", True):
        raise ValueError("target scope rejected: "
                         + "; ".join(map(str, result.get("errors") or ["policy"])))
    hosts = result.get("targets") or targets
    # Expand CIDRs/hostnames via scanner when available for the public check.
    scanner = _sibling("scanner")
    expanded = hosts
    if scanner is not None and hasattr(scanner, "parse_targets"):
        try:
            parsed = _call(scanner.parse_targets,
                           {"targets": hosts, "spec": ",".join(map(str, hosts)),
                            "target": ",".join(map(str, hosts))},
                           (",".join(map(str, hosts)),))
            if parsed:
                expanded = [str(h.get("ip") or h.get("host") or h) if isinstance(h, dict)
                            else str(h) for h in parsed]
        except Exception:
            pass
    if len(expanded) > MAX_HOSTS:
        raise ValueError(f"too many hosts: {len(expanded)} > {MAX_HOSTS} (MCP bound)")
    public = [h for h in expanded if _is_public(h)]
    if public and not (authorized and os.environ.get("GRIMNET_ALLOW_PUBLIC") == "1"):
        raise ValueError(
            "public targets require authorized=true AND server env "
            f"GRIMNET_ALLOW_PUBLIC=1 (public: {', '.join(public[:5])})")
    result["targets"] = expanded
    result["public"] = public
    return result

def _ports_of(args: dict) -> list[int]:
    spec = args.get("ports")
    profile = args.get("profile")
    if not spec and profile:
        prof = _profile(profile)
        if prof:
            spec = prof.get("ports") if isinstance(prof, dict) else getattr(prof, "ports", None)
    scanner = _sibling("scanner")
    if scanner is not None and hasattr(scanner, "parse_ports") and spec:
        ports = _call(scanner.parse_ports, {"spec": spec, "ports": spec}, (spec,))
        ports = [int(p) for p in ports]
    elif spec:
        ports = []
        for part in str(spec).split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                ports.extend(range(int(a), int(b) + 1))
            elif part:
                ports.append(int(part))
    else:
        ports = [22, 80, 443, 445, 3389, 8080]
    ports = sorted({p for p in ports if 1 <= p <= 65535})
    if len(ports) > MAX_PORTS:
        raise ValueError(f"too many ports: {len(ports)} > {MAX_PORTS} (MCP bound)")
    return ports

def _profile(name: str):
    mod = _sibling("profiles")
    if mod is not None and hasattr(mod, "get_profile"):
        try:
            return _jsonable(_call(mod.get_profile, {"name": name, "profile": name}, (name,)))
        except Exception:
            return None
    return None

# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #
def _new_job(args: dict, scope: dict, store) -> dict:
    job = {"job_id": uuid.uuid4().hex[:16], "status": "pending",
           "created_at": time.time(), "targets": scope["targets"],
           "ports": _ports_of(args), "profile": args.get("profile"),
           "engine": args.get("engine") or "native",
           "udp": bool(args.get("udp")),
           "service_detection": bool(args.get("service_detection", True)),
           "os_guess": bool(args.get("os_guess")),
           "scan_type": args.get("scan_type") or "connect",
           "script": args.get("script"),
           "version_intensity": args.get("version_intensity"),
           "traceroute": bool(args.get("traceroute")),
           "timeout": float(args.get("timeout") or 1.0),
           "authorized": bool(args.get("authorized")), "result": None, "error": None}
    with _LOCK:
        _JOBS[job["job_id"]] = job
    st = _store(store)
    if st is not None and hasattr(st, "create_job"):
        try:
            _call(st.create_job, {**job, "id": job["job_id"],
                                  "config": {k: job[k] for k in
                                             ("targets", "ports", "profile", "engine")}},
                  (job,))
        except Exception:
            pass
    return job

def _get_job(job_id: str, store) -> dict:
    with _LOCK:
        job = _JOBS.get(job_id)
    if job:
        return job
    st = _store(store)
    if st is not None and hasattr(st, "get_job"):
        found = _jsonable(_call(st.get_job, {"job_id": job_id, "id": job_id}, (job_id,)))
        if found:
            if isinstance(found, dict):
                found.setdefault("job_id", job_id)
                return found
    raise ValueError(f"unknown job_id: {job_id}")

def _finish(job: dict, store, status: str, result=None, error=None) -> None:
    job.update(status=status, result=result, error=error, finished_at=time.time())
    st = _store(store)
    if st is not None and hasattr(st, "finish_job"):
        try:
            _call(st.finish_job, {"job_id": job["job_id"], "id": job["job_id"],
                                  "status": status, "result": result,
                                  "results": result, "error": error},
                  (job["job_id"], status, result))
        except Exception:
            pass

def _run_scan(job: dict):
    if job.get("engine") == "nmap":
        adapter = _sibling("nmap_adapter")
        if adapter is None or not hasattr(adapter, "run_nmap"):
            raise RuntimeError("nmap engine requested but adapter unavailable")
        result = _call(adapter.run_nmap,
                       {"targets": job["targets"], "ports": job["ports"],
                        "udp": job.get("udp"), "service": job.get("service_detection"),
                        "os_detection": job.get("os_guess"),
                        "timeout": job.get("timeout")},
                       (job["targets"], job["ports"]))
        return _jsonable(result)
    if job.get("engine") == "raw" or job.get("scan_type") not in (None, "connect"):
        result = _sibling_call("raw_engine", "raw_scan",
            {"targets": job["targets"], "target": job["targets"][0],
             "ports": job["ports"], "scan_type": job.get("scan_type"),
             "timeout": job.get("timeout")},
            (job["targets"], job["ports"], job.get("scan_type")))
        return _attach_extras(job, result)
    scanner = _sibling("scanner")
    if scanner is None or not hasattr(scanner, "scan"):
        raise RuntimeError("native scanner unavailable")
    pool = {"targets": job["targets"], "target": ",".join(job["targets"]),
            "hosts": job["targets"], "ports": job["ports"],
            "profile": job.get("profile"), "engine": job.get("engine"),
            "udp": job.get("udp"), "service_detection": job.get("service_detection"),
            "banner": job.get("service_detection"), "os_guess": job.get("os_guess"),
            "os_detection": job.get("os_guess"), "timeout": job.get("timeout"),
            "version_intensity": job.get("version_intensity"),
            "authorized": job.get("authorized")}
    result = _call(scanner.scan, pool, (job["targets"], job["ports"]))
    if inspect.isawaitable(result):  # async scanner: run it to completion
        import asyncio
        result = asyncio.run(result)
    return _attach_extras(job, _jsonable(result))

def _attach_extras(job: dict, result):
    """Optional script + traceroute phases attached to a scan result."""
    if isinstance(result, dict):
        if job.get("script"):
            try:
                result["scripts"] = _sibling_call("scripting", "run_scripts",
                    {"targets": job["targets"], "target": job["targets"][0],
                     "script": job["script"], "scripts": job["script"],
                     "ports": job["ports"]},
                    (job["targets"], job["script"]))
            except Exception as exc:
                result["scripts_error"] = str(exc)
        if job.get("traceroute"):
            try:
                result["traceroute"] = _sibling_call("nettools", "traceroute_native",
                    {"target": job["targets"][0], "host": job["targets"][0]},
                    (job["targets"][0],))
            except Exception as exc:
                result["traceroute_error"] = str(exc)
    return result

# --------------------------------------------------------------------------- #
# Tool dispatch
# --------------------------------------------------------------------------- #
def _nmap_available():
    mod = _sibling("nmap_adapter")
    if mod is not None and hasattr(mod, "available"):
        try:
            return _jsonable(mod.available())
        except Exception as exc:
            return {"available": False, "error": str(exc)}
    return {"available": False, "reason": "nmap adapter not present"}

def _dispatch(name: str, args: dict, store):
    if name == "get_capabilities":
        return {"server": SERVER_NAME, "version": SERVER_VERSION,
                "mcp_versions": SUPPORTED_VERSIONS, "tools": sorted(_TOOL_NAMES),
                "engines": ["native", "raw", "nmap-adapter"], "nmap": _nmap_available(),
                "scan_types": SCAN_TYPES, "modules": _module_status(),
                "agent_role": _role(),
                "auth": {"http": ["bearer", "x-api-key"], "stdio": "local-trust"},
                "tool_count": len(TOOLS),
                "limits": {"max_hosts": MAX_HOSTS, "max_ports": MAX_PORTS},
                "policy": {"public_targets": "authorized=true AND GRIMNET_ALLOW_PUBLIC=1",
                           "shell_tool": False}}
    if name == "get_module_inventory":
        return {"modules": [{**m, **({"nmap": _nmap_available()}
                                      if m["name"] == "nmap-adapter" else {})}
                            for m in _module_status()]}
    if name == "get_module_status":
        wanted = args.get("module")
        mods = [m for m in _module_status() if not wanted or m["name"] == wanted]
        if wanted and not mods:
            raise ValueError(f"unknown module: {wanted}")
        return {"modules": mods, "nmap": _nmap_available()}
    if name == "get_system_diagnostics":
        scanner = _sibling("scanner")
        diag = {}
        if scanner is not None and hasattr(scanner, "diagnostics"):
            diag = _jsonable(_call(scanner.diagnostics, {}, ()))
        return {"diagnostics": diag, "nmap": _nmap_available(),
                "python": sys.version.split()[0], "platform": sys.platform,
                "public_allowed": os.environ.get("GRIMNET_ALLOW_PUBLIC") == "1"}
    if name == "list_scan_profiles":
        mod = _sibling("profiles")
        if mod is not None and hasattr(mod, "list_profiles"):
            return {"profiles": _jsonable(_call(mod.list_profiles, {}, ()))}
        return {"profiles": []}
    if name == "validate_target_scope":
        scope = _check_scope(args)
        return {"ok": True, "targets": scope["targets"],
                "public": scope.get("public", []),
                "warnings": scope.get("warnings", [])}
    if name == "create_scan_job":
        job = _new_job(args, _check_scope(args), store)
        return {"job_id": job["job_id"], "status": job["status"],
                "targets": job["targets"], "ports": job["ports"]}
    if name == "start_scan_job":
        if args.get("job_id"):
            job = _get_job(str(args["job_id"]), store)
            if job.get("status") == "cancelled":
                raise ValueError("job was cancelled")
            if job.get("status") == "completed":
                return {"job_id": job["job_id"], "status": "completed",
                        "result": job.get("result")}
            # Re-validate scope at run time (policy may have changed).
            _check_scope({"targets": job["targets"],
                          "authorized": job.get("authorized") or args.get("authorized")})
        else:
            job = _new_job(args, _check_scope(args), store)
        job["status"] = "running"
        try:
            result = _run_scan(job)
        except Exception as exc:
            _finish(job, store, "failed", error=str(exc))
            raise
        _finish(job, store, "completed", result=result)
        return {"job_id": job["job_id"], "status": "completed", "result": result}
    if name == "get_scan_status":
        job = _get_job(str(args["job_id"]), store)
        return {"job_id": job.get("job_id"), "status": job.get("status"),
                "targets": job.get("targets"), "error": job.get("error")}
    if name == "cancel_scan_job":
        job = _get_job(str(args["job_id"]), store)
        if job.get("status") == "pending":
            _finish(job, store, "cancelled")
            return {"job_id": job["job_id"], "status": "cancelled"}
        raise ValueError(f"cannot cancel job in status {job.get('status')!r} "
                         "(MCP scans run synchronously; only pending jobs cancel)")
    if name == "get_scan_results":
        job = _get_job(str(args["job_id"]), store)
        if job.get("status") != "completed":
            raise ValueError(f"job not completed (status={job.get('status')!r})")
        return {"job_id": job["job_id"], "status": "completed",
                "result": job.get("result")}
    if name == "compare_scan_results":
        a = _get_job(str(args["job_id_a"]), store)
        b = _get_job(str(args["job_id_b"]), store)
        report = _sibling("report")
        if report is not None and hasattr(report, "compare"):
            return {"diff": _jsonable(_call(
                report.compare,
                {"a": a.get("result"), "b": b.get("result"),
                 "old": a.get("result"), "new": b.get("result"),
                 "result_a": a.get("result"), "result_b": b.get("result")},
                (a.get("result"), b.get("result"))))}
        raise RuntimeError("report.compare unavailable")
    if name == "export_scan_report":
        job = _get_job(str(args["job_id"]), store)
        fmt = (args.get("format") or "json").lower()
        fn_name = {"json": "to_json", "xml": "to_xml", "normal": "to_normal"}[fmt]
        report = _sibling("report")
        if report is not None and hasattr(report, fn_name):
            content = _call(getattr(report, fn_name),
                            {"result": job.get("result"), "job": job,
                             "scan": job.get("result")}, (job.get("result"),))
        elif fmt == "json":
            content = json.dumps(job.get("result"), indent=2, default=str)
        else:
            raise RuntimeError(f"report.{fn_name} unavailable")
        return {"job_id": job["job_id"], "format": fmt, "content": str(content)}
    if name == "get_audit_log":
        limit = max(1, min(int(args.get("limit") or 50), 500))
        st = _store(store)
        if st is not None and hasattr(st, "list_audit"):
            try:
                rows = _jsonable(_call(st.list_audit, {"limit": limit}, (limit,)))
                if rows:
                    return {"audit": rows}
            except Exception:
                pass
        with _LOCK:
            return {"audit": list(_AUDIT[-limit:])}
    if name == "list_scripts":
        return {"scripts": _sibling_call("scripting", "list_scripts",
                {"category": args.get("category")}, ())}
    if name == "run_scripts":
        scope = _check_scope(args)
        return {"scripts": _sibling_call("scripting", "run_scripts",
                {"targets": scope["targets"], "target": scope["targets"][0],
                 "script": args["script"], "scripts": args["script"],
                 "ports": _ports_of(args) if args.get("ports") else None,
                 "script_args": args.get("script_args")},
                (scope["targets"], args["script"]))}
    if name == "identify_service":
        scope = _check_scope(args)
        port = int(args.get("port") or (_ports_of(args)[0] if args.get("ports") else 80))
        return {"service": _sibling_call("fingerprint", "identify_service",
                {"host": scope["targets"][0], "target": scope["targets"][0],
                 "port": port, "version_intensity": args.get("version_intensity"),
                 "intensity": args.get("version_intensity")},
                (scope["targets"][0], port))}
    if name == "os_fingerprint":
        scope = _check_scope(args)
        return {"os": _sibling_call("fingerprint", "os_fingerprint",
                {"host": scope["targets"][0], "target": scope["targets"][0]},
                (scope["targets"][0],))}
    if name == "nping":
        scope = _check_scope(args)
        return {"nping": _sibling_call("nettools", "nping",
                {"target": scope["targets"][0], "host": scope["targets"][0],
                 "port": args.get("port"),
                 "count": max(1, min(int(args.get("count") or 4), 20)),
                 "protocol": args.get("protocol") or "tcp"},
                (scope["targets"][0],))}
    if name == "traceroute":
        scope = _check_scope(args)
        return {"traceroute": _sibling_call("nettools", "traceroute_native",
                {"target": scope["targets"][0], "host": scope["targets"][0],
                 "max_hops": max(1, min(int(args.get("max_hops") or 30), 64))},
                (scope["targets"][0],))}
    if name == "ncat_connect":
        scope = _check_scope(args)
        data = str(args.get("data") or "")
        if len(data) > 4096:
            raise ValueError("ncat data bounded to 4096 chars")
        return {"ncat": _sibling_call("nettools", "ncat_connect",
                {"host": scope["targets"][0], "target": scope["targets"][0],
                 "port": int(args["port"]), "data": data,
                 "protocol": args.get("protocol") or "tcp",
                 "timeout": min(float(args.get("timeout") or 5.0), 30.0)},
                (scope["targets"][0], int(args["port"])))}
    if name == "list_interfaces":
        return {"interfaces": _sibling_call("nettools", "interfaces", {}, ())}
    if name == "list_routes":
        return {"routes": _sibling_call("nettools", "routes", {}, ())}
    if name == "reverse_dns":
        targets = _targets_of(args)
        if not targets:
            raise ValueError("no target supplied")
        return {"reverse_dns": _sibling_call("nettools", "reverse_dns",
                {"ip": targets[0], "host": targets[0], "target": targets[0]},
                (targets[0],))}
    if name == "raw_scan":
        scope = _check_scope(args)
        try:
            return {"result": _sibling_call("raw_engine", "raw_scan",
                    {"targets": scope["targets"], "target": scope["targets"][0],
                     "ports": _ports_of(args),
                     "scan_type": args.get("scan_type") or "syn",
                     "timeout": min(float(args.get("timeout") or 2.0), 30.0)},
                    (scope["targets"], _ports_of(args),
                     args.get("scan_type") or "syn"))}
        except PermissionError as exc:
            raise PermissionError(
                f"raw scan needs privileges (root/CAP_NET_RAW): {exc}") from exc
    if name == "nmap_scan":
        scope = _check_scope(args)
        from .nmap_adapter import run_nmap_full
        return {"result": run_nmap_full(scope["targets"], args.get("args") or [],
                timeout=min(float(args.get("timeout") or 600), 1800))}
    if name == "nmap_ecosystem":
        from .nmap_adapter import ecosystem
        return ecosystem()
    if name == "list_nse_scripts":
        from .nmap_adapter import list_nse_scripts
        return list_nse_scripts(args.get("search") or "",
                                int(args.get("limit") or 100))
    raise ValueError(f"unknown tool: {name}")

# --------------------------------------------------------------------------- #
# JSON-RPC / MCP protocol (dual-era)
# --------------------------------------------------------------------------- #
def _result(req_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}

def _error(req_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}

def _capabilities() -> dict:
    return {"tools": {"listChanged": False}}

def handle_request(req: dict, store=None) -> dict | None:
    """Handle one JSON-RPC request. Returns response dict, or None for
    notifications (no response). Stateless: modern clients need no handshake."""
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or "method" not in req:
        return _error(req.get("id") if isinstance(req, dict) else None,
                      -32600, "invalid JSON-RPC 2.0 request")
    method, req_id = req["method"], req.get("id")
    params = req.get("params") or {}
    if method.startswith("notifications/"):
        return None
    if method == "server/discover":  # modern 2026-07-28, no handshake
        return _result(req_id, {
            "supportedVersions": SUPPORTED_VERSIONS,
            "capabilities": _capabilities(),
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}})
    if method == "initialize":  # legacy fallback
        asked = params.get("protocolVersion")
        version = asked if asked in LEGACY_VERSIONS else LEGACY_VERSIONS[0]
        return _result(req_id, {
            "protocolVersion": version, "capabilities": _capabilities(),
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}})
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name not in _TOOL_NAMES:
            _audit(store, str(name), args, False, "unknown tool")
            return _error(req_id, -32602, f"unknown tool: {name}")
        if _role() == "readonly" and name in _READONLY_DENIED:
            _audit(store, name, args, False, "denied: readonly agent role")
            return _result(req_id, {
                "content": [{"type": "text", "text":
                             "error: agent role 'readonly' cannot run scans, "
                             "scripts or ncat (GRIMNET_AGENT_ROLE)"}],
                "isError": True})
        try:
            payload = _dispatch(name, args, store)
        except Exception as exc:
            _audit(store, name, args, False, str(exc))
            return _result(req_id, {
                "content": [{"type": "text", "text": f"error: {exc}"}],
                "isError": True})
        _audit(store, name, args, True)
        return _result(req_id, {
            "content": [{"type": "text",
                         "text": json.dumps(payload, default=str)}],
            "structuredContent": _jsonable(payload), "isError": False})
    return _error(req_id, -32601, f"method not found: {method}")

# --------------------------------------------------------------------------- #
# Transports
# --------------------------------------------------------------------------- #
def serve_stdio(store=None) -> None:
    """Newline-delimited JSON-RPC loop on stdin/stdout."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _error(None, -32700, f"parse error: {exc}")
            sys.stdout.write(json.dumps(resp) + "\n"); sys.stdout.flush()
            continue
        for item in (req if isinstance(req, list) else [req]):
            resp = handle_request(item, store=store)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, default=str) + "\n")
                sys.stdout.flush()

def serve_http(host: str = "127.0.0.1", port: int = 8765,
               token: str | None = None, store=None) -> None:
    """Single POST /mcp endpoint. Bearer token required; Origin validated
    when present (localhost origins only); 60 req/min/IP rate limit."""
    token = token or os.environ.get("GRIMNET_MCP_TOKEN")
    api_keys = [k.strip() for k in
                os.environ.get("GRIMNET_API_KEYS", "").split(",") if k.strip()]
    if not token and not api_keys:
        raise ValueError("MCP HTTP requires auth: bearer token "
                         "(GRIMNET_MCP_TOKEN) or GRIMNET_API_KEYS")
    hits: dict[str, list[float]] = {}
    hits_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # keep stdout clean
            pass

        def _send(self, code: int, body: bytes = b"",
                  ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            if urlparse(self.path).path == "/health":
                self._send(200, json.dumps(
                    {"status": "ok", "server": SERVER_NAME,
                     "version": SERVER_VERSION}).encode())
            else:
                self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            if urlparse(self.path).path != "/mcp":
                return self._send(404, b'{"error":"not found"}')
            origin = self.headers.get("Origin")
            if origin:
                ohost = urlparse(origin).hostname or ""
                if ohost not in ("localhost", "127.0.0.1", "::1"):
                    return self._send(403, b'{"error":"origin not allowed"}')
            auth = self.headers.get("Authorization", "")
            presented = auth[7:] if auth.startswith("Bearer ") else ""
            api_key = self.headers.get("X-API-Key", "")
            ok = bool(token and presented
                      and hmac.compare_digest(presented, token))
            ok = ok or any(hmac.compare_digest(api_key, k) for k in api_keys if api_key)
            ok = ok or any(hmac.compare_digest(presented, k)
                           for k in api_keys if presented)
            if not ok:
                return self._send(401, b'{"error":"unauthorized"}')
            now, ip = time.time(), self.client_address[0]
            with hits_lock:
                window = [t for t in hits.get(ip, []) if now - t < RATE_WINDOW]
                if len(window) >= RATE_LIMIT:
                    return self._send(429, b'{"error":"rate limit exceeded"}')
                window.append(now)
                hits[ip] = window
            try:
                length = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError) as exc:
                return self._send(400, json.dumps(
                    _error(None, -32700, f"parse error: {exc}")).encode())
            if isinstance(req, list):
                resps = [r for r in (handle_request(i, store=store) for i in req)
                         if r is not None]
                if not resps:
                    return self._send(202)
                return self._send(200, json.dumps(resps, default=str).encode())
            resp = handle_request(req, store=store)
            if resp is None:  # notification
                return self._send(202)
            self._send(200, json.dumps(resp, default=str).encode())

    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "http":
        serve_http(port=int(sys.argv[2]) if len(sys.argv) > 2 else 8765)
    else:
        serve_stdio()
