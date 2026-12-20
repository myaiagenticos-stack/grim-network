"""GRIM Network Intelligence Engine — command-line interface.

Linux-first, CLI-first. The CLI works fully without the MCP server;
MCP is an optional control layer for external AI agents.

Exit codes (stable): 0 = ok, 2 = usage / policy refusal, 1 = runtime error.

Honesty rules enforced here:
- ``-sS`` (SYN scan) is NOT silently faked: it maps to a TCP connect scan
  and prints a warning on stderr, because the native engine has no raw
  SYN implementation. Use ``--engine nmap`` for a real SYN scan.
- ``--engine nmap`` fails loudly when Nmap is not installed; it never
  silently falls back to the native engine.
- ``modules`` / ``capabilities`` label every feature implemented /
  partial / unsupported with its provenance (native vs nmap-adapter).
"""

from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import os
import platform
import socket
import sys
import threading

try:  # package version, with a sane fallback during early bring-up
    from grimnet import __version__
except Exception:  # pragma: no cover - __init__ written by another agent
    __version__ = "0.1.0"

PROG = "grimnet"
NAME = "GRIM Network Intelligence Engine"

EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_USAGE = 2

# Nmap -F scans the 100 most common ports; this is our equivalent list.
TOP100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 465, 513,
    514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025,
    1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000,
    5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900,
    5901, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9000, 9001, 9090, 9100, 9999, 10000, 32768, 49152, 49153,
    49154, 49155, 49156, 49157,
][:100]  # exactly the top 100

# -T0..-T5 timing templates -> (per-probe timeout seconds, concurrency).
TIMING_TEMPLATES = {
    0: (5.0, 10),    # paranoid
    1: (3.0, 25),    # sneaky
    2: (2.0, 50),    # polite
    3: (1.0, 100),   # normal (default behaviour)
    4: (0.5, 200),   # aggressive
    5: (0.25, 400),  # insane
}

# Honest feature inventory: (module, provenance, status, notes).
# status is one of: implemented / partial / unsupported.
MODULE_INVENTORY = [
    ("host-discovery", "native", "implemented",
     "TCP-ping / ICMP-ping based discovery (-sn)"),
    ("tcp-connect-scan", "native", "implemented",
     "Async TCP connect scan (-sT), open/closed/filtered classification"),
    ("tcp-syn-scan", "nmap-adapter", "partial",
     "-sS maps to native connect scan with a warning; real SYN only via "
     "--engine nmap with privileges"),
    ("udp-scan", "native", "implemented",
     "UDP probes (-sU/--udp); silence reported as open|filtered, never "
     "claimed open without a reply"),
    ("service-detection", "native", "partial",
     "Banner grab + signature match (-sV); narrower than Nmap's "
     "nmap-service-probes database"),
    ("os-detection", "native", "partial",
     "TTL/banner heuristic guess (-O), labelled as a guess with low "
     "confidence; real fingerprinting only via --engine nmap"),
    ("ipv6", "native", "partial",
     "IPv6 targets supported by the native engine where the OS routes "
     "them; feature parity with IPv4 not yet fully verified"),
    ("traceroute", "nmap-adapter", "partial",
     "Only through the Nmap adapter when Nmap is installed"),
    ("nse-scripting", "nmap-adapter", "partial",
     "No native NSE engine; scripts run only via Nmap adapter and are "
     "never auto-executed for remote agents"),
    ("ncat", "none", "unsupported", "Not implemented"),
    ("nping", "none", "unsupported", "Not implemented"),
    ("ndiff-compare", "native", "implemented",
     "compare command diffs two stored scan results"),
    ("output-json", "native", "implemented", "-oJ / --json"),
    ("output-xml", "native", "implemented",
     "-oX; Nmap-style XML, schema parity is partial"),
    ("output-grepable", "native", "implemented", "-oG"),
    ("output-normal", "native", "implemented", "-oN"),
    ("profiles", "native", "implemented", "Named scan profiles"),
    ("job-store-sqlite", "native", "implemented",
     "Jobs, results and audit records in SQLite"),
    ("policy-engine", "native", "implemented",
     "Scope validation; public targets require --authorized"),
    ("mcp-stdio", "native", "implemented",
     "Optional MCP server over stdio for AI agents"),
    ("mcp-http", "native", "implemented",
     "Optional MCP Streamable HTTP; bearer token from "
     "GRIMNET_MCP_TOKEN is mandatory"),
    ("nmap-adapter", "nmap-adapter", "implemented",
     "Explicit adapter: argument arrays, no shell, XML parsed and "
     "normalised, provenance recorded"),
]

MCP_TOOLS = [
    "get_capabilities", "get_module_inventory", "get_module_status",
    "get_system_diagnostics", "list_scan_profiles", "get_scan_profile",
    "validate_target_scope", "create_scan_job", "start_scan_job",
    "get_scan_status", "cancel_scan_job", "get_scan_results",
    "compare_scan_results", "export_scan_report", "get_agent_permissions",
    "get_audit_log", "revoke_agent_access",
]


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def _fmt_time(value) -> str:
    """Epoch float or ISO string -> readable timestamp."""
    if value in (None, ""):
        return ""
    try:
        import datetime
        return datetime.datetime.fromtimestamp(
            float(value)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value)


def _eprint(*args) -> None:
    print(*args, file=sys.stderr)


def _print_json(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _maybe_await(value):
    """Sibling engines are sync per contract; tolerate coroutines anyway."""
    if inspect.iscoroutine(value):
        return asyncio.run(value)
    return value


def _call_with_known_kwargs(func, known: dict, positional_fallback=()):
    """Call func passing only the keyword names it actually declares.

    The store layer is written by another agent against a loose contract,
    so adapt to its real parameter names instead of assuming one shape.
    """
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        params = {}
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return func(**known)
    kwargs = {k: v for k, v in known.items() if k in params}
    if kwargs:
        return func(**kwargs)
    return func(*positional_fallback)


def _extract_job_id(value):
    if isinstance(value, dict):
        for key in ("job_id", "id", "jobId"):
            if value.get(key) is not None:
                return value[key]
        return None
    return value


def _open_store():
    from grimnet.store import Store
    return Store()


def _store_create_job(store, engine: str, target_spec: str, profile=None):
    known = {
        "engine": engine,
        "target_spec": target_spec,
        "target": target_spec,
        "targets": target_spec,
        "profile": profile,
        "status": "running",
    }
    created = _call_with_known_kwargs(
        store.create_job, known, positional_fallback=(engine, target_spec))
    return _extract_job_id(created)


def _store_finish_job(store, job_id, result: dict) -> None:
    known = {"job_id": job_id, "id": job_id, "result": result,
             "status": "completed"}
    _call_with_known_kwargs(store.finish_job, known,
                           positional_fallback=(job_id, result))


def _store_fail_job(store, job_id, error: str) -> None:
    if job_id is None or not hasattr(store, "fail_job"):
        return
    known = {"job_id": job_id, "id": job_id, "error": str(error),
             "status": "failed"}
    try:
        _call_with_known_kwargs(store.fail_job, known,
                               positional_fallback=(job_id, str(error)))
    except Exception:
        pass  # never mask the original scan error


def _store_audit(store, action: str, details=None) -> None:
    if store is None or not hasattr(store, "audit"):
        return
    known = {"action": action, "event": action, "details": details,
             "detail": details, "actor": "cli"}
    try:
        _call_with_known_kwargs(store.audit, known,
                               positional_fallback=(action, details))
    except Exception:
        pass  # auditing must not break the operation it records


def _result_from_job(job):
    """Normalise whatever get_job returns into a result dict (or None)."""
    if job is None:
        return None
    if isinstance(job, str):
        try:
            job = json.loads(job)
        except ValueError:
            return None
    if not isinstance(job, dict):
        return None
    if "hosts" in job:
        return job
    for key in ("result", "result_json", "data", "output"):
        inner = job.get(key)
        if inner is None:
            continue
        if isinstance(inner, str):
            try:
                inner = json.loads(inner)
            except ValueError:
                continue
        if isinstance(inner, dict) and "hosts" in inner:
            merged = dict(inner)
            merged.setdefault("job_id", job.get("job_id", job.get("id")))
            return merged
    return None


def _load_result(store, job_id):
    job = store.get_job(job_id)
    result = _result_from_job(job)
    if result is None and isinstance(job, dict):
        status = job.get("status", "unknown")
        raise LookupError(
            f"job {job_id} has no stored result (status: {status})")
    if result is None:
        raise LookupError(f"job {job_id} not found")
    return result


def _render(result: dict, fmt: str) -> str:
    from grimnet import report
    renderer = {
        "json": report.to_json,
        "xml": report.to_xml,
        "grepable": report.to_grepable,
        "normal": report.to_normal,
    }[fmt]
    text = renderer(result)
    if not isinstance(text, str):
        text = json.dumps(text, indent=2, default=str)
    return text if text.endswith("\n") else text + "\n"


def _write_file(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _profile_dict(name: str):
    """Return a profile as a plain dict, or raise LookupError."""
    from grimnet import profiles
    profile = None
    if hasattr(profiles, "get_profile"):
        try:
            profile = profiles.get_profile(name)
        except (KeyError, LookupError, ValueError):
            profile = None
    if profile is None and hasattr(profiles, "PROFILES"):
        table = profiles.PROFILES
        if isinstance(table, dict):
            profile = table.get(name)
    if profile is None:
        raise LookupError(f"unknown profile: {name}")
    if isinstance(profile, dict):
        return dict(profile)
    # dataclass / object style profile
    data = {}
    for key in ("name", "description", "ports", "udp", "banner", "service",
                "os_detect", "discovery_only", "timeout", "concurrency",
                "engine"):
        if hasattr(profile, key):
            data[key] = getattr(profile, key)
    return data


def _list_profiles():
    from grimnet import profiles
    items = None
    if hasattr(profiles, "list_profiles"):
        try:
            items = profiles.list_profiles()
        except TypeError:
            items = None
    if items is None and hasattr(profiles, "PROFILES"):
        table = profiles.PROFILES
        if isinstance(table, dict):
            items = [{"name": k, **(v if isinstance(v, dict) else {})}
                     for k, v in table.items()]
    normalised = []
    for item in items or []:
        if isinstance(item, str):
            try:
                normalised.append({"name": item, **_profile_dict(item)})
            except LookupError:
                normalised.append({"name": item})
        elif isinstance(item, dict):
            normalised.append(item)
        else:
            entry = {"name": getattr(item, "name", str(item))}
            for key in ("description", "ports", "udp", "banner", "service",
                        "os_detect", "timeout", "concurrency", "engine"):
                if hasattr(item, key):
                    entry[key] = getattr(item, key)
            normalised.append(entry)
    return normalised


def _nmap_status() -> dict:
    try:
        from grimnet import nmap_adapter
        status = nmap_adapter.available()
        if isinstance(status, dict):
            normalised = dict(status)
            # adapter reports "installed"; expose "available" too
            normalised.setdefault(
                "available", bool(status.get("installed")))
            return normalised
        return {"available": bool(status)}
    except Exception as exc:  # adapter missing/broken: report, don't crash
        return {"available": False, "error": str(exc)}


def _diagnostics() -> dict:
    data = {
        "name": NAME,
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "euid": os.geteuid() if hasattr(os, "geteuid") else None,
        "nmap_adapter": _nmap_status(),
    }
    try:
        from grimnet import scanner
        extra = scanner.diagnostics()
        if isinstance(extra, dict):
            data["native_engine"] = extra
    except Exception as exc:
        data["native_engine"] = {"error": str(exc)}
    return data


# --------------------------------------------------------------------------
# subcommand handlers
# --------------------------------------------------------------------------

def cmd_version(args) -> int:
    if getattr(args, "json", False):
        _print_json({"name": NAME, "version": __version__,
                     "python": platform.python_version(),
                     "platform": platform.platform()})
    else:
        print(f"{NAME} {__version__}")
        print(f"Python {platform.python_version()} on {platform.platform()}")
        nmap = _nmap_status()
        if nmap.get("available"):
            print(f"Nmap adapter: available "
                  f"({nmap.get('version', 'version unknown')}"
                  f"{', ' + str(nmap['path']) if nmap.get('path') else ''})")
        else:
            print("Nmap adapter: not available (native engine only)")
    return EXIT_OK


def cmd_diagnostics(args) -> int:
    data = _diagnostics()
    if args.json:
        _print_json(data)
    else:
        for key, value in data.items():
            if isinstance(value, dict):
                print(f"{key}:")
                for sub_key, sub_value in value.items():
                    print(f"  {sub_key}: {sub_value}")
            else:
                print(f"{key}: {value}")
    return EXIT_OK


def cmd_modules(args) -> int:
    modules = [
        {"name": name, "provenance": provenance, "status": status,
         "notes": notes}
        for name, provenance, status, notes in MODULE_INVENTORY
    ]
    if args.json:
        _print_json({"modules": modules, "nmap_adapter": _nmap_status()})
        return EXIT_OK
    print(f"{'MODULE':<22} {'PROVENANCE':<14} {'STATUS':<12} NOTES")
    for mod in modules:
        print(f"{mod['name']:<22} {mod['provenance']:<14} "
              f"{mod['status']:<12} {mod['notes']}")
    nmap = _nmap_status()
    print()
    print("Nmap adapter runtime: "
          + (f"available ({nmap.get('version', 'version unknown')})"
             if nmap.get("available") else "NOT available on this host"))
    return EXIT_OK


def cmd_capabilities(args) -> int:
    caps = {
        "name": NAME,
        "version": __version__,
        "interfaces": ["cli", "mcp-stdio", "mcp-http"],
        "engines": {
            "native": {"provenance": "native", "status": "implemented"},
            "nmap": {"provenance": "nmap-adapter",
                     "runtime": _nmap_status()},
        },
        "modules": [
            {"name": n, "provenance": p, "status": s, "notes": notes}
            for n, p, s, notes in MODULE_INVENTORY
        ],
        "output_formats": ["normal", "json", "xml", "grepable"],
        "mcp_tools": MCP_TOOLS,
        "policy": {
            "public_targets_require_authorized_flag": True,
            "unrestricted_shell_for_agents": False,
            "untrusted_scripts_auto_executed": False,
        },
    }
    if args.json:
        _print_json(caps)
        return EXIT_OK
    print(f"{NAME} {__version__} — capabilities")
    print("Interfaces: CLI (primary), MCP stdio, MCP HTTP (authenticated)")
    print("Engines: native (implemented), nmap-adapter "
          f"({'available' if caps['engines']['nmap']['runtime'].get('available') else 'not installed'})")
    print("Output formats: normal, json, xml, grepable")
    print(f"MCP tools ({len(MCP_TOOLS)}): {', '.join(MCP_TOOLS)}")
    print("Policy: public targets require --authorized; agents get typed "
          "tools, never a shell; untrusted scripts are never auto-run.")
    print("Run `grimnet modules` for the per-module honesty inventory.")
    return EXIT_OK


def cmd_profiles(args) -> int:
    profiles = _list_profiles()
    if args.json:
        _print_json({"profiles": profiles})
        return EXIT_OK
    if not profiles:
        print("No profiles defined.")
        return EXIT_OK
    for profile in profiles:
        name = profile.get("name", "?")
        desc = profile.get("description", "")
        extras = []
        for key in ("ports", "engine", "timeout", "concurrency"):
            if profile.get(key) not in (None, ""):
                extras.append(f"{key}={profile[key]}")
        flags = [flag for flag, key in
                 (("udp", "udp"), ("-sV", "banner"), ("-O", "os_detect"),
                  ("-sn", "discovery_only"))
                 if profile.get(key) or profile.get("service") and key == "banner"]
        suffix = " ".join(extras + flags)
        print(f"{name:<20} {desc}" + (f"  [{suffix}]" if suffix else ""))
    return EXIT_OK


def cmd_validate(args) -> int:
    from grimnet import policy, scanner
    try:
        targets = scanner.parse_targets(args.target)
    except ValueError as exc:
        _eprint(f"error: invalid target spec: {exc}")
        return EXIT_USAGE
    verdict = policy.validate_scope(targets, authorized=args.authorized)
    if args.json:
        _print_json(verdict)
    else:
        print(f"Target spec : {args.target}")
        print(f"Resolved    : {', '.join(map(str, verdict.get('targets', targets))) or '(none)'}")
        print(f"Authorized  : {'yes' if args.authorized else 'no'}")
        for warning in verdict.get("warnings", []) or []:
            print(f"warning: {warning}")
        for error in verdict.get("errors", []) or []:
            print(f"error: {error}")
        print("Verdict     : " + ("ALLOWED" if verdict.get("ok") else "REFUSED"))
    return EXIT_OK if verdict.get("ok") else EXIT_USAGE


def cmd_scan(args) -> int:
    from grimnet import policy, scanner

    # --- profile defaults (explicit CLI flags win) -----------------------
    profile = {}
    if args.profile:
        try:
            profile = _profile_dict(args.profile)
        except LookupError as exc:
            _eprint(f"error: {exc} (see `grimnet profiles`)")
            return EXIT_USAGE

    def pick(cli_value, *profile_keys, default=None):
        if cli_value is not None:
            return cli_value
        for key in profile_keys:
            if profile.get(key) not in (None, ""):
                return profile[key]
        return default

    engine = pick(args.engine, "engine", default="native")
    udp = bool(pick(args.udp, "udp", default=False))
    banner = bool(pick(args.service, "banner", "service", default=False))
    os_detect = bool(pick(args.os_detect, "os_detect", default=False))
    discovery_only = bool(pick(args.discovery_only, "discovery_only",
                               default=False))
    if args.aggressive:  # -A == -sV -O
        banner = True
        os_detect = True

    timing_timeout, timing_concurrency = TIMING_TEMPLATES.get(
        args.timing, TIMING_TEMPLATES[3])
    timeout = pick(args.timeout, "timeout", default=timing_timeout)
    concurrency = pick(args.concurrency, "concurrency",
                       default=timing_concurrency)
    try:
        timeout = float(timeout)
        concurrency = int(concurrency)
    except (TypeError, ValueError):
        _eprint("error: --timeout/--concurrency must be numeric")
        return EXIT_USAGE
    if timeout <= 0 or concurrency <= 0:
        _eprint("error: --timeout and --concurrency must be positive")
        return EXIT_USAGE

    if args.syn:
        _eprint("warning: -sS (SYN scan) is not implemented in the native "
                "engine; running a TCP connect scan instead. "
                "Use --engine nmap for a real SYN scan.")

    # --- targets + policy -------------------------------------------------
    try:
        targets = scanner.parse_targets(args.target)
    except ValueError as exc:
        _eprint(f"error: invalid target spec: {exc}")
        return EXIT_USAGE
    if not targets:
        _eprint("error: target spec resolved to zero hosts")
        return EXIT_USAGE
    verdict = policy.validate_scope(targets, authorized=args.authorized)
    for warning in verdict.get("warnings", []) or []:
        _eprint(f"warning: {warning}")
    if not verdict.get("ok"):
        for error in verdict.get("errors", []) or ["scope refused"]:
            _eprint(f"error: {error}")
        _eprint("hint: public targets require --authorized, confirming "
                "you have permission to scan them.")
        return EXIT_USAGE
    targets = verdict.get("targets") or targets

    # --- ports ------------------------------------------------------------
    if discovery_only:
        ports = []
    elif args.fast:
        ports = list(TOP100_PORTS)
    elif args.ports:
        try:
            ports = scanner.parse_ports(args.ports)
        except ValueError as exc:
            _eprint(f"error: invalid port spec: {exc}")
            return EXIT_USAGE
    elif profile.get("ports") is not None:
        spec = profile["ports"]
        if isinstance(spec, (list, tuple)):
            ports = [int(p) for p in spec]
        else:
            try:
                ports = scanner.parse_ports(str(spec))
            except ValueError as exc:
                _eprint(f"error: profile port spec invalid: {exc}")
                return EXIT_USAGE
    else:
        ports = list(TOP100_PORTS)
    if not discovery_only and not ports:
        _eprint("error: port spec resolved to zero ports")
        return EXIT_USAGE

    # --- job record -------------------------------------------------------
    store = None
    job_id = None
    try:
        store = _open_store()
        job_id = _store_create_job(store, engine, args.target,
                                   profile=args.profile)
    except Exception as exc:
        _eprint(f"warning: job store unavailable ({exc}); "
                "scan will run without a stored job record")
        store = None

    # --- execute ----------------------------------------------------------
    try:
        if engine == "nmap":
            from grimnet import nmap_adapter
            status = nmap_adapter.available()
            available = ((status.get("available", status.get("installed")))
                         if isinstance(status, dict) else bool(status))
            if not available:
                raise RuntimeError(
                    "Nmap is not installed/available on this host; "
                    "--engine nmap cannot run (no silent fallback). "
                    "Install Nmap or use --engine native.")
            # adapter takes a port-spec string and a *total* runtime
            # budget (not the per-probe timeout): scale it to the job.
            budget = min(3600, max(120, int(timeout * max(1, len(ports))
                                            * max(1, len(targets))
                                            / max(1, concurrency)) + 60))
            result = _maybe_await(nmap_adapter.run_nmap(
                targets, ",".join(str(p) for p in ports) or None,
                udp=udp, service=banner, os_detect=os_detect,
                timeout=budget))
        else:
            result = _maybe_await(scanner.scan(
                targets, ports, udp=udp, banner=banner, timeout=timeout,
                concurrency=concurrency, discovery_only=discovery_only))
    except Exception as exc:
        _store_fail_job(store, job_id, str(exc))
        _store_audit(store, "scan_failed",
                     {"job_id": job_id, "target": args.target,
                      "engine": engine, "error": str(exc)})
        _eprint(f"error: scan failed: {exc}")
        return EXIT_RUNTIME

    if not isinstance(result, dict):
        _store_fail_job(store, job_id, "engine returned a non-dict result")
        _eprint("error: engine returned an invalid result")
        return EXIT_RUNTIME
    result.setdefault("job_id", job_id)
    if job_id is not None:
        result["job_id"] = job_id
    result.setdefault("engine", engine)
    result.setdefault("target_spec", args.target)

    if store is not None and job_id is not None:
        try:
            _store_finish_job(store, job_id, result)
        except Exception as exc:
            _eprint(f"warning: could not store job result: {exc}")
    _store_audit(store, "scan_finished",
                 {"job_id": job_id, "target": args.target,
                  "engine": engine, "authorized": bool(args.authorized),
                  "hosts": len(result.get("hosts", []) or [])})

    # --- outputs ----------------------------------------------------------
    try:
        if args.oN:
            _write_file(args.oN, _render(result, "normal"))
        if args.oX:
            _write_file(args.oX, _render(result, "xml"))
        if args.oG:
            _write_file(args.oG, _render(result, "grepable"))
        if args.oJ:
            _write_file(args.oJ, _render(result, "json"))
    except OSError as exc:
        _eprint(f"error: could not write output file: {exc}")
        return EXIT_RUNTIME

    if args.json:
        sys.stdout.write(_render(result, "json"))
    else:
        sys.stdout.write(_render(result, "normal"))
        if job_id is not None:
            print(f"Job ID: {job_id}  (grimnet results {job_id})")
    return EXIT_OK


def cmd_jobs(args) -> int:
    store = _open_store()
    jobs = _call_with_known_kwargs(store.list_jobs, {"limit": args.limit},
                                   positional_fallback=())
    jobs = list(jobs or [])
    if args.json:
        _print_json({"jobs": jobs})
        return EXIT_OK
    if not jobs:
        print("No scan jobs recorded yet.")
        return EXIT_OK
    print(f"{'JOB':<10} {'STATUS':<12} {'ENGINE':<8} {'STARTED':<22} TARGET")
    for job in jobs:
        if not isinstance(job, dict):
            print(job)
            continue
        print(f"{str(job.get('job_id', job.get('id', '?'))):<10} "
              f"{str(job.get('status', '?')):<12} "
              f"{str(job.get('engine', '?')):<8} "
              f"{_fmt_time(job.get('started_at', job.get('created_at', ''))):<22} "
              f"{job.get('target_spec', job.get('target', ''))}")
    return EXIT_OK


def cmd_results(args) -> int:
    store = _open_store()
    try:
        result = _load_result(store, args.job_id)
    except LookupError as exc:
        _eprint(f"error: {exc}")
        return EXIT_RUNTIME
    sys.stdout.write(_render(result, "json" if args.json else "normal"))
    return EXIT_OK


def cmd_compare(args) -> int:
    from grimnet import report
    store = _open_store()
    try:
        result_a = _load_result(store, args.job_a)
        result_b = _load_result(store, args.job_b)
    except LookupError as exc:
        _eprint(f"error: {exc}")
        return EXIT_RUNTIME
    diff = report.compare(result_a, result_b)
    if isinstance(diff, str):
        sys.stdout.write(diff if diff.endswith("\n") else diff + "\n")
    else:
        _print_json(diff)
    return EXIT_OK


def cmd_export(args) -> int:
    store = _open_store()
    try:
        result = _load_result(store, args.job_id)
    except LookupError as exc:
        _eprint(f"error: {exc}")
        return EXIT_RUNTIME
    text = _render(result, args.format)
    if args.output:
        try:
            _write_file(args.output, text)
        except OSError as exc:
            _eprint(f"error: could not write {args.output}: {exc}")
            return EXIT_RUNTIME
        print(f"Wrote {args.format} report for job {args.job_id} "
              f"to {args.output}")
    else:
        sys.stdout.write(text)
    return EXIT_OK


def cmd_audit(args) -> int:
    store = _open_store()
    if not hasattr(store, "list_audit"):
        _eprint("error: audit log is not available in this build")
        return EXIT_RUNTIME
    entries = _call_with_known_kwargs(store.list_audit,
                                      {"limit": args.limit},
                                      positional_fallback=())
    entries = list(entries or [])
    if args.json:
        _print_json({"audit": entries})
        return EXIT_OK
    if not entries:
        print("Audit log is empty.")
        return EXIT_OK
    for entry in entries:
        if isinstance(entry, dict):
            stamp = _fmt_time(entry.get(
                "timestamp", entry.get("ts", entry.get("created_at", ""))))
            action = entry.get("action", entry.get("event", "?"))
            details = entry.get("details", entry.get("detail", ""))
            actor = entry.get("actor", "")
            print(f"{stamp}  {actor}  {action}  {details}")
        else:
            print(entry)
    return EXIT_OK


def cmd_mcp(args) -> int:
    from grimnet import mcp_server
    if args.http:
        host, sep, port_text = args.http.rpartition(":")
        if not sep or not host:
            _eprint("error: --http expects HOST:PORT, e.g. 127.0.0.1:8765")
            return EXIT_USAGE
        try:
            port = int(port_text)
        except ValueError:
            _eprint(f"error: invalid port in --http {args.http!r}")
            return EXIT_USAGE
        if not 0 < port < 65536:
            _eprint("error: --http port out of range")
            return EXIT_USAGE
        token = os.environ.get("GRIMNET_MCP_TOKEN", "").strip()
        if not token:
            _eprint("error: remote MCP requires authentication; set "
                    "GRIMNET_MCP_TOKEN in the environment first "
                    "(never pass the token on the command line).")
            return EXIT_USAGE
        _eprint(f"GRIM MCP server (Streamable HTTP) on {host}:{port} — "
                "bearer-token authenticated. Ctrl-C to stop.")
        mcp_server.serve_http(host, port, token)
    else:
        # stdio: stdout is the protocol channel — log only to stderr.
        _eprint("GRIM MCP server on stdio. Ctrl-C to stop.")
        mcp_server.serve_stdio()
    return EXIT_OK


def cmd_self_test(args) -> int:
    """Real end-to-end check: listen locally, scan it, assert open."""
    from grimnet import policy, scanner

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _addr = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.sendall(b"SSH-2.0-grimnet-selftest\r\n")
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        verdict = policy.validate_scope(["127.0.0.1"], authorized=False)
        if not verdict.get("ok"):
            print(f"FAIL: policy refused loopback target: "
                  f"{verdict.get('errors')}")
            return EXIT_RUNTIME
        result = _maybe_await(scanner.scan(
            ["127.0.0.1"], [port], udp=False, banner=True, timeout=2.0,
            concurrency=10, discovery_only=False))
    except Exception as exc:
        print(f"FAIL: self-test scan raised: {exc}")
        return EXIT_RUNTIME
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)

    found = None
    for host in (result or {}).get("hosts", []) or []:
        for entry in host.get("ports", []) or []:
            if int(entry.get("port", -1)) == port:
                found = entry
    if found and str(found.get("state", "")).lower() == "open":
        print(f"PASS: native engine found 127.0.0.1:{port} open "
              f"(service={found.get('service', 'unknown')}, "
              f"banner={found.get('banner')!r})")
        return EXIT_OK
    print(f"FAIL: 127.0.0.1:{port} not reported open; result={result!r}")
    return EXIT_RUNTIME


# --------------------------------------------------------------------------
# argument parsing
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=f"{NAME} — hybrid Nmap-compatible network discovery "
                    "and security auditing (Linux-first, CLI + optional MCP).",
        epilog="Only scan systems you own or are explicitly authorised "
               "to test. Public targets require --authorized.")
    parser.add_argument("--version", action="version",
                        version=f"{NAME} {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def add(name, handler, help_text):
        cmd = sub.add_parser(name, help=help_text, description=help_text)
        cmd.set_defaults(handler=handler)
        return cmd

    cmd = add("version", cmd_version, "Show version and engine provenance")
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("diagnostics", cmd_diagnostics,
              "System / engine diagnostics")
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("modules", cmd_modules,
              "Module inventory with provenance and honest status")
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("capabilities", cmd_capabilities,
              "Capability summary (engines, formats, MCP tools, policy)")
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("profiles", cmd_profiles, "List saved scan profiles")
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("validate", cmd_validate,
              "Validate a target spec against the scope policy (no scan)")
    cmd.add_argument("target", help="IP, CIDR, range or hostname")
    cmd.add_argument("--authorized", action="store_true",
                     help="confirm you are authorised to scan public targets")
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("scan", cmd_scan, "Run a scan (native engine by default)")
    cmd.add_argument("target", help="IP, CIDR, range or hostname")
    cmd.add_argument("-p", "--ports", dest="ports", metavar="PORTS",
                     help="e.g. 22,80,443 or 1-1024 (default: top 100)")
    cmd.add_argument("--profile", metavar="NAME",
                     help="saved scan profile (see `grimnet profiles`)")
    cmd.add_argument("--engine", choices=("native", "nmap"), default=None,
                     help="execution engine (default: native)")
    cmd.add_argument("--udp", "-sU", dest="udp", action="store_true",
                     default=None, help="UDP scan")
    cmd.add_argument("-sV", dest="service", action="store_true",
                     default=None, help="service/version detection (banner)")
    cmd.add_argument("-O", dest="os_detect", action="store_true",
                     default=None, help="OS guess (heuristic, labelled)")
    cmd.add_argument("-sn", dest="discovery_only", action="store_true",
                     default=None, help="host discovery only, no port scan")
    cmd.add_argument("-sT", dest="connect", action="store_true",
                     help="TCP connect scan (native default)")
    cmd.add_argument("-sS", dest="syn", action="store_true",
                     help="SYN scan — native engine maps to connect scan "
                          "with a warning; real SYN needs --engine nmap")
    cmd.add_argument("-A", dest="aggressive", action="store_true",
                     help="aggressive: -sV + -O")
    cmd.add_argument("-F", dest="fast", action="store_true",
                     help="fast mode: top 100 ports")
    for level in range(6):
        cmd.add_argument(f"-T{level}", dest="timing", action="store_const",
                         const=level,
                         help=f"timing template {level} "
                              f"(timeout {TIMING_TEMPLATES[level][0]}s, "
                              f"concurrency {TIMING_TEMPLATES[level][1]})"
                         if level in (0, 3, 5) else argparse.SUPPRESS)
    cmd.set_defaults(timing=3)
    cmd.add_argument("--authorized", action="store_true",
                     help="confirm authorisation for public targets")
    cmd.add_argument("--json", action="store_true",
                     help="print result as JSON")
    cmd.add_argument("-oN", dest="oN", metavar="FILE", help="normal output file")
    cmd.add_argument("-oX", dest="oX", metavar="FILE", help="XML output file")
    cmd.add_argument("-oG", dest="oG", metavar="FILE", help="grepable output file")
    cmd.add_argument("-oJ", dest="oJ", metavar="FILE",
                     help="JSON output file")
    cmd.add_argument("--timeout", type=float, metavar="SECONDS",
                     help="per-probe timeout (overrides -T template)")
    cmd.add_argument("--concurrency", type=int, metavar="N",
                     help="parallel probes (overrides -T template)")

    cmd = add("jobs", cmd_jobs, "List stored scan jobs")
    cmd.add_argument("--limit", type=int, default=50)
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("results", cmd_results, "Show a stored job result")
    cmd.add_argument("job_id", help="job ID from `grimnet jobs`")
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("compare", cmd_compare,
              "Diff two stored scan results (ndiff-style)")
    cmd.add_argument("job_a", help="baseline job ID")
    cmd.add_argument("job_b", help="newer job ID")

    cmd = add("export", cmd_export, "Export a stored job result")
    cmd.add_argument("job_id", help="job ID from `grimnet jobs`")
    cmd.add_argument("--format", required=True,
                     choices=("json", "xml", "grepable", "normal"))
    cmd.add_argument("-o", "--output", metavar="FILE",
                     help="write to FILE instead of stdout")

    cmd = add("audit", cmd_audit, "Show the audit log")
    cmd.add_argument("--limit", type=int, default=50)
    cmd.add_argument("--json", action="store_true", help="machine-readable output")

    cmd = add("mcp", cmd_mcp,
              "Run the optional MCP server for AI agents "
              "(stdio by default)")
    cmd.add_argument("--http", metavar="HOST:PORT",
                     help="serve Streamable HTTP instead of stdio; "
                          "requires GRIMNET_MCP_TOKEN in the environment")

    add("self-test", cmd_self_test,
        "End-to-end self-test against a local listener")

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return EXIT_USAGE
    try:
        return int(handler(args))
    except KeyboardInterrupt:
        _eprint("interrupted")
        return 130
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:
            pass
        return EXIT_RUNTIME
    except LookupError as exc:
        _eprint(f"error: {exc}")
        return EXIT_RUNTIME
    except Exception as exc:
        _eprint(f"error: {exc}")
        return EXIT_RUNTIME


if __name__ == "__main__":
    raise SystemExit(main())
