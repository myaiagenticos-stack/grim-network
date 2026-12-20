# GRIM Network Intelligence Engine — Master Architecture

Version: 0.1.0 · Platform: Linux-first · Interface: CLI + optional MCP

## Design decisions (confirmed)

| Decision | Selection |
|---|---|
| Implementation | Hybrid: native engine + compatible existing components via adapters |
| Interface | CLI first; MCP for AI agents; no desktop GUI; no mandatory REST API |
| Platform | Linux (Zorin/Ubuntu/Debian primary; Arch family best-effort) |
| AI operation | Optional remote agent control through MCP; CLI independent of MCP |
| Objective | Comprehensive Nmap-compatible functionality, honestly measured |

## Three layers

1. **Execution layer** — real networking: discovery, TCP/UDP probing, banner
   grabbing, service identification, packet handling.
2. **Control layer** — CLI, job manager, policy engine, module registry,
   event/audit system, result normalization, SQLite storage.
3. **Agent layer** — MCP server exposing typed tools to external AI agents.
   Never required for CLI operation; never an unrestricted shell.

## Components (v0.1.0, Python 3.10+ stdlib, zero dependencies)

| Module | Role | Origin |
|---|---|---|
| `grimnet.cli` | Command surface (`grimnet` / `python3 -m grimnet`) | Native |
| `grimnet.scanner` | Target/port parsing, native async TCP connect scan, UDP probes, banner/service ID, host discovery, diagnostics | Native |
| `grimnet.policy` | Scope validation: private/loopback allowed; public requires explicit authorization; size limits | Native |
| `grimnet.store` | SQLite jobs/results/audit persistence | Native |
| `grimnet.profiles` | Named scan profiles | Native |
| `grimnet.report` | JSON/XML/grepable/normal rendering, ndiff-style compare | Native |
| `grimnet.mcp_server` | MCP tools over stdio + token-authenticated HTTP | Native |
| Nmap adapter | Optional; invokes a **user-installed** Nmap via argument arrays, parses its XML into the normalized schema | Adapter (upstream not bundled) |

Provenance rule: every component declares origin (native / adapter /
upstream), version, license, and test status. No component is duplicated
without an engineering reason; no unlicensed code is integrated.

## Normalized result schema

```json
{"job_id": "str", "engine": "native|nmap-adapter", "target_spec": "str",
 "started_at": "ISO-8601", "finished_at": "ISO-8601",
 "hosts": [{"host": "str", "hostname": "str|null", "state": "up|down|unknown",
            "os_guess": "str|null",
            "ports": [{"port": 0, "protocol": "tcp|udp",
                       "state": "open|closed|filtered|open|filtered",
                       "service": "str|null", "product": "str|null",
                       "version": "str|null", "banner": "str|null",
                       "latency_ms": 0.0}]}]}
```

Both engines emit this schema, so storage, reporting, compare and MCP are
engine-agnostic. Raw adapter output is retained for debugging where available.

## Module lifecycle

`DISCOVER → VALIDATE → INITIALIZE → EXECUTE → REPORT → CLEANUP`

Each module reports version, origin, status, dependencies, required
permissions, compatibility level and test coverage via
`grimnet modules` / `grimnet capabilities`.

## Security boundaries

- Policy engine is the single gate: CLI and MCP both pass through it.
- Adapter execution uses argument arrays only — never shell string
  concatenation — with bounded timeouts and validated arguments.
- No automatic privilege elevation; no permanent root requirement.
- MCP agents receive typed tools only: no shell, no arbitrary file access,
  no self-authorization, no untrusted script execution. See SECURITY_MODEL.md.

## Storage

SQLite (jobs, results, audit records, profile/config state). Migrations and
integrity checks are part of the store layer. Secrets are never stored in
plaintext; the MCP HTTP token comes from the environment.

## Roadmap (not yet implemented — see IMPLEMENTATION_LEDGER.md)

Rust/C++ native packet engine for raw-socket scan types, deeper service
fingerprinting, NSE inventory/trust controls, man pages, shell completion,
packaging (.deb/AppImage), clean-VM install verification per distro.
