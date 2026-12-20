<div align="center">

# 💀 GRIM NETWORK INTELLIGENCE ENGINE

> **v0.2.0 direction (Mirza): GRIM is the MCP/API control layer over your EXISTING installed Nmap — not a from-scratch reimplementation.** Full Nmap power (all scan types, -sV, -O, 600+ NSE scripts, timing, discovery) exposed to AI agents via MCP (28 tools) + API-key HTTP, with policy gate + allowlisted options (no shell, no file-write, no spoof/decoy options; dangerous script categories need admin env). Native scanner remains as no-Nmap fallback.
>
> ```bash
> grimnet ecosystem                      # nmap/ncat/nping/ndiff + NSE count
> grimnet nmap 192.168.1.0/24 -- -sS -sV -O --script default -T4
> grimnet mcp                            # stdio MCP for agents
> GRIMNET_MCP_TOKEN=secret grimnet mcp --http 127.0.0.1:8765
> ```
> MCP tool `nmap_scan {targets, args:[...]}` = complete Nmap for agents. Install Nmap yourself: `sudo apt install nmap` (Zorin/Ubuntu/Debian). GRIM never bundles Nmap (NPSL).


### Hybrid · Linux-First · Nmap-Compatible · CLI + MCP

**Offensive Security | Reverse Engineering | Linux Internals | AI Agent Architecture**

`ENGINEER THE IMPOSSIBLE. Security · Systems · Intelligence · Automation`

![version](https://img.shields.io/badge/version-0.1.0-00ff41?style=for-the-badge&labelColor=0d1117)
![platform](https://img.shields.io/badge/platform-Linux-00ff41?style=for-the-badge&labelColor=0d1117)
![python](https://img.shields.io/badge/python-3.10%2B-00ff41?style=for-the-badge&labelColor=0d1117)
![deps](https://img.shields.io/badge/dependencies-zero-00ff41?style=for-the-badge&labelColor=0d1117)
![license](https://img.shields.io/badge/license-MIT-00ff41?style=for-the-badge&labelColor=0d1117)

</div>

```text
 ██████╗ ██████╗ ██╗███╗   ███╗    ███╗   ██╗███████╗████████╗
██╔════╝ ██╔══██╗██║████╗ ████║    ████╗  ██║██╔════╝╚══██╔══╝
██║  ███╗██████╔╝██║██╔████╔██║    ██╔██╗ ██║█████╗     ██║
██║   ██║██╔══██╗██║██║╚██╔╝██║    ██║╚██╗██║██╔══╝     ██║
╚██████╔╝██║  ██║██║██║ ╚═╝ ██║    ██║ ╚████║███████╗   ██║
 ╚═════╝ ╚═╝  ╚═╝╚═╝╚═╝     ╚═╝    ╚═╝  ╚═══╝╚══════╝   ╚═╝
        NETWORK INTELLIGENCE ENGINE — v0.1.0
```

A modular Linux network discovery and security auditing platform in the GRIM
ecosystem. Three independent layers — **execution** (real scanning),
**control** (CLI, jobs, policy, structured output), **agent** (optional MCP
server for external AI agents). The CLI works fully on its own; MCP is never
required for ordinary operation.

> ⚠️ **Authorized use only.** Scan only systems you own or have explicit
> written permission to test. Public targets are blocked unless you pass the
> explicit authorization flag. You are responsible for your use.

> ℹ️ GRIM Network is an independent project. It is **not** Nmap, is not
> affiliated with the Nmap Project, and claims no Nmap trademark. Nmap is
> **never bundled or downloaded** by this project — the optional adapter only
> invokes a copy of Nmap that you installed yourself, under its own license.
> See [LICENSE_COMPLIANCE.md](docs/architecture/LICENSE_COMPLIANCE.md).

---

## ⚡ Quick start

```bash
git clone https://github.com/myaiagenticos-stack/grim-network.git
cd grim-network
./scripts/install.sh          # user install, no root, zero dependencies
grimnet diagnostics
grimnet scan 127.0.0.1 -p 22,80,443
```

No install? It runs straight from source (Python 3.10+, stdlib only):

```bash
python3 -m grimnet version
python3 -m grimnet scan 127.0.0.1 -p 22,80,443 --json
```

## 🖥️ CLI

| Command | Purpose |
|---|---|
| `grimnet version` | Version + engine provenance |
| `grimnet diagnostics` | System, interfaces, adapter detection, module health |
| `grimnet modules` / `capabilities` | Module inventory and what this build can really do |
| `grimnet profiles` | Saved scan profiles |
| `grimnet validate <target>` | Check target scope against policy before scanning |
| `grimnet scan <target> [-p ports]` | Run a scan (native engine, or `--engine nmap` adapter) |
| `grimnet jobs` / `results <job>` | Scan history from SQLite |
| `grimnet compare <jobA> <jobB>` | Ndiff-style change report |
| `grimnet export <job> --format json\|xml\|grepable\|normal` | Export a stored result |
| `grimnet audit` | Audit log |
| `grimnet mcp` | Start the optional MCP server (stdio, or HTTP with token) |
| `grimnet self-test` | Built-in loopback self-test |

```bash
grimnet scan 192.168.1.0/24 -p 22,80,443,3389        # LAN sweep (private = allowed)
grimnet scan example.com -p 80,443 --authorized      # public needs explicit authorization
grimnet scan 127.0.0.1 -p 1-1024 --json > scan.json  # machine-readable
grimnet scan 127.0.0.1 --engine nmap                 # only if YOU installed Nmap
grimnet compare <jobA> <jobB>                         # what changed?
```

Targets: single IP, CIDR, hostname. Ports: `22,80,443`, ranges `8000-8010`,
service names where supported. Every scan is stored in SQLite with an audit
record; results normalize to one schema regardless of engine:

```json
{"job_id": "...", "engine": "native", "target_spec": "127.0.0.1",
 "started_at": "...", "finished_at": "...",
 "hosts": [{"host": "127.0.0.1", "hostname": "localhost", "state": "up",
            "os_guess": null,
            "ports": [{"port": 22, "protocol": "tcp", "state": "open",
                       "service": "ssh", "product": "OpenSSH",
                       "version": "...", "banner": "SSH-2.0-...",
                       "latency_ms": 1.2}]}]}
```

## 🤖 MCP — AI agent control (optional)

External agents (Muse, OpenCode, custom MCP clients) get **typed
application tools — never an unrestricted shell**. Policy, target scope,
rate limits and audit logging are enforced server-side; an agent cannot
expand its own authorization.

Tools include: `get_capabilities`, `get_module_inventory`,
`get_module_status`, `get_system_diagnostics`, `list_scan_profiles`,
`validate_target_scope`, `create_scan_job`, `start_scan_job`,
`get_scan_status`, `cancel_scan_job`, `get_scan_results`,
`compare_scan_results`, `export_scan_report`, `get_audit_log`.

**Local (stdio)** — client config example:

```json
{
  "mcpServers": {
    "grim-network": {
      "command": "grimnet",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

**Remote (Streamable HTTP)** — authenticated, token from environment only
(never commit a token):

```bash
export GRIMNET_MCP_TOKEN="$(openssl rand -hex 32)"
grimnet mcp --transport http --host 127.0.0.1 --port 8765
```

```json
{
  "mcpServers": {
    "grim-network-remote": {
      "url": "http://127.0.0.1:8765/mcp",
      "headers": { "Authorization": "Bearer ${GRIMNET_MCP_TOKEN}" }
    }
  }
}
```

Protocol: dual-era MCP — modern stateless `server/discover` (2026-07-28)
with legacy `initialize` fallback for older clients. Details:
[MCP_SPECIFICATION.md](docs/mcp/MCP_SPECIFICATION.md).

## 📊 Honest status — v0.1.0

No fake completion. This is a working foundation, not a finished Nmap clone.

**✅ Implemented**
- Native async TCP connect scanning with port-state classification
- Banner grabbing + service identification
- Host discovery, target/port parsing (IP, CIDR, hostname, ranges)
- Policy engine: private/loopback allowed, public targets need explicit authorization
- SQLite job/result/audit storage, scan profiles, ndiff-style compare
- JSON / XML / grepable / normal output
- Optional adapter to a user-installed Nmap (argument-array execution, XML parsed + normalized)
- MCP server: stdio + token-authenticated HTTP, typed tools, audit
- Self-test + unittest suite (stdlib only)

**🟡 Partial**
- UDP scanning (probe-based; `open|filtered` ambiguity is inherent)
- OS detection (TTL/heuristic guess only — labelled as a guess, low confidence)
- Service/version detection (banner-based, not a full probe database)
- Traceroute (adapter-dependent)
- Nmap CLI compatibility (common flag subset, not the full surface)

**❌ Unsupported in v0.1.0**
- Raw SYN/stealth/FIN/Xmas/NULL scans, decoys, fragmentation, evasion
- NSE script execution (inventory concept only; no untrusted script execution)
- Nmap OS fingerprint database matching, timing-template parity
- Ncat/Nping/Zenmap equivalents
- Desktop GUI (by design — CLI-first)

Full matrix: [COMPATIBILITY_MATRIX.md](docs/compatibility/COMPATIBILITY_MATRIX.md) ·
Ledger: [IMPLEMENTATION_LEDGER.md](docs/architecture/IMPLEMENTATION_LEDGER.md)

## 🧪 Tests

```bash
python3 -m unittest discover -s tests -v
grimnet self-test
```

Tests spin up a real local TCP listener (SSH banner), scan it, and assert
open state + service detection, plus parsing, policy, storage round-trip,
report formats, compare, and MCP `initialize`/`tools/list`.

## 🏗️ Architecture

```text
EXTERNAL AI AGENTS ──► MCP SERVER (optional) ──┐
                                               ▼
CLI ─────────────────────────────► APPLICATION CONTROL CORE
                                   jobs · policy · registry · events
                                               │
                        ┌──────────────────────┴──────────────────────┐
                        ▼                                             ▼
              NATIVE ENGINE                              NMAP ADAPTER (optional)
        TCP/UDP · discovery · banners              user-installed Nmap only,
                                                   arg-array exec, XML → schema
                        └──────────────────────┬──────────────────────┘
                                               ▼
                              SQLite · JSON · XML · audit log
```

[MASTER_ARCHITECTURE.md](docs/architecture/MASTER_ARCHITECTURE.md) ·
[SECURITY_MODEL.md](docs/architecture/SECURITY_MODEL.md)

## 📜 License

MIT — Copyright (c) 2026 **MirzaCyberHub (Usman Mirza)**. Use it, modify it,
reupload it — **credit is required** (keep the copyright notice). GRIM's own
code only; Nmap remains under its own license and is never redistributed here.

<div align="center">

**MIRZA CYBERHUB — ENGINEER THE IMPOSSIBLE** 💀
Security · Systems · Intelligence · Automation

</div>
