<div align="center">

# 💀 GRIM NETWORK INTELLIGENCE ENGINE

### Full Nmap power. AI-agent control. One Rust binary.

**Offensive Security · Linux Systems · AI Agent Architecture**

by **[MirzaCyberHub](https://github.com/myaiagenticos-stack)** — *ENGINEER THE IMPOSSIBLE*

![Rust](https://img.shields.io/badge/Rust-std--only-orange) ![Deps](https://img.shields.io/badge/dependencies-0-brightgreen) ![License](https://img.shields.io/badge/license-MIT-blue) ![MCP](https://img.shields.io/badge/MCP-agent--ready-purple)


[![Release](https://img.shields.io/github/v/release/myaiagenticos-stack/grim-network?color=16A34A&labelColor=07120D)](https://github.com/myaiagenticos-stack/grim-network/releases/latest) [![Stars](https://img.shields.io/github/stars/myaiagenticos-stack/grim-network?color=16A34A&labelColor=07120D)](https://github.com/myaiagenticos-stack/grim-network/stargazers) [![License](https://img.shields.io/github/license/myaiagenticos-stack/grim-network?color=16A34A&labelColor=07120D)](LICENSE) [![CI](https://github.com/myaiagenticos-stack/grim-network/actions/workflows/ci.yml/badge.svg)](https://github.com/myaiagenticos-stack/grim-network/actions/workflows/ci.yml)

![GRIM Network self-test demo](docs/demo.png)

</div>

---

> ⚠️ **Authorized use only.** Scan systems you own or are explicitly authorized to test. GRIM enforces a scope policy, but authorization is your responsibility.

## 🎯 Concept — read this first

GRIM Network does **not** reimplement Nmap from scratch. That would take years and still miss modules.

Instead, GRIM is the **MCP/API control layer over your existing installed Nmap**:

- 🦾 **Existing Nmap = full power** — every scan type (`-sS -sU -sA -sW -sM -sN -sF -sX -sY -sZ -sO`), service/version detection (`-sV`), OS detection (`-O`), 600+ NSE scripts, timing templates, host discovery. **Nothing missing, because the real Nmap is running.**
- 🤖 **GRIM = agent control** — MCP server (stdio + authenticated HTTP) and CLI so AI agents (Muse, OpenCode, custom agents) can discover capabilities, run scans, manage jobs, and read structured results.
- 🦀 **Rust, zero dependencies** — std-only, single binary, builds offline, no supply-chain surface.
- 🛡️ **Policy gate** — allowlisted Nmap options only. No shell, no file-write options, no spoof/decoy options, dangerous NSE categories admin-gated, public targets require explicit authorization.

GRIM never bundles or downloads Nmap (NPSL license). You install Nmap; GRIM controls it.

## 📦 Install

⬇️ **Prebuilt binary:** [Download grimnet (Linux x86_64) from Releases](https://github.com/myaiagenticos-stack/grim-network/releases/latest) — verify with `SHA256SUMS.txt`, then `chmod +x grimnet && ./grimnet self-test`.

Or build from source:

```bash
# 1. Install Nmap (Zorin / Ubuntu / Debian)
sudo apt install nmap

# 2. Build + install GRIM
git clone https://github.com/myaiagenticos-stack/grim-network
cd grim-network
./scripts/install.sh          # cargo build --release → ~/.local/bin/grimnet

# or manually:
cargo build --release
./target/release/grimnet ecosystem
```

Requires: Rust (stable) to build, Nmap installed at runtime. Linux-first.

## 🖥️ CLI

```bash
grimnet ecosystem                                   # nmap/ncat/nping/ndiff versions + NSE script count
grimnet nmap 192.168.1.0/24 -- -sS -sV -O --script default -T4
grimnet nmap 127.0.0.1 -- -sV -p 22,80,443
grimnet profiles                                    # saved scan profiles
grimnet validate 8.8.8.8                            # scope policy check (public = refused w/o authorization)
grimnet jobs                                        # scan job history
grimnet results <job-id>                            # structured results
grimnet audit                                       # audit log
grimnet self-test                                   # end-to-end local self-test
grimnet mcp                                         # MCP server on stdio
```

## 🤖 MCP — agent control

### stdio (local agents)

```json
{
  "mcpServers": {
    "grim-network": {
      "command": "grimnet",
      "args": ["mcp"]
    }
  }
}
```

### Streamable HTTP (remote agents, authenticated)

```bash
GRIMNET_MCP_TOKEN=<your-secret> grimnet mcp --http 127.0.0.1:8765
# or API keys:
GRIMNET_API_KEYS=key1,key2 grimnet mcp --http 127.0.0.1:8765
```

Clients send `Authorization: Bearer <token>` or `X-API-Key: <key>`. The server refuses to start over HTTP with no auth configured.

### Key tools

| Tool | Purpose |
|---|---|
| `nmap_scan` | **Complete existing Nmap** — `{targets, args:["-sS","-sV","-O","--script","default"]}` |
| `nmap_ecosystem` | Installed nmap/ncat/nping/ndiff/zenmap + NSE inventory |
| `list_nse_scripts` | Search installed NSE scripts |
| `get_capabilities` / `list_scan_profiles` | Discovery for agents |
| `validate_target_scope` | Policy check before scanning |
| `create_scan_job` / `start_scan_job` / `get_scan_status` / `cancel_scan_job` | Job lifecycle |
| `get_scan_results` | Structured scan results |
| `get_audit_log` | Every agent action, audit-logged |

There is **no shell tool**. Agents get typed scanning tools only.

### Agent roles

```bash
GRIMNET_AGENT_ROLE=readonly   # discovery + results only, cannot scan
GRIMNET_AGENT_ROLE=scanner    # default: can scan within policy
GRIMNET_AGENT_ROLE=admin      # + dangerous script categories (with GRIMNET_ALLOW_DANGEROUS_SCRIPTS=1)
```

Public targets additionally require `authorized=true` **and** `GRIMNET_ALLOW_PUBLIC=1` on the server.

## 🛡️ Security model

See [docs/SECURITY.md](docs/SECURITY.md). Short version: allowlisted Nmap arguments validated before exec (argument array, never shell), blocked file/spoof/decoy/proxy options, script paths rejected (names/categories only), scope policy on every target, auth + roles + audit log on MCP, secrets only via environment — never in chat, never in the repo.

## 📚 Docs

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — layers, provenance, data flow
- [docs/MCP.md](docs/MCP.md) — MCP transports, tools, auth, roles
- [docs/SECURITY.md](docs/SECURITY.md) — threat model and enforcement

## ✅ Verification status

> **Team-verified 2026-12-20: 6 build agents + 3 independent verifiers (security audit fixed 12 bugs, DevOps pipeline, black-box E2E 29/29). cargo test 28/28, clippy -D warnings clean, fmt clean, release binary 703K. Real-Nmap live proof pending on operator machine (VM had no Nmap; stub-XML E2E only).

## 📄 License

MIT © 2026 **MirzaCyberHub (Usman Mirza)** — free to use, reupload and modify, **credit required**.

Nmap is a separate project under its own license (NPSL); GRIM does not bundle it and is not affiliated with the Nmap Project.

---

<div align="center">

**MIRZA CYBERHUB — ENGINEER THE IMPOSSIBLE**
*Security · Systems · Intelligence · Automation* 💀

</div>

## Live proof on your machine

```bash
chmod +x scripts/live-proof.sh && ./scripts/live-proof.sh
```

One command checks the grimnet binary, real installed Nmap, self-test,
ecosystem/NSE count, a real CLI scan of 127.0.0.1 and a real MCP stdio
`nmap_scan` call, then writes a PASS/FAIL report to
`grimnet-live-proof.txt`.
---
## 🧬 MirzaCyberHub Ecosystem
[GRIM](https://github.com/myaiagenticos-stack/grim) · [GRIM Network](https://github.com/myaiagenticos-stack/grim-network) · [Binary Triage](https://github.com/myaiagenticos-stack/binary-triage) · [RouterSploit 2026](https://github.com/myaiagenticos-stack/routersploit-2026) · [GRIM OSINT Hunter](https://github.com/myaiagenticos-stack/grim-osint-hunter) · [👤 Profile](https://github.com/myaiagenticos-stack)

⭐ If this tool helps you, a star helps other researchers find it.
