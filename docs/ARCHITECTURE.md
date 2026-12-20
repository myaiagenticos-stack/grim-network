# GRIM Network — Architecture

## Principle

GRIM Network is a **control layer over the user's existing installed Nmap**,
not a reimplementation of Nmap. Full scanning power (all scan types, service
and OS detection, 600+ NSE scripts, timing, discovery) comes from the real
Nmap binary on the system. GRIM adds what Nmap does not have: an MCP/API
interface for AI agents, a scope-policy gate, job management, structured
normalized results, and audit logging.

There is no native reimplementation: without an installed Nmap, scan calls
fail with a clear install message. The real Nmap is the engine.

## Layers

```
AI agents (Muse · OpenCode · custom MCP clients)
        │  MCP stdio / Streamable HTTP (auth)
┌───────▼────────────────────────────────────────────┐
│ MCP server      tools · roles · audit · rate limit │
├────────────────────────────────────────────────────┤
│ Control core    policy gate · job store · profiles │
│                 allowlist arg validator            │
├────────────────────────────────────────────────────┤
│ Nmap adapter (existing installed nmap, XML parsed) │
└────────────────────────────────────────────────────┘
        │  argument-array exec, never shell
   system nmap / ncat / nping / ndiff
```

The CLI works fully without MCP. MCP is optional and never required for
ordinary operation.

## Implementation

- **Rust, edition 2021, zero external dependencies** (std only). Single
  binary `grimnet`, library crate `grimnet` (`src/lib.rs` + `src/main.rs`).
- Release profile: `opt-level=3`, LTO, one codegen unit, stripped.
- Nmap is invoked with an argument array and `-oX -`; XML output is parsed
  into a normalized result schema (hosts → ports → service/product/version,
  OS match, script output) shared by CLI and MCP (human report or --json).
- Jobs and audit records persist locally (SQLite-free design in the Rust
  build: local store under the user's data directory; see source).

## Provenance & licensing

| Component | Origin | License |
|---|---|---|
| GRIM code | Native, MirzaCyberHub | MIT |
| Nmap / NSE / Ncat / Nping / Ndiff | User-installed upstream, adapter-only | NPSL (user's copy) |

GRIM never bundles, redistributes, or downloads Nmap binaries or data files
(`nmap-os-db`, `nmap-service-probes`, NSE scripts). Bundling would trigger
NPSL copyleft obligations incompatible with MIT distribution; invoking a
user-installed copy through an adapter is the compliant posture. GRIM is not
affiliated with the Nmap Project.

## Data flow (agent scan)

1. Agent calls MCP `nmap_scan {targets, args}`.
2. Role check → scope policy check (public targets need authorization).
3. Argument allowlist validation (blocked: file IO, spoof/decoy, proxies,
   script paths; dangerous NSE categories admin-gated).
4. Job created + audit entry; `nmap -oX - <args> <targets>` executed.
5. XML parsed → normalized result stored → returned as structured content.
