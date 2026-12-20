# Implementation Ledger — GRIM Network Intelligence Engine

Living record. A phase is "done" only with test evidence; otherwise it is
partial, honestly. No fake completion.

## Phase status (v0.1.0)

| Phase | Scope | Status |
|---|---|---|
| 0 | Repository reconnaissance & baseline | ✅ Done — greenfield repo; no pre-existing code to preserve; environment inventoried (Python 3.10+ target, stdlib-only decision) |
| 1 | Upstream integration & license audit | ✅ Done — NPSL v0.95 reviewed; adapter-only posture adopted; no bundling/redistribution/auto-download (LICENSE_COMPLIANCE.md) |
| 2 | Architecture & foundation | 🟡 Partial — module boundaries, result schema, SQLite store, policy engine, profiles defined; Rust/C++ native layer not started |
| 3 | Hybrid scanning engine | 🟡 Partial — native TCP connect + banner/service ID + discovery + UDP probes; optional user-installed-Nmap adapter; raw-socket scan types not implemented |
| 4 | Ecosystem & advanced modules | 🟡 Partial — JSON/XML/grepable/normal output, compare, history, profiles; NSE execution, Ncat/Nping equivalents unsupported |
| 5 | CLI | 🟡 Partial — version/diagnostics/modules/capabilities/profiles/validate/scan/jobs/results/compare/export/audit/mcp/self-test; man pages + shell completion pending |
| 6 | MCP server | 🟡 Partial — stdio + token-authenticated HTTP, typed tools, dual-era protocol (2026-07-28 `server/discover` + legacy `initialize`); independent-client E2E verification pending |
| 7 | Independent QA & optimization | ⏳ Pending — contract tests in `tests/`; upstream comparison lab + benchmarks not yet run |
| 8 | Production release | ⏳ Pending — source install only; clean-VM verification (Zorin/Ubuntu/Debian/Arch/EndeavourOS), packaging and checksums pending |

## Implemented in v0.1.0

- Native async TCP connect scanning, port-state classification
- Banner grabbing + service identification; host discovery
- Target/port parsing (IP, CIDR, hostname, lists, ranges)
- Policy engine: public targets blocked without explicit authorization
- SQLite jobs/results/audit; profiles; ndiff-style compare
- JSON / XML / grepable / normal reporting
- Optional adapter to user-installed Nmap (arg-array exec, XML normalization)
- MCP server (stdio + HTTP bearer token), typed tools, audit
- Self-test + stdlib unittest contract suite
- MIT licensing; honest compatibility matrix

## Known limitations

- UDP results carry inherent `open|filtered` ambiguity
- OS detection is a labelled heuristic guess, not fingerprint matching
- Service/version detection is banner-based, not probe-database parity
- No SYN/stealth scan types, no NSE execution, no evasion features (by design)
- Not yet live-verified on Mirza's Zorin machine; internal tests ≠ field proof

## Next steps (priority order)

1. Independent MCP client E2E test (discover → job → results → revoke)
2. Upstream comparison lab vs Nmap on controlled targets; publish discrepancies
3. Man pages, shell completion, `.deb`/AppImage packaging
4. Clean-VM install verification: Zorin, Ubuntu, Debian, Arch, EndeavourOS
5. Rust/C++ packet engine evaluation for raw-socket scan types
