# Compatibility Matrix — GRIM Network vs Nmap (v0.1.0)

Honest status only. "Adapter" means: available **only** when the user has
installed Nmap themselves; GRIM invokes it and normalizes its XML output.
GRIM never bundles, downloads or redistributes Nmap (see LICENSE_COMPLIANCE.md).

Legend: ✅ implemented native · 🟡 partial · 🔌 adapter-only · ❌ unsupported

| Capability | Status | Notes |
|---|---|---|
| Target spec: IP, CIDR, hostname | ✅ | Size-capped by policy |
| Target spec: ranges, lists, exclusions (`--exclude`) | 🟡 | Basic forms; full Nmap grammar not claimed |
| Port spec: lists, ranges | ✅ | e.g. `-p 22,80,8000-8010` |
| Port spec: service names, `-p-`, `--top-ports` | 🟡 | Subset only |
| Host discovery (`-sn`) | 🟡 | TCP/ICMP-style probes; no ARP-scan parity |
| TCP connect scan (`-sT`) | ✅ | Native async connect, state classification |
| TCP SYN scan (`-sS`) | 🔌 | Native raw-socket engine not yet built; adapter only |
| FIN/Xmas/NULL/ACK/Window/Maimon scans | ❌ | Not implemented; no stealth/evasion features by design |
| UDP scan (`-sU`) | 🟡 | Probe-based; timeout ⇒ `open\|filtered` (inherent ambiguity) |
| Service detection (`-sV`) | 🟡 | Banner-based identification, not a full probe database |
| Version intensity / probe DB parity | ❌ | Nmap's `nmap-service-probes` is never bundled |
| OS detection (`-O`) | 🟡 | TTL/heuristic guess, labelled low-confidence |
| OS fingerprint DB matching | ❌ | `nmap-os-db` is never bundled |
| Traceroute (`--traceroute`) | 🟡 | Adapter/system-tool dependent |
| IPv4 | ✅ | |
| IPv6 (`-6`) | 🟡 | Basic target handling; no parity claim |
| Timing templates (`-T0`…`-T5`) | 🟡 | Mapped to concurrency/timeout presets, not identical semantics |
| NSE scripting (`--script`) | ❌ | No script execution in v0.1.0; untrusted scripts are never auto-run |
| Normal output (`-oN`) | ✅ | |
| XML output (`-oX`) | ✅ | GRIM schema; not byte-identical to Nmap XML |
| Grepable output (`-oG`) | ✅ | |
| JSON output | ✅ | Native schema (Nmap has no standard JSON output) |
| Ndiff-style compare | ✅ | Stored-job comparison |
| Ncat equivalent | ❌ | |
| Nping equivalent | ❌ | |
| Zenmap profiles/GUI | ❌ | CLI profiles exist; no GUI by design |
| Decoy/fragmentation/spoofing evasion | ❌ | Explicitly out of scope |
| MCP agent control | ✅ | GRIM-native; Nmap has no equivalent |
| Job history / audit log (SQLite) | ✅ | GRIM-native |

## Compatibility claim

v0.1.0 claims **functional overlap for common authorized auditing workflows**
(discovery, TCP connect, banner/service ID, structured output, history,
compare) plus an optional adapter path to a user-installed Nmap for deeper
features. It does **not** claim complete Nmap compatibility. Every row above
must be re-measured against upstream before its status is upgraded.
