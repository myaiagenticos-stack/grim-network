# GRIM Network — Security Model

GRIM gives AI agents controlled access to a powerful scanner. The design
goal: **full Nmap power for authorized work, no path to abuse the host.**

## Threats and controls

| Threat | Control |
|---|---|
| Agent runs arbitrary shell commands | No shell tool exists. Nmap is executed via argument array, never a shell string. |
| Agent writes/reads host files via Nmap options | Allowlist validator blocks `-oN/-oX/-oG/-oS/-oA`, `-iL`, `--excludefile`, `--datadir`, `--servicedb`, `--versiondb`, `--script-args-file`, `--resume`, `--stylesheet`. GRIM controls `-oX -` itself. |
| Spoofing / decoys / evasion abuse | Blocked: `-D`, `-S`, `--spoof-mac`, `--proxies`, `--ip-options`, `--data*`, `-f`, `--badsum`. |
| Agent executes untrusted scripts | `--script` accepts names/categories only; file paths and `.nse` paths rejected. Dangerous categories (`dos/exploit/brute/fuzzer/malware/intrusive`) require admin role + `GRIMNET_ALLOW_DANGEROUS_SCRIPTS=1`. |
| Scanning unauthorized/public targets | Scope policy on every call: public targets need `authorized=true` and server-side `GRIMNET_ALLOW_PUBLIC=1`. Target strings starting with `-` (option injection) rejected. |
| Unauthenticated remote control | HTTP MCP requires Bearer token (`GRIMNET_MCP_TOKEN`) or API key (`GRIMNET_API_KEYS`), constant-time comparison, refuses to start unauthenticated, Origin validation, rate limiting. |
| Privilege escalation by agent | Roles (`GRIMNET_AGENT_ROLE=readonly/scanner/admin`) enforced server-side pre-dispatch; agents cannot change their role. GRIM never auto-elevates; raw scan types need the user's own root/CAP_NET_RAW. |
| Silent misuse | Every MCP tool call and denial is audit-logged (`get_audit_log`). |
| Secret leakage | Secrets only via environment; never CLI args, logs, repo, or chat. |
| License violation | Nmap is never bundled/downloaded (NPSL); adapter invokes the user-installed copy only. |

## Non-goals

No exploitation, no credential brute-forcing by default, no stealth/evasion
features, no GUI, no mandatory REST API. GRIM is for authorized network
discovery and security auditing.

## Reporting

Found a policy bypass? Open an issue on
https://github.com/myaiagenticos-stack/grim-network with reproduction steps
(no live target data).
