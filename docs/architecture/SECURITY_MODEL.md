# Security Model — GRIM Network Intelligence Engine

## Principle

Authorized auditing only. The tool enforces scope; the operator owns the
legal responsibility for every target scanned.

## Threat model (summary)

| Threat | Control |
|---|---|
| Scanning unauthorized/public targets by accident or by agent | Policy engine: private/loopback allowed; public requires explicit `--authorized`; target-count and port-count caps |
| AI agent abusing MCP to run arbitrary commands | Typed tools only; no shell tool; no arbitrary file access; server-side policy on every call |
| Agent expanding its own scope/permissions | Authorization state is server-owned; no tool mutates it |
| Untrusted NSE/script execution | No script execution in v0.1.0; future scripting requires trusted-script controls, timeouts, resource limits, audit |
| Command injection via target/flags into adapter | Argument-array process execution only; validated arguments; bounded timeouts; never shell string concatenation |
| Credential leakage | MCP HTTP token from environment only; never stored plaintext in DB/config; never logged |
| Excessive load on target/network | Concurrency + timeout limits, timing presets, job quotas, rate limits (MCP) |
| Privilege escalation | No automatic elevation; no permanent root; capabilities documented per module |
| Silent failure / fabricated results | Errors surface with stable exit codes; results only from real probes; provenance recorded per job |

## Policy engine

Single gate shared by CLI and MCP (`grimnet.policy.validate_scope`):

- Loopback / private / link-local targets: allowed.
- Public targets: blocked unless explicit authorization is asserted.
- Oversized scopes (host/port counts) are rejected before execution.
- Every validation, job creation, execution and export is audit-logged.

## MCP-specific controls

- stdio: local process boundary. HTTP: bearer token required, localhost bind
  by default, rate limits, job quotas, revocation (`revoke_agent_access`).
- Agents cannot disable audit logging or alter their own permissions.
- See docs/mcp/MCP_SPECIFICATION.md.

## Adapter safety

The optional Nmap adapter invokes only a user-installed `nmap` binary found
on the system, with a fixed argument template plus validated scan parameters.
GRIM never downloads, bundles or auto-installs Nmap (see LICENSE_COMPLIANCE.md).

## Explicit non-goals

No stealth/evasion features (decoys, fragmentation, spoofing), no exploitation,
no destructive behavior, no credential attacks. GRIM Network is a discovery
and auditing tool for systems you are authorized to test.

## Reporting

Security issues: open a private report to the maintainer (MirzaCyberHub)
rather than a public issue with exploit details.
