# MCP Specification — GRIM Network Intelligence Engine

The MCP server is an **optional** control interface for external AI agents
(Muse, OpenCode, custom MCP clients). The CLI is fully functional without it.

## Transports

| Transport | Use | Auth |
|---|---|---|
| stdio | Local agents on the same machine | OS process boundary |
| Streamable HTTP | Remote agents | Bearer token required (`GRIMNET_MCP_TOKEN` env var) |

HTTP binds to localhost by default. Exposing it beyond localhost without a
reverse proxy/TLS is the operator's explicit decision and risk. Tokens are
read from the environment only — never stored in config files or the database
in plaintext, never committed to source control.

## Protocol eras (dual-era support)

- **Modern (2026-07-28):** stateless operation via `server/discover`;
  no session handshake required.
- **Legacy fallback:** classic `initialize` → `notifications/initialized`
  handshake for older clients, with negotiated `protocolVersion`.

Both eras expose the same tool set over JSON-RPC 2.0:
`tools/list`, `tools/call`, plus resource discovery where supported.

## Tools

| Tool | Purpose |
|---|---|
| `get_capabilities` | What this build can really do (honest inventory) |
| `get_module_inventory` / `get_module_status` | Module provenance + health |
| `get_system_diagnostics` | Host, interfaces, adapter detection |
| `list_scan_profiles` / `get_scan_profile` | Saved profiles |
| `validate_target_scope` | Policy check before any scan |
| `create_scan_job` / `start_scan_job` | Submit + run an authorized scan |
| `get_scan_status` / `cancel_scan_job` | Job lifecycle |
| `get_scan_results` | Normalized result schema |
| `compare_scan_results` | Ndiff-style change report |
| `export_scan_report` | json / xml / grepable / normal |
| `get_agent_permissions` / `get_audit_log` / `revoke_agent_access` | Security surface |

## Enforcement (server-side, non-bypassable)

An agent receives **typed application tools only** — never unrestricted shell
execution. The policy engine enforces, for every call:

- Authentication (HTTP) and agent identity
- Target allowlist/scope: public targets require explicit authorization
- Rate limits and job quotas; execution timeouts
- Audit logging of every tool call and scan
- Revocation of agent access

An agent must not be able to: change its own authorization, expand its target
scope, execute arbitrary shell commands or untrusted scripts, access
unrestricted files, bypass rate limits, or disable audit logging.

## Client configuration examples

Local stdio:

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

Remote HTTP (token via environment reference, not a literal secret):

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

Start the server:

```bash
grimnet mcp --transport stdio
GRIMNET_MCP_TOKEN="$(openssl rand -hex 32)" grimnet mcp --transport http --host 127.0.0.1 --port 8765
```

## Verification status

Contract tests cover `initialize` + `tools/list` against
`grimnet.mcp_server.handle_request`. End-to-end verification with an
independent MCP client (discovery → authorized job → results → revocation)
is required before claiming full MCP compliance; see IMPLEMENTATION_LEDGER.md.
