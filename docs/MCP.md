# GRIM Network — MCP Specification

GRIM exposes the user's existing Nmap (plus job/result management) to AI
agents over the Model Context Protocol. There is **no shell tool**; agents
receive typed tools only, and every call passes the same policy gate as the
CLI.

## Transports

| Transport | Command | Auth |
|---|---|---|
| stdio (local) | `grimnet mcp` | local process trust |
| Streamable HTTP | `grimnet mcp --http 127.0.0.1:8765` | Bearer token / API key, required |

HTTP auth, via environment only (never CLI arguments, never chat):

- `GRIMNET_MCP_TOKEN=<secret>` → clients send `Authorization: Bearer <secret>`
- `GRIMNET_API_KEYS=key1,key2` → clients send `X-API-Key: <key>` (or Bearer)

The HTTP server refuses to start with no auth configured, binds where told
(bind localhost unless you have a reverse proxy with TLS), validates
`Origin` when present, and rate-limits per client.

Protocol: dual-era — modern stateless `server/discover` plus legacy
`initialize` / `notifications/initialized` fallback for existing clients;
`tools/list` and `tools/call` are JSON-RPC 2.0 in both eras.

## Client configuration (stdio)

```json
{
  "mcpServers": {
    "grim-network": { "command": "grimnet", "args": ["mcp"] }
  }
}
```

## Tools

Discovery: `get_capabilities`, `nmap_ecosystem`, `list_nse_scripts`,
`list_scan_profiles`. (12 tools total.)

Policy: `validate_target_scope`.

Execution: `nmap_scan` (full allowlisted Nmap options, e.g.
`{"targets":["192.168.1.0/24"],"args":["-sS","-sV","-O","--script","default","-T4"]}`),
`create_scan_job`, `start_scan_job`, `get_scan_status`, `cancel_scan_job`.

Results: `get_scan_results` (structured JSON).

Security: `get_audit_log`.

## Agent roles

`GRIMNET_AGENT_ROLE` = `readonly` | `scanner` (default) | `admin`.

- `readonly`: discovery, validation, results, audit. Scan/script/connect
  tools are denied and the denial is audit-logged.
- `scanner`: scanning within scope policy.
- `admin`: additionally, dangerous NSE categories (`dos`, `exploit`,
  `brute`, `fuzzer`, `malware`, `intrusive`) when the server also sets
  `GRIMNET_ALLOW_DANGEROUS_SCRIPTS=1`.

An agent cannot change its own role, expand its target scope, disable audit
logging, or execute arbitrary commands or script files.

## Scope policy

Private/loopback/link-local targets are allowed by default. Public targets
require both `authorized=true` in the tool call **and**
`GRIMNET_ALLOW_PUBLIC=1` in the server environment. Host/port counts and
timeouts are bounded server-side.
