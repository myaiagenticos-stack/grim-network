//! GRIM Network MCP server (Rust, std only, zero crates).
//!
//! Dual-era MCP:
//! - Modern (2026-07-28): stateless, `server/discover`, no handshake.
//! - Legacy (2025-03-26 .. 2025-11-25): `initialize` + `notifications/initialized`.
//!
//! Transports: stdio (newline JSON-RPC) and Streamable HTTP (POST /mcp,
//! Bearer token / API-key auth, Origin check, rate limit).
//!
//! GRIM is the MCP/API control layer over the user's EXISTING installed
//! Nmap. Policy gate + agent roles + audit are enforced here and cannot be
//! bypassed by an agent: public targets need `authorized=true` AND
//! `GRIMNET_ALLOW_PUBLIC=1`; readonly agents cannot scan.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::json::Json;
use crate::store::Store;

pub const SERVER_NAME: &str = "grim-network";
pub const SERVER_VERSION: &str = crate::VERSION;
const SUPPORTED_VERSIONS: [&str; 4] = ["2026-07-28", "2025-06-18", "2025-11-25", "2025-03-26"];
const LEGACY_VERSIONS: [&str; 3] = ["2025-06-18", "2025-11-25", "2025-03-26"];
const READONLY_DENIED: [&str; 3] = ["nmap_scan", "create_scan_job", "start_scan_job"];

// ---------------------------------------------------------------------------
// Profiles: named Nmap argument sets
// ---------------------------------------------------------------------------
pub fn profiles() -> Vec<(&'static str, &'static str, Vec<&'static str>)> {
    vec![
        ("quick", "Fast top-100 port scan", vec!["-F", "-T4"]),
        (
            "standard",
            "Top-1000 ports + service versions",
            vec!["-sV", "-T3"],
        ),
        (
            "full",
            "All 65535 ports + service versions",
            vec!["-p-", "-sV", "-T4"],
        ),
        (
            "udp",
            "Common UDP services",
            vec![
                "-sU",
                "-p",
                "53,67,68,69,123,161,500,514,520,1194,1900,5060,5353",
            ],
        ),
        (
            "discovery",
            "Host discovery only, no port scan",
            vec!["-sn"],
        ),
        (
            "aggressive",
            "OS + version + default scripts + traceroute",
            vec!["-A", "-T4"],
        ),
    ]
}

fn profile_args(name: &str) -> Option<Vec<String>> {
    profiles()
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, _, args)| args.into_iter().map(|s| s.to_string()).collect())
}

// ---------------------------------------------------------------------------
// Roles / policy
// ---------------------------------------------------------------------------
fn role() -> String {
    match std::env::var("GRIMNET_AGENT_ROLE")
        .unwrap_or_else(|_| "scanner".to_string())
        .trim()
        .to_lowercase()
        .as_str()
    {
        "readonly" => "readonly".to_string(),
        "admin" => "admin".to_string(),
        "scanner" => "scanner".to_string(),
        _ => "readonly".to_string(), // invalid role fails closed
    }
}

fn targets_of(args: &Json) -> Vec<String> {
    if let Some(arr) = args.get("targets").and_then(|t| t.as_arr()) {
        return arr
            .iter()
            .filter_map(|t| t.as_str().map(|s| s.to_string()))
            .collect();
    }
    if let Some(t) = args.get("target").and_then(|t| t.as_str()) {
        return vec![t.to_string()];
    }
    Vec::new()
}

/// Enforce scope policy. Private/loopback always OK. Public targets require
/// BOTH `authorized=true` from the agent AND `GRIMNET_ALLOW_PUBLIC=1` set by
/// the operator — an agent can never expand its own scope.
fn check_scope(args: &Json) -> Result<Vec<String>, String> {
    let targets = targets_of(args);
    if targets.is_empty() {
        return Err("no targets supplied".to_string());
    }
    let authorized = args
        .get("authorized")
        .and_then(|a| a.as_bool())
        .unwrap_or(false);
    let env_allow = std::env::var("GRIMNET_ALLOW_PUBLIC").as_deref() == Ok("1");

    let scope = crate::policy::validate_scope(&targets, false);
    if scope.ok {
        return Ok(scope.targets);
    }
    if authorized && env_allow {
        let scope = crate::policy::validate_scope(&targets, true);
        if scope.ok {
            return Ok(scope.targets);
        }
        return Err(scope.errors.join("; "));
    }
    if authorized && !env_allow {
        return Err(format!(
            "public targets require operator env GRIMNET_ALLOW_PUBLIC=1 ({} )",
            scope.errors.join("; ")
        ));
    }
    Err(scope.errors.join("; "))
}

fn args_of(args: &Json) -> Vec<String> {
    // Explicit args win; otherwise profile args; otherwise standard.
    if let Some(arr) = args.get("args").and_then(|a| a.as_arr()) {
        let v: Vec<String> = arr
            .iter()
            .filter_map(|a| a.as_str().map(|s| s.to_string()))
            .collect();
        if !v.is_empty() {
            return v;
        }
    }
    if let Some(p) = args.get("profile").and_then(|p| p.as_str()) {
        if let Some(v) = profile_args(p) {
            return v;
        }
    }
    vec!["-sV".to_string(), "-T3".to_string()]
}

fn timeout_of(args: &Json) -> u64 {
    args.get("timeout")
        .and_then(|t| t.as_f64())
        .map(|t| t.clamp(1.0, 1800.0) as u64)
        .unwrap_or(600)
}

// ---------------------------------------------------------------------------
// Jobs (in-memory registry mirrored to Store)
// ---------------------------------------------------------------------------
#[derive(Clone)]
struct Job {
    targets: Vec<String>,
    args: Vec<String>,
    timeout: u64,
    status: String, // pending | running | completed | failed | cancelled
}

fn jobs() -> &'static Mutex<HashMap<String, Job>> {
    static JOBS: OnceLock<Mutex<HashMap<String, Job>>> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn set_job_status(id: &str, status: &str) {
    if let Ok(mut map) = jobs().lock() {
        if let Some(job) = map.get_mut(id) {
            job.status = status.to_string();
        }
    }
}

// ---------------------------------------------------------------------------
// Tool definitions
// ---------------------------------------------------------------------------
fn schema(props: Vec<(&str, Json)>, required: Vec<&str>) -> Json {
    Json::obj(vec![
        ("type", Json::from("object")),
        ("properties", Json::obj(props)),
        (
            "required",
            Json::Arr(required.into_iter().map(Json::from).collect()),
        ),
    ])
}

fn prop(ty: &str, desc: &str) -> Json {
    Json::obj(vec![
        ("type", Json::from(ty)),
        ("description", Json::from(desc)),
    ])
}

fn tool(name: &str, desc: &str, input: Json) -> Json {
    Json::obj(vec![
        ("name", Json::from(name)),
        ("description", Json::from(desc)),
        ("inputSchema", input),
    ])
}

pub fn tools_list() -> Json {
    let targets = Json::obj(vec![
        ("type", Json::from("array")),
        ("items", Json::obj(vec![("type", Json::from("string"))])),
        (
            "description",
            Json::from("IPs, CIDRs or hostnames (authorized scope only)"),
        ),
    ]);
    let nmap_args = Json::obj(vec![
        ("type", Json::from("array")),
        ("items", Json::obj(vec![("type", Json::from("string"))])),
        (
            "description",
            Json::from("Allowlisted Nmap options, e.g. [\"-sS\",\"-sV\",\"-O\",\"--script\",\"default\",\"-T4\"]"),
        ),
    ]);
    Json::Arr(vec![
        tool(
            "get_capabilities",
            "GRIM capabilities, MCP versions, role, profiles, Nmap status",
            schema(vec![], vec![]),
        ),
        tool(
            "nmap_ecosystem",
            "Installed Nmap ecosystem: nmap/ncat/nping/ndiff/zenmap + NSE script count",
            schema(vec![], vec![]),
        ),
        tool(
            "list_nse_scripts",
            "List/search installed NSE scripts by name substring",
            schema(
                vec![
                    ("search", prop("string", "name substring")),
                    ("limit", prop("integer", "max results (default 100)")),
                ],
                vec![],
            ),
        ),
        tool(
            "validate_target_scope",
            "Check targets against scope policy without scanning",
            schema(
                vec![
                    ("targets", targets.clone()),
                    (
                        "authorized",
                        prop("boolean", "confirm authorization for public targets"),
                    ),
                ],
                vec!["targets"],
            ),
        ),
        tool(
            "nmap_scan",
            "FULL existing Nmap via GRIM: any allowlisted Nmap options. Policy-gated.",
            schema(
                vec![
                    ("targets", targets.clone()),
                    ("args", nmap_args.clone()),
                    (
                        "profile",
                        prop("string", "quick|standard|full|udp|discovery|aggressive"),
                    ),
                    (
                        "authorized",
                        prop("boolean", "confirm authorization for public targets"),
                    ),
                    ("timeout", prop("number", "seconds, max 1800")),
                ],
                vec!["targets"],
            ),
        ),
        tool(
            "create_scan_job",
            "Create a pending scan job (targets + args/profile)",
            schema(
                vec![
                    ("targets", targets.clone()),
                    ("args", nmap_args.clone()),
                    ("profile", prop("string", "profile name")),
                    ("authorized", prop("boolean", "confirm authorization")),
                    ("timeout", prop("number", "seconds")),
                ],
                vec!["targets"],
            ),
        ),
        tool(
            "start_scan_job",
            "Run a created scan job now (synchronous, bounded timeout)",
            schema(
                vec![("job_id", prop("string", "job id from create_scan_job"))],
                vec!["job_id"],
            ),
        ),
        tool(
            "get_scan_status",
            "Job status: pending|running|completed|failed|cancelled",
            schema(vec![("job_id", prop("string", "job id"))], vec!["job_id"]),
        ),
        tool(
            "get_scan_results",
            "Stored job record incl. normalized scan result",
            schema(vec![("job_id", prop("string", "job id"))], vec!["job_id"]),
        ),
        tool(
            "cancel_scan_job",
            "Cancel a pending job (running jobs cannot be cancelled)",
            schema(vec![("job_id", prop("string", "job id"))], vec!["job_id"]),
        ),
        tool(
            "list_scan_profiles",
            "Named Nmap argument profiles",
            schema(vec![], vec![]),
        ),
        tool(
            "get_audit_log",
            "Recent audit records (every tools/call is logged)",
            schema(vec![], vec![]),
        ),
    ])
}

fn tool_names() -> Vec<String> {
    match tools_list() {
        Json::Arr(tools) => tools
            .iter()
            .filter_map(|t| {
                t.get("name")
                    .and_then(|n| n.as_str())
                    .map(|s| s.to_string())
            })
            .collect(),
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Tool dispatch
// ---------------------------------------------------------------------------
fn dispatch(name: &str, args: &Json, store: &Store) -> Result<Json, String> {
    match name {
        "get_capabilities" => Ok(Json::obj(vec![
            ("server", Json::from(SERVER_NAME)),
            ("version", Json::from(SERVER_VERSION)),
            (
                "supportedVersions",
                Json::Arr(SUPPORTED_VERSIONS.iter().map(|v| Json::from(*v)).collect()),
            ),
            ("tool_count", Json::from(tool_names().len())),
            ("agent_role", Json::from(role())),
            ("nmap", crate::nmap::available()),
            (
                "role_note",
                Json::from("GRIM controls your existing installed Nmap; it does not reimplement or bundle it"),
            ),
        ])),
        "nmap_ecosystem" => Ok(crate::nmap::ecosystem()),
        "list_nse_scripts" => {
            let search = args.get("search").and_then(|s| s.as_str()).unwrap_or("");
            let limit = args
                .get("limit")
                .and_then(|l| l.as_f64())
                .map(|l| l.clamp(1.0, 1000.0) as usize)
                .unwrap_or(100);
            Ok(crate::nmap::list_nse_scripts(search, limit))
        }
        "validate_target_scope" => {
            let targets = targets_of(args);
            match check_scope(args) {
                Ok(clean) => Ok(Json::obj(vec![
                    ("ok", Json::from(true)),
                    (
                        "targets",
                        Json::Arr(clean.into_iter().map(Json::from).collect()),
                    ),
                ])),
                Err(e) => Ok(Json::obj(vec![
                    ("ok", Json::from(false)),
                    (
                        "targets",
                        Json::Arr(targets.into_iter().map(Json::from).collect()),
                    ),
                    ("error", Json::from(e)),
                ])),
            }
        }
        "nmap_scan" => {
            let targets = check_scope(args)?;
            let result = crate::nmap::run_nmap_full(&targets, &args_of(args), timeout_of(args))?;
            Ok(Json::obj(vec![("result", result)]))
        }
        "create_scan_job" => {
            let targets = check_scope(args)?;
            let job_args = args_of(args);
            let id = store.create_job("nmap", &targets.join(","));
            let job = Job {
                targets,
                args: job_args,
                timeout: timeout_of(args),
                status: "pending".to_string(),
            };
            if let Ok(mut map) = jobs().lock() {
                map.insert(id.clone(), job);
            }
            Ok(Json::obj(vec![
                ("job_id", Json::from(id)),
                ("status", Json::from("pending")),
            ]))
        }
        "start_scan_job" => {
            let id = args
                .get("job_id")
                .and_then(|j| j.as_str())
                .ok_or("job_id required")?
                .to_string();
            // Atomic check-and-set: two concurrent starts must not both run.
            let job = {
                let mut map = jobs().lock().map_err(|_| "job registry poisoned")?;
                let job = map
                    .get_mut(&id)
                    .ok_or_else(|| format!("unknown job: {id}"))?;
                match job.status.as_str() {
                    "pending" | "failed" => {
                        job.status = "running".to_string();
                        job.clone()
                    }
                    "cancelled" => {
                        return Err(format!("job {id} was cancelled"))
                    }
                    "completed" => {
                        return Err(format!(
                            "job {id} already completed; use get_scan_results"
                        ))
                    }
                    other => {
                        return Err(format!(
                            "job {id} already {other}; refusing double-start"
                        ))
                    }
                }
            };
            match crate::nmap::run_nmap_full(&job.targets, &job.args, job.timeout) {
                Ok(result) => {
                    store.finish_job(&id, &result);
                    set_job_status(&id, "completed");
                    Ok(Json::obj(vec![
                        ("job_id", Json::from(id)),
                        ("status", Json::from("completed")),
                        ("result", result),
                    ]))
                }
                Err(e) => {
                    store.fail_job(&id, &e);
                    set_job_status(&id, "failed");
                    Err(e)
                }
            }
        }
        "get_scan_status" => {
            let id = args.get("job_id").and_then(|j| j.as_str()).unwrap_or("");
            let status = jobs()
                .lock()
                .ok()
                .and_then(|map| map.get(id).map(|j| j.status.clone()));
            match status {
                Some(s) => Ok(Json::obj(vec![
                    ("job_id", Json::from(id)),
                    ("status", Json::from(s)),
                ])),
                None => match store.get_job(id) {
                    Some(job) => Ok(Json::obj(vec![
                        ("job_id", Json::from(id)),
                        (
                            "status",
                            job.get("status").cloned().unwrap_or(Json::from("unknown")),
                        ),
                    ])),
                    None => Err(format!("unknown job: {id}")),
                },
            }
        }
        "get_scan_results" => {
            let id = args.get("job_id").and_then(|j| j.as_str()).unwrap_or("");
            store
                .get_job(id)
                .ok_or_else(|| format!("unknown job: {id}"))
        }
        "cancel_scan_job" => {
            let id = args
                .get("job_id")
                .and_then(|j| j.as_str())
                .ok_or("job_id required")?
                .to_string();
            let mut map = jobs().lock().map_err(|_| "job registry poisoned")?;
            match map.get_mut(&id) {
                Some(job) if job.status == "pending" => {
                    job.status = "cancelled".to_string();
                    Ok(Json::obj(vec![
                        ("job_id", Json::from(id)),
                        ("status", Json::from("cancelled")),
                    ]))
                }
                Some(job) => Err(format!(
                    "cannot cancel job in status '{}' (only pending)",
                    job.status
                )),
                None => Err(format!("unknown job: {id}")),
            }
        }
        "list_scan_profiles" => Ok(Json::obj(vec![(
            "profiles",
            Json::Arr(
                profiles()
                    .into_iter()
                    .map(|(name, desc, args)| {
                        Json::obj(vec![
                            ("name", Json::from(name)),
                            ("description", Json::from(desc)),
                            (
                                "args",
                                Json::Arr(args.into_iter().map(Json::from).collect()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        )])),
        "get_audit_log" => Ok(Json::obj(vec![("audit", store.list_audit())])),
        _ => Err(format!("unknown tool: {name}")),
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC / MCP protocol (dual-era)
// ---------------------------------------------------------------------------
fn result_response(id: Json, result: Json) -> Json {
    Json::obj(vec![
        ("jsonrpc", Json::from("2.0")),
        ("id", id),
        ("result", result),
    ])
}

fn error_response(id: Json, code: i64, message: &str) -> Json {
    Json::obj(vec![
        ("jsonrpc", Json::from("2.0")),
        ("id", id),
        (
            "error",
            Json::obj(vec![
                ("code", Json::from(code)),
                ("message", Json::from(message)),
            ]),
        ),
    ])
}

fn server_info() -> Json {
    Json::obj(vec![
        ("name", Json::from(SERVER_NAME)),
        ("version", Json::from(SERVER_VERSION)),
    ])
}

pub fn handle_request(req: &Json, store: &Store) -> Option<Json> {
    let method = match req.get("method").and_then(|m| m.as_str()) {
        Some(m) => m.to_string(),
        None => {
            return Some(error_response(
                req.get("id").cloned().unwrap_or(Json::Null),
                -32600,
                "invalid request: method required",
            ))
        }
    };
    if method.starts_with("notifications/") {
        return None;
    }
    let id = req.get("id").cloned().unwrap_or(Json::Null);
    let params = req.get("params").cloned().unwrap_or(Json::Null);

    match method.as_str() {
        // Modern stateless discovery (2026-07-28)
        "server/discover" => Some(result_response(
            id,
            Json::obj(vec![
                (
                    "supportedVersions",
                    Json::Arr(SUPPORTED_VERSIONS.iter().map(|v| Json::from(*v)).collect()),
                ),
                (
                    "capabilities",
                    Json::obj(vec![(
                        "tools",
                        Json::obj(vec![("listChanged", Json::from(false))]),
                    )]),
                ),
                ("serverInfo", server_info()),
            ]),
        )),
        // Legacy handshake (<= 2025-11-25): echo client's version if supported
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let version = if LEGACY_VERSIONS.contains(&requested) {
                requested
            } else {
                "2025-06-18"
            };
            Some(result_response(
                id,
                Json::obj(vec![
                    ("protocolVersion", Json::from(version)),
                    (
                        "capabilities",
                        Json::obj(vec![(
                            "tools",
                            Json::obj(vec![("listChanged", Json::from(false))]),
                        )]),
                    ),
                    ("serverInfo", server_info()),
                ]),
            ))
        }
        "ping" => Some(result_response(id, Json::obj(vec![]))),
        "tools/list" => Some(result_response(
            id,
            Json::obj(vec![("tools", tools_list())]),
        )),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string();
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| Json::obj(vec![]));
            if !tool_names().contains(&name) {
                store.audit("mcp", &name, "denied: unknown tool");
                return Some(error_response(id, -32602, &format!("unknown tool: {name}")));
            }
            if role() == "readonly" && READONLY_DENIED.contains(&name.as_str()) {
                store.audit("mcp", &name, "denied: readonly role");
                return Some(result_response(
                    id,
                    tool_error(&format!(
                        "agent role 'readonly' cannot call {name}; operator must set GRIMNET_AGENT_ROLE=scanner|admin"
                    )),
                ));
            }
            match dispatch(&name, &arguments, store) {
                Ok(value) => {
                    store.audit("mcp", &name, "ok");
                    Some(result_response(id, tool_success(value)))
                }
                Err(e) => {
                    store.audit("mcp", &name, &format!("error: {e}"));
                    Some(result_response(id, tool_error(&e)))
                }
            }
        }
        _ => Some(error_response(
            id,
            -32601,
            &format!("method not found: {method}"),
        )),
    }
}

fn tool_success(value: Json) -> Json {
    Json::obj(vec![
        (
            "content",
            Json::Arr(vec![Json::obj(vec![
                ("type", Json::from("text")),
                ("text", Json::from(value.to_string_compact())),
            ])]),
        ),
        ("structuredContent", value),
        ("isError", Json::from(false)),
    ])
}

fn tool_error(message: &str) -> Json {
    Json::obj(vec![
        (
            "content",
            Json::Arr(vec![Json::obj(vec![
                ("type", Json::from("text")),
                ("text", Json::from(format!("error: {message}"))),
            ])]),
        ),
        ("isError", Json::from(true)),
    ])
}

// ---------------------------------------------------------------------------
// stdio transport
// ---------------------------------------------------------------------------
pub fn serve_stdio(store: &Store) {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    eprintln!("GRIM MCP server on stdio. Ctrl-C to stop.");
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let response = match crate::json::parse(&line) {
            Ok(req) => handle_request(&req, store),
            Err(e) => Some(error_response(
                Json::Null,
                -32700,
                &format!("parse error: {e}"),
            )),
        };
        if let Some(resp) = response {
            let _ = writeln!(stdout, "{}", resp.to_string_compact());
            let _ = stdout.flush();
        }
    }
}

// ---------------------------------------------------------------------------
// Streamable HTTP transport (POST /mcp, authenticated)
// ---------------------------------------------------------------------------
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

fn authorized(headers: &HashMap<String, String>) -> bool {
    let token = std::env::var("GRIMNET_MCP_TOKEN").unwrap_or_default();
    let keys: Vec<String> = std::env::var("GRIMNET_API_KEYS")
        .unwrap_or_default()
        .split(',')
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();
    let mut presented: Vec<String> = Vec::new();
    if let Some(auth) = headers.get("authorization") {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            presented.push(bearer.trim().to_string());
        }
    }
    if let Some(key) = headers.get("x-api-key") {
        presented.push(key.trim().to_string());
    }
    presented.iter().any(|p| {
        (!token.is_empty() && constant_time_eq(p, &token))
            || keys.iter().any(|k| constant_time_eq(p, k))
    })
}

/// Exact-host Origin check. Substring matching was bypassable via
/// `https://localhost.evil.com` and `http://localhost@evil.com`.
fn origin_is_local(origin: &str) -> bool {
    let Some((_scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    // Strip any userinfo (user@host) — the real host follows the last '@'.
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        // IPv6 literal [::1]:port
        match stripped.split_once(']') {
            Some((h, _)) => h,
            None => return false,
        }
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn rate_limited(ip: &str) -> bool {
    static HITS: OnceLock<Mutex<HashMap<String, (Instant, u32)>>> = OnceLock::new();
    let hits = HITS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut map) = hits.lock() {
        let entry = map.entry(ip.to_string()).or_insert((Instant::now(), 0));
        if entry.0.elapsed() > Duration::from_secs(60) {
            *entry = (Instant::now(), 0);
        }
        entry.1 += 1;
        entry.1 > 60
    } else {
        false
    }
}

fn write_http(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}

fn handle_http(mut stream: TcpStream, store: &Store) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let peer = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    // Cap line sizes: an unbounded header line was read fully into memory.
    if reader
        .by_ref()
        .take(8192)
        .read_line(&mut request_line)
        .is_err()
        || request_line.len() >= 8192
    {
        write_http(&mut stream, 400, "{\"error\":\"request line too long\"}");
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_http(&mut stream, 400, "{\"error\":\"bad request\"}");
        return;
    }
    let (method, path) = (parts[0].to_string(), parts[1].to_string());
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_bytes = 0usize;
    loop {
        if headers.len() > 100 || header_bytes > 65536 {
            write_http(&mut stream, 400, "{\"error\":\"headers too large\"}");
            return;
        }
        let mut line = String::new();
        match reader.by_ref().take(8192).read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => {
                header_bytes += n;
                if n >= 8192 {
                    write_http(&mut stream, 400, "{\"error\":\"header line too long\"}");
                    return;
                }
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_lowercase(), v.trim().to_string());
                }
            }
            Err(_) => return,
        }
    }

    if method == "GET" && path == "/health" {
        write_http(
            &mut stream,
            200,
            "{\"status\":\"ok\",\"server\":\"grim-network\"}",
        );
        return;
    }
    if !(method == "POST" && path == "/mcp") {
        write_http(&mut stream, 404, "{\"error\":\"not found; use POST /mcp\"}");
        return;
    }
    if let Some(origin) = headers.get("origin") {
        if !origin_is_local(origin) {
            write_http(&mut stream, 403, "{\"error\":\"origin not allowed\"}");
            return;
        }
    }
    if !authorized(&headers) {
        write_http(
            &mut stream,
            401,
            "{\"error\":\"unauthorized: Bearer token or X-API-Key required\"}",
        );
        return;
    }
    if rate_limited(&peer) {
        write_http(&mut stream, 429, "{\"error\":\"rate limit: 60/min\"}");
        return;
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(1_048_576);
    let mut body = vec![0u8; len];
    if reader.read_exact(&mut body).is_err() {
        write_http(&mut stream, 400, "{\"error\":\"incomplete body\"}");
        return;
    }
    let text = String::from_utf8_lossy(&body);
    match crate::json::parse(&text) {
        Ok(req) => match handle_request(&req, store) {
            Some(resp) => write_http(&mut stream, 200, &resp.to_string_compact()),
            None => write_http(&mut stream, 202, ""),
        },
        Err(e) => write_http(
            &mut stream,
            400,
            &error_response(Json::Null, -32700, &format!("parse error: {e}")).to_string_compact(),
        ),
    }
}

pub fn serve_http(host: &str, port: u16, store: &Store) -> Result<(), String> {
    let has_token = std::env::var("GRIMNET_MCP_TOKEN")
        .map(|t| !t.trim().is_empty())
        .unwrap_or(false);
    let has_keys = std::env::var("GRIMNET_API_KEYS")
        .map(|k| !k.trim().is_empty())
        .unwrap_or(false);
    if !has_token && !has_keys {
        return Err(
            "refusing to serve HTTP without auth: set GRIMNET_MCP_TOKEN or GRIMNET_API_KEYS"
                .to_string(),
        );
    }
    let listener =
        TcpListener::bind((host, port)).map_err(|e| format!("bind {host}:{port} failed: {e}"))?;
    eprintln!("GRIM MCP HTTP on http://{host}:{port}/mcp (auth required)");
    // Bound concurrent connections: thread-per-connection was unbounded.
    static ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for stream in listener.incoming() {
            match stream {
                Ok(mut s) => {
                    if ACTIVE.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 64 {
                        ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        write_http(&mut s, 429, "{\"error\":\"too many connections\"}");
                        continue;
                    }
                    scope.spawn(move || {
                        handle_http(s, store);
                        ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    });
                }
                Err(_) => continue,
            }
        }
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, params: Json) -> Json {
        Json::obj(vec![
            ("jsonrpc", Json::from("2.0")),
            ("id", Json::from(1i64)),
            ("method", Json::from(method)),
            ("params", params),
        ])
    }

    #[test]
    fn audit_origin_exact_host() {
        assert!(origin_is_local("http://localhost:8080"));
        assert!(origin_is_local("http://127.0.0.1"));
        assert!(origin_is_local("http://[::1]:3000"));
        assert!(!origin_is_local("https://localhost.evil.com"));
        assert!(!origin_is_local("http://localhost@evil.com"));
        assert!(!origin_is_local("https://evil.com"));
        assert!(!origin_is_local("localhost"));
    }

    #[test]
    fn discover_tools_and_readonly_denial() {
        let store = Store::new();
        // Modern discovery
        let resp = handle_request(&req("server/discover", Json::obj(vec![])), &store)
            .expect("discover response");
        let versions = resp
            .get("result")
            .and_then(|r| r.get("supportedVersions"))
            .and_then(|v| v.as_arr())
            .expect("supportedVersions");
        assert_eq!(versions.len(), 4);
        // Legacy initialize echoes version
        let resp = handle_request(
            &req(
                "initialize",
                Json::obj(vec![("protocolVersion", Json::from("2025-06-18"))]),
            ),
            &store,
        )
        .expect("initialize response");
        assert_eq!(
            resp.get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(|v| v.as_str()),
            Some("2025-06-18")
        );
        // Notification -> None
        assert!(
            handle_request(&req("notifications/initialized", Json::obj(vec![])), &store).is_none()
        );
        // Tools list = 12
        let resp = handle_request(&req("tools/list", Json::obj(vec![])), &store).unwrap();
        let tools = resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_arr())
            .expect("tools");
        assert_eq!(tools.len(), 12);
        // Readonly denial (env set inside single test to avoid races)
        std::env::set_var("GRIMNET_AGENT_ROLE", "readonly");
        let resp = handle_request(
            &req(
                "tools/call",
                Json::obj(vec![
                    ("name", Json::from("nmap_scan")),
                    (
                        "arguments",
                        Json::obj(vec![("targets", Json::Arr(vec![Json::from("127.0.0.1")]))]),
                    ),
                ]),
            ),
            &store,
        )
        .unwrap();
        std::env::remove_var("GRIMNET_AGENT_ROLE");
        assert_eq!(
            resp.get("result")
                .and_then(|r| r.get("isError"))
                .and_then(|e| e.as_bool()),
            Some(true)
        );
        // Unknown tool -> JSON-RPC error
        let resp = handle_request(
            &req(
                "tools/call",
                Json::obj(vec![
                    ("name", Json::from("shell")),
                    ("arguments", Json::obj(vec![])),
                ]),
            ),
            &store,
        )
        .unwrap();
        assert!(resp.get("error").is_some());
    }
}
