//! CLI: thin human interface over the same core the MCP server exposes.
//! Exit codes: 0 ok, 2 usage/policy refusal, 1 runtime failure.

use crate::json::Json;
use crate::store::Store;
use crate::{mcp, nmap, policy, VERSION};

const HELP: &str = "\
GRIM Network Intelligence Engine — MCP/API control layer over your existing Nmap

USAGE:
  grimnet version
  grimnet ecosystem [--json]
  grimnet validate TARGET [--authorized] [--json]
  grimnet nmap TARGET [--authorized] [--json] -- [NMAP ARGS...]
      e.g. grimnet nmap 192.168.1.0/24 -- -sS -sV -O --script default -T4
  grimnet profiles
  grimnet jobs [--json]
  grimnet results JOB_ID [--json]
  grimnet audit [--json]
  grimnet mcp [--http HOST:PORT]
  grimnet self-test
  grimnet help

Only scan systems you own or are explicitly authorised to test.
Public targets require --authorized (MCP also needs GRIMNET_ALLOW_PUBLIC=1).
";

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn print_result_table(result: &Json) {
    println!(
        "GRIM scan report — engine {} target {}",
        result.get("engine").and_then(|v| v.as_str()).unwrap_or("?"),
        result
            .get("target_spec")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
    );
    let hosts = result.get("hosts").and_then(|v| v.as_arr()).unwrap_or(&[]);
    if hosts.is_empty() {
        println!("No hosts in result.");
        return;
    }
    for host in hosts {
        let name = host.get("host").and_then(|v| v.as_str()).unwrap_or("?");
        let hostname = host.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
        let state = host.get("state").and_then(|v| v.as_str()).unwrap_or("?");
        if hostname.is_empty() {
            println!("\n{} — {}", name, state);
        } else {
            println!("\n{} ({}) — {}", name, hostname, state);
        }
        if let Some(os) = host.get("os_guess") {
            if let Some(os_name) = os.get("name").and_then(|v| v.as_str()) {
                let conf = os
                    .get("confidence")
                    .and_then(|v| v.as_f64())
                    .map(|c| format!(" ({:.0}%)", c))
                    .unwrap_or_default();
                println!("OS: {}{}", os_name, conf);
            }
        }
        let ports = host.get("ports").and_then(|v| v.as_arr()).unwrap_or(&[]);
        if !ports.is_empty() {
            println!("{:<12} {:<14} {:<16} VERSION", "PORT", "STATE", "SERVICE");
            for p in ports {
                let port = p
                    .get("port")
                    .and_then(|v| v.as_f64())
                    .map(|n| format!("{}", n as i64))
                    .unwrap_or_else(|| "?".to_string());
                let proto = p.get("protocol").and_then(|v| v.as_str()).unwrap_or("tcp");
                let pstate = p.get("state").and_then(|v| v.as_str()).unwrap_or("?");
                let service = p.get("service").and_then(|v| v.as_str()).unwrap_or("");
                let product = p.get("product").and_then(|v| v.as_str()).unwrap_or("");
                let version = p.get("version").and_then(|v| v.as_str()).unwrap_or("");
                println!(
                    "{:<12} {:<14} {:<16} {} {}",
                    format!("{}/{}", port, proto),
                    pstate,
                    service,
                    product,
                    version
                );
            }
        }
        if let Some(scripts) = host.get("scripts").and_then(|v| v.as_arr()) {
            for s in scripts {
                if let (Some(id), Some(out)) = (
                    s.get("id").and_then(|v| v.as_str()),
                    s.get("output").and_then(|v| v.as_str()),
                ) {
                    println!("| {}: {}", id, out.lines().next().unwrap_or(""));
                }
            }
        }
    }
}

fn cmd_validate(args: &[String]) -> i32 {
    let target = match args.iter().find(|a| !a.starts_with('-')) {
        Some(t) => t.clone(),
        None => {
            eprintln!("usage: grimnet validate TARGET [--authorized] [--json]");
            return 2;
        }
    };
    let authorized = has_flag(args, "--authorized");
    let targets = match policy::expand_targets(&target, policy::MAX_HOSTS) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {}", e);
            return 2;
        }
    };
    let scope = policy::validate_scope(&targets, authorized);
    if has_flag(args, "--json") {
        let out = Json::obj(vec![
            ("ok", Json::from(scope.ok)),
            (
                "targets",
                Json::Arr(scope.targets.iter().cloned().map(Json::from).collect()),
            ),
            (
                "errors",
                Json::Arr(scope.errors.iter().cloned().map(Json::from).collect()),
            ),
            (
                "warnings",
                Json::Arr(scope.warnings.iter().cloned().map(Json::from).collect()),
            ),
        ]);
        println!("{}", out.to_string_pretty());
    } else if scope.ok {
        println!("OK: {} target(s) in scope", scope.targets.len());
        for w in &scope.warnings {
            println!("warning: {}", w);
        }
    } else {
        for e in &scope.errors {
            eprintln!("REFUSED: {}", e);
        }
    }
    if scope.ok {
        0
    } else {
        2
    }
}

fn cmd_nmap(args: &[String]) -> i32 {
    // grimnet nmap TARGET [--authorized] [--json] -- ARGS...
    let sep = args.iter().position(|a| a == "--");
    let (head, nmap_args): (&[String], Vec<String>) = match sep {
        Some(i) => (&args[..i], args[i + 1..].to_vec()),
        None => (args, Vec::new()),
    };
    let target = match head.iter().find(|a| !a.starts_with('-')) {
        Some(t) => t.clone(),
        None => {
            eprintln!("usage: grimnet nmap TARGET [--authorized] [--json] -- [NMAP ARGS...]");
            return 2;
        }
    };
    let authorized = has_flag(head, "--authorized");
    let json_out = has_flag(head, "--json");

    let targets = match policy::expand_targets(&target, policy::MAX_HOSTS) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {}", e);
            return 2;
        }
    };
    let scope = policy::validate_scope(&targets, authorized);
    if !scope.ok {
        for e in &scope.errors {
            eprintln!("REFUSED: {}", e);
        }
        return 2;
    }
    // Validate options before creating a job so refusals are usage errors.
    if let Err(e) = nmap::validate_nmap_args(&nmap_args) {
        eprintln!("REFUSED: {}", e);
        return 2;
    }

    let store = Store::new();
    let job_id = store.create_job("nmap-full", &target);
    store.audit("cli", "nmap_scan_started", &target);
    match nmap::run_nmap_full(&scope.targets, &nmap_args, 1800) {
        Ok(result) => {
            store.finish_job(&job_id, &result);
            store.audit("cli", "nmap_scan_completed", &target);
            if json_out {
                println!("{}", result.to_string_pretty());
            } else {
                print_result_table(&result);
                println!("\nJob ID: {}  (grimnet results {})", job_id, job_id);
            }
            0
        }
        Err(e) => {
            store.fail_job(&job_id, &e);
            store.audit("cli", "nmap_scan_failed", &e);
            eprintln!("error: {}", e);
            1
        }
    }
}

fn cmd_self_test() -> i32 {
    let mut ok = true;
    let mut check = |name: &str, passed: bool| {
        println!("{} {}", if passed { "PASS" } else { "FAIL" }, name);
        if !passed {
            ok = false;
        }
    };

    // JSON roundtrip
    let sample = Json::obj(vec![
        ("a", Json::from(1i64)),
        ("b", Json::Arr(vec![Json::from("x"), Json::from(true)])),
    ]);
    let roundtrip = crate::json::parse(&sample.to_string_compact())
        .map(|v| v == sample)
        .unwrap_or(false);
    check("json roundtrip", roundtrip);

    // Policy: loopback allowed, public blocked without authorization
    let loopback = policy::expand_targets("127.0.0.1", policy::MAX_HOSTS)
        .map(|t| policy::validate_scope(&t, false).ok)
        .unwrap_or(false);
    check("policy allows loopback", loopback);

    let public_blocked = policy::expand_targets("8.8.8.8", policy::MAX_HOSTS)
        .map(|t| !policy::validate_scope(&t, false).ok)
        .unwrap_or(false);
    check("policy blocks public without --authorized", public_blocked);

    // Nmap arg validator: normal args pass, file-write args blocked
    let good = nmap::validate_nmap_args(&[
        "-sS".into(),
        "-sV".into(),
        "--script".into(),
        "default".into(),
    ])
    .is_ok();
    check("nmap args allowlist accepts -sS -sV --script default", good);
    let bad = nmap::validate_nmap_args(&["-oN".into(), "/tmp/x".into()]).is_err();
    check("nmap args allowlist blocks -oN file write", bad);

    // Ecosystem probe runs (Nmap may legitimately be absent)
    let eco = nmap::ecosystem();
    check("ecosystem probe", eco.get("nmap").is_some());
    let installed = eco
        .get("nmap")
        .and_then(|n| n.get("installed"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    println!(
        "INFO nmap installed: {}",
        if installed {
            "yes"
        } else {
            "no (install: sudo apt install nmap)"
        }
    );

    // Store roundtrip in temp dir
    let dir = std::env::temp_dir().join(format!("grimnet-selftest-{}", std::process::id()));
    let store = Store::with_dir(dir.clone());
    let id = store.create_job("self-test", "127.0.0.1");
    store.finish_job(&id, &Json::obj(vec![("ok", Json::from(true))]));
    let store_ok = store
        .get_job(&id)
        .and_then(|j| {
            j.get("status")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .as_deref()
        == Some("completed");
    check("store job roundtrip", store_ok);
    let _ = std::fs::remove_dir_all(&dir);

    if ok {
        println!("SELF-TEST PASS");
        0
    } else {
        println!("SELF-TEST FAIL");
        1
    }
}

pub fn main_entry() -> i32 {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, args): (&str, &[String]) = match argv.split_first() {
        Some((c, rest)) => (c.as_str(), rest),
        None => {
            print!("{}", HELP);
            return 2;
        }
    };

    match cmd {
        "version" | "--version" | "-V" => {
            println!("GRIM Network Intelligence Engine {}", VERSION);
            let eco = nmap::available();
            let installed = eco
                .get("installed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if installed {
                println!(
                    "Nmap: {}",
                    eco.get("version").and_then(|v| v.as_str()).unwrap_or("?")
                );
            } else {
                println!("Nmap: not installed (sudo apt install nmap)");
            }
            0
        }
        "ecosystem" => {
            let eco = nmap::ecosystem();
            if has_flag(args, "--json") {
                println!("{}", eco.to_string_pretty());
            } else if let Json::Obj(pairs) = &eco {
                for (k, v) in pairs {
                    println!("{}: {}", k, v.to_string_compact());
                }
            }
            0
        }
        "validate" => cmd_validate(args),
        "nmap" => cmd_nmap(args),
        "profiles" => {
            for (name, desc, pargs) in mcp::profiles() {
                println!("{:<12} {}  [{}]", name, desc, pargs.join(" "));
            }
            0
        }
        "jobs" => {
            let store = Store::new();
            let jobs = store.list_jobs();
            if has_flag(args, "--json") {
                println!("{}", jobs.to_string_pretty());
            } else if let Some(arr) = jobs.as_arr() {
                if arr.is_empty() {
                    println!("No jobs yet.");
                }
                for j in arr {
                    println!(
                        "{}  {:<10} {:<10} {}",
                        j.get("id").and_then(|v| v.as_str()).unwrap_or("?"),
                        j.get("status").and_then(|v| v.as_str()).unwrap_or("?"),
                        j.get("engine").and_then(|v| v.as_str()).unwrap_or("?"),
                        j.get("target").and_then(|v| v.as_str()).unwrap_or("?")
                    );
                }
            }
            0
        }
        "results" => {
            let id = match args.iter().find(|a| !a.starts_with('-')) {
                Some(i) => i.clone(),
                None => {
                    eprintln!("usage: grimnet results JOB_ID [--json]");
                    return 2;
                }
            };
            let store = Store::new();
            match store.get_job(&id) {
                Some(job) => {
                    if has_flag(args, "--json") {
                        println!("{}", job.to_string_pretty());
                    } else {
                        println!(
                            "Job {} — {} ({})",
                            id,
                            job.get("status").and_then(|v| v.as_str()).unwrap_or("?"),
                            job.get("target").and_then(|v| v.as_str()).unwrap_or("?")
                        );
                        match job.get("result") {
                            Some(r) if *r != Json::Null => print_result_table(r),
                            _ => {
                                if let Some(err) = job.get("error").and_then(|v| v.as_str()) {
                                    println!("error: {}", err);
                                } else {
                                    println!("No result yet.");
                                }
                            }
                        }
                    }
                    0
                }
                None => {
                    eprintln!("error: job not found: {}", id);
                    1
                }
            }
        }
        "audit" => {
            let store = Store::new();
            let records = store.list_audit();
            if has_flag(args, "--json") {
                println!("{}", records.to_string_pretty());
            } else if let Some(arr) = records.as_arr() {
                if arr.is_empty() {
                    println!("No audit records.");
                }
                for r in arr {
                    println!(
                        "{}  {}  {}  {}",
                        r.get("ts")
                            .and_then(|v| v.as_f64())
                            .map(|t| format!("{}", t as i64))
                            .unwrap_or_default(),
                        r.get("actor").and_then(|v| v.as_str()).unwrap_or("?"),
                        r.get("action").and_then(|v| v.as_str()).unwrap_or("?"),
                        r.get("detail").and_then(|v| v.as_str()).unwrap_or("")
                    );
                }
            }
            0
        }
        "mcp" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                println!("usage: grimnet mcp [--http HOST:PORT]\n  stdio MCP by default; HTTP needs GRIMNET_MCP_TOKEN or GRIMNET_API_KEYS");
                return 0;
            }
            let store = Store::new();
            if let Some(pos) = args.iter().position(|a| a == "--http") {
                let bind = match args.get(pos + 1) {
                    Some(b) => b.clone(),
                    None => {
                        eprintln!("usage: grimnet mcp --http HOST:PORT");
                        return 2;
                    }
                };
                let (host, port) = match bind.rsplit_once(':') {
                    Some((h, p)) => match p.parse::<u16>() {
                        Ok(port) => (h.to_string(), port),
                        Err(_) => {
                            eprintln!("error: invalid port in {}", bind);
                            return 2;
                        }
                    },
                    None => {
                        eprintln!("error: expected HOST:PORT, got {}", bind);
                        return 2;
                    }
                };
                match mcp::serve_http(&host, port, &store) {
                    Ok(()) => 0,
                    Err(e) => {
                        eprintln!("error: {}", e);
                        1
                    }
                }
            } else {
                eprintln!("GRIM MCP server on stdio. Ctrl-C to stop.");
                mcp::serve_stdio(&store);
                0
            }
        }
        "self-test" => cmd_self_test(),
        "help" | "--help" | "-h" => {
            print!("{}", HELP);
            0
        }
        other => {
            eprintln!("unknown command: {}\n", other);
            print!("{}", HELP);
            2
        }
    }
}
