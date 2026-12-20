//! Control layer over the EXISTING installed Nmap ecosystem.
//! GRIM never bundles or reimplements Nmap (NPSL); it invokes the user's
//! system `nmap`/`ncat`/`nping`/`ndiff` with an allowlisted option surface
//! and normalizes XML output to JSON for agents (MCP/API).

use crate::json::Json;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- utilities
fn which(name: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        // Security: never execute from relative PATH entries ("." / "") —
        // a planted ./nmap in the cwd must not be picked up.
        if !dir.is_absolute() {
            continue;
        }
        let cand = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&cand) {
            if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                return Some(cand.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn tool_version(path: &str) -> Option<String> {
    // Bounded: a hung/fake tool must not hang ecosystem/capabilities forever.
    let mut cmd = Command::new(path);
    cmd.arg("--version");
    let (_code, stdout, stderr) = run_with_timeout(cmd, 5).ok()?;
    let out = (stdout, stderr);
    let text = String::from_utf8_lossy(out.0.as_bytes());
    let first = text.lines().next().unwrap_or("").trim().to_string();
    if first.is_empty() {
        let err = String::from_utf8_lossy(out.1.as_bytes());
        let f = err.lines().next().unwrap_or("").trim().to_string();
        if f.is_empty() {
            None
        } else {
            Some(f.chars().take(120).collect())
        }
    } else {
        Some(first.chars().take(120).collect())
    }
}

fn tool_json(name: &str) -> Json {
    match which(name) {
        Some(p) => {
            let v = tool_version(&p);
            Json::obj(vec![
                ("installed", Json::from(true)),
                ("path", Json::from(p)),
                ("version", v.map(Json::from).unwrap_or(Json::Null)),
            ])
        }
        None => Json::obj(vec![
            ("installed", Json::from(false)),
            ("path", Json::Null),
            ("version", Json::Null),
        ]),
    }
}

pub fn available() -> Json {
    tool_json("nmap")
}

const NSE_CATEGORIES: [&str; 15] = [
    "auth",
    "broadcast",
    "brute",
    "default",
    "discovery",
    "dos",
    "exploit",
    "external",
    "fuzzer",
    "info",
    "intrusive",
    "malware",
    "safe",
    "version",
    "vuln",
];

fn nse_script_names() -> Vec<String> {
    let mut names = Vec::new();
    for dir in ["/usr/share/nmap/scripts", "/usr/local/share/nmap/scripts"] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(stem) = n.strip_suffix(".nse") {
                    names.push(stem.to_string());
                }
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

pub fn ecosystem() -> Json {
    let scripts = nse_script_names();
    Json::obj(vec![
        ("nmap", tool_json("nmap")),
        ("ncat", tool_json("ncat")),
        ("nping", tool_json("nping")),
        ("ndiff", tool_json("ndiff")),
        ("zenmap", tool_json("zenmap")),
        (
            "nse",
            Json::obj(vec![
                ("script_count", Json::from(scripts.len())),
                (
                    "categories",
                    Json::Arr(NSE_CATEGORIES.iter().map(|c| Json::from(*c)).collect()),
                ),
            ]),
        ),
        (
            "grim_role",
            Json::from(
                "MCP/API control layer over existing installed Nmap; \
                 no reimplementation, no bundled Nmap (NPSL)",
            ),
        ),
    ])
}

pub fn list_nse_scripts(search: &str, limit: usize) -> Json {
    let all = nse_script_names();
    let needle = search.to_lowercase();
    let matched: Vec<&String> = all
        .iter()
        .filter(|n| needle.is_empty() || n.to_lowercase().contains(&needle))
        .collect();
    Json::obj(vec![
        ("count", Json::from(matched.len())),
        (
            "scripts",
            Json::Arr(
                matched
                    .iter()
                    .take(limit)
                    .map(|n| Json::from(n.as_str()))
                    .collect(),
            ),
        ),
        (
            "note",
            if all.is_empty() {
                Json::from("Nmap not installed or scripts dir not found")
            } else {
                Json::Null
            },
        ),
    ])
}

// ------------------------------------------------------------- arg validation
const NO_VALUE: &[&str] = &[
    "-sL",
    "-sn",
    "-Pn",
    "-n",
    "-R",
    "-PE",
    "-PP",
    "-PM",
    "-PR",
    "--disable-arp-ping",
    "--traceroute",
    "--resolve-all",
    "--unique",
    "--randomize-hosts",
    "-sS",
    "-sT",
    "-sA",
    "-sW",
    "-sM",
    "-sU",
    "-sN",
    "-sF",
    "-sX",
    "-sY",
    "-sZ",
    "-sO",
    "-sV",
    "--version-light",
    "--version-all",
    "--version-trace",
    "--allports",
    "-O",
    "--osscan-limit",
    "--osscan-guess",
    "--fuzzy",
    "-A",
    "-sC",
    "-6",
    "-4",
    "-F",
    "-r",
    "--open",
    "--reason",
    "--packet-trace",
    "--iflist",
    "--send-eth",
    "--send-ip",
    "--privileged",
    "--unprivileged",
    "--defeat-rst-ratelimit",
    "--defeat-icmp-ratelimit",
    "--discovery-ignore-rst",
    "--system-dns",
    "--noninteractive",
    "-T0",
    "-T1",
    "-T2",
    "-T3",
    "-T4",
    "-T5",
];

const VALUE: &[&str] = &[
    "-PS",
    "-PA",
    "-PU",
    "-PY",
    "-PO",
    "-p",
    "--exclude-ports",
    "--top-ports",
    "--port-ratio",
    "--version-intensity",
    "--max-os-tries",
    "--script",
    "--script-args",
    "--script-timeout",
    "--scanflags",
    "-sI",
    "-b",
    "--min-hostgroup",
    "--max-hostgroup",
    "--min-parallelism",
    "--max-parallelism",
    "--min-rtt-timeout",
    "--max-rtt-timeout",
    "--initial-rtt-timeout",
    "--max-retries",
    "--host-timeout",
    "--scan-delay",
    "--max-scan-delay",
    "--min-rate",
    "--max-rate",
    "--exclude",
    "--dns-servers",
    "--ttl",
    "--source-port",
    "-g",
    "-e",
    "--mtu",
    "--data-length",
    "--stats-every",
];

const BLOCKED: &[&str] = &[
    "-oN",
    "-oX",
    "-oG",
    "-oS",
    "-oA",
    "-iL",
    "--excludefile",
    "--datadir",
    "--servicedb",
    "--versiondb",
    "-D",
    "-S",
    "--spoof-mac",
    "--proxies",
    "--script-args-file",
    "--resume",
    "--stylesheet",
    "--ip-options",
    "--data",
    "--data-string",
    "-f",
    "--badsum",
    "--adler32",
    "--route-dst",
];

const DANGEROUS_CATEGORIES: &[&str] =
    &["dos", "exploit", "brute", "fuzzer", "malware", "intrusive"];

fn value_charset_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 512
        && !v.contains("..")
        && v.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '_' | ',' | '.' | ':' | '/' | '-' | '+' | '*' | '(' | ')' | '|' | ' ' | '='
                )
        })
}

pub fn validate_nmap_args(args: &[String]) -> Result<Vec<String>, String> {
    if args.len() > 256 {
        return Err("too many Nmap options (max 256)".to_string());
    }
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        // Blocked: exact, --flag=value, or short-flag glued value (-oNfile)
        for b in BLOCKED {
            if a == *b
                || a.starts_with(&format!("{}=", b))
                || (b.len() <= 3 && a.starts_with(b) && a.len() > b.len())
            {
                return Err(format!("blocked Nmap option for agent control: {}", b));
            }
        }
        if NO_VALUE.contains(&a) {
            out.push(a.to_string());
            i += 1;
            continue;
        }
        // -v/-vv/-d/-dd with optional digit
        if (a.starts_with("-v") || a.starts_with("-d"))
            && a[2..]
                .chars()
                .all(|c| c == 'v' || c == 'd' || c.is_ascii_digit())
            && a.len() <= 5
        {
            out.push(a.to_string());
            i += 1;
            continue;
        }
        // Value flags: --flag=value | --flag value | -p22,80 | -PS443
        let mut matched: Option<(&str, Option<String>)> = None;
        for cand in VALUE {
            if a == *cand {
                matched = Some((cand, None));
                break;
            }
            if let Some(rest) = a.strip_prefix(&format!("{}=", cand)) {
                matched = Some((cand, Some(rest.to_string())));
                break;
            }
            if cand.len() <= 3 && a.len() > cand.len() && a.starts_with(cand) {
                // glued short value; ensure not a different longer flag
                matched = Some((cand, Some(a[cand.len()..].to_string())));
                break;
            }
        }
        let (flag, inline) = match matched {
            Some(m) => m,
            None => return Err(format!("unknown/not-allowlisted Nmap option: {}", a)),
        };
        let value = match inline {
            Some(v) => v,
            None => {
                i += 1;
                if i >= args.len() {
                    return Err(format!("option {} needs a value", flag));
                }
                args[i].clone()
            }
        };
        // -p- (all ports) and -p-1024 (1..1024) are legitimate Nmap syntax.
        let port_range_ok = flag == "-p"
            && value.len() > 1
            && value.starts_with('-')
            && value[1..].chars().all(|c| c.is_ascii_digit() || c == ',');
        let all_ports_ok = flag == "-p" && value == "-";
        if !value_charset_ok(&value) || (value.starts_with('-') && !port_range_ok && !all_ports_ok)
        {
            return Err(format!("unsafe value for {}: {:?}", flag, value));
        }
        if (flag == "-sI" || flag == "-b")
            && std::env::var("GRIMNET_ALLOW_DANGEROUS_SCRIPTS").as_deref() != Ok("1")
        {
            return Err(format!(
                "{} (idle/FTP-bounce relay scan) needs GRIMNET_ALLOW_DANGEROUS_SCRIPTS=1 (admin)",
                flag
            ));
        }
        if flag == "--script-args" {
            // e.g. http-put.file=/path turns a script into a file writer.
            let low = value.to_lowercase();
            if (low.contains(".file=") || low.contains("outfile"))
                && std::env::var("GRIMNET_ALLOW_DANGEROUS_SCRIPTS").as_deref() != Ok("1")
            {
                return Err(
                    "script-args file-output keys need                      GRIMNET_ALLOW_DANGEROUS_SCRIPTS=1 (admin)"
                        .to_string(),
                );
            }
        }
        if flag == "--script" {
            if value.contains('/') || value.to_lowercase().ends_with(".nse") {
                return Err("script file paths not allowed; use names/categories".to_string());
            }
            let cats: Vec<String> = value
                .to_lowercase()
                .split([',', '(', ')', ' ', '|'])
                .map(|s| s.to_string())
                .collect();
            let mut bad: Vec<&str> = DANGEROUS_CATEGORIES
                .iter()
                .filter(|c| cats.iter().any(|x| x == *c))
                .copied()
                .collect();
            // Dangerous scripts by NAME bypassed the category gate
            // (ssh-brute, http-slowloris-check, ...). Block name patterns too.
            const DANGEROUS_NAME_PARTS: &[&str] =
                &["brute", "slowloris", "flood", "exploit", "fuzz"];
            if cats
                .iter()
                .any(|x| DANGEROUS_NAME_PARTS.iter().any(|p| x.contains(p)))
            {
                bad.push("dangerous-script-name");
            }
            if !bad.is_empty()
                && std::env::var("GRIMNET_ALLOW_DANGEROUS_SCRIPTS").as_deref() != Ok("1")
            {
                return Err(format!(
                    "script categories {:?} need \
                     GRIMNET_ALLOW_DANGEROUS_SCRIPTS=1 (admin)",
                    bad
                ));
            }
        }
        if flag.starts_with("--") || matches!(flag, "-p" | "-g" | "-e") {
            out.push(flag.to_string());
            out.push(value);
        } else {
            out.push(format!("{}{}", flag, value));
        }
        i += 1;
    }
    Ok(out)
}

fn validate_targets(targets: &[String]) -> Result<Vec<String>, String> {
    if targets.is_empty() {
        return Err("at least one target is required".to_string());
    }
    if targets.len() > 1024 {
        return Err("too many targets (max 1024)".to_string());
    }
    let mut out = Vec::new();
    for t in targets {
        let t = t.trim();
        if t.is_empty()
            || t.starts_with('-')
            || t.len() > 255
            || !t.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':') // no CIDR/wildcard: policy expands, raw specs bypass cap
            })
        {
            return Err(format!("invalid target: {:?}", t));
        }
        out.push(t.to_string());
    }
    Ok(out)
}

// ---------------------------------------------------------------- XML parsing
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        let mut ent = String::new();
        let mut closed = false;
        for nc in chars.by_ref() {
            if nc == ';' {
                closed = true;
                break;
            }
            ent.push(nc);
            if ent.len() > 10 {
                break;
            }
        }
        if !closed {
            out.push('&');
            out.push_str(&ent);
            continue;
        }
        match ent.as_str() {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                if let Some(num) = ent.strip_prefix('#') {
                    if let Ok(n) = num.parse::<u32>() {
                        if let Some(ch) = char::from_u32(n) {
                            out.push(ch);
                            continue;
                        }
                    }
                }
                out.push('&');
                out.push_str(&ent);
                out.push(';');
            }
        }
    }
    out
}

/// Extract attribute `name` from a tag fragment, any attribute order/quotes.
fn attr(tag: &str, name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut search_from = 0;
    while let Some(pos) = tag[search_from..].find(name) {
        let start = search_from + pos;
        // attribute name must be preceded by whitespace (not part of longer name)
        if start > 0 && !bytes[start - 1].is_ascii_whitespace() {
            search_from = start + name.len();
            continue;
        }
        let rest = &tag[start + name.len()..];
        let rest = rest.trim_start();
        if let Some(rest) = rest.strip_prefix('=') {
            let rest = rest.trim_start();
            let mut ch = rest.chars();
            if let Some(q) = ch.next() {
                if q == '"' || q == '\'' {
                    if let Some(end) = rest[1..].find(q) {
                        return Some(unescape(&rest[1..1 + end]));
                    }
                }
            }
        }
        search_from = start + name.len();
    }
    None
}

/// All `<tag ...>` opening fragments in `xml` (up to closing '>').
fn tags<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let needle = format!("<{}", tag);
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = xml[from..].find(&needle) {
        let start = from + pos;
        let after = start + needle.len();
        // next char must end the tag name
        match xml[after..].chars().next() {
            Some(c) if c.is_ascii_whitespace() || c == '>' || c == '/' => {}
            _ => {
                from = after;
                continue;
            }
        }
        if let Some(end) = xml[start..].find('>') {
            out.push(&xml[start..start + end]);
            from = start + end;
        } else {
            break;
        }
    }
    out
}

/// Split into `<host ...>...</host>` blocks.
fn host_blocks(xml: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = xml[from..].find("<host") {
        let start = from + pos;
        match xml[start + 5..].chars().next() {
            Some(c) if c.is_ascii_whitespace() || c == '>' => {}
            _ => {
                from = start + 5;
                continue;
            }
        }
        if let Some(end) = xml[start..].find("</host>") {
            out.push(&xml[start..start + end]);
            from = start + end + 7;
        } else {
            break;
        }
    }
    out
}

pub fn parse_nmap_xml(xml: &str, target_spec: &str) -> Json {
    let mut hosts = Vec::new();
    for block in host_blocks(xml) {
        let state = tags(block, "status")
            .first()
            .and_then(|t| attr(t, "state"))
            .unwrap_or_else(|| "unknown".to_string());
        // prefer ipv4 address
        let addrs = tags(block, "address");
        let host = addrs
            .iter()
            .find(|t| attr(t, "addrtype").as_deref() == Some("ipv4"))
            .or_else(|| addrs.first())
            .and_then(|t| attr(t, "addr"))
            .unwrap_or_default();
        let hostname = tags(block, "hostname")
            .first()
            .and_then(|t| attr(t, "name"))
            .map(Json::from)
            .unwrap_or(Json::Null);

        // ports: walk <port ...>...</port> segments
        let mut ports = Vec::new();
        let mut from = 0;
        while let Some(pos) = block[from..].find("<port ") {
            let start = from + pos;
            let seg_end = block[start..]
                .find("</port>")
                .map(|e| start + e)
                .unwrap_or(block.len());
            let seg = &block[start..seg_end];
            let open_tag_end = seg.find('>').unwrap_or(seg.len());
            let open_tag = &seg[..open_tag_end];
            let portid: i64 = attr(open_tag, "portid")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let protocol = attr(open_tag, "protocol").unwrap_or_else(|| "tcp".to_string());
            let state_tag = tags(seg, "state");
            let pstate = state_tag
                .first()
                .and_then(|t| attr(t, "state"))
                .unwrap_or_else(|| "unknown".to_string());
            let reason = state_tag
                .first()
                .and_then(|t| attr(t, "reason"))
                .map(Json::from)
                .unwrap_or(Json::Null);
            let svc = tags(seg, "service");
            let svc = svc.first();
            ports.push(Json::obj(vec![
                ("port", Json::from(portid)),
                ("protocol", Json::from(protocol)),
                ("state", Json::from(pstate)),
                (
                    "service",
                    svc.and_then(|t| attr(t, "name"))
                        .map(Json::from)
                        .unwrap_or(Json::Null),
                ),
                (
                    "product",
                    svc.and_then(|t| attr(t, "product"))
                        .map(Json::from)
                        .unwrap_or(Json::Null),
                ),
                (
                    "version",
                    svc.and_then(|t| attr(t, "version"))
                        .map(Json::from)
                        .unwrap_or(Json::Null),
                ),
                ("reason", reason),
            ]));
            from = seg_end;
        }

        let os_guess = match tags(block, "osmatch").first() {
            Some(t) => Json::obj(vec![
                (
                    "name",
                    attr(t, "name").map(Json::from).unwrap_or(Json::Null),
                ),
                (
                    "confidence",
                    Json::from(
                        attr(t, "accuracy")
                            .and_then(|v| v.parse::<i64>().ok())
                            .unwrap_or(0),
                    ),
                ),
                ("basis", Json::from("nmap osmatch")),
            ]),
            None => Json::Null,
        };

        let scripts: Vec<Json> = tags(block, "script")
            .iter()
            .filter_map(|t| {
                let id = attr(t, "id")?;
                Some(Json::obj(vec![
                    ("id", Json::from(id)),
                    (
                        "output",
                        attr(t, "output").map(Json::from).unwrap_or(Json::Null),
                    ),
                ]))
            })
            .collect();

        hosts.push(Json::obj(vec![
            ("host", Json::from(host)),
            ("hostname", hostname),
            ("state", Json::from(state)),
            ("os_guess", os_guess),
            ("ports", Json::Arr(ports)),
            ("scripts", Json::Arr(scripts)),
        ]));
    }
    Json::obj(vec![
        ("engine", Json::from("nmap-full")),
        ("target_spec", Json::from(target_spec)),
        ("hosts", Json::Arr(hosts)),
    ])
}

// ------------------------------------------------------------------- execution
fn run_with_timeout(mut cmd: Command, timeout_secs: u64) -> Result<(i32, String, String), String> {
    let mut child: Child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn nmap: {}", e))?;
    let out_pipe = child.stdout.take().unwrap();
    let err_pipe = child.stderr.take().unwrap();
    // Cap captured output: a runaway scan/script must not OOM the server.
    let out_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out_pipe.take(64 * 1024 * 1024).read_to_string(&mut s);
        s
    });
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err_pipe.take(4 * 1024 * 1024).read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("nmap timed out after {}s", timeout_secs));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("waiting on nmap: {}", e)),
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

pub fn run_nmap_full(
    targets: &[String],
    args: &[String],
    timeout_secs: u64,
) -> Result<Json, String> {
    let path = which("nmap").ok_or_else(|| {
        "Nmap is not installed on this system. Install it (e.g. \
         sudo apt install nmap on Zorin/Ubuntu/Debian); GRIM controls \
         your existing Nmap, it does not bundle it."
            .to_string()
    })?;
    let clean_targets = validate_targets(targets)?;
    let clean_args = validate_nmap_args(args)?;
    let mut cmd = Command::new(&path);
    cmd.arg("-oX")
        .arg("-")
        .args(&clean_args)
        .args(&clean_targets);
    let mut command: Vec<Json> = vec![Json::from(path.clone()), Json::from("-oX"), Json::from("-")];
    command.extend(clean_args.iter().map(|a| Json::from(a.as_str())));
    command.extend(clean_targets.iter().map(|t| Json::from(t.as_str())));

    let (code, stdout, stderr) = run_with_timeout(cmd, timeout_secs)?;
    if stdout.trim().is_empty() {
        return Err(format!(
            "nmap produced no XML (exit {}): {}",
            code,
            stderr.trim().chars().take(500).collect::<String>()
        ));
    }
    let mut result = parse_nmap_xml(&stdout, &clean_targets.join(" "));
    if let Json::Obj(ref mut map) = result {
        map.push(("command".to_string(), Json::Arr(command)));
        map.push((
            "nmap_version".to_string(),
            tool_version(&path).map(Json::from).unwrap_or(Json::Null),
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Result<Vec<String>, String> {
        validate_nmap_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn validate_ok_full_surface() {
        let ok = v(&[
            "-sS",
            "-sV",
            "-O",
            "-p",
            "22,80",
            "--script",
            "default,safe",
            "-T4",
            "--top-ports",
            "100",
            "-Pn",
            "-PS443",
            "--min-rate",
            "100",
        ])
        .unwrap();
        assert!(ok.contains(&"-sS".to_string()));
        assert!(ok.contains(&"-PS443".to_string()));
        assert!(v(&["-sU", "-sC", "-A", "-6", "-F", "--open"]).is_ok());
        assert!(v(&["--script=http-title,ssl-cert"]).is_ok());
    }

    #[test]
    fn validate_blocked() {
        for bad in [
            vec!["-oN", "/tmp/x"],
            vec!["-oX/tmp/x"],
            vec!["-D", "1.2.3.4"],
            vec!["-S", "1.2.3.4"],
            vec!["-iL", "/etc/passwd"],
            vec!["--script", "exploit"],
            vec!["--script", "dos"],
            vec!["--script", "/etc/passwd.nse"],
            vec!["--proxies", "socks4://127.0.0.1"],
            vec!["--unknown-flag"],
            vec!["-p", "22;rm"],
        ] {
            assert!(v(&bad).is_err(), "should block {:?}", bad);
        }
    }

    #[test]
    fn xml_parse_sample() {
        let xml = r#"<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94">
        <host><status state="up" reason="echo-reply"/>
        <address addr="192.168.1.1" addrtype="ipv4"/>
        <hostnames><hostname name="router.local" type="PTR"/></hostnames>
        <ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
        <script id="ssh-hostkey" output="2048 SHA256:abc &amp; def"/></port>
        <port protocol="tcp" portid="80"><state state="closed" reason="reset"/>
        <service name="http"/></port></ports>
        <os><osmatch name="Linux 6.x" accuracy="98"/></os></host>
        <host><status state="down"/><address addr="192.168.1.2" addrtype="ipv4"/></host>
        </nmaprun>"#;
        let r = parse_nmap_xml(xml, "192.168.1.0/24");
        let s = format!("{:?}", r);
        assert!(s.contains("192.168.1.1"), "{}", s);
        assert!(s.contains("OpenSSH"), "{}", s);
        assert!(s.contains("Linux 6.x"), "{}", s);
        assert!(s.contains("ssh-hostkey"), "{}", s);
        assert!(s.contains("abc & def"), "entity unescape: {}", s);
        assert!(s.contains("192.168.1.2"), "{}", s);
    }

    #[test]
    fn audit_regressions() {
        // full profile -p- must validate (was broken)
        assert!(v(&["-p-", "-sV", "-T4"]).is_ok());
        assert!(v(&["-p", "-1024"]).is_ok());
        // dangerous scripts by name, not just category
        assert!(v(&["--script", "ssh-brute"]).is_err());
        assert!(v(&["--script", "http-slowloris-check"]).is_err());
        assert!(v(&[
            "--script",
            "http-put",
            "--script-args",
            "http-put.file=/tmp/x"
        ])
        .is_err());
        // raw CIDR/wildcard targets must not reach nmap unexpanded
        assert!(validate_targets(&["0.0.0.0/0".into()]).is_err());
        assert!(validate_targets(&["192.168.1.*".into()]).is_err());
        assert!(validate_targets(&["::1".into()]).is_ok());
    }

    #[test]
    fn targets_validated() {
        assert!(validate_targets(&["127.0.0.1".into()]).is_ok());
        assert!(validate_targets(&["-sS".into()]).is_err());
        assert!(validate_targets(&[]).is_err());
    }
}
