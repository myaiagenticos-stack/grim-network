//! File-backed job store + audit log. Zero crates.
//!
//! Layout under the data dir (default `~/.local/share/grimnet`,
//! override with `GRIMNET_DATA_DIR`):
//!   jobs/<id>.json   one JSON document per job
//!   audit.jsonl      append-only audit records, one JSON per line
//!
//! Writes are atomic (tmp file + rename) so concurrent readers never
//! observe a torn job file.

use crate::json::{parse, Json};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub struct Store {
    pub dir: PathBuf,
}

impl Store {
    /// Default store: `$GRIMNET_DATA_DIR` or `~/.local/share/grimnet`.
    pub fn new() -> Store {
        let dir = match std::env::var("GRIMNET_DATA_DIR") {
            Ok(d) if !d.trim().is_empty() => PathBuf::from(d),
            _ => {
                let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("grimnet")
            }
        };
        Store::with_dir(dir)
    }

    pub fn with_dir(dir: PathBuf) -> Store {
        let store = Store { dir };
        let _ = fs::create_dir_all(store.jobs_dir());
        store
    }

    fn jobs_dir(&self) -> PathBuf {
        self.dir.join("jobs")
    }

    fn job_path(&self, id: &str) -> Option<PathBuf> {
        // Job ids are hex we generated; refuse anything path-like.
        if id.is_empty()
            || id.len() > 128
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        Some(self.jobs_dir().join(format!("{}.json", id)))
    }

    fn write_job(&self, job: &Json) {
        let id = job.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(path) = self.job_path(id) {
            let _ = fs::create_dir_all(self.jobs_dir());
            let tmp = self.jobs_dir().join(format!(
                ".{}.{}.{}.tmp",
                id,
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp);
            }
            if fs::write(&tmp, job.to_string_pretty()).is_ok() && fs::rename(&tmp, &path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
    }

    /// Create a running job; returns its id (time+pid+counter hex).
    pub fn create_job(&self, engine: &str, target: &str) -> String {
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        // Unguessable id: time+pid+counter was enumerable by any agent
        // with MCP access (get_scan_results takes a bare id).
        let mut rand = [0u8; 16];
        let id = match fs::File::open("/dev/urandom").and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut rand)
        }) {
            Ok(()) => rand.iter().map(|b| format!("{:02x}", b)).collect(),
            Err(_) => format!("{:x}{:x}{:x}", now_nanos(), std::process::id(), seq),
        };
        let job = Json::obj(vec![
            ("id", Json::from(id.clone())),
            ("status", Json::from("running")),
            ("engine", Json::from(engine)),
            ("target", Json::from(target)),
            ("created_at", Json::from(now_epoch() as i64)),
            ("result", Json::Null),
            ("error", Json::Null),
        ]);
        self.write_job(&job);
        id
    }

    fn update_job(&self, id: &str, status: &str, result: Json, error: Json) {
        let mut job = self.get_job(id).unwrap_or_else(|| {
            Json::obj(vec![
                ("id", Json::from(id)),
                ("status", Json::from(status)),
                ("engine", Json::from("unknown")),
                ("target", Json::from("")),
                ("created_at", Json::from(now_epoch() as i64)),
                ("result", Json::Null),
                ("error", Json::Null),
            ])
        });
        if let Json::Obj(pairs) = &mut job {
            let set = |pairs: &mut Vec<(String, Json)>, k: &str, v: Json| {
                if let Some(slot) = pairs.iter_mut().find(|(key, _)| key == k) {
                    slot.1 = v;
                } else {
                    pairs.push((k.to_string(), v));
                }
            };
            set(pairs, "status", Json::from(status));
            set(pairs, "result", result);
            set(pairs, "error", error);
            set(pairs, "finished_at", Json::from(now_epoch() as i64));
        }
        self.write_job(&job);
    }

    pub fn finish_job(&self, id: &str, result: &Json) {
        self.update_job(id, "completed", result.clone(), Json::Null);
    }

    pub fn fail_job(&self, id: &str, error: &str) {
        self.update_job(id, "failed", Json::Null, Json::from(error));
    }

    pub fn get_job(&self, id: &str) -> Option<Json> {
        let path = self.job_path(id)?;
        let text = fs::read_to_string(path).ok()?;
        parse(&text).ok()
    }

    /// Newest-first array of {id,status,engine,target,created_at}.
    pub fn list_jobs(&self) -> Json {
        let mut jobs: Vec<Json> = Vec::new();
        if let Ok(entries) = fs::read_dir(self.jobs_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                // Skip oversized files: a planted huge .json must not OOM.
                if entry
                    .metadata()
                    .map(|m| m.len() > 4 * 1024 * 1024)
                    .unwrap_or(true)
                {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&path) {
                    if let Ok(job) = parse(&text) {
                        jobs.push(Json::obj(vec![
                            ("id", job.get("id").cloned().unwrap_or(Json::Null)),
                            ("status", job.get("status").cloned().unwrap_or(Json::Null)),
                            ("engine", job.get("engine").cloned().unwrap_or(Json::Null)),
                            ("target", job.get("target").cloned().unwrap_or(Json::Null)),
                            (
                                "created_at",
                                job.get("created_at").cloned().unwrap_or(Json::Null),
                            ),
                        ]));
                    }
                }
            }
        }
        jobs.sort_by(|a, b| {
            let ta = a.get("created_at").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let tb = b.get("created_at").and_then(|v| v.as_f64()).unwrap_or(0.0);
            tb.partial_cmp(&ta).unwrap_or(std::cmp::Ordering::Equal)
        });
        Json::Arr(jobs)
    }

    pub fn audit(&self, actor: &str, action: &str, detail: &str) {
        let _ = fs::create_dir_all(&self.dir);
        let record = Json::obj(vec![
            ("ts", Json::from(now_epoch() as i64)),
            ("actor", Json::from(actor)),
            ("action", Json::from(action)),
            ("detail", Json::from(detail)),
        ]);
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("audit.jsonl"))
        {
            let _ = writeln!(f, "{}", record.to_string_compact());
        }
    }

    /// Last 50 audit records, oldest-to-newest within that window.
    pub fn list_audit(&self) -> Json {
        // Read only the tail: audit.jsonl grows forever, whole-file reads
        // made get_audit_log an O(file-size) memory/CPU sink.
        let text = {
            use std::io::{Read, Seek, SeekFrom};
            let path = self.dir.join("audit.jsonl");
            match fs::File::open(&path) {
                Ok(mut f) => {
                    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    let start = len.saturating_sub(256 * 1024);
                    let _ = f.seek(SeekFrom::Start(start));
                    let mut buf = String::new();
                    let _ = f.read_to_string(&mut buf);
                    // Drop a partial first line when we seeked mid-file.
                    if start > 0 {
                        match buf.find('\n') {
                            Some(i) => buf[i + 1..].to_string(),
                            None => String::new(),
                        }
                    } else {
                        buf
                    }
                }
                Err(_) => String::new(),
            }
        };
        let mut records: Vec<Json> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| parse(l).ok())
            .collect();
        if records.len() > 50 {
            records = records.split_off(records.len() - 50);
        }
        Json::Arr(records)
    }
}

impl Default for Store {
    fn default() -> Self {
        Store::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(tag: &str) -> Store {
        let dir = std::env::temp_dir().join(format!(
            "grimnet-store-test-{}-{}-{}",
            tag,
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        Store::with_dir(dir)
    }

    #[test]
    fn job_lifecycle_roundtrip() {
        let store = temp_store("life");
        let id = store.create_job("nmap-full", "127.0.0.1");
        let job = store.get_job(&id).expect("job exists");
        assert_eq!(job.get("status").and_then(|v| v.as_str()), Some("running"));
        assert_eq!(
            job.get("engine").and_then(|v| v.as_str()),
            Some("nmap-full")
        );

        let result = Json::obj(vec![("hosts", Json::Arr(vec![]))]);
        store.finish_job(&id, &result);
        let job = store.get_job(&id).expect("job exists");
        assert_eq!(
            job.get("status").and_then(|v| v.as_str()),
            Some("completed")
        );
        assert!(job.get("result").is_some());

        let id2 = store.create_job("native", "127.0.0.1");
        store.fail_job(&id2, "boom");
        let job2 = store.get_job(&id2).expect("job2 exists");
        assert_eq!(job2.get("status").and_then(|v| v.as_str()), Some("failed"));
        assert_eq!(job2.get("error").and_then(|v| v.as_str()), Some("boom"));

        let list = store.list_jobs();
        assert_eq!(list.as_arr().map(|a| a.len()), Some(2));
        let _ = fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn audit_append_and_list() {
        let store = temp_store("audit");
        store.audit("cli", "scan_started", "127.0.0.1");
        store.audit("mcp", "scan_completed", "127.0.0.1");
        let records = store.list_audit();
        let arr = records.as_arr().expect("array");
        assert_eq!(arr.len(), 2);
        assert_eq!(
            arr[0].get("action").and_then(|v| v.as_str()),
            Some("scan_started")
        );
        let _ = fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn audit_job_ids_unguessable_and_unique() {
        let store = temp_store("ids");
        let a = store.create_job("nmap", "127.0.0.1");
        let b = store.create_job("nmap", "127.0.0.1");
        assert_ne!(a, b);
        assert_eq!(a.len(), 32, "128-bit random hex id: {a}");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(store.get_job(&"a".repeat(500)).is_none());
        let _ = fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn rejects_path_traversal_job_id() {
        let store = temp_store("trav");
        assert!(store.get_job("../etc/passwd").is_none());
        assert!(store.get_job("").is_none());
        let _ = fs::remove_dir_all(&store.dir);
    }
}
