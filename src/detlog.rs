//! Detection log: one value-free JSON line per withheld output, at `<state dir>/detections.jsonl`.
//!
//! Written by the hook at the moment it withholds, for every reason it can withhold: a rule hit, path taint, a scan
//! past the deadline, a scan error (config, unreadable saved output, panic) and a saved output over the size cap.
//! A line holds rule names, severities, counts and line numbers: never matched text, never text near it.
//!
//! Fields: `ts` (UTC, RFC 3339), `session`, `event`, `tool`, `reason` (hit | taint | timeout | error | oversize |
//! exempt = a hit on a Read of a file under a user-listed exempt directory, let through),
//! `source` (which part of the output hit: output, file, result, saved output, header row...; hits only), `hits`
//! ([{rule, severity, count, lines}]), `truncated` (scan stopped after STOP_AFTER matching lines), `response_bytes`
//! (size of the tool response JSON), `arg_keys` (names of the tool's input arguments). `args` (the input arguments
//! themselves) only with PHI_HOOK_LOG_ARGS=1: they make a detection reproducible but can be sensitive themselves
//! (a search query, a command line naming a file or a person).
//!
//! Same storage rules as path taint (src/taint.rs): the state dir (PHI_HOOK_STATE_DIR; empty = off), whole lines
//! appended with O_APPEND so parallel hooks do not interleave, best effort (a write error never changes the verdict).
//! Size cap: once the file reaches MAX_BYTES it is renamed to `detections.jsonl.1` (one old file kept).

use serde_json::{Map, Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const FILE: &str = "detections.jsonl";
pub const MAX_BYTES: u64 = 10 << 20;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Reason {
    Hit,
    Taint,
    Timeout,
    Error,
    Oversize,
    Exempt,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Hit => "hit",
            Reason::Taint => "taint",
            Reason::Timeout => "timeout",
            Reason::Error => "error",
            Reason::Oversize => "oversize",
            Reason::Exempt => "exempt",
        }
    }
}

pub struct Detection<'a> {
    pub event: &'a str,
    pub tool: &'a str,
    pub session: Option<&'a str>,
    pub reason: Reason,
    pub source: Option<&'static str>,
    /// [{rule, severity, count, lines}], line numbers already offset to what the model would have seen
    pub hits: Vec<Value>,
    pub truncated: bool,
    pub response_bytes: usize,
    pub input: &'a Value,
}

pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// UTC timestamp, RFC 3339, second precision (civil-from-days, no date crate).
fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn line(d: &Detection, log_args: bool) -> String {
    let arg_keys: Vec<&str> = d
        .input
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let mut m = Map::new();
    m.insert("ts".into(), json!(utc_now()));
    m.insert("session".into(), json!(d.session));
    m.insert("event".into(), json!(d.event));
    m.insert("tool".into(), json!(d.tool));
    m.insert("reason".into(), json!(d.reason.as_str()));
    if let Some(s) = d.source {
        m.insert("source".into(), json!(s));
    }
    if matches!(d.reason, Reason::Hit | Reason::Exempt) {
        m.insert("hits".into(), Value::Array(d.hits.clone()));
        m.insert("truncated".into(), json!(d.truncated));
    }
    m.insert("response_bytes".into(), json!(d.response_bytes));
    m.insert("arg_keys".into(), json!(arg_keys));
    if log_args {
        m.insert("args".into(), d.input.clone());
    }
    let mut s = Value::Object(m).to_string(); // serde_json escapes line breaks: one record = one line
    s.push('\n');
    s
}

/// Append one line (best effort). None = logging off. Returns whether the line was written.
pub fn record(dir: Option<&Path>, d: &Detection, log_args: bool) -> bool {
    record_capped(dir, d, log_args, MAX_BYTES)
}

fn record_capped(dir: Option<&Path>, d: &Detection, log_args: bool, cap: u64) -> bool {
    let Some(dir) = dir else { return false };
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let file = path(dir);
    if std::fs::metadata(&file).is_ok_and(|m| m.len() >= cap) {
        let _ = std::fs::rename(&file, dir.join(format!("{FILE}.1")));
    }
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(&file)
        .and_then(|mut f| f.write_all(line(d, log_args).as_bytes()))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("phi-hook-detlog-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn det(input: &Value) -> Detection<'_> {
        Detection {
            event: "PostToolUse",
            tool: "Bash",
            session: Some("s1"),
            reason: Reason::Timeout,
            source: None,
            hits: vec![],
            truncated: false,
            response_bytes: 7,
            input,
        }
    }

    #[test]
    fn arg_values_only_when_asked() {
        let input = json!({"command": "grep -r zebra-canary-7f3 data/", "description": "find it"});
        let off: Value = serde_json::from_str(&line(&det(&input), false)).unwrap();
        assert_eq!(off["arg_keys"], json!(["command", "description"]));
        assert!(off.get("args").is_none());
        assert!(!line(&det(&input), false).contains("zebra-canary-7f3"));
        let on: Value = serde_json::from_str(&line(&det(&input), true)).unwrap();
        assert_eq!(on["args"]["command"], "grep -r zebra-canary-7f3 data/");
    }

    #[test]
    fn one_line_per_record_and_timestamp_shape() {
        let input = json!({"command": "a\nb"});
        let l = line(&det(&input), true);
        assert_eq!(l.matches('\n').count(), 1);
        let v: Value = serde_json::from_str(&l).unwrap();
        let ts = v["ts"].as_str().unwrap();
        assert_eq!(ts.len(), 20, "{ts}");
        assert!(
            ts.starts_with("20") && ts.ends_with('Z') && ts.as_bytes()[10] == b'T',
            "{ts}"
        );
    }

    #[test]
    fn off_without_dir_and_rotates_once_at_cap() {
        let input = json!({});
        assert!(!record(None, &det(&input), false));
        let d = dir("rot");
        for _ in 0..3 {
            assert!(record_capped(Some(&d), &det(&input), false, 1));
        }
        // cap of 1 byte: each write after the first rotates, so one line here and one in .1, nothing older
        let cur = std::fs::read_to_string(path(&d)).unwrap();
        let old = std::fs::read_to_string(d.join(format!("{FILE}.1"))).unwrap();
        assert_eq!((cur.lines().count(), old.lines().count()), (1, 1));
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path(&d)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
