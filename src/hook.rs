//! `phi-hook hook`: the Claude Code hook. Reads the hook JSON on stdin; on a hit, REPLACES what the model would see
//! with a value-free report (rule names, counts, line numbers; never matched text).
//!
//! PostToolUse (shapes measured live, docs/hook-payload-probe-findings-2026-12-05.md):
//!   Bash    {stdout, stderr, interrupted, isImage, noOutputExpected[, persistedOutputPath, persistedOutputSize]}
//!           scan stdout+stderr; if the output was saved to a file (the hook only gets the first 30k chars), scan that
//!           file too. On a hit: stdout = report, stderr = "", persistedOutputPath = withheld.
//!   Read    {type: "text", file: {filePath, content, numLines, startLine, totalLines}}: scan file.content (exactly the
//!           page the model sees), replace it. Other Read types (image, PDF, notebook) pass through for now.
//!   mcp__*  content blocks [{type, text}] or any JSON: scan every string (non-text strings and numbers as
//!           `key: value`), replace them. Sent as `updatedToolOutput` AND `updatedMCPToolOutput` (older installs).
//!   A failed call's string response: scanned and replaced by a string.
//! The replacement mirrors the original shape; unknown fields are kept.
//!
//! Header lookup (src/peek.rs): rows printed without their header row carry no labels. If a Bash command's rows come
//! from named files (`tail`, `grep`, `sed -n`, `cut`... not ending in an aggregate like `wc`), or a Read page starts
//! past line 1, line 1 of each file is scanned too and a hit there withholds the output. Best effort: an unreadable
//! header is skipped, not failed closed.
//!
//! Fails CLOSED on these events: config error, unreadable saved file, scan error, panic, or a scan past the deadline
//! (Claude Code lets the output through when a hook times out) all withhold. Other events/tools: exit 0, no output.
//!
//! Path taint (src/taint.rs): once an output is withheld, the files its rows came from (those whose own header or
//! content has a hit) stay withheld for the rest of the session, and so do files derived from a tainted or
//! PHI-headed file (`> f`, `tee`, `cp`, `mv`). Per-session state holds path hashes only; best effort.
//!
//! Env: PHI_HOOK_MIN_SEVERITY (low|medium|high, default medium; unparseable = low), PHI_HOOK_DEADLINE_MS (default
//! 20000), PHI_HOOK_STATE_DIR (taint state; default $XDG_CACHE_HOME/phi-hook or ~/.cache/phi-hook; empty = taint
//! off), PHI_HOOK_LOG_ARGS (1 = the detection log keeps tool input argument values), config via Config::discover.
//!
//! Detection log (src/detlog.rs): every withhold, for every reason above, appends one value-free line to
//! `<state dir>/detections.jsonl`. Off along with taint when there is no state dir.
//!
//! Exempt directories (`exempt = [...]` in the USER-level config only, see `load_exempt`): a Read page of a file under
//! one passes even on a hit, logged as `exempt` and not tainted. Bash output is never exempt.

use crate::detlog::{self, Reason};
use crate::taint::{self, Taint};
use phi_hook::{Config, Report, Scanner, Severity};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

pub const STOP_AFTER: usize = 20; // enough matching lines to explain a withhold; the rest of a PHI-dense output isn't scanned
pub const MAX_SAVED_BYTES: u64 = 64 << 20; // Claude Code's saved-output cap; bigger = withheld unscanned
const MAX_LINES_SHOWN: usize = 10;
/// Structural strings that must survive replacement (an MCP block needs its `type`); `data` = base64 payloads (images),
/// not text: not scanned, left as is.
const KEEP: &[&str] = &["type", "mimeType", "data"];
const WITHHELD: &str = "[phi-hook: withheld]";
const TAINTED: &str = "an earlier output from a file these rows come from was withheld in this session (path taint)";
const CONTEXT: &str = "phi-hook replaced this tool output (possible PHI). Do not try to recover the values \
                       (re-reading, saved output files, other tools); use aggregates or ask the user.";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Bash,
    Read,
    Mcp,
}

enum Source {
    Text {
        label: &'static str,
        text: String,
        line_offset: usize,
    },
    File {
        label: &'static str,
        path: String,
    },
    /// Line 1 of a file whose rows reached the output without it (src/peek.rs). Best effort: unreadable = skipped.
    Header {
        path: PathBuf,
    },
}

pub struct Settings {
    pub floor: Severity,
    pub deadline: Duration,
    pub config: Result<Config, String>,
    /// where path taint and the detection log keep state (src/taint.rs, src/detlog.rs); None = both off
    pub state_dir: Option<PathBuf>,
    /// PHI_HOOK_LOG_ARGS=1: the detection log keeps tool input argument values, not just their names
    pub log_args: bool,
    /// canonical directories whose files a Read may show even on a hit (synthetic test data); see `load_exempt`
    pub exempt: Vec<PathBuf>,
}

impl Settings {
    pub fn from_env() -> Self {
        let floor = match std::env::var("PHI_HOOK_MIN_SEVERITY") {
            Ok(s) => Severity::parse(&s).unwrap_or(Severity::Low),
            Err(_) => Severity::Medium,
        };
        let deadline = std::env::var("PHI_HOOK_DEADLINE_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .map(Duration::from_millis)
            .unwrap_or(Duration::from_secs(20));
        let home = phi_hook::home_dir();
        let mut config = Config::discover(None);
        let exempt = match user_config_path(home.as_deref()) {
            Some(p) => load_exempt(&p, home.as_deref()).unwrap_or_else(|e| {
                // a broken exemption list fails closed, like any other config error
                config = Err(format!("{}: {e}", p.display()));
                vec![]
            }),
            None => vec![],
        };
        Settings {
            floor,
            deadline,
            config,
            state_dir: state_dir_from_env(),
            log_args: std::env::var("PHI_HOOK_LOG_ARGS").is_ok_and(|v| v == "1"),
            exempt,
        }
    }
}

/// The user-level config: $PHI_HOOK_CONFIG, else ~/.config/phi-hook/config.toml. Never the project's .phi-hook.toml:
/// that file sits in the agent's working tree, and an agent whose output was withheld must not be able to exempt it.
fn user_config_path(home: Option<&Path>) -> Option<PathBuf> {
    std::env::var_os("PHI_HOOK_CONFIG")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.map(|h| h.join(".config").join("phi-hook").join("config.toml")))
}

/// `exempt = ["~/src/my-tool/tests/fixtures", ...]`: absolute directories or files (`~/` or `~\` expanded),
/// canonicalised when they exist. A Read page of a file under one passes even on a hit, and is logged as `exempt`.
/// No file = no exemptions.
fn load_exempt(path: &Path, home: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    let Ok(src) = std::fs::read_to_string(path) else {
        return Ok(vec![]);
    };
    let t: toml::Table = src.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let Some(v) = t.get("exempt") else {
        return Ok(vec![]);
    };
    let arr = v.as_array().ok_or("exempt must be a list of directories")?;
    let mut out = Vec::new();
    for x in arr {
        let s = x.as_str().ok_or("exempt entries must be strings")?;
        let p = match (s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")), home) {
            (Some(rest), Some(h)) => h.join(rest),
            _ => PathBuf::from(s),
        };
        if !p.is_absolute() {
            return Err(format!(
                "exempt entries must be absolute paths (got a relative one, entry {})",
                out.len() + 1
            ));
        }
        let p = std::fs::canonicalize(&p).unwrap_or(p);
        if p.parent().is_none() {
            return Err("exempt must not list the root directory".into());
        }
        out.push(p);
    }
    Ok(out)
}

fn is_exempt(f: &Path, exempt: &[PathBuf]) -> bool {
    // only a path that resolves: a raw `fixtures/../elsewhere` would pass a component-wise prefix check
    std::fs::canonicalize(f).is_ok_and(|canon| exempt.iter().any(|d| canon.starts_with(d)))
}

/// PHI_HOOK_STATE_DIR (empty = taint off), else $XDG_CACHE_HOME/phi-hook, else (Windows) %LOCALAPPDATA%\phi-hook,
/// else ~/.cache/phi-hook.
pub(crate) fn state_dir_from_env() -> Option<PathBuf> {
    let var = |k: &str| std::env::var_os(k).filter(|d| !d.is_empty()).map(PathBuf::from);
    match std::env::var_os("PHI_HOOK_STATE_DIR") {
        Some(d) if d.is_empty() => None,
        Some(d) => Some(PathBuf::from(d)),
        None => var("XDG_CACHE_HOME")
            .or_else(|| if cfg!(windows) { var("LOCALAPPDATA") } else { None })
            .or_else(|| phi_hook::home_dir().map(|h| h.join(".cache")))
            .map(|d| d.join("phi-hook")),
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub exit: u8,
}

impl Outcome {
    fn allow() -> Self {
        Outcome {
            stdout: None,
            stderr: None,
            exit: 0,
        }
    }
}

pub fn run() -> i32 {
    // A panic message can quote the text being processed: never print it.
    std::panic::set_hook(Box::new(|_| {}));
    let mut raw = Vec::new();
    if std::io::stdin().read_to_end(&mut raw).is_err() {
        eprintln!("phi-hook: cannot read hook input");
        return 2;
    }
    let o = handle(&String::from_utf8_lossy(&raw), Settings::from_env());
    if let Some(s) = &o.stdout {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(s.as_bytes());
        let _ = out.flush();
    }
    if let Some(e) = &o.stderr {
        eprintln!("{e}");
    }
    o.exit as i32
}

pub fn handle(raw: &str, st: Settings) -> Outcome {
    let Ok(p) = serde_json::from_str::<Value>(raw) else {
        // Can't tell the event; exit 2 blocks where Claude Code allows it (Pre* events, prompts).
        return Outcome {
            stdout: None,
            stderr: Some("phi-hook: hook input is not JSON".into()),
            exit: 2,
        };
    };
    let ev = p.get("hook_event_name").and_then(Value::as_str).unwrap_or("");
    let tool = p.get("tool_name").and_then(Value::as_str).unwrap_or("");
    if ev != "PostToolUse" {
        return Outcome::allow();
    }
    let kind = match tool {
        "Bash" => Kind::Bash,
        "Read" => Kind::Read,
        t if t.starts_with("mcp__") => Kind::Mcp,
        _ => return Outcome::allow(),
    };
    let Some(resp) = p.get("tool_response") else {
        return Outcome::allow();
    };
    let input = p.get("tool_input").unwrap_or(&Value::Null);
    let cwd = p.get("cwd").and_then(Value::as_str);
    let paths = paths_of(kind, resp, input, cwd);
    let Some(sources) = plan(kind, resp, &paths) else {
        return Outcome::allow();
    };
    let session = p.get("session_id").and_then(Value::as_str);
    let mut taint = Taint::open(st.state_dir.as_deref(), session);
    // Read only: a page is exactly one file's text. A Bash command's sources are a best guess (`$(...)` and variables
    // are skipped), so an exempt file printed next to anything else must still be scanned and withheld.
    let exempt = kind == Kind::Read && !paths.rows.is_empty() && paths.rows.iter().all(|f| is_exempt(f, &st.exempt));
    let tainted = !exempt && paths.rows.iter().any(|f| taint.contains(f));
    let (state_dir, log_args) = (st.state_dir.clone(), st.log_args);
    let (found, marks) = verdict(kind, sources, paths, tainted, taint.keys().clone(), st);
    if !exempt {
        taint.mark(&marks);
    }
    match found {
        None => Outcome::allow(),
        Some(w) => {
            // an exempt file's hit is let through but still logged; a failed or late scan still withholds
            let let_through = exempt && w.reason == Reason::Hit;
            let det = detlog::Detection {
                event: ev,
                tool,
                session,
                reason: if let_through { Reason::Exempt } else { w.reason },
                source: w.source,
                hits: w.hits,
                truncated: w.truncated,
                response_bytes: resp.to_string().len(),
                input,
            };
            detlog::record(state_dir.as_deref(), &det, log_args);
            if let_through {
                return Outcome::allow();
            }
            Outcome {
                stdout: Some(render(kind, resp, &w.text)),
                stderr: None,
                exit: 0,
            }
        }
    }
}

/// Why an output is withheld: the text shown to the model, and the value-free facts for the detection log.
struct Withhold {
    text: String,
    reason: Reason,
    source: Option<&'static str>,
    hits: Vec<Value>,
    truncated: bool,
}

impl Withhold {
    fn plain(reason: Reason, text: String) -> Self {
        Withhold {
            text,
            reason,
            source: None,
            hits: vec![],
            truncated: false,
        }
    }
}

/// Files behind this event, for the header lookup and path taint.
#[derive(Default)]
struct Paths {
    /// files whose rows are in the output (Bash, only when it printed something) or the file a Read paged
    rows: Vec<PathBuf>,
    /// a Read page that starts past line 1 (its header is not in the content)
    read_past_line_1: bool,
    /// (files whose rows went in, files written from them): redirects, tee, cp, mv
    derived: Vec<(Vec<PathBuf>, Vec<PathBuf>)>,
}

fn paths_of(kind: Kind, resp: &Value, input: &Value, cwd: Option<&str>) -> Paths {
    match kind {
        Kind::Bash => {
            let Some(cmd) = input.get("command").and_then(Value::as_str) else {
                return Paths::default();
            };
            let home = phi_hook::home_dir();
            let f = crate::peek::flow(cmd, cwd.map(Path::new), home.as_deref());
            let printed = match resp {
                Value::String(s) => !s.trim().is_empty(),
                _ => ["stdout", "stderr"].iter().any(|k| {
                    resp.get(k)
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty())
                }),
            };
            Paths {
                rows: if printed { f.rows } else { vec![] },
                read_past_line_1: false,
                derived: f.derived,
            }
        }
        Kind::Read => {
            let f = resp.get("file");
            let content = f.and_then(|f| f.get("content")).and_then(Value::as_str).unwrap_or("");
            let path = f.and_then(|f| f.get("filePath")).and_then(Value::as_str);
            let start = f.and_then(|f| f.get("startLine")).and_then(Value::as_u64).unwrap_or(1);
            match path {
                Some(p) if !content.trim().is_empty() => Paths {
                    rows: vec![PathBuf::from(p)],
                    read_past_line_1: start > 1,
                    derived: vec![],
                },
                _ => Paths::default(),
            }
        }
        Kind::Mcp => Paths::default(),
    }
}

/// What to scan, or None for response types this hook doesn't handle (yet). Output first, then the headers of files
/// the output came from (a peek that skipped line 1 carries no labels of its own).
fn plan(kind: Kind, resp: &Value, paths: &Paths) -> Option<Vec<Source>> {
    if let Value::String(s) = resp {
        return Some(vec![Source::Text {
            label: "output",
            text: s.clone(),
            line_offset: 0,
        }]);
    }
    match kind {
        Kind::Bash => {
            let o = resp.as_object()?;
            let out = o.get("stdout").and_then(Value::as_str).unwrap_or("");
            let err = o.get("stderr").and_then(Value::as_str).unwrap_or("");
            let text = if err.is_empty() {
                out.to_string()
            } else {
                format!("{out}\n{err}")
            };
            let mut v = vec![Source::Text {
                label: "output",
                text,
                line_offset: 0,
            }];
            if let Some(path) = o
                .get("persistedOutputPath")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                v.push(Source::File {
                    label: "saved output",
                    path: path.to_string(),
                });
            }
            v.extend(paths.rows.iter().map(|path| Source::Header { path: path.clone() }));
            Some(v)
        }
        Kind::Read => {
            if resp.get("type").and_then(Value::as_str) != Some("text") {
                return None;
            }
            let f = resp.get("file")?;
            let content = f.get("content")?.as_str()?;
            let start = f.get("startLine").and_then(Value::as_u64).unwrap_or(1).max(1) as usize;
            let mut v = vec![Source::Text {
                label: "file",
                text: content.to_string(),
                line_offset: start - 1,
            }];
            if paths.read_past_line_1 {
                v.extend(paths.rows.iter().map(|path| Source::Header { path: path.clone() }));
            }
            Some(v)
        }
        Kind::Mcp => {
            let mut t = String::new();
            flatten(resp, None, &mut t);
            Some(vec![Source::Text {
                label: "result",
                text: t,
                line_offset: 0,
            }])
        }
    }
}

/// MCP results as scannable text: `text` strings raw (so line numbers match the block), other strings and numbers as
/// `key: value` so a label in a JSON key still meets its value (a label as the key, a number as the value).
fn flatten(v: &Value, key: Option<&str>, out: &mut String) {
    match v {
        Value::String(s) => match key {
            Some(k) if KEEP.contains(&k) => {}
            None | Some("text") => {
                out.push_str(s);
                out.push('\n');
            }
            Some(k) => {
                out.push_str(k);
                out.push_str(": ");
                out.push_str(s);
                out.push('\n');
            }
        },
        Value::Number(n) => {
            if let Some(k) = key.filter(|k| !KEEP.contains(k)) {
                out.push_str(&format!("{k}: {n}\n"));
            }
        }
        Value::Array(a) => a.iter().for_each(|x| flatten(x, key, out)),
        Value::Object(o) => o.iter().for_each(|(k, x)| flatten(x, Some(k), out)),
        _ => {}
    }
}

/// (None = clean / Some(reason) = withhold, paths to taint). Runs on a thread so a slow scan withholds instead of
/// timing out; a failed or late scan taints nothing.
fn verdict(
    kind: Kind,
    sources: Vec<Source>,
    paths: Paths,
    tainted: bool,
    known: HashSet<u64>,
    st: Settings,
) -> (Option<Withhold>, Vec<PathBuf>) {
    let (tx, rx) = mpsc::channel();
    let (floor, cfg) = (st.floor, st.config);
    std::thread::spawn(move || {
        let run = || -> Result<(Option<Withhold>, Vec<PathBuf>), (Reason, String)> {
            let cfg = cfg.map_err(|e| (Reason::Error, format!("config error: {e}")))?;
            let sc = Scanner::new(&cfg).map_err(|e| (Reason::Error, e))?;
            let found = if tainted {
                Some(Withhold::plain(Reason::Taint, TAINTED.to_string()))
            } else {
                scan_sources(&sources, &sc, floor)?
            };
            let marks = taint_marks(kind, &sc, floor, found.is_some(), &paths, &known);
            Ok((found, marks))
        };
        let _ = tx.send(run());
    });
    let fail = |reason, text: String| (Some(Withhold::plain(reason, text)), vec![]);
    match rx.recv_timeout(st.deadline) {
        Ok(Ok(found)) => found,
        Ok(Err((reason, e))) => fail(
            reason,
            format!("phi-hook could not scan it ({e}); withheld (fail closed)"),
        ),
        Err(RecvTimeoutError::Timeout) => fail(
            Reason::Timeout,
            format!(
                "scan did not finish within {} ms; withheld (fail closed)",
                st.deadline.as_millis()
            ),
        ),
        Err(RecvTimeoutError::Disconnected) => {
            fail(Reason::Error, "phi-hook internal error; withheld (fail closed)".into())
        }
    }
}

fn scan_sources(sources: &[Source], sc: &Scanner, floor: Severity) -> Result<Option<Withhold>, (Reason, String)> {
    for s in sources {
        let (label, rep, off) = match s {
            Source::Text {
                label,
                text,
                line_offset,
            } => (
                *label,
                sc.scan(text, floor, MAX_LINES_SHOWN, Some(STOP_AFTER)),
                *line_offset,
            ),
            Source::File { label, path } => {
                let text = read_saved(path)?;
                (*label, sc.scan(&text, floor, MAX_LINES_SHOWN, Some(STOP_AFTER)), 0)
            }
            Source::Header { path } => {
                let Some(line) = crate::peek::first_line(path) else {
                    continue;
                };
                (
                    "header row of a file this output comes from",
                    sc.scan(&line, floor, MAX_LINES_SHOWN, Some(STOP_AFTER)),
                    0,
                )
            }
        };
        if !rep.hits.is_empty() {
            let hits = rep
                .hits
                .values()
                .map(|h| {
                    let lines: Vec<usize> = h.lines.iter().map(|n| n + off).collect();
                    json!({"rule": h.rule, "severity": h.severity.as_str(), "count": h.count, "lines": lines})
                })
                .collect();
            return Ok(Some(Withhold {
                text: summary(label, &rep, off),
                reason: Reason::Hit,
                source: Some(label),
                hits,
                truncated: rep.truncated,
            }));
        }
    }
    Ok(None)
}

/// Which paths to taint after this call.
/// - Withheld Read: the paged file. Withheld Bash: each file the rows came from whose own header or content has a hit
///   (a clean file printed next to a PHI one is not tainted).
/// - Derived files (redirect, tee, cp, mv): tainted when a source is tainted, was just marked, or has a PHI header.
fn taint_marks(
    kind: Kind,
    sc: &Scanner,
    floor: Severity,
    withheld: bool,
    paths: &Paths,
    known: &HashSet<u64>,
) -> Vec<PathBuf> {
    let header_hit =
        |f: &Path| crate::peek::first_line(f).is_some_and(|l| !sc.scan(&l, floor, 1, Some(1)).hits.is_empty());
    let content_hit = |f: &Path| {
        std::fs::metadata(f).is_ok_and(|m| m.is_file() && m.len() <= MAX_SAVED_BYTES)
            && std::fs::read(f).is_ok_and(|b| !sc.scan(&String::from_utf8_lossy(&b), floor, 1, Some(1)).hits.is_empty())
    };
    let mut marks: Vec<PathBuf> = Vec::new();
    if withheld {
        match kind {
            Kind::Read => marks.extend(paths.rows.iter().cloned()),
            Kind::Bash => marks.extend(
                paths
                    .rows
                    .iter()
                    .filter(|f| known.contains(&taint::key(f)) || header_hit(f) || content_hit(f))
                    .cloned(),
            ),
            Kind::Mcp => {}
        }
    }
    for (srcs, outs) in &paths.derived {
        if srcs
            .iter()
            .any(|s| known.contains(&taint::key(s)) || marks.contains(s) || header_hit(s))
        {
            marks.extend(outs.iter().cloned());
        }
    }
    marks
}

fn read_saved(path: &str) -> Result<String, (Reason, String)> {
    let unreadable = |e: std::io::Error| (Reason::Error, format!("saved output unreadable: {:?}", e.kind()));
    let meta = std::fs::metadata(path).map_err(unreadable)?;
    if meta.len() > MAX_SAVED_BYTES {
        return Err((
            Reason::Oversize,
            format!("saved output over {} MiB", MAX_SAVED_BYTES >> 20),
        ));
    }
    let raw = std::fs::read(path).map_err(unreadable)?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn summary(label: &str, rep: &Report, off: usize) -> String {
    let mut hits: Vec<_> = rep.hits.values().collect();
    hits.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.rule.cmp(&b.rule)));
    let parts: Vec<String> = hits
        .iter()
        .map(|h| {
            let l: Vec<String> = h.lines.iter().map(|n| (n + off).to_string()).collect();
            format!("{} x{} (lines {})", h.rule, h.count, l.join(","))
        })
        .collect();
    let mut s = format!("{label}: {}", parts.join("; "));
    if rep.truncated {
        s.push_str(&format!(" [first {STOP_AFTER} matching lines only]"));
    }
    s
}

fn render(kind: Kind, resp: &Value, reason: &str) -> String {
    let what = match kind {
        Kind::Bash => "command's output",
        Kind::Read => "file page",
        Kind::Mcp => "tool result",
    };
    let msg = format!(
        "[phi-hook withheld this {what}: possible PHI. {reason}. Matched text is not shown. \
         Work with aggregates only (counts, column names), or ask the user.]"
    );
    let replaced = match (resp, kind) {
        (Value::String(_), _) => json!(msg),
        (_, Kind::Bash) => {
            let mut r = resp.clone();
            if let Some(o) = r.as_object_mut() {
                o.insert("stdout".into(), json!(msg));
                if o.contains_key("stderr") {
                    o.insert("stderr".into(), json!(""));
                }
                if o.contains_key("persistedOutputPath") {
                    o.insert("persistedOutputPath".into(), json!(WITHHELD));
                }
            }
            r
        }
        (_, Kind::Read) => {
            let mut r = resp.clone();
            if let Some(f) = r.get_mut("file").and_then(Value::as_object_mut) {
                f.insert("content".into(), json!(msg));
            }
            r
        }
        (_, Kind::Mcp) => {
            let mut r = resp.clone();
            let mut first = true;
            blank(&mut r, None, &msg, &mut first);
            if first {
                // no string to carry the report (the hit was in a number): send a plain text block instead
                r = json!([{"type": "text", "text": msg}]);
            }
            r
        }
    };
    let mut h = json!({"hookEventName": "PostToolUse", "updatedToolOutput": replaced, "additionalContext": CONTEXT});
    if kind == Kind::Mcp {
        h["updatedMCPToolOutput"] = h["updatedToolOutput"].clone();
    }
    json!({"hookSpecificOutput": h}).to_string()
}

/// Mirror `flatten`: the first scanned string carries the report, the others become "", keyed numbers become 0.
fn blank(v: &mut Value, key: Option<&str>, msg: &str, first: &mut bool) {
    let keep = key.is_some_and(|k| KEEP.contains(&k));
    match v {
        Value::String(s) if !keep => {
            if *first {
                *s = msg.to_string();
                *first = false;
            } else {
                s.clear();
            }
        }
        Value::Number(_) if !keep && key.is_some() => *v = json!(0),
        Value::Array(a) => a.iter_mut().for_each(|x| blank(x, key, msg, first)),
        Value::Object(o) => o.iter_mut().for_each(|(k, x)| blank(x, Some(k.as_str()), msg, first)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{fx, fx_list};

    /// A big output that sends every line through the full rule regexes: a zero deadline cannot lose the race to it.
    fn slow() -> String {
        format!("{}\n", fx("slow_line")).repeat(200_000)
    }

    fn st() -> Settings {
        Settings {
            floor: Severity::Medium,
            deadline: Duration::from_secs(10),
            config: Ok(Config::default()),
            state_dir: None,
            log_args: false,
            exempt: vec![],
        }
    }

    fn post(tool: &str, resp: Value) -> String {
        json!({"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": {}, "tool_response": resp,
               "session_id": "s", "cwd": "/x"})
        .to_string()
    }

    /// Run the hook; assert no synthetic secret appears anywhere in what it prints. Returns the parsed output.
    fn run_ok(input: &str, s: Settings) -> Option<Value> {
        let o = handle(input, s);
        assert_eq!(o.exit, 0);
        let out = o.stdout?;
        for sec in fx_list("secrets") {
            assert!(!out.contains(sec), "hook output leaked {sec}: {out}");
        }
        Some(serde_json::from_str(&out).unwrap())
    }

    fn updated(v: &Value) -> &Value {
        &v["hookSpecificOutput"]["updatedToolOutput"]
    }

    fn bash(stdout: &str, stderr: &str) -> Value {
        json!({"stdout": stdout, "stderr": stderr, "interrupted": true, "isImage": false, "noOutputExpected": false})
    }

    #[test]
    fn bash_clean_passes() {
        assert!(run_ok(&post("Bash", bash("po,qty\n1,2\n", "")), st()).is_none());
    }

    /// A data dir with a PHI-labelled CSV and a purchasing CSV (synthetic). Rows hold no labels, only values.
    fn data_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("phi-hook-hdr-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("cases.csv"), format!("{}\n{ROW}", fx("table_header"))).unwrap();
        std::fs::write(d.join("po.csv"), "po_number,vendor,qty\n1234567,Acme,3\n").unwrap();
        d
    }

    fn bash_cmd(cmd: &str, cwd: &std::path::Path, stdout: &str) -> String {
        json!({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": cmd},
               "tool_response": bash(stdout, ""), "session_id": "s", "cwd": cwd.to_str().unwrap()})
        .to_string()
    }

    const ROW: &str = "1234567,\"Doe, Jane\",01/02/1990,CABG\n";

    #[test]
    fn header_lookup_withholds_rows_of_a_labelled_file() {
        let d = data_dir("a");
        for cmd in [
            "tail -n 1 cases.csv",
            "grep CABG cases.csv | head",
            "sed -n '2p' < cases.csv",
        ] {
            let v = run_ok(&bash_cmd(cmd, &d, ROW), st()).unwrap_or_else(|| panic!("not withheld: {cmd}"));
            let s = updated(&v)["stdout"].as_str().unwrap().to_string();
            assert!(s.contains("header row of a file this output comes from: "), "{s}");
            assert!(s.contains("(lines 1)"), "{s}");
            assert!(
                !s.contains("cases.csv") && !s.contains(fx("table_header_column")),
                "path or header echoed: {s}"
            );
        }
    }

    #[test]
    fn header_lookup_leaves_counts_clean_files_and_empty_output_alone() {
        let d = data_dir("b");
        assert!(run_ok(&bash_cmd("grep CABG cases.csv | wc -l", &d, "1\n"), st()).is_none());
        assert!(run_ok(&bash_cmd("tail -n 1 po.csv", &d, "1234567,Acme,3\n"), st()).is_none());
        assert!(run_ok(&bash_cmd("tail -n 1 cases.csv > /dev/null", &d, ""), st()).is_none());
        assert!(run_ok(&bash_cmd("tail -n 1 missing.csv", &d, ROW), st()).is_none());
    }

    #[test]
    fn read_page_past_line_1_checks_the_header() {
        let d = data_dir("c");
        let page = |start: u64| {
            json!({"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": {},
                   "tool_response": {"type": "text", "file": {"filePath": d.join("cases.csv").to_str().unwrap(),
                     "content": ROW, "numLines": 1, "startLine": start, "totalLines": 2}}, "cwd": "/"})
            .to_string()
        };
        let v = run_ok(&page(2), st()).unwrap();
        let s = updated(&v)["file"]["content"].as_str().unwrap();
        assert!(s.contains("header row of a file this output comes from"), "{s}");
        // page 1 carries its own header and is judged on content alone (this row has no label: passes)
        assert!(run_ok(&page(1), st()).is_none());
    }

    // ---------- path taint: several calls in one session, state in a temp dir ----------

    fn st_taint(state: &std::path::Path) -> Settings {
        Settings {
            state_dir: Some(state.to_path_buf()),
            ..st()
        }
    }

    /// Run `cmd` for real in `cwd` (so derived files exist), then hand its stdout to the hook as session `sid`.
    fn step(cmd: &str, cwd: &std::path::Path, sid: &str, state: &std::path::Path) -> Option<Value> {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .current_dir(cwd)
            .output()
            .unwrap();
        let ev = json!({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": cmd},
                        "tool_response": bash(&String::from_utf8_lossy(&out.stdout), ""), "session_id": sid,
                        "cwd": cwd.to_str().unwrap()});
        run_ok(&ev.to_string(), st_taint(state))
    }

    fn withheld_by_taint(v: Option<Value>) -> bool {
        v.is_some_and(|v| updated(&v)["stdout"].as_str().unwrap().contains("(path taint)"))
    }

    #[test]
    fn taint_follows_derived_and_copied_files() {
        let d = data_dir("t1");
        let state = d.join("state");
        // the redirect prints nothing (allowed) but taints rows.csv: its source has a PHI header
        assert!(step("tail -n +2 cases.csv > rows.csv", &d, "s1", &state).is_none());
        assert!(withheld_by_taint(step("head -n 1 rows.csv", &d, "s1", &state)));
        assert!(step("cp rows.csv backup.txt", &d, "s1", &state).is_none());
        assert!(withheld_by_taint(step("cat backup.txt", &d, "s1", &state)));
        assert!(step("mv backup.txt moved.txt", &d, "s1", &state).is_none());
        assert!(withheld_by_taint(step("cat moved.txt", &d, "s1", &state)));
        // another session never saw any of it
        assert!(step("head -n 1 rows.csv", &d, "s2", &state).is_none());
        // purchasing rows derived the same way stay clean
        assert!(step("tail -n +2 po.csv > po_rows.csv", &d, "s1", &state).is_none());
        assert!(step("cat po_rows.csv", &d, "s1", &state).is_none());
        // a count derived from the PHI file is not tainted
        assert!(step("grep -c CABG cases.csv > n.txt", &d, "s1", &state).is_none());
        assert!(step("cat n.txt", &d, "s1", &state).is_none());
    }

    #[test]
    fn taint_covers_labels_past_line_1_and_spares_clean_neighbours() {
        let d = data_dir("t2");
        let state = d.join("state");
        let report = format!(
            "Weekly export\nGenerated by job 42\n\n{}\n{ROW}{ROW}",
            fx("table_header_short")
        );
        std::fs::write(d.join("report.txt"), report).unwrap();
        // a full view is withheld by content (label on line 4); the slice after it has no label of its own
        assert!(step("tail -n 1 report.txt", &d, "s3", &state).is_none());
        assert!(step("cat report.txt po.csv", &d, "s3", &state).is_some());
        assert!(withheld_by_taint(step("tail -n 1 report.txt", &d, "s3", &state)));
        // po.csv was printed in the same withheld output but holds no PHI: not tainted
        assert!(step("tail -n 1 po.csv", &d, "s3", &state).is_none());
    }

    #[test]
    fn taint_off_without_state_dir_or_session() {
        let d = data_dir("t3");
        assert!(step("tail -n +2 cases.csv > rows.csv", &d, "s", &d.join("st")).is_none());
        let no_session = json!({"hook_event_name": "PostToolUse", "tool_name": "Bash",
            "tool_input": {"command": "cat rows.csv"}, "tool_response": bash(ROW, ""), "cwd": d.to_str().unwrap()});
        assert!(run_ok(&no_session.to_string(), st_taint(&d.join("st"))).is_none());
        let with_session = no_session.as_object().unwrap().clone();
        let mut ev = Value::Object(with_session);
        ev["session_id"] = json!("s");
        assert!(run_ok(&ev.to_string(), st()).is_none()); // st(): no state dir
        assert!(run_ok(&ev.to_string(), st_taint(&d.join("st"))).is_some());
    }

    #[test]
    fn bash_hit_mirrors_shape_and_hides_values() {
        let out = format!("ok\n{}\n", fx("id_line"));
        let v = run_ok(&post("Bash", bash(&out, fx("national_id_line"))), st()).unwrap();
        let u = updated(&v);
        let s = u["stdout"].as_str().unwrap();
        assert!(s.contains(&format!("{} x1 (lines 2)", fx("rule_id_value"))), "{s}");
        assert!(s.contains(fx("rule_national_id")), "{s}");
        assert_eq!(u["stderr"], "");
        assert_eq!(u["interrupted"], true);
        assert_eq!(u["isImage"], false);
        assert_eq!(u["noOutputExpected"], false);
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        assert!(v["hookSpecificOutput"].get("updatedMCPToolOutput").is_none());
    }

    #[test]
    fn bash_saved_output_is_scanned_and_path_withheld() {
        let dir = std::env::temp_dir().join(format!("phi-hook-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("saved-output.txt");
        let body = format!("{}\n{}\n", "x".repeat(40_000), fx("person_line"));
        std::fs::write(&path, &body).unwrap();
        let p = path.to_str().unwrap();
        let mut r = bash(&body[..30_000], "");
        r["persistedOutputPath"] = json!(p);
        r["persistedOutputSize"] = json!(body.len());
        let v = run_ok(&post("Bash", r), st()).unwrap();
        let u = updated(&v);
        assert!(
            u["stdout"]
                .as_str()
                .unwrap()
                .contains(&format!("saved output: {} x1 (lines 2)", fx("rule_person_value")))
        );
        assert_eq!(u["persistedOutputPath"], WITHHELD);
        assert_eq!(u["persistedOutputSize"], body.len());
        assert!(!v.to_string().contains(p), "path leaked");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_saved_output_missing_fails_closed() {
        let mut r = bash("fine\n", "");
        r["persistedOutputPath"] = json!("/nonexistent/phi-hook/saved.txt");
        let v = run_ok(&post("Bash", r), st()).unwrap();
        assert!(updated(&v)["stdout"].as_str().unwrap().contains("fail closed"));
    }

    #[test]
    fn read_page_replaced_with_file_line_numbers() {
        let r = json!({"type": "text", "file": {"filePath": "/x/a.txt", "content": format!("a\n{}\n", fx("id_line")), "numLines": 2,
                       "startLine": 41, "totalLines": 99}});
        let v = run_ok(&post("Read", r), st()).unwrap();
        let u = updated(&v);
        assert!(u["file"]["content"].as_str().unwrap().contains("(lines 42)"));
        assert_eq!(u["type"], "text");
        assert_eq!(u["file"]["filePath"], "/x/a.txt");
        assert_eq!(u["file"]["startLine"], 41);
    }

    #[test]
    fn read_non_text_passes_through() {
        let r = json!({"type": "image", "file": {"base64": fx("id_line"), "type": "image/png"}});
        assert!(run_ok(&post("Read", r), st()).is_none());
    }

    #[test]
    fn mcp_text_blocks_replaced_both_fields() {
        let r = json!([{"type": "text", "text": "rows: 3"}, {"type": "text", "text": fx("birth_line")}]);
        let v = run_ok(&post("mcp__lake__query", r), st()).unwrap();
        let h = &v["hookSpecificOutput"];
        assert_eq!(h["updatedToolOutput"], h["updatedMCPToolOutput"]);
        let u = updated(&v);
        assert_eq!(u[0]["type"], "text");
        assert_eq!(u[1]["type"], "text");
        assert!(
            u[0]["text"]
                .as_str()
                .unwrap()
                .contains(&format!("{} x1 (lines 2)", fx("rule_birth_value")))
        );
        assert_eq!(u[1]["text"], "");
    }

    #[test]
    fn mcp_label_in_json_key_meets_numeric_value() {
        let key = fx("id_key");
        let r = json!({"rows": [{key: 1234567, "qty": 2}], "note": "x"});
        let v = run_ok(&post("mcp__db__sql", r), st()).unwrap();
        let u = updated(&v);
        assert_eq!(u["rows"][0][key], 0);
        assert!(u["note"].as_str().unwrap().contains(fx("rule_id_value")));
    }

    #[test]
    fn mcp_image_data_kept() {
        let r = json!([{"type": "image", "data": "aGVsbG8=", "mimeType": "image/png"}, {"type": "text", "text": fx("id_line")}]);
        let v = run_ok(&post("mcp__x__y", r), st()).unwrap();
        let u = updated(&v);
        assert_eq!(u[0]["data"], "aGVsbG8=");
        assert_eq!(u[0]["mimeType"], "image/png");
    }

    #[test]
    fn failed_call_string_response() {
        let v = run_ok(
            &post("Bash", json!(format!("Error: {} not found", fx("id_line")))),
            st(),
        )
        .unwrap();
        assert!(updated(&v).as_str().unwrap().starts_with("[phi-hook withheld"));
    }

    #[test]
    fn other_events_and_tools_pass() {
        let p = json!({"hook_event_name": "UserPromptSubmit", "prompt": fx("id_line")}).to_string();
        assert!(run_ok(&p, st()).is_none());
        assert!(run_ok(&post("Write", json!({"content": fx("id_line")})), st()).is_none());
        let pre =
            json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}).to_string();
        assert!(run_ok(&pre, st()).is_none());
    }

    #[test]
    fn malformed_input_exits_2() {
        let o = handle("{not json", st());
        assert_eq!(o.exit, 2);
        assert!(o.stdout.is_none());
    }

    #[test]
    fn config_error_fails_closed() {
        let s = Settings {
            config: Err("bad toml".into()),
            ..st()
        };
        let v = run_ok(&post("Bash", bash("clean\n", "")), s).unwrap();
        assert!(updated(&v)["stdout"].as_str().unwrap().contains("config error"));
    }

    #[test]
    fn deadline_fails_closed() {
        let s = Settings {
            deadline: Duration::ZERO,
            ..st()
        };
        let v = run_ok(&post("Bash", bash(&slow(), "")), s).unwrap();
        assert!(updated(&v)["stdout"].as_str().unwrap().contains("did not finish"));
    }

    #[test]
    fn severity_floor_respected() {
        assert!(run_ok(&post("Bash", bash("contact: a.b@example.com\n", "")), st()).is_none());
        let low = Settings {
            floor: Severity::Low,
            ..st()
        };
        assert!(run_ok(&post("Bash", bash("contact: a.b@example.com\n", "")), low).is_some());
    }

    // ---------- detection log: one value-free line per withhold, every reason ----------

    fn st_log(state: &std::path::Path) -> Settings {
        Settings {
            state_dir: Some(state.to_path_buf()),
            ..st()
        }
    }

    fn log_of(state: &std::path::Path) -> (String, Vec<Value>) {
        let raw = std::fs::read_to_string(crate::detlog::path(state)).unwrap_or_default();
        let recs = raw.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        (raw, recs)
    }

    fn fresh_state(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("phi-hook-log-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// No matched text and no text near it: none of the synthetic values, none of the data row.
    fn assert_value_free(raw: &str) {
        for sec in fx_list("secrets") {
            assert!(!raw.contains(sec), "log leaked {sec}");
        }
        assert!(!raw.contains("Doe"), "log leaked row text");
    }

    #[test]
    fn log_hit_and_taint_with_rules_counts_and_lines() {
        let d = data_dir("log");
        let state = d.join("state-log");
        let _ = std::fs::remove_dir_all(&state);
        assert!(step("cat po.csv", &d, "sess-log", &state).is_none());
        assert!(log_of(&state).1.is_empty(), "a clean output logs nothing");
        assert!(step("cat cases.csv", &d, "sess-log", &state).is_some());
        assert!(withheld_by_taint(step("cat cases.csv", &d, "sess-log", &state)));
        let (raw, recs) = log_of(&state);
        assert_value_free(&raw);
        assert_eq!(recs.len(), 2);
        let (hit, taint) = (&recs[0], &recs[1]);
        assert_eq!(hit["reason"], "hit");
        assert_eq!(hit["event"], "PostToolUse");
        assert_eq!(hit["tool"], "Bash");
        assert_eq!(hit["session"], "sess-log");
        assert_eq!(hit["source"], "output");
        assert_eq!(hit["arg_keys"], json!(["command"]));
        assert!(hit.get("args").is_none(), "arguments are off by default");
        let h = hit["hits"].as_array().unwrap();
        assert!(!h.is_empty());
        for x in h {
            assert!(x["rule"].is_string() && x["severity"].is_string());
            assert!(x["count"].as_u64().unwrap() >= 1 && !x["lines"].as_array().unwrap().is_empty());
        }
        assert!(hit["response_bytes"].as_u64().unwrap() > 0);
        assert_eq!(taint["reason"], "taint");
        assert!(taint.get("hits").is_none());
    }

    #[test]
    fn log_args_only_when_asked() {
        let d = data_dir("logargs");
        let state = d.join("state-args");
        let _ = std::fs::remove_dir_all(&state);
        let ev = bash_cmd(
            "cat cases.csv",
            &d,
            &std::fs::read_to_string(d.join("cases.csv")).unwrap(),
        );
        let s = Settings {
            log_args: true,
            ..st_log(&state)
        };
        assert!(run_ok(&ev, s).is_some());
        let (_, recs) = log_of(&state);
        assert_eq!(recs[0]["args"]["command"], "cat cases.csv");
    }

    #[test]
    fn log_timeout() {
        let state = fresh_state("timeout");
        let s = Settings {
            deadline: Duration::ZERO,
            ..st_log(&state)
        };
        assert!(run_ok(&post("Bash", bash(&slow(), "")), s).is_some());
        let (_, recs) = log_of(&state);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0]["reason"], "timeout");
    }

    #[test]
    fn log_scan_errors() {
        let state = fresh_state("error");
        let s = Settings {
            config: Err("bad toml".into()),
            ..st_log(&state)
        };
        assert!(run_ok(&post("Bash", bash("clean\n", "")), s).is_some());
        let mut r = bash("clean\n", "");
        r["persistedOutputPath"] = json!(state.join("no-such-saved-output.txt").to_str().unwrap());
        assert!(run_ok(&post("Bash", r), st_log(&state)).is_some());
        let (raw, recs) = log_of(&state);
        assert_eq!(recs.len(), 2);
        assert!(recs.iter().all(|r| r["reason"] == "error"));
        assert!(!raw.contains("bad toml"), "error detail stays out of the log");
    }

    #[test]
    fn log_oversize_saved_output() {
        let state = fresh_state("oversize");
        std::fs::create_dir_all(&state).unwrap();
        let big = state.join("saved.txt");
        // sparse: the length is over the cap without writing 64 MiB
        std::fs::File::create(&big)
            .unwrap()
            .set_len(MAX_SAVED_BYTES + 1)
            .unwrap();
        let mut r = bash("clean\n", "");
        r["persistedOutputPath"] = json!(big.to_str().unwrap());
        let v = run_ok(&post("Bash", r), st_log(&state)).unwrap();
        assert!(updated(&v)["stdout"].as_str().unwrap().contains("fail closed"));
        let (_, recs) = log_of(&state);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0]["reason"], "oversize");
    }

    #[test]
    fn log_off_without_state_dir() {
        // st() has no state dir: a withhold still happens and nothing is written
        let s = Settings {
            deadline: Duration::ZERO,
            ..st()
        };
        assert!(run_ok(&post("Bash", bash(&slow(), "")), s).is_some());
    }

    // ---------- path-list exemption: Read pages of files under a user-listed directory ----------

    fn read_ev(path: &std::path::Path, sid: &str) -> String {
        let content = std::fs::read_to_string(path).unwrap();
        let n = content.lines().count();
        json!({"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": {"file_path": path.to_str().unwrap()},
               "tool_response": {"type": "text", "file": {"filePath": path.to_str().unwrap(), "content": content,
               "numLines": n, "startLine": 1, "totalLines": n}}, "session_id": sid, "cwd": "/"})
        .to_string()
    }

    fn st_exempt(state: &std::path::Path, dirs: &[&std::path::Path]) -> Settings {
        Settings {
            exempt: dirs.iter().map(|d| std::fs::canonicalize(d).unwrap()).collect(),
            ..st_log(state)
        }
    }

    /// A labelled file copied into `fixtures/` and into a sibling `fixtures2/` (must not match the prefix).
    fn exempt_dirs(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let d = data_dir(tag);
        for sub in ["fixtures", "fixtures2"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
            std::fs::copy(d.join("cases.csv"), d.join(sub).join("cases.csv")).unwrap();
        }
        let state = d.join("state-exempt");
        let _ = std::fs::remove_dir_all(&state);
        (d.clone(), d.join("fixtures"), state)
    }

    #[test]
    fn exempt_read_passes_is_logged_and_not_tainted() {
        let (d, fxd, state) = exempt_dirs("ex1");
        let f = fxd.join("cases.csv");
        assert!(run_ok(&read_ev(&f, "sx"), st_exempt(&state, &[&fxd])).is_none());
        let (raw, recs) = log_of(&state);
        assert_value_free(&raw);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0]["reason"], "exempt");
        assert!(!recs[0]["hits"].as_array().unwrap().is_empty());
        assert!(!Taint::open(Some(&state), Some("sx")).contains(&f));
        // a single file can be listed too
        assert!(
            run_ok(
                &read_ev(&d.join("cases.csv"), "sf"),
                st_exempt(&state, &[&d.join("cases.csv")])
            )
            .is_none()
        );
        // the same content outside the listed dir, or in a sibling that shares the prefix string, is withheld
        assert!(run_ok(&read_ev(&d.join("cases.csv"), "sx"), st_exempt(&state, &[&fxd])).is_some());
        assert!(
            run_ok(
                &read_ev(&d.join("fixtures2/cases.csv"), "sx"),
                st_exempt(&state, &[&fxd])
            )
            .is_some()
        );
    }

    #[test]
    fn exempt_is_read_only_and_still_fails_closed() {
        let (_, fxd, state) = exempt_dirs("ex2");
        // Bash: which files the output came from is a best guess, so no exemption
        let rows = std::fs::read_to_string(fxd.join("cases.csv")).unwrap();
        let ev = bash_cmd("cat fixtures/cases.csv", fxd.parent().unwrap(), &rows);
        assert!(run_ok(&ev, st_exempt(&state, &[&fxd])).is_some());
        let s = Settings {
            deadline: Duration::ZERO,
            ..st_exempt(&state, &[&fxd])
        };
        // a slow page (the race a zero deadline must not lose), exempt dir or not, still fails closed
        std::fs::write(fxd.join("slow.txt"), slow()).unwrap();
        assert!(run_ok(&read_ev(&fxd.join("slow.txt"), "sz"), s).is_some());
    }

    #[test]
    fn exempt_list_parsing() {
        let d = std::env::temp_dir().join(format!("phi-hook-exempt-cfg-{}", std::process::id()));
        std::fs::create_dir_all(d.join("fx")).unwrap();
        let cfg = d.join("config.toml");
        let home = d.as_path();
        assert_eq!(load_exempt(&cfg, Some(home)), Ok(vec![]), "no file = no exemptions");
        // an absolute path on this platform that does not exist (Windows needs a drive): kept as written
        let missing = d.join("nonexistent-phi-hook-dir");
        // TOML literal strings ('...') so a Windows path's backslashes are not escapes
        std::fs::write(&cfg, format!("exempt = ['~/fx', '{}', '~\\fx']\n", missing.display())).unwrap();
        let got = load_exempt(&cfg, Some(home)).unwrap();
        assert_eq!(got[0], std::fs::canonicalize(d.join("fx")).unwrap());
        assert_eq!(got[1], missing);
        assert_eq!(got[2], got[0], "~\\ expands like ~/");
        std::fs::write(&cfg, "exempt = [\"fx\"]\n").unwrap();
        assert!(load_exempt(&cfg, Some(home)).is_err(), "relative paths are refused");
        std::fs::write(&cfg, "exempt = \"~/fx\"\n").unwrap();
        assert!(load_exempt(&cfg, Some(home)).is_err());
        std::fs::write(&cfg, "exempt = [\"/\"]\n").unwrap();
        assert!(
            load_exempt(&cfg, Some(home)).is_err(),
            "the root would exempt everything"
        );
    }
}
