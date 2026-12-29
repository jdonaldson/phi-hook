//! `phi-hook detections`: summarise the detection log (src/detlog.rs) by reason, tool, rule, source and day.
//!
//! Rule names are what the hook matches on (a label's own keyword trips it), so a summary that printed them would be
//! withheld whenever an agent runs it. By default each printed name is scanned first, and one that would trip is shown
//! as `#n`, its 1-based position in `phi-hook specs` under the same config, keeping its family (`label:#n`) when the
//! family itself passes. The finished summary is scanned once more before it is printed. `--names` prints raw names,
//! for a person at a terminal.
//!
//!   phi-hook detections [--file F]... [--since YYYY-MM-DD] [--names] [--json] [--config F]
//!
//! Default files: `<state dir>/detections.jsonl.1` then `detections.jsonl`. Unparseable lines are counted, not shown.

use phi_hook::{Config, Scanner, Severity};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

pub struct Opts {
    pub files: Vec<PathBuf>,
    pub since: Option<String>,
    pub names: bool,
    pub json: bool,
}

/// Rule names as printed: raw with --names; otherwise only when they pass the scanner on their own.
struct Namer {
    sc: Scanner,
    index: HashMap<String, usize>,
    raw: bool,
}

impl Namer {
    fn new(cfg: &Config, raw: bool) -> Result<Self, String> {
        let index = Scanner::specs(cfg)
            .into_iter()
            .enumerate()
            .map(|(i, s)| (s.name, i + 1))
            .collect();
        Ok(Namer {
            sc: Scanner::new(cfg)?,
            index,
            raw,
        })
    }

    fn trips(&self, s: &str) -> bool {
        !self.sc.scan(s, Severity::Low, 1, Some(1)).hits.is_empty()
    }

    fn show(&self, name: &str) -> String {
        if self.raw || !self.trips(name) {
            return name.to_string();
        }
        let id = self.index.get(name).map_or("#?".to_string(), |n| format!("#{n}"));
        match name.split_once(':') {
            Some((family, _)) if !self.trips(family) => format!("{family}:{id}"),
            _ => id,
        }
    }
}

#[derive(Default)]
struct Tally {
    records: usize,
    bad_lines: usize,
    exempt: usize,
    sessions: BTreeSet<String>,
    first: Option<String>,
    last: Option<String>,
    reason: BTreeMap<String, usize>,
    tool: BTreeMap<String, usize>,
    source: BTreeMap<String, usize>,
    day: BTreeMap<String, usize>,
    /// rule -> (outputs, matching lines, highest severity seen)
    rule: BTreeMap<String, (usize, usize, String)>,
}

fn sev_rank(s: &str) -> u8 {
    Severity::parse(s).map_or(0, |s| s as u8)
}

fn tally(texts: &[String], since: Option<&str>) -> Tally {
    let mut t = Tally::default();
    for line in texts.iter().flat_map(|s| s.lines()).filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            t.bad_lines += 1;
            continue;
        };
        let ts = v["ts"].as_str().unwrap_or("").to_string();
        if since.is_some_and(|s| ts.as_str() < s) {
            continue;
        }
        t.records += 1;
        let s = |k: &str| v[k].as_str().unwrap_or("?").to_string();
        if s("reason") == "exempt" {
            t.exempt += 1;
        }
        if let Some(sid) = v["session"].as_str() {
            t.sessions.insert(sid.to_string());
        }
        if !ts.is_empty() {
            if t.first.as_ref().is_none_or(|f| &ts < f) {
                t.first = Some(ts.clone());
            }
            if t.last.as_ref().is_none_or(|l| &ts > l) {
                t.last = Some(ts.clone());
            }
            *t.day.entry(ts.chars().take(10).collect()).or_default() += 1;
        }
        *t.reason.entry(s("reason")).or_default() += 1;
        *t.tool.entry(s("tool")).or_default() += 1;
        if let Some(src) = v["source"].as_str() {
            *t.source.entry(src.to_string()).or_default() += 1;
        }
        for h in v["hits"].as_array().into_iter().flatten() {
            let name = h["rule"].as_str().unwrap_or("?").to_string();
            let sev = h["severity"].as_str().unwrap_or("").to_string();
            let e = t.rule.entry(name).or_insert((0, 0, String::new()));
            e.0 += 1;
            e.1 += h["count"].as_u64().unwrap_or(0) as usize;
            if sev_rank(&sev) >= sev_rank(&e.2) {
                e.2 = sev;
            }
        }
    }
    t
}

/// Most frequent first, ties by name.
fn ranked(m: &BTreeMap<String, usize>) -> Vec<(&String, &usize)> {
    let mut v: Vec<_> = m.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    v
}

fn render(t: &Tally, n: &Namer, as_json: bool) -> String {
    let mut rules: Vec<_> = t.rule.iter().collect();
    rules.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(b.1.1.cmp(&a.1.1)).then(a.0.cmp(b.0)));
    // every free-text field goes through the namer: tool and source names are not ours to trust either
    let safe = |m: &BTreeMap<String, usize>| -> Vec<(String, usize)> {
        ranked(m).into_iter().map(|(k, c)| (n.show(k), *c)).collect()
    };
    if as_json {
        let pairs =
            |v: Vec<(String, usize)>| -> Value { v.into_iter().map(|(k, c)| json!({"name": k, "count": c})).collect() };
        let r: Vec<Value> = rules
            .iter()
            .map(|(k, (o, l, s))| json!({"rule": n.show(k), "outputs": o, "lines": l, "severity": s}))
            .collect();
        return json!({
            "records": t.records, "withheld": t.records - t.exempt, "exempt": t.exempt,
            "sessions": t.sessions.len(), "first": t.first, "last": t.last, "unparseable_lines": t.bad_lines,
            "reason": pairs(safe(&t.reason)), "tool": pairs(safe(&t.tool)), "source": pairs(safe(&t.source)),
            "day": pairs(t.day.iter().map(|(k, c)| (k.clone(), *c)).collect()), "rules": r,
        })
        .to_string()
            + "\n";
    }
    let mut o = String::new();
    if t.records == 0 {
        o.push_str("no detections");
        if t.bad_lines > 0 {
            o.push_str(&format!(" ({} unparseable lines)", t.bad_lines));
        }
        o.push('\n');
        return o;
    }
    o.push_str(&format!(
        "{} withheld, {} let through (exempt); {} sessions; {} .. {}\n",
        t.records - t.exempt,
        t.exempt,
        t.sessions.len(),
        t.first.as_deref().unwrap_or("?"),
        t.last.as_deref().unwrap_or("?")
    ));
    if t.bad_lines > 0 {
        o.push_str(&format!("{} unparseable lines skipped\n", t.bad_lines));
    }
    let row = |o: &mut String, title: &str, v: Vec<(String, usize)>| {
        if !v.is_empty() {
            let parts: Vec<String> = v.iter().map(|(k, c)| format!("{k} {c}")).collect();
            o.push_str(&format!("{title:8} {}\n", parts.join(", ")));
        }
    };
    row(&mut o, "reason", safe(&t.reason));
    row(&mut o, "tool", safe(&t.tool));
    row(&mut o, "source", safe(&t.source));
    row(&mut o, "day", t.day.iter().map(|(k, c)| (k.clone(), *c)).collect());
    if !rules.is_empty() {
        o.push_str("rules    outputs  lines  severity\n");
        for (k, (out, lines, sev)) in rules {
            o.push_str(&format!("  {:24} {out:>5} {lines:>6}  {sev}\n", n.show(k)));
        }
    }
    o
}

/// Summary text, or an error. Without --names the result is guaranteed to pass the scanner.
pub fn summarise(texts: &[String], opts: &Opts, cfg: &Config) -> Result<String, String> {
    let n = Namer::new(cfg, opts.names)?;
    let out = render(&tally(texts, opts.since.as_deref()), &n, opts.json);
    if !opts.names && n.trips(&out) {
        return Err("the summary would trip the hook; rerun with --names in a terminal".into());
    }
    Ok(out)
}

pub fn default_files(state_dir: Option<PathBuf>) -> Vec<PathBuf> {
    state_dir
        .map(|d| vec![d.join(format!("{}.1", crate::detlog::FILE)), crate::detlog::path(&d)])
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::default()
    }

    /// A real rule name that trips the scanner on its own, and one that does not, from the built-in specs.
    fn names() -> (String, Option<String>) {
        let n = Namer::new(&cfg(), false).unwrap();
        let specs = Scanner::specs(&cfg());
        let trip = specs
            .iter()
            .find(|s| n.trips(&s.name))
            .expect("some rule name trips")
            .name
            .clone();
        let pass = specs.iter().find(|s| !n.trips(&s.name)).map(|s| s.name.clone());
        (trip, pass)
    }

    fn rec(ts: &str, sid: &str, tool: &str, reason: &str, rule: &str) -> String {
        let mut v = json!({"ts": ts, "session": sid, "event": "PostToolUse", "tool": tool, "reason": reason,
                           "response_bytes": 10, "arg_keys": []});
        if reason == "hit" || reason == "exempt" {
            v["source"] = json!("output");
            v["hits"] = json!([{"rule": rule, "severity": "high", "count": 3, "lines": [1, 2]}]);
        }
        v.to_string()
    }

    fn log(rule: &str) -> Vec<String> {
        vec![
            [
                rec("2026-12-01T10:00:00Z", "a", "Bash", "hit", rule),
                rec("2026-12-02T10:00:00Z", "a", "Read", "exempt", rule),
                "not json".into(),
            ]
            .join("\n"),
            [
                rec("2026-12-03T10:00:00Z", "b", "Bash", "taint", rule),
                rec("2026-12-03T11:00:00Z", "b", "Bash", "hit", rule),
            ]
            .join("\n"),
        ]
    }

    fn opts(names: bool, json: bool, since: Option<&str>) -> Opts {
        Opts {
            files: vec![],
            since: since.map(String::from),
            names,
            json,
        }
    }

    #[test]
    fn default_summary_passes_the_scanner_and_counts() {
        let (trip, _) = names();
        let n = Namer::new(&cfg(), false).unwrap();
        for json in [false, true] {
            let out = summarise(&log(&trip), &opts(false, json, None), &cfg()).unwrap();
            assert!(!n.trips(&out), "summary trips the scanner: json={json}");
            assert!(!out.contains(&trip));
        }
        let out = summarise(&log(&trip), &opts(false, false, None), &cfg()).unwrap();
        assert!(
            out.starts_with("3 withheld, 1 let through (exempt); 2 sessions;"),
            "{out}"
        );
        assert!(out.contains("1 unparseable lines skipped"));
        assert!(out.contains("hit 2, exempt 1, taint 1"), "{out}");
        assert!(out.contains("Bash 3, Read 1"));
        // the rule row: 3 outputs (2 hits + 1 exempt), 9 matching lines
        let row = out.lines().find(|l| l.contains('#')).unwrap();
        assert!(
            row.split_whitespace().skip(1).collect::<Vec<_>>() == ["3", "9", "high"],
            "{row}"
        );
        let j: Value =
            serde_json::from_str(&summarise(&log(&trip), &opts(false, true, None), &cfg()).unwrap()).unwrap();
        assert_eq!(
            (j["records"].as_u64(), j["exempt"].as_u64(), j["sessions"].as_u64()),
            (Some(4), Some(1), Some(2))
        );
    }

    #[test]
    fn names_flag_and_ids_and_since() {
        let (trip, pass) = names();
        let out = summarise(&log(&trip), &opts(true, false, None), &cfg()).unwrap();
        assert!(out.contains(&trip));
        // the id points into `phi-hook specs`
        let idx = Scanner::specs(&cfg()).iter().position(|s| s.name == trip).unwrap() + 1;
        let shown = Namer::new(&cfg(), false).unwrap().show(&trip);
        assert!(shown.ends_with(&format!("#{idx}")), "{shown}");
        if let Some(p) = pass {
            assert_eq!(
                Namer::new(&cfg(), false).unwrap().show(&p),
                p,
                "a name that passes is shown as is"
            );
        }
        let out = summarise(&log(&trip), &opts(false, false, Some("2026-12-03")), &cfg()).unwrap();
        assert!(
            out.starts_with("2 withheld, 0 let through (exempt); 1 sessions;"),
            "{out}"
        );
        assert_eq!(
            summarise(&[], &opts(false, false, None), &cfg()).unwrap(),
            "no detections\n"
        );
    }
}
