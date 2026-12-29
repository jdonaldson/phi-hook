//! phi-hook CLI. Value-free output: rule, severity, count, line numbers; never the matched text.
//!
//!   phi-hook scan [--json] [--min-severity low|medium|high] [--config FILE] [--stop-after N] PATH... (- = stdin)
//!   phi-hook specs [--config FILE]        rule table as JSON (name, severity, pattern, ci)
//!   phi-hook hook                        Claude Code hook (JSON on stdin): replaces tool output that looks like PHI
//!   phi-hook probe --log FILE            diagnostic hook: logs payload SHAPES, sentinel-triggered replacement tests
//!   phi-hook detections [--file F]... [--since YYYY-MM-DD] [--names] [--json]   summary of the detection log
//!
//! Exit: 0 clean, 1 hit, 2 error.

mod detlog;
#[cfg(test)]
mod fixtures;
mod hook;
mod peek;
mod probe;
mod summary;
mod taint;

use phi_hook::{Config, Scanner, Severity};
use std::io::Read;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: phi-hook scan [--json] [--min-severity S] [--config F] [--stop-after N] PATH...\n       phi-hook specs [--config F]\n       phi-hook hook   (JSON on stdin)\n       phi-hook detections [--file F]... [--since YYYY-MM-DD] [--names] [--json] [--config F]"
    );
    ExitCode::from(2)
}

fn read_input(p: &str) -> std::io::Result<String> {
    let mut raw = Vec::new();
    if p == "-" {
        std::io::stdin().read_to_end(&mut raw)?;
    } else {
        raw = std::fs::read(p)?;
    }
    Ok(match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    })
}

/// `phi-hook detections`: summary of the detection log (src/summary.rs). Exit 0, or 2 on a usage/config error.
fn detections(args: &[String]) -> ExitCode {
    let mut o = summary::Opts {
        files: vec![],
        since: None,
        names: false,
        json: false,
    };
    let mut config: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => o.json = true,
            "--names" => o.names = true,
            "--file" => match it.next() {
                Some(f) => o.files.push(f.into()),
                None => return usage(),
            },
            "--since" => match it.next() {
                Some(s) => o.since = Some(s.clone()),
                None => return usage(),
            },
            "--config" => config = it.next().cloned(),
            _ => return usage(),
        }
    }
    let cfg = match Config::discover(config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("phi-hook: config error: {e}");
            return ExitCode::from(2);
        }
    };
    if o.files.is_empty() {
        o.files = summary::default_files(hook::state_dir_from_env());
    }
    // a missing file (no rotation yet, or no detections) is simply empty
    let texts: Vec<String> = o.files.iter().filter_map(|f| std::fs::read_to_string(f).ok()).collect();
    match summary::summarise(&texts, &o, &cfg) {
        Ok(s) => {
            print!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("phi-hook: {e}");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { return usage() };
    if cmd == "hook" {
        return ExitCode::from(hook::run() as u8);
    }
    if cmd == "probe" {
        return match (args.get(1).map(String::as_str), args.get(2)) {
            (Some("--log"), Some(log)) => ExitCode::from(probe::run(log) as u8),
            _ => usage(),
        };
    }
    if cmd == "detections" {
        return detections(&args[1..]);
    }
    let mut json = false;
    let mut floor = Severity::Low;
    let mut config: Option<String> = None;
    let mut stop_after: Option<usize> = None;
    let mut paths = Vec::new();
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--min-severity" => match it.next().and_then(|s| Severity::parse(s)) {
                Some(s) => floor = s,
                None => return usage(),
            },
            "--config" => config = it.next().cloned(),
            "--stop-after" => match it.next().and_then(|s| s.parse().ok()) {
                Some(n) => stop_after = Some(n),
                None => return usage(),
            },
            _ => paths.push(a.clone()),
        }
    }
    let cfg = match Config::discover(config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("phi-hook: config error: {e}");
            return ExitCode::from(2);
        }
    };
    match cmd.as_str() {
        "specs" => {
            let v: Vec<_> = Scanner::specs(&cfg)
                .into_iter()
                .map(|s| serde_json::json!({"name": s.name, "severity": s.severity.as_str(), "pattern": s.pattern, "ci": s.ci}))
                .collect();
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
            ExitCode::SUCCESS
        }
        "scan" => {
            if paths.is_empty() {
                return usage();
            }
            let sc = match Scanner::new(&cfg) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("phi-hook: {e}");
                    return ExitCode::from(2);
                }
            };
            let mut report = Vec::new();
            for p in &paths {
                let text = match read_input(p) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("phi-hook: cannot read {p}: {}", e.kind());
                        return ExitCode::from(2);
                    }
                };
                let rep = sc.scan(&text, floor, 20, stop_after);
                let mut hits: Vec<_> = rep.hits.into_values().collect();
                hits.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.rule.cmp(&b.rule)));
                for h in hits {
                    report.push((p.clone(), h));
                }
            }
            if json {
                let hits: Vec<_> = report
                    .iter()
                    .map(|(p, h)| serde_json::json!({"path": p, "rule": h.rule, "severity": h.severity.as_str(), "count": h.count, "lines": h.lines}))
                    .collect();
                println!("{}", serde_json::json!({"clean": report.is_empty(), "hits": hits}));
            } else if report.is_empty() {
                println!("phi-hook: clean");
            } else {
                for (p, h) in &report {
                    let lines: Vec<String> = h.lines.iter().map(|l| l.to_string()).collect();
                    println!(
                        "{:6} {:28} x{:<5} {} lines {}",
                        h.severity.as_str(),
                        h.rule,
                        h.count,
                        p,
                        lines.join(",")
                    );
                }
            }
            if report.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        _ => usage(),
    }
}
