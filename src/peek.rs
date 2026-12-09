//! Header lookup for peeks that skip line 1. `tail -n 20 cases.csv`, `sed -n 5000,5010p`, `grep CABG cases.csv` and
//! `cut -f2` print rows without the header row, and the header is where the PHI labels are. For a Bash command, this
//! finds the files it reads whose rows can reach the output; the hook then scans line 1 of each.
//!
//! A deliberately small shell reader, not a shell: quotes, backslashes, `| ; && || &` and newlines, `<` input
//! redirection, `>` output redirection (skipped), leading `VAR=value` and wrapper commands, `cd DIR` for later
//! commands. Globs, `$(...)`, variables and here-docs are not expanded: those operands are skipped.
//!
//! A pipeline counts only when every command after the one reading the file also passes rows through (head, sort,
//! cut...). `grep X cases.csv | wc -l` prints a count, which is the aggregate the hook tells the agent to use, so it
//! must not be withheld because of the file's header.

use std::io::Read;
use std::path::{Path, PathBuf};

/// Commands whose output can contain rows of the files they read (or of their stdin).
const ROW_PASSING: &[&str] = &[
    "cat", "tac", "head", "tail", "sed", "awk", "gawk", "mawk", "nawk", "cut", "grep", "egrep", "fgrep", "rg", "ag",
    "sort", "uniq", "less", "more", "column", "paste", "join", "nl", "shuf", "comm", "diff", "bat", "batcat", "csvcut",
    "csvgrep", "csvlook", "csvsort", "xsv", "qsv", "mlr", "tr", "tee", "zcat", "gzcat", "xan",
];
/// Prefixes that run the next word as the command.
const WRAPPERS: &[&str] = &[
    "sudo", "env", "time", "nice", "nohup", "command", "builtin", "exec", "stdbuf", "timeout",
];
pub const MAX_FILES: usize = 16;
pub const MAX_HEADER_BYTES: usize = 64 << 10;

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String),
    /// Treated as unknown: the word held a glob, `$`, or backquote, so its real value is not known here.
    Opaque,
    Pipe,
    End,
    In,
    Out,
}

fn tokenize(cmd: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut in_word, mut opaque) = (false, false);
    let mut it = cmd.chars().peekable();
    let flush = |out: &mut Vec<Tok>, cur: &mut String, in_word: &mut bool, opaque: &mut bool| {
        if *in_word {
            out.push(if *opaque {
                Tok::Opaque
            } else {
                Tok::Word(std::mem::take(cur))
            });
        }
        cur.clear();
        *in_word = false;
        *opaque = false;
    };
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                in_word = true;
                for d in it.by_ref() {
                    if d == '\'' {
                        break;
                    }
                    cur.push(d);
                }
            }
            '"' => {
                in_word = true;
                while let Some(d) = it.next() {
                    match d {
                        '"' => break,
                        '\\' => {
                            if let Some(e) = it.next() {
                                cur.push(e);
                            }
                        }
                        '$' | '`' => {
                            opaque = true;
                            cur.push(d);
                        }
                        _ => cur.push(d),
                    }
                }
            }
            '\\' => {
                in_word = true;
                match it.next() {
                    Some('\n') | None => {}
                    Some(e) => cur.push(e),
                }
            }
            ' ' | '\t' => flush(&mut out, &mut cur, &mut in_word, &mut opaque),
            '|' | ';' | '&' | '\n' | '(' | ')' => {
                flush(&mut out, &mut cur, &mut in_word, &mut opaque);
                if c == '|' && it.peek() != Some(&'|') {
                    out.push(Tok::Pipe);
                } else {
                    if matches!(c, '|' | '&') && it.peek() == Some(&c) {
                        it.next();
                    }
                    out.push(Tok::End);
                }
            }
            '<' => {
                flush(&mut out, &mut cur, &mut in_word, &mut opaque);
                out.push(Tok::In);
            }
            '>' => {
                // `2>&1`, `>>`, `&>`: the fd digits before it were pushed as a word; drop a lone digit word.
                if in_word && !opaque && cur.chars().all(|d| d.is_ascii_digit()) {
                    cur.clear();
                    in_word = false;
                } else {
                    flush(&mut out, &mut cur, &mut in_word, &mut opaque);
                }
                if it.peek() == Some(&'>') {
                    it.next();
                }
                if it.peek() == Some(&'&') {
                    it.next();
                    // `>&1`: the next word is an fd, not a file; consume it here
                    while it.peek().is_some_and(|d| d.is_ascii_digit() || *d == '-') {
                        it.next();
                    }
                    continue;
                }
                out.push(Tok::Out);
            }
            '*' | '?' | '[' | '$' | '`' | '{' => {
                in_word = true;
                opaque = true;
                cur.push(c);
            }
            _ => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    flush(&mut out, &mut cur, &mut in_word, &mut opaque);
    out
}

struct Cmd {
    files: Vec<String>,
    /// `cd DIR` (None = `cd` with no or an opaque argument: the directory is unknown from here on)
    cd: Option<Option<String>>,
    /// output can contain rows of its input (a ROW_PASSING program, and not `grep -c/-l/-q`)
    rows: bool,
}

/// One simple command: program name (basename), file-like operands (incl. `< file`).
fn parse_cmd(toks: &[Tok]) -> Option<Cmd> {
    let mut words: Vec<Option<&str>> = Vec::new();
    let mut inputs: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            Tok::In => {
                if let Some(Tok::Word(w)) = toks.get(i + 1) {
                    inputs.push(w);
                }
                i += 2;
                continue;
            }
            Tok::Out => {
                i += 2;
                continue;
            }
            Tok::Word(w) => words.push(Some(w)),
            Tok::Opaque => words.push(None),
            _ => {}
        }
        i += 1;
    }
    // skip VAR=value assignments and wrapper commands (and a wrapper's own -options / `timeout 5`)
    let mut k = 0;
    while k < words.len() {
        match words[k] {
            Some(w) if w.contains('=') && !w.starts_with('-') && !w.starts_with('=') => k += 1,
            Some(w) if WRAPPERS.contains(&base(w)) => {
                k += 1;
                while let Some(Some(o)) = words.get(k) {
                    if o.starts_with('-') || o.chars().all(|c| c.is_ascii_digit() || c == '.' || c == 's') {
                        k += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    let prog = match words.get(k)? {
        Some(p) => base(p).to_string(),
        None => String::new(),
    };
    let rest = &words[k + 1..];
    if prog == "cd" {
        let dir = match rest.iter().find(|w| !w.is_some_and(|w| w.starts_with('-'))) {
            Some(Some(d)) => Some(d.to_string()),
            _ => None,
        };
        return Some(Cmd {
            files: vec![],
            cd: Some(dir),
            rows: false,
        });
    }
    let mut files: Vec<String> = inputs.iter().map(|s| s.to_string()).collect();
    files.extend(
        rest.iter()
            .flatten()
            .filter(|w| !w.starts_with('-') && !w.is_empty())
            .map(|w| w.to_string()),
    );
    let rows =
        ROW_PASSING.contains(&prog.as_str()) && !(GREPS.contains(&prog.as_str()) && rest.iter().any(no_rows_flag));
    Some(Cmd { files, cd: None, rows })
}

const GREPS: &[&str] = &["grep", "egrep", "fgrep", "rg", "ag"];

/// grep flags that print counts, file names or nothing instead of matching rows.
fn no_rows_flag(w: &Option<&str>) -> bool {
    match w {
        Some(w) if w.starts_with("--") => matches!(
            *w,
            "--count" | "--count-matches" | "--files-with-matches" | "--files-without-match" | "--quiet" | "--silent"
        ),
        Some(w) if w.starts_with('-') && w.len() > 1 => w[1..].chars().any(|c| matches!(c, 'c' | 'l' | 'L' | 'q')),
        _ => false,
    }
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn resolve(w: &str, cwd: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    let p = if let Some(rest) = w.strip_prefix("~/") {
        home?.join(rest)
    } else if w.starts_with('/') {
        PathBuf::from(w)
    } else {
        cwd?.join(w)
    };
    std::fs::metadata(&p).ok().filter(|m| m.is_file()).map(|_| p)
}

/// Files whose rows can reach this command's output, existing regular files only, at most MAX_FILES.
pub fn header_files(cmd: &str, cwd: Option<&Path>, home: Option<&Path>) -> Vec<PathBuf> {
    let toks = tokenize(cmd);
    let mut cwd: Option<PathBuf> = cwd.map(Path::to_path_buf);
    let mut found: Vec<PathBuf> = Vec::new();
    for pipeline in toks.split(|t| *t == Tok::End) {
        let cmds: Vec<Cmd> = pipeline.split(|t| *t == Tok::Pipe).filter_map(parse_cmd).collect();
        for (i, c) in cmds.iter().enumerate() {
            if let Some(dir) = &c.cd {
                cwd = match (dir, &cwd) {
                    (Some(d), _) if d.starts_with('/') => Some(PathBuf::from(d)),
                    (Some(d), _) if d.starts_with("~/") => home.map(|h| h.join(&d[2..])),
                    (Some(d), Some(cur)) => Some(cur.join(d)),
                    _ => None,
                };
                continue;
            }
            let passes = c.rows && cmds[i + 1..].iter().all(|d| d.rows);
            if !passes {
                continue;
            }
            for f in &c.files {
                if let Some(p) = resolve(f, cwd.as_deref(), home)
                    && !found.contains(&p)
                {
                    found.push(p);
                    if found.len() >= MAX_FILES {
                        return found;
                    }
                }
            }
        }
    }
    found
}

/// Line 1 of a file (at most MAX_HEADER_BYTES, BOM stripped). None if unreadable: a header we cannot read is not
/// evidence, so the caller skips it rather than failing closed.
pub fn first_line(path: &Path) -> Option<String> {
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(4096);
    f.take(MAX_HEADER_BYTES as u64).read_to_end(&mut buf).ok()?;
    let end = buf.iter().position(|&b| b == b'\n' || b == b'\r').unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[..end]).into_owned();
    Some(s.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("phi-hook-peek-{}-{name}", std::process::id()));
        std::fs::create_dir_all(d.join("sub dir")).unwrap();
        for f in ["cases.csv", "po.csv", "sub dir/x.csv"] {
            std::fs::write(d.join(f), "a,b\n1,2\n").unwrap();
        }
        d
    }

    fn names(v: &[PathBuf]) -> Vec<String> {
        v.iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn row_passing_reads_are_found() {
        let d = tmp("a");
        let h = |c: &str| names(&header_files(c, Some(&d), None));
        assert_eq!(h("tail -n 20 cases.csv"), ["cases.csv"]);
        assert_eq!(h("sed -n '5000,5010p' cases.csv"), ["cases.csv"]);
        assert_eq!(h("grep -i 'cabg' cases.csv | head -5"), ["cases.csv"]);
        assert_eq!(h("cut -d, -f2 < cases.csv | sort | uniq -c"), ["cases.csv"]);
        assert_eq!(
            h("LC_ALL=C sudo -n tail cases.csv po.csv 2>&1"),
            ["cases.csv", "po.csv"]
        );
        assert_eq!(h("cd 'sub dir' && tail x.csv"), ["x.csv"]);
        assert_eq!(h("tail sub\\ dir/x.csv"), ["x.csv"]);
        assert_eq!(h(&format!("/usr/bin/tail {}", d.join("po.csv").display())), ["po.csv"]);
    }

    #[test]
    fn aggregates_and_unknowns_are_not() {
        let d = tmp("b");
        let h = |c: &str| header_files(c, Some(&d), None);
        assert!(h("grep cabg cases.csv | wc -l").is_empty()); // a count: the aggregate we ask for
        assert!(h("wc -l cases.csv").is_empty());
        assert!(h("grep -c cabg cases.csv").is_empty());
        assert!(h("grep -il cabg cases.csv po.csv").is_empty());
        assert!(h("rg --count cabg cases.csv").is_empty());
        assert!(h("grep cabg cases.csv | grep -q x").is_empty());
        assert_eq!(h("grep -i -A2 cabg cases.csv").len(), 1); // context flags still print rows
        assert!(h("python3 load.py cases.csv").is_empty());
        assert!(h("tail *.csv").is_empty()); // glob: not expanded
        assert!(h("tail \"$F\"").is_empty());
        assert!(h("tail missing.csv").is_empty());
        assert!(h("tail sub\\ dir").is_empty()); // a directory
        assert!(h("cd \"$D\" && tail cases.csv").is_empty()); // cwd unknown after an opaque cd
        assert!(h("tail cases.csv > out.txt; cat po.csv | wc -l").len() == 1); // first pipeline only
        assert!(header_files("tail cases.csv", None, None).is_empty()); // no cwd: relative paths unknown
    }

    #[test]
    fn first_line_strips_bom_and_stops_at_cr() {
        let d = tmp("c");
        let p = d.join("bom.csv");
        std::fs::write(&p, "\u{feff}mrn,dob\r\n1,2\r\n").unwrap();
        assert_eq!(first_line(&p).as_deref(), Some("mrn,dob"));
        assert_eq!(first_line(&d.join("nope.csv")), None);
    }
}
