//! Header lookup for peeks that skip line 1. `tail -n 20 cases.csv`, `sed -n 5000,5010p`, `grep CABG cases.csv` and
//! `cut -f2` print rows without the header row, and the header is where the PHI labels are. For a Bash command, this
//! finds the files it reads whose rows can reach the output; the hook then scans line 1 of each.
//!
//! It also reports files written from those rows (`> f`, `tee f`, `cp`, `mv`), which the hook uses for path taint.
//!
//! A deliberately small shell reader, not a shell: quotes, backslashes, `| ; && || &` and newlines, `<` input
//! redirection, `>` / `>>` output redirection (`2>` ignored), leading `VAR=value` and wrapper commands, `cd DIR` for
//! later commands, `*` / `?` globs in the last path component. `$(...)`, variables, brace/bracket patterns and
//! here-docs are not expanded: those operands are skipped.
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
    /// an unquoted `*` or `?` pattern (expanded later against the directory listing)
    Glob(String),
    /// Treated as unknown: the word held `$`, a backquote, `[` or `{`, so its real value is not known here.
    Opaque,
    Pipe,
    End,
    In,
    /// stdout redirection (`>`, `>>`, `1>`); its target follows
    Out,
    /// another fd's redirection (`2>`); its target follows and is ignored
    OutOther,
}

fn tokenize(cmd: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut in_word, mut opaque, mut glob) = (false, false, false);
    let mut it = cmd.chars().peekable();
    let flush = |out: &mut Vec<Tok>, cur: &mut String, in_word: &mut bool, opaque: &mut bool, glob: &mut bool| {
        if *in_word {
            out.push(if *opaque {
                Tok::Opaque
            } else if *glob {
                Tok::Glob(std::mem::take(cur))
            } else {
                Tok::Word(std::mem::take(cur))
            });
        }
        cur.clear();
        *in_word = false;
        *opaque = false;
        *glob = false;
    };
    macro_rules! flush {
        () => {
            flush(&mut out, &mut cur, &mut in_word, &mut opaque, &mut glob)
        };
    }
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
            ' ' | '\t' => flush!(),
            '|' | ';' | '&' | '\n' | '(' | ')' => {
                flush!();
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
                flush!();
                out.push(Tok::In);
            }
            '>' => {
                // `2>`, `1>>`: the fd digits before it are part of the operator, not a word
                let mut fd_other = false;
                if in_word && !opaque && !glob && !cur.is_empty() && cur.chars().all(|d| d.is_ascii_digit()) {
                    fd_other = cur != "1";
                    cur.clear();
                    in_word = false;
                } else {
                    flush!();
                }
                if it.peek() == Some(&'>') {
                    it.next();
                }
                if it.peek() == Some(&'&') {
                    it.next();
                    // `>&1`, `2>&1`: the next word is an fd, not a file; consume it here
                    while it.peek().is_some_and(|d| d.is_ascii_digit() || *d == '-') {
                        it.next();
                    }
                    continue;
                }
                out.push(if fd_other { Tok::OutOther } else { Tok::Out });
            }
            '*' | '?' => {
                in_word = true;
                glob = true;
                cur.push(c);
            }
            '[' | '$' | '`' | '{' => {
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
    flush!();
    out
}

#[derive(Clone, Copy)]
enum Arg<'a> {
    Lit(&'a str),
    /// unquoted `*` / `?` (expanded against the directory listing)
    Glob(&'a str),
    /// `$VAR`, `$(...)`, backquotes, `[` / `{` patterns: value not known here
    Unknown,
}

struct Cmd<'a> {
    /// operands that may be files this command reads (incl. `< file`)
    files: Vec<Arg<'a>>,
    /// files this command writes: `> f`, `>> f`, `tee f`
    writes: Vec<Arg<'a>>,
    /// `cp` / `mv`: (sources, destination)
    copy: Option<(Vec<Arg<'a>>, Arg<'a>)>,
    /// `cd DIR` (None = `cd` with no or an opaque argument: the directory is unknown from here on)
    cd: Option<Option<&'a str>>,
    /// output can contain rows of its input (a ROW_PASSING program, and not `grep -c/-l/-q`)
    rows: bool,
    /// stdout goes to a file (`> f`), so this command prints nothing itself
    stdout_to_file: bool,
}

fn arg(t: &Tok) -> Option<Arg<'_>> {
    match t {
        Tok::Word(w) => Some(Arg::Lit(w)),
        Tok::Glob(w) => Some(Arg::Glob(w)),
        Tok::Opaque => Some(Arg::Unknown),
        _ => None,
    }
}

fn lit<'a>(a: &Arg<'a>) -> Option<&'a str> {
    match a {
        Arg::Lit(w) => Some(w),
        _ => None,
    }
}

fn is_opt(a: &Arg) -> bool {
    lit(a).is_some_and(|w| w.starts_with('-') && w.len() > 1)
}

/// One simple command: what it reads, what it writes, whether its output carries rows.
fn parse_cmd(toks: &[Tok]) -> Option<Cmd<'_>> {
    let mut words: Vec<Arg> = Vec::new();
    let (mut inputs, mut writes): (Vec<Arg>, Vec<Arg>) = (Vec::new(), Vec::new());
    let mut stdout_to_file = false;
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            Tok::OutOther => {
                i += 2;
                continue;
            }
            Tok::In | Tok::Out => {
                stdout_to_file |= toks[i] == Tok::Out;
                if let Some(a) = toks.get(i + 1).and_then(arg) {
                    if toks[i] == Tok::In {
                        inputs.push(a)
                    } else {
                        writes.push(a)
                    }
                }
                i += 2;
                continue;
            }
            t => words.extend(arg(t)),
        }
        i += 1;
    }
    // skip VAR=value assignments and wrapper commands (and a wrapper's own -options / `timeout 5`)
    let mut k = 0;
    while k < words.len() {
        match lit(&words[k]) {
            Some(w) if w.contains('=') && !w.starts_with('-') && !w.starts_with('=') => k += 1,
            Some(w) if WRAPPERS.contains(&base(w)) => {
                k += 1;
                while let Some(o) = words.get(k).and_then(lit) {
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
    let prog = words.get(k).map(|a| lit(a).map(base).unwrap_or(""))?;
    let rest: Vec<Arg> = words[k + 1..].to_vec();
    let operands: Vec<Arg> = rest.iter().filter(|a| !is_opt(a)).copied().collect();
    let mut cmd = Cmd {
        files: inputs,
        writes,
        copy: None,
        cd: None,
        rows: false,
        stdout_to_file,
    };
    match prog {
        "cd" => {
            cmd.cd = Some(operands.first().and_then(lit));
            return Some(cmd);
        }
        "cp" | "mv" if operands.len() >= 2 => {
            let (dst, srcs) = operands.split_last()?;
            cmd.copy = Some((srcs.to_vec(), *dst));
            return Some(cmd);
        }
        "tee" => cmd.writes.extend(operands),
        _ => cmd
            .files
            .extend(operands.into_iter().filter(|a| !matches!(a, Arg::Lit("")))),
    }
    cmd.rows = ROW_PASSING.contains(&prog) && !(GREPS.contains(&prog) && rest.iter().any(no_rows_flag));
    Some(cmd)
}

const GREPS: &[&str] = &["grep", "egrep", "fgrep", "rg", "ag"];

/// grep flags that print counts, file names or nothing instead of matching rows.
fn no_rows_flag(a: &Arg) -> bool {
    match lit(a) {
        Some(w) if w.starts_with("--") => matches!(
            w,
            "--count" | "--count-matches" | "--files-with-matches" | "--files-without-match" | "--quiet" | "--silent"
        ),
        Some(w) if w.starts_with('-') && w.len() > 1 => w[1..].chars().any(|c| matches!(c, 'c' | 'l' | 'L' | 'q')),
        _ => false,
    }
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Git Bash's drive paths: `/c/Users/x` is `C:/Users/x` (Claude Code runs Bash tool commands through Git Bash on
/// Windows). None for anything else, including `/tmp` and `/usr`, which map into the Git install and are skipped.
fn msys_drive(w: &str) -> Option<String> {
    let b = w.as_bytes();
    (b.len() >= 2 && b[0] == b'/' && b[1].is_ascii_alphabetic() && (b.len() == 2 || b[2] == b'/'))
        .then(|| format!("{}:/{}", (b[1] as char).to_ascii_uppercase(), w.get(3..).unwrap_or("")))
}

fn join(w: &str, cwd: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if cfg!(windows)
        && let Some(p) = msys_drive(w)
    {
        return Some(PathBuf::from(p));
    }
    // `C:/x` and `C:\x` (quoted) need no case of their own: joining an absolute Windows path replaces the cwd
    Some(if let Some(rest) = w.strip_prefix("~/") {
        home?.join(rest)
    } else if w.starts_with('/') {
        PathBuf::from(w)
    } else {
        cwd?.join(w)
    })
}

fn is_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file())
}

/// `*` and `?` in one path component (no `/`), shell-style: a leading `.` must be matched literally.
fn glob_match(glob: &[u8], comp: &[u8]) -> bool {
    if comp.first() == Some(&b'.') && glob.first() != Some(&b'.') {
        return false;
    }
    let (mut p, mut n, mut star, mut mark) = (0, 0, None, 0);
    while n < comp.len() {
        if p < glob.len() && (glob[p] == b'?' || glob[p] == comp[n]) {
            p += 1;
            n += 1;
        } else if p < glob.len() && glob[p] == b'*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    glob[p..].iter().all(|&c| c == b'*')
}

/// Existing regular files an operand names. Globs only in the last path component; sorted, capped at MAX_FILES.
fn expand(a: &Arg, cwd: Option<&Path>, home: Option<&Path>) -> Vec<PathBuf> {
    match a {
        Arg::Lit(w) => join(w, cwd, home).filter(|p| is_file(p)).into_iter().collect(),
        Arg::Glob(w) => {
            let (dir, pat) = match w.rfind('/') {
                Some(i) => (&w[..=i], &w[i + 1..]),
                None => ("", *w),
            };
            if dir.contains(['*', '?']) {
                return vec![];
            }
            let Some(d) = (if dir.is_empty() {
                cwd.map(Path::to_path_buf)
            } else {
                join(dir, cwd, home)
            }) else {
                return vec![];
            };
            let Ok(rd) = std::fs::read_dir(&d) else {
                return vec![];
            };
            let mut v: Vec<PathBuf> = rd
                .flatten()
                .filter(|e| glob_match(pat.as_bytes(), e.file_name().to_string_lossy().as_bytes()))
                .map(|e| e.path())
                .filter(|p| is_file(p))
                .collect();
            v.sort();
            v.truncate(MAX_FILES);
            v
        }
        Arg::Unknown => vec![],
    }
}

/// What a Bash command did with files, as far as this reader can tell.
#[derive(Default, Debug)]
pub struct Flow {
    /// files whose rows can reach the command's output (existing regular files, at most MAX_FILES)
    pub rows: Vec<PathBuf>,
    /// (files whose rows went in, files written from them): `tail -n +2 a.csv > b.csv`, `cp a b`, `mv a b`, `tee`
    pub derived: Vec<(Vec<PathBuf>, Vec<PathBuf>)>,
}

fn push_unique(v: &mut Vec<PathBuf>, ps: impl IntoIterator<Item = PathBuf>) {
    for p in ps {
        if v.len() < MAX_FILES && !v.contains(&p) {
            v.push(p);
        }
    }
}

pub fn flow(cmd: &str, cwd: Option<&Path>, home: Option<&Path>) -> Flow {
    let toks = tokenize(cmd);
    let mut cwd: Option<PathBuf> = cwd.map(Path::to_path_buf);
    let mut f = Flow::default();
    for pipeline in toks.split(|t| *t == Tok::End) {
        let cmds: Vec<Cmd> = pipeline.split(|t| *t == Tok::Pipe).filter_map(parse_cmd).collect();
        let mut srcs: Vec<PathBuf> = Vec::new(); // rows that reach the end of this pipeline
        let mut outs: Vec<PathBuf> = Vec::new();
        for (i, c) in cmds.iter().enumerate() {
            if let Some(dir) = c.cd {
                cwd = match (dir, &cwd) {
                    (Some(d), _) => join(d, cwd.as_deref(), home),
                    _ => None,
                };
                continue;
            }
            let here = cwd.as_deref();
            if let Some((from, to)) = &c.copy {
                // mv: the source no longer exists, so its path is kept as written (joined), not checked
                let from: Vec<PathBuf> = from
                    .iter()
                    .filter_map(lit)
                    .filter_map(|w| join(w, here, home))
                    .collect();
                if let Some(to) = lit(to).and_then(|w| join(w, here, home)) {
                    let to: Vec<PathBuf> = if to.is_dir() {
                        from.iter().filter_map(|s| s.file_name().map(|n| to.join(n))).collect()
                    } else {
                        vec![to]
                    };
                    if !from.is_empty() && !to.is_empty() {
                        f.derived.push((from, to));
                    }
                }
                continue;
            }
            for w in &c.writes {
                push_unique(&mut outs, lit(w).and_then(|w| join(w, here, home)));
            }
            if c.rows && cmds[i + 1..].iter().all(|d| d.rows) {
                for a in &c.files {
                    push_unique(&mut srcs, expand(a, here, home));
                }
            }
        }
        if !srcs.is_empty() && !outs.is_empty() {
            f.derived.push((srcs.clone(), outs));
        }
        if !cmds.last().is_some_and(|c| c.stdout_to_file) {
            push_unique(&mut f.rows, srcs);
        }
    }
    f
}

/// Files whose rows can reach this command's output (see `flow`).
#[cfg(test)]
pub fn header_files(cmd: &str, cwd: Option<&Path>, home: Option<&Path>) -> Vec<PathBuf> {
    flow(cmd, cwd, home).rows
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
        // an absolute path as an agent writes it in Bash: forward slashes (on Windows, `C:/...`)
        let abs = d.join("po.csv").display().to_string().replace('\\', "/");
        assert_eq!(h(&format!("/usr/bin/tail {abs}")), ["po.csv"]);
        assert_eq!(h(&format!("tail '{}'", d.join("po.csv").display())), ["po.csv"]); // quoted native path
        #[cfg(windows)]
        {
            // Git Bash's drive form of the same path: C:/Users/... -> /c/Users/...
            let (drive, rest) = abs.split_once(":/").unwrap();
            let msys = format!("/{}/{rest}", drive.to_ascii_lowercase());
            assert_eq!(h(&format!("tail {msys}")), ["po.csv"]);
        }
    }

    #[test]
    fn git_bash_drive_paths() {
        assert_eq!(msys_drive("/c/Users/x/a.csv").as_deref(), Some("C:/Users/x/a.csv"));
        assert_eq!(msys_drive("/d").as_deref(), Some("D:/"));
        assert_eq!(msys_drive("/tmp/a.csv"), None);
        assert_eq!(msys_drive("/c2/a"), None);
        assert_eq!(msys_drive("c/a"), None);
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
        assert!(h("tail */x.csv").is_empty()); // glob in a directory part: not expanded
        assert!(h("tail \"$F\"").is_empty());
        assert!(h("tail missing.csv").is_empty());
        assert!(h("tail sub\\ dir").is_empty()); // a directory
        assert!(h("cd \"$D\" && tail cases.csv").is_empty()); // cwd unknown after an opaque cd
        assert!(h("tail cases.csv > out.txt; cat po.csv | wc -l").is_empty()); // rows went to a file; a count
        assert!(header_files("tail cases.csv", None, None).is_empty()); // no cwd: relative paths unknown
    }

    #[test]
    fn globs_expand_in_the_last_component() {
        let d = tmp("g");
        let h = |c: &str| names(&header_files(c, Some(&d), None));
        assert_eq!(h("tail -n 3 *.csv"), ["cases.csv", "po.csv"]);
        assert_eq!(h("grep x ca?es.*"), ["cases.csv"]);
        assert_eq!(h("tail 'sub dir'/*.csv"), ["x.csv"]);
        assert_eq!(h("tail '*.csv'"), Vec::<String>::new()); // quoted: a literal name, which does not exist
        assert!(glob_match(b"*.csv", b"a.csv") && !glob_match(b"*.csv", b".a.csv") && !glob_match(b"a?", b"a"));
    }

    #[test]
    fn flow_reports_derived_files() {
        let d = tmp("f");
        let fl = |c: &str| flow(c, Some(&d), None);
        let der = |c: &str| -> Vec<(Vec<String>, Vec<String>)> {
            fl(c).derived.iter().map(|(a, b)| (names(a), names(b))).collect()
        };
        let pair = |a: &[&str], b: &[&str]| {
            vec![(
                a.iter().map(|s| s.to_string()).collect(),
                b.iter().map(|s| s.to_string()).collect(),
            )]
        };
        assert_eq!(
            der("tail -n +2 cases.csv > rows.csv"),
            pair(&["cases.csv"], &["rows.csv"])
        );
        assert!(fl("tail -n +2 cases.csv > rows.csv").rows.is_empty()); // nothing printed
        assert_eq!(
            der("cut -d, -f1 cases.csv | sort >> ids.txt"),
            pair(&["cases.csv"], &["ids.txt"])
        );
        assert_eq!(
            der("grep x cases.csv | tee hits.txt"),
            pair(&["cases.csv"], &["hits.txt"])
        );
        assert_eq!(fl("grep x cases.csv | tee hits.txt").rows.len(), 1); // tee also prints
        assert_eq!(der("cp cases.csv backup.csv"), pair(&["cases.csv"], &["backup.csv"]));
        assert_eq!(der("mv -f gone.csv 'sub dir'"), pair(&["gone.csv"], &["gone.csv"])); // into a dir
        assert!(der("grep -c x cases.csv > n.txt").is_empty()); // a count
        assert!(der("tail cases.csv 2> err.log").is_empty()); // stderr only
        assert_eq!(fl("tail cases.csv 2>/dev/null").rows.len(), 1);
    }

    #[test]
    fn first_line_strips_bom_and_stops_at_cr() {
        let d = tmp("c");
        let p = d.join("bom.csv");
        std::fs::write(&p, format!("\u{feff}{}\r\n1,2\r\n", crate::fixtures::fx("bom_header"))).unwrap();
        assert_eq!(first_line(&p).as_deref(), Some(crate::fixtures::fx("bom_header")));
        assert_eq!(first_line(&d.join("nope.csv")), None);
    }
}
