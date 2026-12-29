//! phi-hook scanner: flag obvious PHI text patterns. Value-free: reports rule names, counts and line numbers, never
//! the matched text.
//!
//! Pipeline: (1) fold the four non-ASCII chars that case-insensitive matching treats as ASCII letters, only when present;
//! (2) one aho-corasick pass (ASCII case-insensitive) for label keywords plus a few core regexes, each tagged with the
//! rule families it can start; (3) on each candidate line, run only the rules of the families tagged there.
//! A rule match always contains one of its family's keywords or cores, so results equal running every rule on every
//! line. Parity with the Python reference (`py/phi_ref`) is checked by `bench/diff_rust_vs_ref.py`.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use fancy_regex::Regex as FRegex;
use regex::Regex;
use std::collections::BTreeMap;

#[cfg(test)]
mod fixtures;

// whitespace that is NOT a line break (\s minus \n \v \f \r \x1c-\x1e \x85 U+2028 U+2029)
const HS: &str = r"\t\x1f \xa0\x{1680}\x{2000}-\x{200a}\x{202f}\x{205f}\x{3000}";
const B: &str = r"(?<![A-Za-z0-9])"; // left boundary that also works before "_" / "#"
const E: &str = r"(?![A-Za-z])"; // right boundary: digits/punctuation may follow (MRN123)
const SSN: &str = r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)";
const EMAIL: &str = r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}";
const SSN_CORE: &str = r"-\d\d-\d\d\d\d"; // inside every SSN match
const PHONE_CORE: &str = r"[\-.]\d\d\d\d"; // inside every PHONE match

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Low = 0,
    Medium = 1,
    High = 2,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

fn sep() -> String {
    format!(r"[{HS}_\-.#:]*")
}
fn val() -> String {
    format!(r#"[{HS}]*(?:[:=#]|\bis\b|,|\t|\|)[{HS}]*['"]?"#)
}
fn ws() -> String {
    format!("[{HS}]")
}

/// Built-in label families: (name, regex fragment, keywords). Every match of a fragment contains one keyword
/// (ASCII case-insensitively); the parity test fails if that stops being true.
fn builtin_labels() -> Vec<(&'static str, String, &'static [&'static str])> {
    let s = sep();
    vec![
        (
            "mrn",
            format!(r"(?:mrn|med(?:ical)?{s}rec(?:ord)?{s}(?:num(?:ber)?|no|n[o\x{{b0}}]|#|id)?)"),
            &["mrn", "rec"],
        ),
        (
            "patient",
            format!(
                r"(?:pat(?:ient)?{s}(?:name|first|last|id|num(?:ber)?|no|#|encounter(?:{s}id)?|acct|account)|patencounterid|pt{s}(?:name|id))"
            ),
            &["pat", "pt"],
        ),
        (
            "dob",
            format!(r"(?:dob|d\.o\.b\.?|date{s}of{s}birth|birth{s}date|birthdate)"),
            &["dob", "d.o.b", "birth"],
        ),
        (
            "ssn",
            format!(r"(?:ssn|social{s}security(?:{s}(?:num(?:ber)?|no|#))?)"),
            &["ssn", "social"],
        ),
        (
            "case",
            format!(r"(?:case{s}(?:id|num(?:ber)?|no|#)|surg(?:ical)?{s}case{s}(?:id|num(?:ber)?|no|#))"),
            &["case"],
        ),
        (
            "encounter",
            format!(r"(?:encounter{s}(?:id|num(?:ber)?|no|#)|visit{s}(?:id|num(?:ber)?)|fin{s}(?:num(?:ber)?|#))"),
            &["encounter", "visit", "fin"],
        ),
        (
            "admit",
            format!(r"(?:admit(?:ted)?{s}date|admission{s}date|discharge{s}date|date{s}of{s}service|dos)"),
            &["admi", "discharge", "service", "dos"],
        ),
        (
            "diagnosis",
            format!(
                r"(?:diagnosis{s}(?:code|cd|desc(?:ription)?)|dx{s}(?:code|cd)|icd{s}(?:10|9)(?:{s}(?:code|cm|pcs))?|primary{s}(?:dx|diagnosis))"
            ),
            &["diagnosis", "dx", "icd"],
        ),
        (
            "insurance",
            format!(
                r"(?:insurance{s}(?:id|num(?:ber)?)|policy{s}(?:num(?:ber)?|#)|subscriber{s}id|medicaid{s}id|medicare{s}(?:id|num(?:ber)?|mbi)|hicn)"
            ),
            &["insurance", "policy", "subscriber", "medicaid", "medicare", "hicn"],
        ),
    ]
}

const AGE_KEYWORDS: &[&str] = &["age", "yo", "y/o", "year"];

/// The user's home directory: $HOME, else %USERPROFILE% (Windows sets HOME only inside Git Bash and similar
/// shells, and a hook is not always started from one). Empty counts as unset.
pub fn home_dir() -> Option<std::path::PathBuf> {
    home_from(|k| std::env::var_os(k))
}

fn home_from(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<std::path::PathBuf> {
    ["HOME", "USERPROFILE"]
        .iter()
        .find_map(|k| get(k).filter(|v| !v.is_empty()))
        .map(std::path::PathBuf::from)
}

/// Org-specific settings, kept out of the repo: extra markers (regexes) and extra/overriding label families.
#[derive(Default, Clone, Debug)]
pub struct Config {
    pub markers: Vec<String>,
    pub labels: Vec<(String, String)>,
}

impl Config {
    pub fn from_toml(src: &str) -> Result<Self, String> {
        let v: toml::Table = src.parse().map_err(|e: toml::de::Error| e.to_string())?;
        let mut c = Config::default();
        if let Some(m) = v.get("markers") {
            let arr = m.as_array().ok_or("markers must be a list")?;
            for x in arr {
                let s = x.as_str().ok_or("markers must be strings")?;
                if !s.is_empty() {
                    c.markers.push(s.to_string());
                }
            }
        }
        if let Some(l) = v.get("labels") {
            let t = l.as_table().ok_or("labels must be a table")?;
            for (k, x) in t {
                c.labels
                    .push((k.clone(), x.as_str().ok_or("label values must be strings")?.to_string()));
            }
        }
        Ok(c)
    }

    /// $PHI_HOOK_CONFIG, then $CLAUDE_PROJECT_DIR/.phi-hook.toml, then ~/.config/phi-hook/config.toml.
    pub fn discover(explicit: Option<&str>) -> Result<Self, String> {
        let mut cands: Vec<std::path::PathBuf> = Vec::new();
        if let Some(p) = explicit {
            cands.push(p.into());
        }
        if let Ok(p) = std::env::var("PHI_HOOK_CONFIG") {
            cands.push(p.into());
        }
        if let Ok(d) = std::env::var("CLAUDE_PROJECT_DIR") {
            cands.push(std::path::Path::new(&d).join(".phi-hook.toml"));
        }
        if let Some(h) = home_dir() {
            cands.push(h.join(".config").join("phi-hook").join("config.toml"));
        }
        for c in cands {
            if c.is_file() {
                let s = std::fs::read_to_string(&c).map_err(|e| format!("{}: {e}", c.display()))?;
                return Config::from_toml(&s).map_err(|e| format!("{}: {e}", c.display()));
            }
        }
        Ok(Config::default())
    }
}

/// One rule as built: name, severity, pattern source, case-insensitive flag. Exposed for the parity test.
#[derive(Clone, Debug)]
pub struct Spec {
    pub name: String,
    pub severity: Severity,
    pub pattern: String,
    pub ci: bool,
}

struct Rule {
    spec: Spec,
    src: String,
    rx: std::sync::OnceLock<FRegex>, // compiled on first candidate line: start-up stays ~ms
}

impl Rule {
    fn rx(&self) -> &FRegex {
        // built-in patterns are tested to compile; config patterns were already compiled as prefilter cores
        self.rx.get_or_init(|| fancy(&self.src).expect("rule pattern compiles"))
    }
}

/// Where a candidate comes from: a keyword family or a core regex. `rules` = indices into Scanner::rules.
struct Tag {
    rules: Vec<usize>,
}

pub struct Scanner {
    rules: Vec<Rule>,
    tags: Vec<Tag>,
    ac: AhoCorasick,
    ac_tag: Vec<usize>,          // aho-corasick pattern id -> tag
    cores: Vec<(CoreRx, usize)>, // core regex -> tag
}

enum CoreRx {
    Plain(Regex),
    Fancy(FRegex),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub rule: String,
    pub severity: Severity,
    pub count: usize,
    pub lines: Vec<usize>,
}

#[derive(Default, Debug)]
pub struct Report {
    pub hits: BTreeMap<String, Hit>,
    pub truncated: bool,
    pub lines_confirmed: usize,
}

fn fancy(p: &str) -> Result<FRegex, String> {
    FRegex::new(&py_word_compat(p)).map_err(|e| format!("bad pattern: {e}"))
}

/// Python's `\w` is letters, numbers and `_` (str.isalnum: includes No like `²` `½`, excludes combining marks); Rust's
/// adds marks and drops No. Rewrite `\w \W \b \B` to Python's definition so both implementations agree on every input
/// (measured: 42/12,000 differential mismatches before this, all at such characters).
pub fn py_word_compat(p: &str) -> String {
    const W: &str = r"\p{L}\p{N}_";
    let mut out = String::with_capacity(p.len() + 16);
    let mut in_class = false;
    let mut chars = p.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let Some(n) = chars.next() else {
                out.push(c);
                break;
            };
            match (n, in_class) {
                ('w', false) => out.push_str(&format!("[{W}]")),
                ('w', true) => out.push_str(W),
                ('W', false) => out.push_str(&format!("[^{W}]")),
                ('b', false) => out.push_str(&format!("(?:(?<=[{W}])(?![{W}])|(?<![{W}])(?=[{W}]))")),
                ('B', false) => out.push_str(&format!("(?:(?<=[{W}])(?=[{W}])|(?<![{W}])(?![{W}]))")),
                _ => {
                    out.push(c);
                    out.push(n);
                }
            }
        } else {
            if c == '[' && !in_class {
                in_class = true;
                out.push(c);
                // a leading ']' or '^]' is a literal inside the class
                if chars.peek() == Some(&'^') {
                    out.push(chars.next().unwrap());
                }
                if chars.peek() == Some(&']') {
                    out.push(chars.next().unwrap());
                }
                continue;
            }
            if c == ']' && in_class {
                in_class = false;
            }
            out.push(c);
        }
    }
    out
}

/// A label family's name and its prefilter keywords (None for config families, which are prefiltered as cores).
type FamilyKeywords = (String, Option<Vec<String>>);

impl Scanner {
    pub fn specs(cfg: &Config) -> Vec<Spec> {
        Self::build_specs(cfg).0
    }

    /// (specs in reference order, per-family (name, keywords or None for config families))
    fn build_specs(cfg: &Config) -> (Vec<Spec>, Vec<FamilyKeywords>) {
        let mut fams: Vec<(String, String, Option<Vec<String>>)> = builtin_labels()
            .into_iter()
            .map(|(n, f, k)| (n.to_string(), f, Some(k.iter().map(|s| s.to_string()).collect())))
            .collect();
        for (n, frag) in &cfg.labels {
            if let Some(e) = fams.iter_mut().find(|e| &e.0 == n) {
                if &e.1 != frag {
                    e.1 = frag.clone();
                    e.2 = None; // overridden: its keywords no longer cover it
                }
            } else {
                fams.push((n.clone(), frag.clone(), None));
            }
        }
        let value = r"[A-Za-z]{0,3}\d[\w\-/]{2,}";
        let mut specs = Vec::new();
        for (n, frag, _) in &fams {
            specs.push(Spec {
                name: format!("label+value:{n}"),
                severity: Severity::High,
                pattern: format!("{B}{frag}{E}{}{value}", val()),
                ci: true,
            });
            specs.push(Spec {
                name: format!("label:{n}"),
                severity: Severity::Medium,
                pattern: format!("{B}{frag}{E}"),
                ci: true,
            });
        }
        specs.push(Spec {
            name: "ssn".into(),
            severity: Severity::High,
            pattern: SSN.into(),
            ci: false,
        });
        let marker: Vec<String> = cfg.markers.iter().map(|m| format!("(?:{m})")).collect();
        if !marker.is_empty() {
            specs.push(Spec {
                name: "configured-marker".into(),
                severity: Severity::High,
                pattern: marker.join("|"),
                ci: true,
            });
        }
        let w = ws();
        let age = format!(r"{B}(?:age[d]?{w}*[:=]?{w}*\d{{1,3}}\b|\d{{1,3}}{w}*(?:yo|y/o|year[s]?(?:{w}|-)old)\b)");
        specs.push(Spec {
            name: "age-in-context".into(),
            severity: Severity::Medium,
            pattern: age,
            ci: true,
        });
        specs.push(Spec {
            name: "email".into(),
            severity: Severity::Low,
            pattern: EMAIL.into(),
            ci: false,
        });
        let phone = format!(r"(?<!\d)(?:\(\d{{3}}\){w}?|\d{{3}}[\-.])\d{{3}}[\-.]\d{{4}}(?!\d)");
        specs.push(Spec {
            name: "us-phone".into(),
            severity: Severity::Low,
            pattern: phone,
            ci: false,
        });
        let famkw = fams.into_iter().map(|(n, _, k)| (n, k)).collect();
        (specs, famkw)
    }

    pub fn new(cfg: &Config) -> Result<Self, String> {
        let (specs, famkw) = Self::build_specs(cfg);
        let mut rules = Vec::new();
        for s in &specs {
            let p = if s.ci {
                format!("(?i){}", s.pattern)
            } else {
                s.pattern.clone()
            };
            rules.push(Rule {
                spec: s.clone(),
                src: p,
                rx: std::sync::OnceLock::new(),
            });
        }
        let idx = |name: &str| specs.iter().position(|s| s.name == name);
        let mut tags = Vec::new();
        let mut kw_pats: Vec<String> = Vec::new();
        let mut ac_tag = Vec::new();
        let mut cores = Vec::new();
        let mut extra_frags = Vec::new();
        for (n, kws) in &famkw {
            let t = tags.len();
            tags.push(Tag {
                rules: [idx(&format!("label+value:{n}")), idx(&format!("label:{n}"))]
                    .into_iter()
                    .flatten()
                    .collect(),
            });
            match kws {
                Some(k) => {
                    for kw in k {
                        kw_pats.push(kw.clone());
                        ac_tag.push(t);
                    }
                }
                None => extra_frags.push((n.clone(), t)),
            }
        }
        // config / overridden families: no keywords, so the family's own label regex is the prefilter
        let frag_of = |n: &str| -> String {
            cfg.labels
                .iter()
                .rev()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        for (n, t) in extra_frags {
            cores.push((CoreRx::Fancy(fancy(&format!("(?i){B}(?:{}){E}", frag_of(&n)))?), t));
        }
        let t = tags.len();
        tags.push(Tag {
            rules: idx("ssn").into_iter().collect(),
        });
        cores.push((CoreRx::Plain(Regex::new(SSN_CORE).unwrap()), t));
        if let Some(i) = idx("configured-marker") {
            let t = tags.len();
            tags.push(Tag { rules: vec![i] });
            cores.push((CoreRx::Fancy(fancy(&format!("(?i){}", specs[i].pattern))?), t));
        }
        let t = tags.len();
        tags.push(Tag {
            rules: idx("age-in-context").into_iter().collect(),
        });
        for kw in AGE_KEYWORDS {
            kw_pats.push(kw.to_string());
            ac_tag.push(t);
        }
        let t = tags.len();
        tags.push(Tag {
            rules: idx("email").into_iter().collect(),
        });
        kw_pats.push("@".into());
        ac_tag.push(t);
        let t = tags.len();
        tags.push(Tag {
            rules: idx("us-phone").into_iter().collect(),
        });
        cores.push((CoreRx::Plain(Regex::new(PHONE_CORE).unwrap()), t));
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&kw_pats)
            .map_err(|e| e.to_string())?;
        Ok(Scanner {
            rules,
            tags,
            ac,
            ac_tag,
            cores,
        })
    }

    /// Scan `text`. Rules below `floor` are ignored. `max_lines`: line numbers kept per rule. `stop_after`: stop once
    /// that many lines have matched (counts then cover only the lines scanned).
    pub fn scan(&self, text: &str, floor: Severity, max_lines: usize, stop_after: Option<usize>) -> Report {
        let folded = fold4(text);
        let ci_text: &str = folded.as_deref().unwrap_or(text);
        let lines_ci = split_lines(ci_text);
        let lines_cs = if folded.is_some() {
            split_lines(text)
        } else {
            lines_ci.clone()
        };
        let ci_starts: Vec<usize> = lines_ci.iter().map(|l| l.0).collect();
        let active: Vec<bool> = self.rules.iter().map(|r| r.spec.severity >= floor).collect();
        let tag_live: Vec<bool> = self.tags.iter().map(|t| t.rules.iter().any(|&i| active[i])).collect();

        // (line index, tag) candidates
        let mut cand: Vec<(usize, usize)> = Vec::new();
        let line_of = |pos: usize| ci_starts.partition_point(|&s| s <= pos) - 1;
        for m in self.ac.find_overlapping_iter(ci_text) {
            let t = self.ac_tag[m.pattern().as_usize()];
            if tag_live[t] {
                cand.push((line_of(m.start()), t));
            }
        }
        for (rx, t) in &self.cores {
            if !tag_live[*t] {
                continue;
            }
            match rx {
                CoreRx::Plain(r) => {
                    for m in r.find_iter(ci_text) {
                        cand.push((line_of(m.start()), *t));
                    }
                }
                CoreRx::Fancy(r) => {
                    for m in r.find_iter(ci_text).flatten() {
                        cand.push((line_of(m.start()), *t));
                    }
                }
            }
        }
        cand.sort_unstable();
        cand.dedup();

        let mut rep = Report::default();
        let mut order: Vec<usize> = Vec::new(); // rule indices, first-hit order irrelevant (BTreeMap output)
        let mut counts = vec![0usize; self.rules.len()];
        let mut lines: Vec<Vec<usize>> = vec![Vec::new(); self.rules.len()];
        let mut i = 0;
        while i < cand.len() {
            let ln = cand[i].0;
            let mut want = vec![false; self.rules.len()];
            while i < cand.len() && cand[i].0 == ln {
                for &r in &self.tags[cand[i].1].rules {
                    if active[r] {
                        want[r] = true;
                    }
                }
                i += 1;
            }
            let (a, b) = (lines_ci[ln].0, lines_ci[ln].1);
            let ci_line = &ci_text[a..b];
            let cs_line = &text[lines_cs[ln].0..lines_cs[ln].1];
            let mut hit_line = false;
            for (r, w) in want.iter().enumerate() {
                if !*w {
                    continue;
                }
                let rule = &self.rules[r];
                let seg = if rule.spec.ci { ci_line } else { cs_line };
                let k = rule.rx().find_iter(seg).filter(|m| m.is_ok()).count();
                if k > 0 {
                    if counts[r] == 0 {
                        order.push(r);
                    }
                    counts[r] += k;
                    if lines[r].len() < max_lines {
                        lines[r].push(ln + 1);
                    }
                    hit_line = true;
                }
            }
            if hit_line {
                rep.lines_confirmed += 1;
                if let Some(n) = stop_after
                    && rep.lines_confirmed >= n
                {
                    rep.truncated = i < cand.len();
                    break;
                }
            }
        }
        for r in order {
            let s = &self.rules[r].spec;
            rep.hits.insert(
                s.name.clone(),
                Hit {
                    rule: s.name.clone(),
                    severity: s.severity,
                    count: counts[r],
                    lines: std::mem::take(&mut lines[r]),
                },
            );
        }
        rep
    }
}

/// Replace the non-ASCII chars that Python's re.IGNORECASE matches to ASCII letters (U+0130, U+0131 -> i, U+017F -> s,
/// U+212A -> k). Rust's simple case folding misses the first two. Returns None when none are present (the usual case).
pub fn fold4(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let any = memchr::memchr2(0xC4, 0xC5, b).is_some() || memchr::memmem::find(b, "\u{212A}".as_bytes()).is_some();
    if !any {
        return None;
    }
    let has = text.contains(['\u{130}', '\u{131}', '\u{17F}', '\u{212A}']);
    if !has {
        return None;
    }
    Some(
        text.chars()
            .map(|c| match c {
                '\u{130}' | '\u{131}' => 'i',
                '\u{17F}' => 's',
                '\u{212A}' => 'k',
                c => c,
            })
            .collect(),
    )
}

/// Lines as (start, end) byte ranges, terminator excluded. Breaks: \r\n and \n \r \v \f \x1c \x1d \x1e \x85
/// U+2028 U+2029 (Python's str.splitlines set). A trailing break yields a final empty line.
pub fn split_lines(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let other = memchr::memchr3(b'\r', 0x0b, 0x0c, b).is_some()
        || memchr::memchr3(0x1c, 0x1d, 0x1e, b).is_some()
        || memchr::memmem::find(b, "\u{85}".as_bytes()).is_some()
        || memchr::memmem::find(b, "\u{2028}".as_bytes()).is_some()
        || memchr::memmem::find(b, "\u{2029}".as_bytes()).is_some();
    let mut out = Vec::new();
    let mut start = 0;
    if !other {
        for e in memchr::memchr_iter(b'\n', b) {
            out.push((start, e));
            start = e + 1;
        }
    } else {
        let mut it = text.char_indices().peekable();
        while let Some((i, c)) = it.next() {
            let brk = matches!(
                c,
                '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}'
            );
            if brk {
                out.push((start, i));
                let mut next = i + c.len_utf8();
                if c == '\r'
                    && let Some(&(j, '\n')) = it.peek()
                {
                    it.next();
                    next = j + 1;
                }
                start = next;
            }
        }
    }
    out.push((start, b.len()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::fx;

    fn sc() -> Scanner {
        Scanner::new(&Config::default()).unwrap()
    }

    #[test]
    fn every_rule_compiles() {
        let cfg = Config {
            markers: vec![r"zz_\w+".into()],
            labels: vec![("acct".into(), "acct[_ ]?no".into())],
        };
        let s = Scanner::new(&cfg).unwrap();
        for r in &s.rules {
            let _ = r.rx();
        }
    }

    #[test]
    fn clean_text_is_clean() {
        let r = sc().scan(
            "po_number,item_id,vendor_item,qty,unit_price\n1,2,3,4,5\n",
            Severity::Low,
            20,
            None,
        );
        assert!(r.hits.is_empty(), "{:?}", r.hits);
    }

    #[test]
    fn label_value_and_lines() {
        let text = format!("ok\n{}\nok\n{}\n", fx("id_line"), fx("name_label_line"));
        let r = sc().scan(&text, Severity::Medium, 20, None);
        assert_eq!(r.hits[fx("rule_id_value")].lines, vec![2]);
        assert_eq!(r.hits[fx("rule_person")].lines, vec![4]);
    }

    #[test]
    fn dotless_i_folds_like_python() {
        let r = sc().scan("\u{131}cd10 code", Severity::Medium, 20, None);
        assert!(r.hits.contains_key("label:diagnosis"), "{:?}", r.hits);
    }

    #[test]
    fn line_breaks_match_splitlines() {
        let t = "a\r\nb\rc\u{2028}d\n";
        let l: Vec<&str> = split_lines(t).iter().map(|&(a, b)| &t[a..b]).collect();
        assert_eq!(l, vec!["a", "b", "c", "d", ""]);
    }

    #[test]
    fn stop_after_stops() {
        let t = format!("{}\n", fx("id_line")).repeat(100);
        let r = sc().scan(&t, Severity::Medium, 20, Some(5));
        assert_eq!(r.lines_confirmed, 5);
        assert!(r.truncated);
    }

    /// PHI-looking test strings belong in tests/fixtures/synthetic-phi.toml (src/fixtures.rs), so the sources can be
    /// read through the hook. lib.rs holds the rule tables themselves and is the one file allowed to hit.
    #[test]
    fn sources_other_than_the_rule_tables_pass_the_hook() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut checked = 0;
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "rs") || p.file_name().is_some_and(|n| n == "lib.rs") {
                continue;
            }
            let r = sc().scan(&std::fs::read_to_string(&p).unwrap(), Severity::Medium, 5, None);
            let lines: Vec<usize> = r.hits.values().flat_map(|h| h.lines.clone()).collect();
            assert!(
                lines.is_empty(),
                "{} lines {lines:?}: move the string into tests/fixtures",
                p.display()
            );
            checked += 1;
        }
        assert!(checked >= 5, "found only {checked} source files");
    }

    #[test]
    fn home_falls_back_to_userprofile() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| std::ffi::OsString::from(*v))
            }
        };
        let p = std::path::PathBuf::from;
        assert_eq!(
            home_from(env(&[("HOME", "/h"), ("USERPROFILE", "C:\\u")])),
            Some(p("/h"))
        );
        assert_eq!(home_from(env(&[("USERPROFILE", "C:\\u")])), Some(p("C:\\u")));
        assert_eq!(
            home_from(env(&[("HOME", ""), ("USERPROFILE", "C:\\u")])),
            Some(p("C:\\u"))
        );
        assert_eq!(home_from(env(&[])), None);
    }
}
