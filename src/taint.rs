//! Path taint: files whose output this session already withheld, and files derived from them, stay withheld.
//!
//! Covers what a header lookup cannot: a derived file with no header (`tail -n +2 cases.csv > rows.csv`, then
//! `head rows.csv`), a file whose PHI labels are not on line 1 (a report with a labelled table at line 40: once a view
//! of it was withheld, later slices are too), and copies / moves of either.
//!
//! Storage: one append-only file per Claude Code session (`<state dir>/sessions/<session id>.taint`), one 64-bit
//! FNV-1a hash of a canonical path per line, in hex. No file names, no contents. Hooks run as separate processes and
//! can run in parallel; each appends whole short lines (O_APPEND), so concurrent writers do not interleave. Session
//! files older than PRUNE_AFTER are removed when a new one is created.
//!
//! Best effort: if the state dir cannot be read or written, taint is simply off for that call. It narrows misses; it
//! is never the only check, so it does not fail closed.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const PRUNE_AFTER: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Default)]
pub struct Taint {
    file: Option<PathBuf>,
    keys: HashSet<u64>,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[cfg(unix)]
fn path_bytes(p: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    p.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
fn path_bytes(p: &Path) -> Vec<u8> {
    p.to_string_lossy().as_bytes().to_vec()
}

/// Canonical path (symlinks and `..` resolved). A path that no longer exists (a `mv` source) is keyed by its
/// canonical parent + name, which equals the canonical path it had while it existed (unless it was itself a link).
pub fn key(p: &Path) -> u64 {
    let canon = std::fs::canonicalize(p).ok().or_else(|| {
        let parent = std::fs::canonicalize(p.parent()?).ok()?;
        Some(parent.join(p.file_name()?))
    });
    fnv1a(&path_bytes(canon.as_deref().unwrap_or(p)))
}

fn session_name(sid: &str) -> String {
    if !sid.is_empty() && sid.len() <= 128 && sid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        sid.to_string()
    } else {
        format!("h{:016x}", fnv1a(sid.as_bytes()))
    }
}

impl Taint {
    /// Off (empty, never written) without a state dir or a session id.
    pub fn open(dir: Option<&Path>, session: Option<&str>) -> Taint {
        let (Some(dir), Some(sid)) = (dir, session) else {
            return Taint::default();
        };
        let file = dir.join("sessions").join(format!("{}.taint", session_name(sid)));
        let keys = std::fs::read_to_string(&file)
            .map(|s| {
                s.lines()
                    .filter_map(|l| u64::from_str_radix(l.trim(), 16).ok())
                    .collect()
            })
            .unwrap_or_default();
        Taint { file: Some(file), keys }
    }

    pub fn contains(&self, p: &Path) -> bool {
        !self.keys.is_empty() && self.keys.contains(&key(p))
    }

    pub fn keys(&self) -> &HashSet<u64> {
        &self.keys
    }

    /// Record paths (best effort; errors are ignored).
    pub fn mark(&mut self, paths: &[PathBuf]) {
        let new: Vec<u64> = paths
            .iter()
            .map(|p| key(p))
            .filter(|k| !self.keys.contains(k))
            .collect();
        let Some(file) = &self.file else { return };
        if new.is_empty() {
            return;
        }
        let dir = file.parent().unwrap_or(Path::new("."));
        let fresh = !file.exists();
        if std::fs::create_dir_all(dir).is_err() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let mut body = String::new();
        for k in &new {
            body.push_str(&format!("{k:016x}\n"));
        }
        let ok = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(file)
            .and_then(|mut f| f.write_all(body.as_bytes()))
            .is_ok();
        if ok {
            self.keys.extend(new);
            if fresh {
                prune(dir, file);
            }
        }
    }
}

fn prune(dir: &Path, keep: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let now = SystemTime::now();
    for e in rd.flatten() {
        let p = e.path();
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > PRUNE_AFTER);
        if old && p != keep && p.extension().is_some_and(|x| x == "taint") {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("phi-hook-taint-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("data")).unwrap();
        d
    }

    #[test]
    fn marks_persist_per_session_and_store_no_names() {
        let d = dir("a");
        let f = d.join("data").join("cases.csv");
        std::fs::write(&f, "x\n").unwrap();
        let mut t = Taint::open(Some(&d), Some("sess-1"));
        assert!(!t.contains(&f));
        t.mark(std::slice::from_ref(&f));
        t.mark(std::slice::from_ref(&f)); // no duplicate line
        assert!(Taint::open(Some(&d), Some("sess-1")).contains(&f));
        assert!(!Taint::open(Some(&d), Some("sess-2")).contains(&f)); // other session
        let stored = std::fs::read_to_string(d.join("sessions/sess-1.taint")).unwrap();
        assert_eq!(stored.lines().count(), 1);
        assert!(!stored.contains("cases"));
        // same file through `..` and a relative-looking route
        assert!(Taint::open(Some(&d), Some("sess-1")).contains(&d.join("data/../data/cases.csv")));
    }

    #[test]
    fn moved_file_keeps_its_key_and_odd_session_ids_are_hashed() {
        let d = dir("b");
        let f = d.join("data").join("gone.csv");
        std::fs::write(&f, "x\n").unwrap();
        let k = key(&f);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(key(&f), k);
        let mut t = Taint::open(Some(&d), Some("../../etc/passwd"));
        t.mark(&[d.join("data")]);
        let names: Vec<String> = std::fs::read_dir(d.join("sessions"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1);
        assert!(names[0].starts_with('h') && names[0].ends_with(".taint"), "{names:?}");
    }

    #[test]
    fn off_without_dir_or_session() {
        let mut t = Taint::open(None, Some("s"));
        t.mark(&[PathBuf::from("/x")]);
        assert!(!t.contains(Path::new("/x")));
        assert!(
            Taint::open(Some(Path::new("/nonexistent-dir-xyz")), None)
                .keys()
                .is_empty()
        );
    }
}
