//! Test fixtures: every PHI-looking test string lives in `tests/fixtures/synthetic-phi.toml`, not in src/, so the
//! hook's own sources can be read through the hook (and an exemption can name the fixtures directory alone).
//! Compiled into both the library's and the binary's tests.
#![allow(dead_code)]

use std::sync::OnceLock;

fn table() -> &'static toml::Table {
    static T: OnceLock<toml::Table> = OnceLock::new();
    T.get_or_init(|| {
        include_str!("../tests/fixtures/synthetic-phi.toml")
            .parse()
            .expect("tests/fixtures/synthetic-phi.toml parses")
    })
}

/// One fixture string.
pub fn fx(key: &str) -> &'static str {
    table()
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("no fixture string `{key}`"))
}

/// A fixture list of strings.
pub fn fx_list(key: &str) -> Vec<&'static str> {
    table()
        .get(key)
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("no fixture list `{key}`"))
        .iter()
        .map(|v| v.as_str().expect("fixture lists hold strings"))
        .collect()
}
