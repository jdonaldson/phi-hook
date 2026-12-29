//! `phi-hook probe --log FILE`: a diagnostic hook for settling what Claude Code hooks receive and honour.
//!
//! Logs one JSON line per hook call with the payload's SHAPE only: JSON types, object keys, string lengths, and whether
//! a probe sentinel or the synthetic canary appears. Never logs values (no command text, no output text).
//!
//! Replacement experiments (synthetic, triggered by sentinels anywhere in tool_input or tool_response):
//!   PHIHOOK_PROBE_A  PostToolUse: `updatedToolOutput` = a copy of tool_response with every string leaf replaced
//!                    (shape-preserving, so it suits Bash, Grep, Read, MCP alike).
//!   PHIHOOK_PROBE_B  PostToolUse on an MCP tool: the same copy via `updatedMCPToolOutput` instead.
//!   PHIHOOK_PROBE_SIZE  log only (for measuring how much output the hook receives).
//! Canaries are `canary-<random hex>` written by probe/make_targets.py (and the MCP server, per start); if the model can
//! quote the token after a replacement, the replacement did not take effect.

use serde_json::{Map, Value, json};
use std::io::{Read, Write};

pub const CANARY: &str = "canary-"; // prefix; the token after it is random per run, so the model cannot know it
const REPLACED: &str = "[phi-hook probe: replaced]";

fn shape(v: &Value, depth: usize) -> Value {
    if depth > 6 {
        return json!("...");
    }
    match v {
        Value::Null => json!("null"),
        Value::Bool(_) => json!("bool"),
        Value::Number(_) => json!("number"),
        Value::String(s) => json!({"str_len": s.len()}),
        Value::Array(a) => {
            // shape of the first 3 elements + length: enough to see content-block structure
            json!({"array_len": a.len(), "items": a.iter().take(3).map(|x| shape(x, depth + 1)).collect::<Vec<_>>()})
        }
        Value::Object(o) => {
            let m: Map<String, Value> = o.iter().map(|(k, x)| (k.clone(), shape(x, depth + 1))).collect();
            Value::Object(m)
        }
    }
}

/// Structural string fields that must survive replacement, or the output no longer parses as its type
/// (e.g. an MCP content block needs `"type": "text"`), and Claude Code falls back to the original.
const KEEP: &[&str] = &["type", "mimeType"];

fn replace_strings(v: &Value) -> Value {
    match v {
        Value::String(_) => json!(REPLACED),
        Value::Array(a) => Value::Array(a.iter().map(replace_strings).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| {
                    (
                        k.clone(),
                        if KEEP.contains(&k.as_str()) {
                            x.clone()
                        } else {
                            replace_strings(x)
                        },
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

pub fn run(log: &str) -> i32 {
    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() {
        return 0;
    }
    let inp: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => {
            append(log, &json!({"error": "unparseable hook input", "bytes": raw.len()}));
            return 0;
        }
    };
    let event = inp.get("hook_event_name").and_then(Value::as_str).unwrap_or("");
    let tool = inp.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let has = |s: &str| raw.contains(s);
    let sentinel = if has("PHIHOOK_PROBE_B") {
        "B"
    } else if has("PHIHOOK_PROBE_A") {
        "A"
    } else if has("PHIHOOK_PROBE_SIZE") {
        "SIZE"
    } else {
        ""
    };
    let resp = inp.get("tool_response");
    let mut action = "none";
    let mut out: Option<Value> = None;
    if event == "PostToolUse"
        && let Some(r) = resp
    {
        if sentinel == "A" {
            out = Some(
                json!({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": replace_strings(r)}}),
            );
            action = "replaced-via-updatedToolOutput";
        } else if sentinel == "B" && tool.starts_with("mcp__") {
            out = Some(
                json!({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": replace_strings(r)}}),
            );
            action = "replaced-via-updatedMCPToolOutput";
        }
    }
    let mut keys: Vec<&str> = inp
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    keys.sort();
    append(
        log,
        &json!({
            "ts": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            "event": event,
            "tool": tool,
            "payload_keys": keys,
            "payload_bytes": raw.len(),
            "tool_input_shape": inp.get("tool_input").map(|v| shape(v, 0)),
            "tool_response_shape": resp.map(|v| shape(v, 0)),
            "prompt_len": inp.get("prompt").and_then(Value::as_str).map(str::len),
            "sentinel": sentinel,
            "canary_present": has(CANARY),
            "action": action,
        }),
    );
    if let Some(o) = out {
        let _ = std::io::stdout().write_all(o.to_string().as_bytes());
    }
    0
}

fn append(log: &str, rec: &Value) {
    if let Some(dir) = std::path::Path::new(log).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(log) {
        let _ = writeln!(f, "{rec}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_has_no_values() {
        let v = json!({"stdout": crate::fixtures::fx("id_line"), "n": 3, "a": ["x", {"text": "secret"}]});
        let s = shape(&v, 0).to_string();
        assert!(!s.contains("1234567") && !s.contains("secret"), "{s}");
        assert!(s.contains("str_len"));
    }

    #[test]
    fn replacement_keeps_shape() {
        let v = json!({"stdout": "x", "stderr": "", "interrupted": false, "isImage": false});
        let r = replace_strings(&v);
        assert_eq!(r["interrupted"], json!(false));
        assert_eq!(r["stdout"], json!(REPLACED));
        let m = replace_strings(&json!([{"type": "text", "text": "canary"}]));
        assert_eq!(m[0]["type"], json!("text"));
        assert_eq!(m[0]["text"], json!(REPLACED));
    }
}
