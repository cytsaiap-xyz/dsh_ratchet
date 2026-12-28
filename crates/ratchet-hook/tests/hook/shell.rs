//! A `Bash` call without a session of its own, and the reason of its deny.

use std::path::Path;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

pub fn bash(dir: &Path, command: &str) -> HookOutput {
    let id = format!("toolu_{}", crate::support::next());
    let payload = json!({
        "session_id": "s1",
        "transcript_path": "/nowhere/transcript.jsonl",
        "cwd": dir.to_str().unwrap(),
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": id,
    });
    ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&payload).unwrap(), None)
}

/// The reason of a deny; panics on anything else.
pub fn deny_reason(out: &HookOutput, what: &str) -> String {
    assert_eq!(out.exit_code, 0, "{what}: a deny is JSON on exit 0");
    let v: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("{what}: no deny JSON: {out:?}"));
    let h = &v["hookSpecificOutput"];
    assert_eq!(h["permissionDecision"], "deny", "{what}");
    h["permissionDecisionReason"].as_str().unwrap().to_owned()
}
