//! The OpenCode adapter: `ratchet hook <Event> --harness opencode`.
//!
//! Invoked by `.opencode/plugins/ratchet.ts` delegating OpenCode plugin hooks:
//! - `tool.execute.before`: `{sessionID, callID?, cwd, tool, args}`
//!   (`bash`, `shell` in OpenCode 2 -> `args.command`, run in `args.workdir`;
//!   `write`/`edit` -> `args.filePath`/`args.path`;
//!   `patch`/`apply_patch` -> every file `args.patchText` names)
//! - `tool.execute.after`: `{sessionID, callID?, cwd, tool, args, output?, error?, metadata?}`
//!   from OpenCode 1, with `result` for `output` and `metadata` from OpenCode 2
//! - `session.created` / `session.start`: `{sessionID, cwd}`
//!
//! Out (ALWAYS exit 0 + JSON consumed by `.opencode/plugins/ratchet.ts`):
//! - `tool.execute.before` Deny -> `{"decision":"deny","reason":"..."}`
//! - `tool.execute.before` Warn -> `{"decision":"allow","systemMessage":"..."}`
//! - `tool.execute.before` Allow / unsupported / errors -> `{"decision":"allow"}`
//! - `tool.execute.after` / `session.start` -> `{}` (or `{"systemMessage":"..."}` on session start).

use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::translate::{
    allow_json, call_workdir, empty_json, extract_exit_code, extract_system_message, first_non_empty_str,
    json_output, non_empty_error, non_empty_str, normalize_event_name, normalize_tool,
    parse_claude_pre_tool_output, pre_tool_translation, run_adapter_entry, take_post_response, take_tool_input_field,
    translate_input_bytes, EventMeta, HookTranslator, PreToolDecision, ToolMap, Translation,
};
use crate::stop::EXIT_STATUS_UNKNOWN;
use crate::{Harness, Options};

pub const HARNESS_ARG: &str = "opencode";

const SHELL_TOOLS: [&str; 5] = ["bash", "Bash", "shell", "sh", "run_command"];
const EXTRA_WRITE_TOOLS: [&str; 9] = [
    "write",
    "edit",
    "patch",
    "multiedit",
    "write_file",
    "edit_file",
    "create_file",
    "delete_file",
    "apply_patch",
];
const EXTRA_READ_TOOLS: [&str; 2] = ["read", "view"];
const WRITE_PATH_KEYS: [&str; 5] = ["filePath", "file_path", "path", "notebook_path", "target_file"];
const COMMAND_KEYS: [&str; 2] = ["command", "cmd"];

const TOOL_MAP: ToolMap<'static> = ToolMap {
    shell_tools: &SHELL_TOOLS,
    extra_write_tools: &EXTRA_WRITE_TOOLS,
    extra_read_tools: &EXTRA_READ_TOOLS,
    write_path_keys: &WRITE_PATH_KEYS,
    command_keys: &COMMAND_KEYS,
    include_run_in_background: false,
};

struct OpenCodeTranslator;

/// How a shell call ended, by what OpenCode says of it.
#[derive(Debug, PartialEq, Eq)]
enum ShellEnd {
    Exited(i64),
    /// Ended by a signal or at its timeout, so without an exit status.
    Killed,
    /// Moved to the background, or started there: not ended.
    Running,
    /// The answer does not say.
    Unknown,
}

/// OpenCode 1 gives `metadata.exit`, a number or `null`. OpenCode 2 gives
/// `result.output.exitCode`, the same, and names the shell (`shellID`) only
/// while the command still runs.
fn shell_end(payload: &Value) -> ShellEnd {
    let result = payload.get("result");
    let output = result.and_then(|r| r.get("output"));
    let metadata = result.and_then(|r| r.get("metadata")).or_else(|| payload.get("metadata"));
    let names_shell = |v: Option<&Value>| v.and_then(|v| v.get("shellID")).is_some_and(|id| !id.is_null());
    if names_shell(output) || (result.is_some() && names_shell(metadata)) {
        return ShellEnd::Running;
    }
    if let Some(code) = extract_exit_code(payload, &["metadata"]) {
        return ShellEnd::Exited(code);
    }
    match output.and_then(|o| o.get("exitCode")).or_else(|| metadata.and_then(|m| m.get("exit"))) {
        Some(status) => status.as_i64().map_or(ShellEnd::Killed, ShellEnd::Exited),
        None => ShellEnd::Unknown,
    }
}

/// The text of an OpenCode 2 `result` as the response of a shell call, marked
/// when no exit status came with it: then the text has to tell.
fn result_response(result: &Value, end: &ShellEnd) -> Value {
    let output = result.get("output");
    let text = output.and_then(Value::as_str).or_else(|| output.and_then(|o| o.get("output")).and_then(Value::as_str));
    let mut response = json!({ "stdout": text.unwrap_or_default() });
    if *end == ShellEnd::Unknown {
        response[EXIT_STATUS_UNKNOWN] = Value::Bool(true);
    }
    response
}

/// Parses either an OpenCode plugin hook name (`tool.execute.before`,
/// `tool.execute.after`, `session.created`, `session.start`, `session.idle`)
/// or a standard Ratchet hook event name.
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match normalize_event_name(event).as_str() {
        "sessioncreated" | "sessionstart" => Some(HookEventName::SessionStart),
        "toolexecutebefore" | "pretooluse" => Some(HookEventName::PreToolUse),
        "toolexecuteafter" | "posttooluse" => Some(HookEventName::PostToolUse),
        "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
        "sessionidle" | "stop" => Some(HookEventName::Stop),
        _ => HookEventName::parse(event),
    }
}

/// Handles one OpenCode plugin event from raw stdin bytes without exiting.
pub fn handle(event: HookEventName, stdin: &[u8], options: &Options) -> HookOutput {
    handle_entry(event, stdin, options, false, Instant::now())
}

pub(crate) fn handle_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    run_adapter_entry(&OpenCodeTranslator, event, stdin, options, arm_watchdog, started)
}

impl HookTranslator for OpenCodeTranslator {
    fn harness(&self) -> Harness {
        Harness::OpenCode
    }

    fn fail_open_fallback(&self, event: HookEventName) -> HookOutput {
        match event {
            HookEventName::PreToolUse => allow_json("decision", "allow"),
            _ => empty_json(),
        }
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let meta = EventMeta {
            session_id: first_non_empty_str(payload, &["sessionID", "session_id", "sessionId"])
                .unwrap_or_default(),
            cwd: first_non_empty_str(payload, &["cwd", "directory", "worktree"]).unwrap_or_default(),
            transcript_path: non_empty_str(payload, "transcript_path"),
            tool_use_id: first_non_empty_str(payload, &["callID", "call_id", "tool_use_id", "toolUseId"]),
        };

        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::PreToolUse => {
                let tool_name = first_non_empty_str(payload, &["tool", "tool_name", "toolName"])?;
                let args = take_tool_input_field(payload, &["args", "tool_input", "toolInput"]);
                if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                    return pre_tool_translation(meta, &tool_name, args, &TOOL_MAP);
                }
                // The project's plan judges the command, read from the
                // directory it runs in, wherever that is.
                let there = call_workdir(&args, &meta.cwd).map(|cwd| EventMeta { cwd, ..meta.clone() });
                let norm = normalize_tool(&tool_name, args, &TOOL_MAP)?;
                return Some(match there {
                    None => Translation::single(meta.pre_tool(norm)),
                    Some(there) => Translation::Batch(vec![meta.session_start(), there.pre_tool(norm)]),
                });
            }
            HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
                let tool_name = first_non_empty_str(payload, &["tool", "tool_name", "toolName"])?;
                if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                    return None;
                }
                let args = take_tool_input_field(payload, &["args", "tool_input", "toolInput"]);
                let end = shell_end(payload);
                if end == ShellEnd::Running {
                    return None;
                }
                let meta = match call_workdir(&args, &meta.cwd) {
                    Some(cwd) => EventMeta { cwd, ..meta },
                    None => meta,
                };
                let norm = normalize_tool(&tool_name, args, &TOOL_MAP)?;
                if event == HookEventName::PostToolUseFailure {
                    meta.post_tool_failure(norm, payload.get("error").and_then(non_empty_error))
                } else {
                    let is_error = payload
                        .get("isError")
                        .or_else(|| payload.get("is_error"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let failed_err = payload
                        .get("error")
                        .and_then(non_empty_error)
                        .or_else(|| match end {
                            ShellEnd::Exited(0) | ShellEnd::Unknown | ShellEnd::Running => None,
                            ShellEnd::Exited(code) => Some(format!("Exit code {code}")),
                            ShellEnd::Killed => Some("ended without an exit status".to_owned()),
                        })
                        .or_else(|| is_error.then(|| "tool failed".to_owned()));
                    match failed_err {
                        Some(err) => meta.post_tool_failure(norm, Some(err)),
                        None => {
                            let response = match payload.get("result") {
                                Some(result) => Some(result_response(result, &end)),
                                None => take_post_response(payload, &["output", "tool_response"]),
                            };
                            meta.post_tool(norm, response)
                        }
                    }
                }
            }
            HookEventName::Stop => {
                let active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
                meta.stop(active, None)
            }
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates an OpenCode JSON hook payload into Claude-shaped event bytes.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&OpenCodeTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the JSON contract consumed by
/// `.opencode/plugins/ratchet.ts` (always exit 0):
/// - `tool.execute.before` Deny -> `{"decision":"deny","reason":"..."}`
/// - `tool.execute.before` Warn -> `{"decision":"allow","systemMessage":"..."}`
/// - `tool.execute.before` Allow -> `{"decision":"allow"}`
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => {
                json_output(json!({ "decision": "deny", "reason": reason }))
            }
            PreToolDecision::Warn(msg) => {
                json_output(json!({ "decision": "allow", "systemMessage": msg }))
            }
            PreToolDecision::Allow => allow_json("decision", "allow"),
        },
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return json_output(json!({ "decision": "deny", "reason": output.stderr }));
            }
            if let Some(msg) = extract_system_message(output) {
                return json_output(json!({ "decision": "allow", "systemMessage": msg }));
            }
            empty_json()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => json_output(json!({ "systemMessage": msg })),
            None => empty_json(),
        },
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => empty_json(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_opencode_and_standard_event_names() {
        assert_eq!(parse_event("tool.execute.before"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("tool.execute.after"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("session.created"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("session.idle"), Some(HookEventName::Stop));
        assert_eq!(parse_event("PreToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("bogus"), None);
    }

    #[test]
    fn translates_opencode_bash_write_edit_and_after_payloads() {
        let bash = json!({
            "sessionID": "oc-1",
            "callID": "call-1",
            "cwd": "/repo",
            "tool": "bash",
            "args": { "command": "npm install" }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&bash).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "oc-1");
        assert_eq!(p["tool_use_id"], "call-1");
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "npm install");

        let edit = json!({
            "sessionID": "oc-1",
            "directory": "/repo",
            "tool": "edit",
            "args": { "filePath": "/repo/.env" }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&edit).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["cwd"], "/repo");
        assert_eq!(p["tool_name"], "Write");
        assert_eq!(p["tool_input"]["file_path"], "/repo/.env");

        let write = json!({
            "sessionID": "oc-1",
            "cwd": "/repo",
            "tool": "write",
            "args": { "path": "/repo/pnpm-lock.yaml" }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&write).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Write");
        assert_eq!(p["tool_input"]["file_path"], "/repo/pnpm-lock.yaml");

        let after_fail = json!({
            "sessionID": "oc-1",
            "cwd": "/repo",
            "tool": "bash",
            "args": { "command": "pnpm test" },
            "metadata": { "exit": 1 }
        });
        let (ev, _) =
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&after_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);

        let after_ok = json!({
            "sessionID": "oc-1",
            "cwd": "/repo",
            "tool": "bash",
            "args": { "command": "pnpm test" },
            "output": "PASS",
            "metadata": { "exit": 0 }
        });
        let (ev, bytes) =
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&after_ok).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_response"]["stdout"], "PASS");
    }

    /// How a shell call ended, in the words of OpenCode 1 and 2.
    #[test]
    fn a_shell_call_counts_by_how_it_ended() {
        let end = |payload: Value| shell_end(&payload);
        // OpenCode 1.
        assert_eq!(end(json!({ "metadata": { "exit": 0 } })), ShellEnd::Exited(0));
        assert_eq!(end(json!({ "metadata": { "exit": 2 } })), ShellEnd::Exited(2));
        assert_eq!(end(json!({ "metadata": { "exit": null } })), ShellEnd::Killed);
        assert_eq!(end(json!({ "output": "ok", "metadata": {} })), ShellEnd::Unknown);
        // OpenCode 2.
        let v2 = |output: Value, metadata: Value| end(json!({ "result": { "output": output, "metadata": metadata } }));
        assert_eq!(v2(json!({ "output": "ok", "exitCode": 0 }), json!({ "status": "completed", "exit": 0 })), ShellEnd::Exited(0));
        assert_eq!(v2(json!({ "output": "", "exitCode": 1 }), Value::Null), ShellEnd::Exited(1));
        assert_eq!(v2(json!({ "output": "", "exitCode": null, "killed": true }), Value::Null), ShellEnd::Killed);
        assert_eq!(v2(json!({ "output": "", "exitCode": null, "shellID": "sh_1" }), Value::Null), ShellEnd::Running);
        assert_eq!(v2(json!("text"), json!({ "status": "running", "shellID": "sh_1" })), ShellEnd::Running);
        assert_eq!(v2(json!("text"), Value::Null), ShellEnd::Unknown);
    }

    #[test]
    fn translates_opencode_2_shell_results() {
        let after = |result: Value| {
            let payload = json!({
                "sessionID": "oc-2", "callID": "c", "cwd": "/repo", "tool": "shell",
                "args": { "command": "pnpm test", "workdir": "packages/api" }, "result": result,
            });
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&payload).unwrap())
                .map(|(event, bytes)| (event, serde_json::from_slice::<Value>(&bytes).unwrap()))
        };
        let (event, p) = after(json!({ "output": { "output": "PASS", "exitCode": 0 } })).unwrap();
        assert_eq!(event, HookEventName::PostToolUse);
        assert_eq!(p["tool_response"], json!({ "stdout": "PASS" }));
        assert!(std::path::Path::new(p["cwd"].as_str().unwrap()).ends_with("repo/packages/api"), "{p}");
        let (event, _) = after(json!({ "output": { "output": "FAIL", "exitCode": 1 } })).unwrap();
        assert_eq!(event, HookEventName::PostToolUseFailure);
        let (event, _) = after(json!({ "output": { "output": "", "exitCode": null } })).unwrap();
        assert_eq!(event, HookEventName::PostToolUseFailure);
        assert!(after(json!({ "output": { "output": "", "exitCode": null, "shellID": "sh_1" } })).is_none(), "still running");
        let (event, p) = after(json!({ "output": "PASS" })).unwrap();
        assert_eq!(event, HookEventName::PostToolUse);
        assert_eq!(p["tool_response"][EXIT_STATUS_UNKNOWN], true);
    }

    #[test]
    fn translates_opencode_outputs() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stdout).unwrap(),
            json!({ "decision": "deny", "reason": "Use pnpm." })
        );

        let warned = translate_output(
            HookEventName::PreToolUse,
            &HookOutput::system_message(&["ratchet: warn".into()]),
        );
        assert_eq!(warned.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&warned.stdout).unwrap(),
            json!({ "decision": "allow", "systemMessage": "ratchet: warn" })
        );

        let allowed = translate_output(HookEventName::PreToolUse, &HookOutput::silent());
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&allowed.stdout).unwrap(),
            json!({ "decision": "allow" })
        );

        let bad = handle(HookEventName::PreToolUse, b"invalid", &Options::default());
        assert_eq!(bad.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&bad.stdout).unwrap(), json!({ "decision": "allow" }));
    }
}
