//! The dsh (DeepSeek Harness) adapter: `ratchet hook <event> --harness dsh`.
//!
//! Invoked by `.dsh/plugins/ratchet.mjs` for the events of a dsh plugin. Each
//! payload has `{sessionId, cwd, dir}`: `cwd` is in the project, and `dir` is
//! where the session works now, the same unless it left the project.
//! - `agent/created`: nothing else
//! - `tools/pre-execute`: `{callId, tool, arguments}`
//! - `tools/post-execute`: the same with `result`, the tool's value, or `error`
//! - `agent/turn-stopping`: `{continued}`, true once Ratchet held this turn
//!
//! Out (ALWAYS exit 0 + JSON consumed by the plugin):
//! - `tools/pre-execute` Deny -> `{"decision":"deny","reason":"..."}`
//! - `agent/turn-stopping` Block -> `{"decision":"block","reason":"..."}`
//! - a line for the user -> `{"systemMessage":"..."}`
//! - everything else -> `{}`

use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput, POWERSHELL_TOOL};
use serde_json::{json, Value};

use crate::stop::EXIT_STATUS_UNKNOWN;
use crate::translate::{
    call_workdir, empty_json, extract_system_message, first_non_empty_str, json_output, non_empty_error,
    non_empty_str, normalize_event_name, parse_claude_pre_tool_output, pre_tool_translation, run_adapter_entry,
    take_tool_input_field, translate_input_bytes, EventMeta, HookTranslator, NormalizedTool, PreToolDecision,
    ToolMap, Translation,
};
use crate::{Harness, Options};

pub const HARNESS_ARG: &str = "dsh";

const TOOL_MAP: ToolMap<'static> = ToolMap {
    shell_tools: &["bash", "pwsh"],
    extra_write_tools: &["write", "edit", "apply_patch"],
    extra_read_tools: &["read", "read_image"],
    write_path_keys: &["file_path"],
    command_keys: &["command"],
    include_run_in_background: true,
};

struct DshTranslator;

/// Parses either a dsh event name (`agent/created`, `tools/pre-execute`,
/// `tools/post-execute`, `agent/turn-stopping`) or a standard Ratchet hook
/// event name.
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match event {
        "agent/created" => Some(HookEventName::SessionStart),
        "tools/pre-execute" => Some(HookEventName::PreToolUse),
        "tools/post-execute" => Some(HookEventName::PostToolUse),
        "agent/turn-stopping" => Some(HookEventName::Stop),
        _ => match normalize_event_name(event).as_str() {
            "sessionstart" => Some(HookEventName::SessionStart),
            "pretooluse" => Some(HookEventName::PreToolUse),
            "posttooluse" => Some(HookEventName::PostToolUse),
            "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
            "stop" => Some(HookEventName::Stop),
            _ => None,
        },
    }
}

/// Handles one dsh plugin event from raw stdin bytes without exiting.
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
    run_adapter_entry(&DshTranslator, event, stdin, options, arm_watchdog, started)
}

/// How a shell call ended, by the value dsh has of it.
#[derive(Debug, PartialEq, Eq)]
enum ShellEnd {
    Exited(i64),
    /// Ended by a signal, a timeout or the user, so without an exit status.
    Killed,
    /// Started in the background, or moved there: not ended.
    Running,
    /// The value does not say.
    Unknown,
}

/// The `bash` and `pwsh` tools give an object with `kind` and `exitCode`. The
/// persistent ones, of the same names, give the output as text with the
/// status on its last line.
fn shell_end(value: &Value) -> ShellEnd {
    if let Some(text) = value.as_str() {
        return text.lines().next_back().map_or(ShellEnd::Unknown, last_line_end);
    }
    match value.get("kind").and_then(Value::as_str) {
        Some("foreground") => {}
        Some(_) => return ShellEnd::Running,
        None => return ShellEnd::Unknown,
    }
    let flag = |key: &str| value.get(key).and_then(Value::as_bool).unwrap_or(false);
    if flag("timedOut") || flag("aborted") {
        return ShellEnd::Killed;
    }
    value.get("exitCode").and_then(Value::as_i64).map_or(ShellEnd::Killed, ShellEnd::Exited)
}

fn last_line_end(line: &str) -> ShellEnd {
    let Some(inner) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) else { return ShellEnd::Unknown };
    let code = ["Command finished with exit code ", "exit code: ", "shell exited: code "]
        .iter()
        .find_map(|before| inner.strip_prefix(before))
        .and_then(|code| code.parse().ok());
    match code {
        Some(code) => ShellEnd::Exited(code),
        None if inner == "shell exited" || inner.starts_with("shell killed by signal") => ShellEnd::Killed,
        None => ShellEnd::Unknown,
    }
}

/// The output of a shell call as the response Ratchet reads, marked when no
/// exit status came with it: then the text has to tell.
fn shell_response(value: &Value, end: &ShellEnd) -> Value {
    let stream = |key: &str| value.get(key).and_then(|s| s.get("text")).and_then(Value::as_str).unwrap_or_default();
    let mut response = match value.as_str() {
        Some(text) => json!({ "stdout": text }),
        None => json!({ "stdout": stream("stdout"), "stderr": stream("stderr") }),
    };
    if *end == ShellEnd::Unknown {
        response[EXIT_STATUS_UNKNOWN] = Value::Bool(true);
    }
    response
}

/// A shell call in Ratchet's names: `pwsh` is read as PowerShell.
fn shell_call(tool: &str, args: &Value) -> Option<NormalizedTool> {
    let background = args.get("run_in_background").and_then(Value::as_bool);
    let mut norm = NormalizedTool::bash(non_empty_str(args, "command")?, background);
    if tool == "pwsh" {
        norm.tool_name = POWERSHELL_TOOL.to_owned();
    }
    Some(norm)
}

/// A `grep` with a `path` reads the file it names, and stays a call of the
/// tool for the rules that name it.
fn search_call(meta: EventMeta, tool: String, args: Value) -> Translation {
    let read = non_empty_str(&args, "path").map(|path| meta.clone().pre_tool(NormalizedTool::read(path)));
    let call = meta.pre_tool(NormalizedTool::other(tool, args));
    match read {
        Some(read) => Translation::Batch(vec![read, call]),
        None => Translation::single(call),
    }
}

/// Calls whose arguments are not named as `TOOL_MAP` has them, in terms of
/// one that is.
fn plain_call(tool: String, args: Value) -> (String, Value) {
    let text = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
    match tool.as_str() {
        "str_replace_editor" => {
            let path = text("path");
            match args.get("command").and_then(Value::as_str) {
                Some("view") => ("read".into(), json!({ "file_path": path })),
                Some("create") => ("write".into(), json!({ "file_path": path, "content": text("file_text") })),
                Some("str_replace") => (
                    "Edit".into(),
                    json!({ "file_path": path, "old_string": text("old_str"), "new_string": text("new_str") }),
                ),
                Some("insert") => ("Edit".into(), json!({ "file_path": path, "new_string": text("new_str") })),
                _ => (tool, args),
            }
        }
        "edit" => ("Edit".into(), args),
        // A line typed into a terminal is a command there.
        "terminal_send" => ("bash".into(), json!({ "command": text("text") })),
        _ => (tool, args),
    }
}

impl HookTranslator for DshTranslator {
    fn harness(&self) -> Harness {
        Harness::Dsh
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let meta = EventMeta {
            session_id: first_non_empty_str(payload, &["sessionId", "session_id"]).unwrap_or_default(),
            cwd: non_empty_str(payload, "cwd").unwrap_or_default(),
            transcript_path: None,
            tool_use_id: first_non_empty_str(payload, &["callId", "tool_use_id"]),
        };
        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::Stop => {
                let continued = ["continued", "stop_hook_active"]
                    .iter()
                    .any(|key| payload.get(key).and_then(Value::as_bool) == Some(true));
                meta.stop(continued, None)
            }
            HookEventName::PreToolUse | HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
                let tool = first_non_empty_str(payload, &["tool", "tool_name"])?;
                let args = take_tool_input_field(payload, &["arguments", "tool_input"]);
                let dir = non_empty_str(payload, "dir").unwrap_or_else(|| meta.cwd.clone());
                let is_shell = TOOL_MAP.shell_tools.contains(&tool.as_str());
                let runs_in = is_shell.then(|| call_workdir(&args, &dir)).flatten().unwrap_or(dir);
                // The project's plan judges the call, read from the directory
                // it runs in, wherever that is.
                let there = (runs_in != meta.cwd).then(|| EventMeta { cwd: runs_in, ..meta.clone() });

                if event == HookEventName::PreToolUse {
                    let (tool, args) = plain_call(tool, args);
                    let own = there.clone().unwrap_or_else(|| meta.clone());
                    let call = match tool.as_str() {
                        "bash" | "pwsh" => Translation::single(own.pre_tool(shell_call(&tool, &args)?)),
                        "grep" => search_call(own, tool, args),
                        _ => pre_tool_translation(own, &tool, args, &TOOL_MAP)?,
                    };
                    if there.is_none() {
                        return Some(call);
                    }
                    let mut events = vec![meta.session_start()];
                    match call {
                        Translation::Single(one) => events.push(*one),
                        Translation::Batch(many) => events.extend(many),
                    }
                    return Some(Translation::Batch(events));
                }

                if !is_shell {
                    return None;
                }
                let norm = shell_call(&tool, &args)?;
                let own = there.unwrap_or(meta);
                if event == HookEventName::PostToolUseFailure || payload.get("error").is_some() {
                    let error = payload.get("error").and_then(non_empty_error);
                    own.post_tool_failure(norm, error.or_else(|| Some("tool failed".to_owned())))
                } else {
                    let value = payload.get("result").unwrap_or(&Value::Null);
                    match shell_end(value) {
                        ShellEnd::Running => return None,
                        ShellEnd::Exited(code) if code != 0 => {
                            own.post_tool_failure(norm, Some(format!("Exit code {code}")))
                        }
                        ShellEnd::Killed => {
                            own.post_tool_failure(norm, Some("ended without an exit status".to_owned()))
                        }
                        end => own.post_tool(norm, Some(shell_response(value, &end))),
                    }
                }
            }
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates a dsh plugin payload into Claude-shaped event bytes.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&DshTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the JSON the plugin reads
/// (always exit 0; see the module's documentation).
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => {
                json_output(json!({ "decision": "deny", "reason": reason }))
            }
            PreToolDecision::Warn(msg) => json_output(json!({ "systemMessage": msg })),
            PreToolDecision::Allow => empty_json(),
        },
        HookEventName::Stop if output.exit_code == 2 && !output.stderr.trim().is_empty() => {
            json_output(json!({ "decision": "block", "reason": output.stderr }))
        }
        HookEventName::Stop | HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => json_output(json!({ "systemMessage": msg })),
            None => empty_json(),
        },
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => empty_json(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claude(event: HookEventName, payload: Value) -> Option<(HookEventName, Value)> {
        let (event, bytes) = translate_input(event, &serde_json::to_vec(&payload).unwrap())?;
        Some((event, serde_json::from_slice(&bytes).unwrap()))
    }

    fn pre(tool: &str, arguments: Value) -> Value {
        let payload = json!({ "sessionId": "s1", "cwd": "/r", "dir": "/r", "callId": "c1", "tool": tool, "arguments": arguments });
        claude(HookEventName::PreToolUse, payload).unwrap().1
    }

    fn post(tool: &str, outcome: Value) -> Option<HookEventName> {
        let mut payload = json!({ "sessionId": "s1", "cwd": "/r", "dir": "/r", "tool": tool, "arguments": { "command": "cargo test" } });
        payload.as_object_mut().unwrap().extend(outcome.as_object().unwrap().clone());
        claude(HookEventName::PostToolUse, payload).map(|(event, _)| event)
    }

    #[test]
    fn dsh_event_names() {
        for (name, event) in [
            ("agent/created", HookEventName::SessionStart),
            ("tools/pre-execute", HookEventName::PreToolUse),
            ("tools/post-execute", HookEventName::PostToolUse),
            ("agent/turn-stopping", HookEventName::Stop),
            ("PreToolUse", HookEventName::PreToolUse),
        ] {
            assert_eq!(parse_event(name), Some(event), "{name}");
        }
        assert_eq!(parse_event("tools/result"), None);
    }

    #[test]
    fn every_tool_is_read_as_what_it_does() {
        let v = pre("bash", json!({ "command": "npm i", "description": "x", "run_in_background": true }));
        assert_eq!((&v["tool_name"], &v["tool_input"]["command"]), (&json!("Bash"), &json!("npm i")));
        assert_eq!((&v["session_id"], &v["cwd"], &v["tool_use_id"]), (&json!("s1"), &json!("/r"), &json!("c1")));
        assert_eq!(pre("pwsh", json!({ "command": "npm i" }))["tool_name"], "PowerShell");
        let v = pre("terminal_send", json!({ "sessionId": "t", "text": "npm i" }));
        assert_eq!((&v["tool_name"], &v["tool_input"]["command"]), (&json!("Bash"), &json!("npm i")));

        for (tool, arguments, name, key, text) in [
            ("write", json!({ "file_path": "a", "content": "new" }), "Write", "content", "new"),
            ("edit", json!({ "file_path": "a", "old_string": "old", "new_string": "new" }), "Edit", "new_string", "new"),
            ("str_replace_editor", json!({ "command": "create", "path": "a", "file_text": "new" }), "Write", "content", "new"),
            ("str_replace_editor", json!({ "command": "str_replace", "path": "a", "old_str": "old", "new_str": "new" }), "Edit", "new_string", "new"),
            ("str_replace_editor", json!({ "command": "insert", "path": "a", "insert_line": 1, "new_str": "new" }), "Edit", "new_string", "new"),
        ] {
            let v = pre(tool, arguments);
            assert_eq!((&v["tool_name"], &v["tool_input"]["file_path"]), (&json!(name), &json!("a")), "{tool}: {v}");
            assert_eq!(v["tool_input"][key], text, "{tool}: {v}");
        }
        for (tool, arguments) in [
            ("read", json!({ "file_path": ".env" })),
            ("read_image", json!({ "file_path": ".env" })),
            ("str_replace_editor", json!({ "command": "view", "path": ".env" })),
        ] {
            let v = pre(tool, arguments);
            assert_eq!((&v["tool_name"], &v["tool_input"]["file_path"]), (&json!("Read"), &json!(".env")), "{tool}: {v}");
        }
        let mut payload = json!({ "sessionId": "s1", "cwd": "/r", "tool": "grep", "arguments": { "pattern": "x", "path": ".env" } });
        let Some(Translation::Batch(events)) = DshTranslator.translate_value(HookEventName::PreToolUse, &mut payload)
        else {
            panic!("a read and a tool call")
        };
        let names: Vec<_> = events
            .iter()
            .map(|e| match &e.event {
                ratchet_core::types::HookEvent::PreToolUse(call) => (call.tool_name.as_str(), call.tool_input.file_path.as_deref()),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(names, [("Read", Some(".env")), ("grep", None)]);
        assert_eq!(pre("mcp__db__drop", json!({ "query": "x" }))["tool_name"], "mcp__db__drop");
    }

    #[test]
    fn only_a_run_that_ended_well_is_a_pass() {
        let ended = |more: Value| {
            let mut value = json!({ "kind": "foreground", "exitCode": 0, "timedOut": false, "aborted": false, "stdout": { "text": "ok" }, "stderr": { "text": "" } });
            value.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            json!({ "result": value })
        };
        let pass = Some(HookEventName::PostToolUse);
        let fail = Some(HookEventName::PostToolUseFailure);
        for (outcome, expected) in [
            (ended(json!({})), pass),
            (ended(json!({ "exitCode": 101 })), fail),
            (ended(json!({ "exitCode": null, "signal": "SIGKILL" })), fail),
            (ended(json!({ "timedOut": true })), fail),
            (ended(json!({ "aborted": true })), fail),
            (json!({ "error": "no such directory" }), fail),
            (json!({ "result": { "kind": "background", "jobId": "j1" } }), None),
            (json!({ "result": { "kind": "promoted", "jobId": "j1" } }), None),
            // The persistent shells give text.
            (json!({ "result": "ok\n[Command finished with exit code 0]" }), pass),
            (json!({ "result": "no\n[Command finished with exit code 101]" }), fail),
            (json!({ "result": "no\n[exit code: 1]" }), fail),
            (json!({ "result": "[shell killed by signal: SIGKILL]" }), fail),
            (json!({ "result": "[shell exited]" }), fail),
        ] {
            assert_eq!(post("bash", outcome.clone()), expected, "{outcome}");
        }
        assert_eq!(post("read", ended(json!({}))), None);

        // Text without a status is marked, and not taken as a pass.
        let v = json!("still going");
        assert_eq!(shell_response(&v, &shell_end(&v))[EXIT_STATUS_UNKNOWN], true);
    }

    #[test]
    fn a_call_elsewhere_is_judged_by_the_projects_plan() {
        for (arguments, dir) in [
            (json!({ "command": "ls", "workdir": "/elsewhere" }), "/r"),
            (json!({ "command": "ls" }), "/elsewhere"),
        ] {
            let mut payload = json!({ "sessionId": "s1", "cwd": "/r", "dir": dir, "tool": "bash", "arguments": arguments });
            let Some(Translation::Batch(events)) = DshTranslator.translate_value(HookEventName::PreToolUse, &mut payload)
            else {
                panic!("a batch: the project first, then the call where it runs")
            };
            assert_eq!(events[0].event_name, HookEventName::SessionStart);
            assert_eq!(events.len(), 2);
        }
    }

    #[test]
    fn answers_are_what_the_plugin_reads() {
        let out = |event, output: &HookOutput| -> Value {
            let translated = translate_output(event, output);
            assert_eq!(translated.exit_code, 0);
            serde_json::from_str(&translated.stdout).unwrap()
        };
        assert_eq!(
            out(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm.")),
            json!({ "decision": "deny", "reason": "Use pnpm." })
        );
        assert_eq!(out(HookEventName::PreToolUse, &HookOutput::silent()), json!({}));
        let block = HookOutput { exit_code: 2, stdout: String::new(), stderr: "Run the tests.".into() };
        assert_eq!(out(HookEventName::Stop, &block), json!({ "decision": "block", "reason": "Run the tests." }));
        assert_eq!(out(HookEventName::Stop, &HookOutput::silent()), json!({}));
    }

    #[test]
    fn a_continued_turn_says_so() {
        for (continued, expected) in [(true, true), (false, false)] {
            let payload = json!({ "sessionId": "s1", "cwd": "/r", "dir": "/r", "continued": continued });
            assert_eq!(claude(HookEventName::Stop, payload).unwrap().1["stop_hook_active"], expected);
        }
    }
}
