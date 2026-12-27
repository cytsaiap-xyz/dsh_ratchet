//! The OpenCode TypeScript plugin, `<workspace>/.opencode/plugins/ratchet.ts`.
//!
//! Generates a zero-dependency TS/JS plugin hooking `tool.execute.before`
//! (throwing `new Error(reason)` on deny) and `tool.execute.after` (recording
//! freshness evidence), delegating to
//! `<bin> hook <event> --harness opencode --stamp <stamp>` with fail-open
//! error handling.
//!
//! One file serves both plugin interfaces, as both read it from the same
//! place. OpenCode 2 takes a default export with an `id` and a `setup`
//! function, which registers the hooks, and loads nothing else. OpenCode 1
//! calls the `server` function of such an export since 1.3.4, which returns
//! them. OpenCode 2 may serve several projects from one process, so the
//! directory comes from it and the hook is not waited for synchronously.
//!
//! Note: OpenCode 1 has no hook that can keep a turn going, and that of
//! OpenCode 2 is experimental; finish rules are enforced in CI and
//! `ratchet check`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ratchet_core::types::{HookEventName, Plan};

use crate::settings::{handlers_for, hook_stamp, SyncReport};
use crate::{paths, state};

/// The generated plugin path, relative to the repo root.
pub const HOOKS_PATH: &str = ".opencode/plugins/ratchet.ts";
/// OpenCode project directory.
pub const OPENCODE_DIR: &str = ".opencode";
/// The value of `--harness` in the hook invocations.
pub const HARNESS_ARG: &str = "opencode";

/// Header prefix recording the installed hook stamp.
pub const STAMP_HEADER: &str = "// ratchet-stamp: ";
/// Header prefix recording the installed binary path.
pub const BINARY_HEADER: &str = "// ratchet-binary: ";

/// Informational note shown after syncing OpenCode hooks.
pub const POST_SYNC_NOTE: &str =
    "OpenCode enforces pre/post tool calls (no synchronous stop-block hook); finish rules are verified by `ratchet check` and CI.";

const CREATED_MARKER: &str = "opencode-hooks-created";
const PLUGINS_DIR_CREATED_MARKER: &str = "opencode-plugins-dir-created";
const OPENCODE_DIR_CREATED_MARKER: &str = "opencode-dir-created";
const BACKUP_FILE: &str = "opencode-hooks.orig";

/// Current installation status of Ratchet's OpenCode plugin in a repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookStatus {
    /// Whether `.opencode/`, `opencode.json`, or `opencode.jsonc` exists.
    pub detected: bool,
    /// Whether Ratchet's plugin is currently installed in `.opencode/plugins/ratchet.ts`.
    pub installed: bool,
    /// Installed hook stamp, if present.
    pub stamp: Option<String>,
    /// Binary paths named by the installed plugin.
    pub binaries: Vec<String>,
    /// Whether Ratchet created `.opencode/plugins/ratchet.ts`.
    pub created_by_ratchet: bool,
}

/// `<root>/.opencode/plugins/ratchet.ts`.
pub fn hooks_path(root: &Path) -> PathBuf {
    root.join(HOOKS_PATH)
}

/// True when `.opencode/`, `opencode.json`, or `opencode.jsonc` exists in `root`.
pub fn detect(root: &Path) -> bool {
    root.join(OPENCODE_DIR).is_dir()
        || root.join("opencode.json").is_file()
        || root.join("opencode.jsonc").is_file()
}

/// Pure: extracts the Ratchet stamp header from a plugin file, if present.
pub fn find_stamp(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix(STAMP_HEADER))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Pure: extracts the Ratchet binary header from a plugin file, if present.
pub fn find_binaries(text: &str) -> Vec<String> {
    match text
        .lines()
        .find_map(|line| line.strip_prefix(BINARY_HEADER))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(bin) => vec![bin.to_owned()],
        None => Vec::new(),
    }
}

fn is_ratchet_plugin(text: &str) -> bool {
    find_stamp(text).is_some()
}

const PLUGIN_COMMON: &str = r#"
type Reply = Record<string, unknown> | null;

function runRatchet(event: string, cwd: string, payload: Record<string, unknown>): Promise<Reply> {
  return new Promise((resolve) => {
    try {
      const child = execFile(
        RATCHET_BIN,
        ["hook", event, "--harness", "opencode", "--stamp", RATCHET_STAMP],
        { cwd, encoding: "utf8", timeout: 5000, windowsHide: true },
        (_error, stdout) => {
          try {
            const parsed = JSON.parse(stdout);
            resolve(parsed && typeof parsed === "object" ? parsed : null);
          } catch {
            resolve(null);
          }
        },
      );
      child.stdin?.on("error", () => {});
      child.stdin?.end(JSON.stringify({ ...payload, cwd }));
    } catch {
      resolve(null);
    }
  });
}

function throwIfDenied(reply: Reply): void {
  if (reply?.decision === "deny" && typeof reply.reason === "string" && reply.reason) {
    throw new Error(reply.reason);
  }
}

// The commit a session starts on, noted before its first tool call: what is
// changed by then is not the agent's.
const sessions = new Map<string, Promise<Reply>>();

function startSession(sessionID: string, cwd: string): Promise<Reply> {
  if (!NEEDS_START || !sessionID) return Promise.resolve(null);
  let start = sessions.get(sessionID);
  if (!start) {
    start = runRatchet("session.start", cwd, { sessionID });
    sessions.set(sessionID, start);
  }
  return start;
}

const isShell = (tool: unknown): boolean => tool === "bash" || tool === "shell";
"#;

const V1_BEFORE: &str = r#"    "tool.execute.before": async (input: any, output: any) => {
      await startSession(input?.sessionID ?? "", cwd);
      throwIfDenied(
        await runRatchet("tool.execute.before", cwd, {
          sessionID: input?.sessionID ?? "",
          callID: input?.callID ?? "",
          tool: input?.tool ?? "",
          args: output?.args ?? input?.args ?? {},
        }),
      );
    },
"#;

const V1_AFTER: &str = r#"    "tool.execute.after": async (input: any, output: any) => {
      if (!isShell(input?.tool)) return;
      await runRatchet("tool.execute.after", cwd, {
        sessionID: input?.sessionID ?? "",
        callID: input?.callID ?? "",
        tool: input.tool,
        args: input?.args ?? {},
        output: output?.output ?? "",
        metadata: output?.metadata ?? {},
      });
    },
"#;

const V2_BEFORE: &str = r#"    await ctx.tool.hook("execute.before", async (event: any) => {
      await startSession(event?.sessionID ?? "", cwd);
      throwIfDenied(
        await runRatchet("tool.execute.before", cwd, {
          sessionID: event?.sessionID ?? "",
          callID: event?.id ?? "",
          tool: event?.tool ?? "",
          args: event?.input ?? {},
        }),
      );
    });
"#;

const V2_AFTER: &str = r#"    await ctx.tool.hook("execute.after", async (event: any) => {
      if (!isShell(event?.tool)) return;
      await runRatchet("tool.execute.after", cwd, {
        sessionID: event?.sessionID ?? "",
        callID: event?.id ?? "",
        tool: event.tool,
        args: event?.input ?? {},
        ...(event?.status === "error"
          ? { error: String(event?.error?.message || "tool failed") }
          : { result: { output: event?.result?.output ?? null, metadata: event?.result?.metadata ?? null } }),
      });
    });
"#;

/// Pure: renders the OpenCode TypeScript plugin source for `plan`, `binary`,
/// and `stamp`, returning `None` when no pre/post tool hooks are needed.
pub fn render_plugin(plan: &Plan, binary: &str, stamp: &str) -> Option<(String, usize)> {
    let specs = handlers_for(plan);
    let has = |event: HookEventName, tools: &[&str]| {
        specs.iter().any(|h| {
            h.event == event
                && (tools.is_empty() || h.matcher.as_deref().is_some_and(|m| tools.contains(&m)))
        })
    };

    let has_start = specs.iter().any(|h| h.event == HookEventName::SessionStart);
    let has_pre_tool = has_start || specs.iter().any(|h| h.event == HookEventName::PreToolUse);
    let has_post_tool = has(HookEventName::PostToolUse, &["Bash"]);

    let count = usize::from(has_pre_tool) + usize::from(has_post_tool);
    if count == 0 {
        return None;
    }

    let bin_lit = serde_json::to_string(binary).unwrap_or_else(|_| format!("{binary:?}"));
    let stamp_lit = serde_json::to_string(stamp).unwrap_or_else(|_| format!("{stamp:?}"));

    let mut out = String::new();
    out.push_str("// Generated by Ratchet — do not edit by hand (run `ratchet sync` to update).\n");
    out.push_str(&format!("{STAMP_HEADER}{stamp}\n"));
    out.push_str(&format!("{BINARY_HEADER}{binary}\n"));
    out.push_str("import { execFile } from \"node:child_process\";\n\n");
    out.push_str(&format!("const RATCHET_BIN = {bin_lit};\n"));
    out.push_str(&format!("const RATCHET_STAMP = {stamp_lit};\n"));
    out.push_str(&format!("const NEEDS_START = {has_start};\n"));
    out.push_str(PLUGIN_COMMON);
    let part = |wanted: bool, text: &'static str| if wanted { text } else { "" };
    out.push_str("\n// OpenCode 1.\nexport const RatchetPlugin = async (ctx: any) => {\n");
    out.push_str("  const cwd: string = ctx?.directory || process.cwd();\n  return {\n");
    out.push_str(part(has_pre_tool, V1_BEFORE));
    out.push_str(part(has_post_tool, V1_AFTER));
    out.push_str("  };\n};\n\n// OpenCode 2 calls `setup`, OpenCode 1 calls `server`.\nexport default {\n  id: \"ratchet\",\n");
    out.push_str("  server: RatchetPlugin,\n  setup: async (ctx: any) => {\n");
    out.push_str("    const cwd: string = ctx?.location?.directory || process.cwd();\n");
    out.push_str(part(has_pre_tool, V2_BEFORE));
    out.push_str(part(has_post_tool, V2_AFTER));
    out.push_str("  },\n};\n");
    Some((out, count))
}

fn target(root: &Path) -> PathBuf {
    let path = hooks_path(root);
    path.canonicalize().unwrap_or(path)
}

fn read_text(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Writes Ratchet's OpenCode plugin into `<root>/.opencode/plugins/ratchet.ts`.
pub fn sync(root: &Path, plan: &Plan, bin_path: &Path) -> Result<SyncReport> {
    sync_in(root, plan, bin_path, &paths::state_dir(root))
}

/// [`sync`] with an explicit state directory (for sandboxes and tests).
pub fn sync_in(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    let path = target(root);
    let existing = read_text(&path)?;
    let stamp = hook_stamp(plan);
    let rendered = render_plugin(plan, &bin_path.to_string_lossy(), &stamp);

    let Some((new_text, handlers)) = rendered else {
        let mut report = SyncReport { changed: false, handlers: 0, sync_handlers: 0, stamp };
        if existing.as_deref().is_some_and(is_ratchet_plugin) {
            report.changed = remove_in(root, state_dir)?;
        }
        return Ok(report);
    };

    let mut report = SyncReport { changed: false, handlers, sync_handlers: handlers, stamp };
    if existing.as_deref() == Some(new_text.as_str()) {
        return Ok(report);
    }

    let dir = state_dir.to_path_buf();
    match &existing {
        None => {
            let opencode_missing = !root.join(OPENCODE_DIR).exists();
            let plugins_missing = path.parent().is_some_and(|p| !p.exists());
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            if std::fs::create_dir_all(&dir).is_ok() {
                let _ = std::fs::write(dir.join(CREATED_MARKER), b"");
                if plugins_missing {
                    let _ = std::fs::write(dir.join(PLUGINS_DIR_CREATED_MARKER), b"");
                }
                if opencode_missing {
                    let _ = std::fs::write(dir.join(OPENCODE_DIR_CREATED_MARKER), b"");
                }
            }
        }
        Some(text) if !is_ratchet_plugin(text) => {
            // The user's own plugin, which is replaced whole: not without a
            // copy to restore on uninstall.
            let backup = dir.join(BACKUP_FILE);
            std::fs::create_dir_all(&dir)
                .and_then(|()| std::fs::write(&backup, text.as_bytes()))
                .with_context(|| format!("{} is not Ratchet's and stays as it is: cannot keep a copy of it in {}", path.display(), backup.display()))?;
        }
        Some(_) => {}
    }

    state::write_atomic(&path, new_text.as_bytes())?;
    report.changed = true;
    Ok(report)
}

/// Removes Ratchet's OpenCode plugin from `<root>/.opencode/plugins/ratchet.ts`.
pub fn remove(root: &Path) -> Result<bool> {
    remove_in(root, &paths::state_dir(root))
}

/// [`remove`] with an explicit state directory.
pub fn remove_in(root: &Path, state_dir: &Path) -> Result<bool> {
    let path = target(root);
    let Some(existing) = read_text(&path)? else { return Ok(false) };
    if !is_ratchet_plugin(&existing) {
        return Ok(false);
    }

    let backup = state_dir.join(BACKUP_FILE);
    if let Ok(original) = std::fs::read_to_string(&backup) {
        state::write_atomic(&path, original.as_bytes())?;
        let _ = std::fs::remove_file(&backup);
        return Ok(true);
    }

    std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    let _ = std::fs::remove_file(state_dir.join(CREATED_MARKER));
    let plugins_marker = state_dir.join(PLUGINS_DIR_CREATED_MARKER);
    if plugins_marker.exists() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir(parent);
        }
        let _ = std::fs::remove_file(&plugins_marker);
    }
    let opencode_marker = state_dir.join(OPENCODE_DIR_CREATED_MARKER);
    if opencode_marker.exists() {
        let _ = std::fs::remove_dir(root.join(OPENCODE_DIR));
        let _ = std::fs::remove_file(&opencode_marker);
    }
    Ok(true)
}

/// True when Ratchet created `.opencode/plugins/ratchet.ts`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.opencode/plugins/ratchet.ts`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_text(&target(root))?.and_then(|t| find_stamp(&t)))
}

/// Binaries named by the installed OpenCode plugin.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_text(&target(root))
        .ok()
        .flatten()
        .map(|t| find_binaries(&t))
        .unwrap_or_default()
}

/// Whether the installed plugin has the stamp of `plan` and is still not what
/// this version writes for the binary it names.
pub fn differs(root: &Path, plan: &Plan) -> bool {
    let Ok(Some(text)) = read_text(&target(root)) else { return false };
    let stamp = hook_stamp(plan);
    let binary = find_binaries(&text).pop().unwrap_or_default();
    find_stamp(&text).as_deref() == Some(stamp.as_str())
        && render_plugin(plan, &binary, &stamp).is_some_and(|(ours, _)| ours != text)
}

/// Inspection summary for `<root>/.opencode/plugins/ratchet.ts`.
pub fn status(root: &Path) -> Result<HookStatus> {
    let text = read_text(&target(root))?;
    let stamp = text.as_deref().and_then(find_stamp);
    let binaries = text.as_deref().map(find_binaries).unwrap_or_default();
    Ok(HookStatus {
        detected: detect(root),
        installed: stamp.is_some(),
        stamp,
        binaries,
        created_by_ratchet: created_by_ratchet(root),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::plan_from_bytes;
    use crate::testutil::{temp_dir, write};

    const ACTION: &str = r#"
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Never use npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    const FRESH: &str = r#"
  - id: tests-fresh
    kind: freshness
    from: { source: AGENTS.md, quote: "pnpm test must pass." }
    level: enforce
    when: { changed: ["src/**/*.ts"] }
    require: { commands: ["pnpm test"], accept_scoped: false }
    message: "Run pnpm test."
    tests:
      - { trace: [{ edit: src/a.ts }, { run: "pnpm test", exit: 0 }, { stop: {} }], expect: pass }
      - { trace: [{ run: "pnpm test", exit: 0 }, { edit: src/a.ts }, { stop: {} }], expect: fail }
"#;

    fn plan(rules: &[&str]) -> Plan {
        let text = format!("ratchet: 1\nchecks:\n{}", rules.concat());
        plan_from_bytes(text.as_bytes(), &|_| None).unwrap().plan
    }

    #[test]
    fn generates_plugin_with_before_throw_and_after_evidence() {
        let p = plan(&[ACTION, FRESH]);
        let (code, count) = render_plugin(&p, "/abs/ratchet", "0123456789abcdef").unwrap();
        assert_eq!(count, 2);
        assert!(code.contains("// ratchet-stamp: 0123456789abcdef"));
        assert!(code.contains("throw new Error(reply.reason)"));
        assert!(code.contains("\"--harness\", \"opencode\""));
        // OpenCode 1 calls `server`, OpenCode 2 loads an `id` with a `setup`.
        assert!(code.contains("export default {\n  id: \"ratchet\",\n  server: RatchetPlugin,\n  setup: async (ctx: any) => {"));
        for hook in ["\"tool.execute.before\": async", "\"tool.execute.after\": async", "ctx.tool.hook(\"execute.before\"", "ctx.tool.hook(\"execute.after\""] {
            assert_eq!(code.matches(hook).count(), 1, "{hook}");
        }
        // A finish rule needs the commit the session starts on.
        assert!(code.contains("const NEEDS_START = true;") && code.matches("await startSession(").count() == 2);
        assert_eq!(find_stamp(&code).as_deref(), Some("0123456789abcdef"));
        assert_eq!(find_binaries(&code), vec!["/abs/ratchet".to_owned()]);
    }

    #[test]
    fn a_plugin_without_finish_rules_records_nothing() {
        let (code, count) = render_plugin(&plan(&[ACTION]), "/abs/ratchet", "0123456789abcdef").unwrap();
        assert_eq!(count, 1);
        assert!(code.contains("const NEEDS_START = false;"));
        assert!(code.contains("ctx.tool.hook(\"execute.before\"") && !code.contains("execute.after\""));
    }

    #[test]
    fn sync_remove_and_detection_round_trip() {
        let state = temp_dir("opencode-state");
        let root = temp_dir("opencode-fresh");
        let p = plan(&[ACTION]);
        assert!(!detect(&root));
        write(&root, "opencode.json", "{}\n");
        assert!(detect(&root));

        let r = sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap();
        assert!(r.changed && r.handlers == 1);
        assert_eq!(stamp(&root).unwrap().as_deref(), Some(hook_stamp(&p).as_str()));
        assert!(!sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap().changed);

        // A file another version wrote for the same rules.
        assert!(!differs(&root, &p));
        let ours = std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap();
        write(&root, HOOKS_PATH, &ours.replace("export default {", "export const other = {"));
        assert!(differs(&root, &p));
        assert!(!differs(&root, &plan(&[ACTION, FRESH])), "other rules: the stamp says so");
        assert!(sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap().changed);
        assert!(!differs(&root, &p));

        assert!(remove_in(&root, &state).unwrap());
        assert!(!remove_in(&root, &state).unwrap());
        assert!(!root.join(OPENCODE_DIR).exists());
    }

    /// The user's own plugin is replaced whole, so not before it is saved.
    #[test]
    fn a_plugin_of_the_users_is_not_replaced_without_a_copy() {
        let root = temp_dir("opencode-no-backup");
        let own = "// my own plugin\n";
        write(&root, HOOKS_PATH, own);
        // A file where the state directory should be: nothing can be written.
        write(&root, "state", "");
        let error = sync_in(&root, &plan(&[ACTION]), Path::new("/abs/ratchet"), &root.join("state")).unwrap_err();
        assert!(format!("{error:#}").contains("stays as it is"), "{error:#}");
        assert_eq!(std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap(), own);
    }
}
