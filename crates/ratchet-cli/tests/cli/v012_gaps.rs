//! End-to-end binary tests for v0.1.2 gaps 1–6:
//! - Gap 1: Shell write-target enforcement (`>`, `tee`, `sed -i`, `cp`/`mv`, etc.)
//! - Gap 2: Opt-in `on_opaque: allow|ask|deny` and `fail_closed: true`
//! - Gap 3 & 4: `ratchet lint` frontmatter (`E006`), dead globs (`W108`), stale symbols/env vars (`W103`)
//! - Gap 5: `when: read` and `when: tool` (plus `ratchet try --read` / `--tool --args`)
//! - Gap 6: Pre-write content scanning (`pattern:` on `when: write`) and `check: { command: ... }`
//!   in `ratchet check` (worktree, `--staged`, `--ci`) and `Stop`.

use crate::common::TestRepo;

fn new_repo(name: &str) -> TestRepo {
    TestRepo::new("v012", name)
}

#[test]
fn try_covers_shell_writes_opaque_read_tool_and_write_content() {
    let repo = new_repo("try-all");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## protect-env
Never edit .env files.

```rule
when: write
level: enforce
deny: .env, **/.env*
except: **/.env.example
say: Do not edit {{file}}.
ok: .env.example
bad: .env
```

## strict-npm
Never use npm.

```rule
when: run
level: enforce
on_opaque: ask
deny: npm *
say: Use pnpm.
ok: pnpm i
bad: npm i
```

## no-secret-reads
Never read secrets.

```rule
when: read
level: enforce
deny: .env, secrets/**
except: **/.env.example
say: Never read {{file}}.
ok: src/main.rs
bad: .env
```

## no-prod-mcp
Never run destructive prod MCP SQL.

```rule
when: tool
level: ask
deny: mcp__prod__*
pattern: DROP\\s+TABLE
say: Destructive prod tool {{tool}} requires confirmation.
ok: mcp__dev__sql {\"sql\":\"DROP TABLE x\"}
bad: mcp__prod__sql {\"sql\":\"DROP TABLE users\"}
```

## no-aws-keys
Never write AWS keys into source files.

```rule
when: write
level: enforce
deny: src/**
pattern: AKIA[0-9A-Z]{16}
say: Possible AWS key in {{file}}:{{line}}.
ok: docs/readme.md
bad: src/config.ts
```
",
    );
    repo.write("src/config.ts", "export const ok = true;\n");
    repo.commit("init");

    // `ratchet test` evaluates inline fixtures for when: read and when: tool too.
    let test_out = repo.run(&["test"]);
    assert_eq!(test_out.code, 0, "test failed:\n{}\n{}", test_out.stdout, test_out.stderr);

    // Gap 1: Bash redirect & tee into protected .env via `ratchet try`.
    let out = repo.run(&["try", "--json", "echo SECRET=1 > .env"]);
    assert_eq!(out.code, 1, "stdout: {}\nstderr: {}", out.stdout, out.stderr);
    let v: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["mode"], "command");
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["findings"][0]["rule_id"], "protect-env");

    let out_tee = repo.run(&["try", "echo x | tee .env"]);
    assert_eq!(out_tee.code, 1, "{}", out_tee.stdout);
    assert!(out_tee.stdout.contains("protect-env"), "{}", out_tee.stdout);

    let out_example = repo.run(&["try", "echo FOO=bar > .env.example"]);
    assert_eq!(out_example.code, 0, "{}", out_example.stdout);
    assert!(out_example.stdout.starts_with("allow"), "{}", out_example.stdout);

    // Gap 2: Opaque Bash command under `on_opaque: ask` -> decision "ask" (exit 0).
    let out_opaque = repo.run(&["try", "--json", "$DYNAMIC_CMD arg"]);
    assert_eq!(out_opaque.code, 0, "{}", out_opaque.stdout);
    let v: serde_json::Value = serde_json::from_str(&out_opaque.stdout).unwrap();
    assert_eq!(v["decision"], "ask");
    assert_eq!(v["findings"][0]["rule_id"], "opaque-command");

    // Gap 5: `--read` matches `when: read` rules.
    let out_read_hit = repo.run(&["try", "--read", ".env", "--json"]);
    assert_eq!(out_read_hit.code, 1, "{}", out_read_hit.stdout);
    let v: serde_json::Value = serde_json::from_str(&out_read_hit.stdout).unwrap();
    assert_eq!(v["mode"], "read");
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["findings"][0]["rule_id"], "no-secret-reads");

    let out_read_ok = repo.run(&["try", "--read", ".env.example"]);
    assert_eq!(out_read_ok.code, 0, "{}", out_read_ok.stdout);
    assert!(out_read_ok.stdout.contains("file not read"), "{}", out_read_ok.stdout);

    // Gap 5: `--tool` + `--args` matches `when: tool` rules.
    let out_tool_hit = repo.run(&[
        "try",
        "--tool",
        "mcp__prod__sql",
        "--args",
        r#"{"sql":"DROP TABLE users"}"#,
        "--json",
    ]);
    assert_eq!(out_tool_hit.code, 0, "{}", out_tool_hit.stdout);
    let v: serde_json::Value = serde_json::from_str(&out_tool_hit.stdout).unwrap();
    assert_eq!(v["mode"], "tool");
    assert_eq!(v["decision"], "ask");
    assert_eq!(v["findings"][0]["rule_id"], "no-prod-mcp");

    let out_tool_safe = repo.run(&[
        "try",
        "--tool",
        "mcp__prod__sql",
        "--args",
        r#"{"sql":"SELECT 1"}"#,
    ]);
    assert_eq!(out_tool_safe.code, 0, "{}", out_tool_safe.stdout);
    assert!(out_tool_safe.stdout.contains("allow") && out_tool_safe.stdout.contains("tool not invoked"));

    // Gap 6: `--write` without `--content` does not false-positive on `content_pattern` rules,
    // while `--write` with `--content` catches the secret.
    let out_write_no_content = repo.run(&["try", "--write", "src/config.ts"]);
    assert_eq!(out_write_no_content.code, 0, "{}", out_write_no_content.stdout);

    let out_write_secret = repo.run(&[
        "try",
        "--write",
        "src/config.ts",
        "--content",
        "const key = 'AKIAIOSFODNN7EXAMPLE';",
        "--json",
    ]);
    assert_eq!(out_write_secret.code, 1, "{}", out_write_secret.stdout);
    let v: serde_json::Value = serde_json::from_str(&out_write_secret.stdout).unwrap();
    assert_eq!(v["mode"], "write");
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["findings"][0]["rule_id"], "no-aws-keys");
}

#[test]
fn check_executes_artifact_command_checks_in_worktree_staged_and_ci() {
    let repo = new_repo("check-cmd");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## ts-lint-cmd
Custom linter must pass when src files change.

```rule
when: commit
level: enforce
in: src/**/*.ts
command: sh -c 'grep -q FORBIDDEN src/app.ts && echo \"found FORBIDDEN token\" >&2 && exit 7 || exit 0'
timeout: 10
say: Custom linter failed.
```
",
    );
    repo.write("src/app.ts", "export const ok = 1;\n");
    repo.write("docs/notes.md", "hello\n");
    repo.commit("base");

    // 1. Out-of-scope change (docs/notes.md only) -> command check skipped, clean.
    repo.write("docs/notes.md", "updated\n");
    let out = repo.run(&["check", "--json"]);
    assert_eq!(out.code, 0, "{}", out.stdout);
    let v: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["summary"]["enforce"], 0);

    // 2. In-scope violation in worktree -> command check runs and reports rule_id, exit code, and snippet.
    repo.write("src/app.ts", "export const bad = 'FORBIDDEN';\n");
    let out_wt = repo.run(&["check"]);
    assert_eq!(out_wt.code, 1, "{}", out_wt.stdout);
    let wt_text = &out_wt.stdout;
    assert!(
        wt_text.contains("ts-lint-cmd") && wt_text.contains("exit 7") && wt_text.contains("found FORBIDDEN token"),
        "{wt_text}"
    );

    let out_wt_json = repo.run(&["check", "--json"]);
    assert_eq!(out_wt_json.code, 1, "{}", out_wt_json.stdout);
    let v: serde_json::Value = serde_json::from_str(&out_wt_json.stdout).unwrap();
    assert_eq!(v["summary"]["enforce"], 1);
    assert_eq!(v["findings"][0]["rule_id"], "ts-lint-cmd");
    assert!(v["findings"][0]["message"].as_str().unwrap().contains("exit 7"));
    assert!(v["findings"][0]["message"].as_str().unwrap().contains("found FORBIDDEN token"));

    // 3. Staged mode (`ratchet check --staged`).
    repo.git(&["add", "src/app.ts"]);
    let out_staged = repo.run(&["check", "--staged", "--json"]);
    assert_eq!(out_staged.code, 1, "{}", out_staged.stdout);
    let v: serde_json::Value = serde_json::from_str(&out_staged.stdout).unwrap();
    assert_eq!(v["mode"], "staged");
    assert_eq!(v["summary"]["enforce"], 1);
    assert_eq!(v["findings"][0]["rule_id"], "ts-lint-cmd");

    // 4. CI mode (`ratchet check --ci --base HEAD~1`).
    repo.commit("introduce forbidden token");
    let out_ci = repo.run(&["check", "--ci", "--base", "HEAD~1", "--json"]);
    assert_eq!(out_ci.code, 1, "{}", out_ci.stdout);
    let v: serde_json::Value = serde_json::from_str(&out_ci.stdout).unwrap();
    assert_eq!(v["mode"], "ci");
    assert_eq!(v["summary"]["enforce"], 1);
    assert_eq!(v["findings"][0]["rule_id"], "ts-lint-cmd");

    // 5. Fix the file and re-commit -> CI passes cleanly.
    repo.write("src/app.ts", "export const ok = 2;\n");
    repo.commit("fix forbidden token");
    let out_ci_ok = repo.run(&["check", "--ci", "--base", "HEAD~2", "--json"]);
    assert_eq!(out_ci_ok.code, 0, "{}\n{}", out_ci_ok.stdout, out_ci_ok.stderr);
}

#[test]
fn check_command_enforces_timeout() {
    let repo = new_repo("check-timeout");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## slow-cmd
Must finish quickly.

```rule
when: commit
level: enforce
command: sleep 4; echo done
timeout: 1
say: Check must stay fast.
```
",
    );
    repo.commit("base");

    let started = std::time::Instant::now();
    let out = repo.run(&["check", "--json"]);
    let elapsed = started.elapsed();
    assert_eq!(out.code, 1, "{}", out.stdout);
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "timeout hung waiting for forked child: elapsed={elapsed:?}"
    );
    let v: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["findings"][0]["rule_id"], "slow-cmd");
    assert!(
        v["findings"][0]["message"].as_str().unwrap().contains("timed out after 1s"),
        "{}",
        out.stdout
    );
}

#[test]
fn pre_tool_use_and_approve_cover_shell_writes_opaque_read_tool_and_write_content() {
    let repo = new_repo("hook-e2e");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## protect-env
Never edit .env files.

```rule
when: write
level: enforce
deny: .env, **/.env*
except: **/.env.example
say: Do not edit {{file}}.
ok: .env.example
bad: .env
```

## strict-npm
Never use npm.

```rule
when: run
level: enforce
on_opaque: deny
deny: npm *
say: Use pnpm.
ok: pnpm i
bad: npm i
```

## no-secret-reads
Never read .env files.

```rule
when: read
level: enforce
deny: .env, secrets/**
say: Never read {{file}}.
ok: src/main.rs
bad: .env
```

## no-prod-mcp
Never run destructive prod MCP SQL.

```rule
when: tool
level: enforce
deny: mcp__prod__*
pattern: DROP\\s+TABLE
say: Blocked destructive prod tool {{tool}}.
ok: mcp__dev__sql {\"sql\":\"DROP TABLE x\"}
bad: mcp__prod__sql {\"sql\":\"DROP TABLE users\"}
```

## no-aws-keys
Never write AWS keys into source files.

```rule
when: write
level: enforce
deny: src/**
pattern: AKIA[0-9A-Z]{16}
say: Possible AWS key in {{file}}:{{line}}.
ok: docs/readme.md
bad: src/config.ts
```
",
    );
    repo.write("src/config.ts", "export const ok = true;\n");
    repo.commit("init");

    let cwd = repo.path().display().to_string();

    // Gap 1: PreToolUse Bash redirect into .env is denied, then approved via `ratchet approve`.
    let out = repo.pre_bash("echo SECRET=1 > .env", "tu-1");
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let resp: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("protect-env"));

    // One-shot approve via `ratchet approve --write .env` allows the shell write once (and shows waived in `try`).
    let app = repo.run(&["approve", "--write", ".env"]);
    assert_eq!(app.code, 0, "{}\n{}", app.stdout, app.stderr);
    let try_waived = repo.run(&["try", "--json", "echo SECRET=1 > .env"]);
    assert_eq!(try_waived.code, 0, "{}", try_waived.stdout);
    let tv: serde_json::Value = serde_json::from_str(&try_waived.stdout).unwrap();
    assert_eq!(tv["decision"], "allow");
    assert_eq!(tv["findings"][0]["waived"], true);

    let out_allowed = repo.pre_bash("echo SECRET=1 > .env", "tu-1");
    assert_eq!(out_allowed.code, 0);
    let allowed_out = &out_allowed.stdout;
    assert!(
        allowed_out.contains("allowed once via approval") && !allowed_out.contains("\"deny\""),
        "expected waiver allow: {allowed_out}"
    );

    // Gap 2: Opaque command denied under `on_opaque: deny`, then approved with `ratchet approve` (no args).
    let out_op = repo.pre_bash("$DYNAMIC_CMD arg", "tu-2");
    assert_eq!(out_op.code, 0);
    let resp: serde_json::Value = serde_json::from_str(&out_op.stdout).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("opaque-command"));

    let app_op = repo.run(&["approve"]);
    assert_eq!(app_op.code, 0, "{}\n{}", app_op.stdout, app_op.stderr);
    let out_op_ok = repo.pre_bash("$DYNAMIC_CMD arg", "tu-2");
    let op_ok_out = &out_op_ok.stdout;
    assert!(
        op_ok_out.contains("allowed once via approval") && !op_ok_out.contains("\"deny\""),
        "expected opaque allow after approve: {op_ok_out}"
    );

    // Gap 5: `when: read` blocks `Read` of `.env`, and `ratchet approve` allows it once.
    let out_read = repo.pre_read(&repo.path().join(".env"), "tu-3");
    let resp: serde_json::Value = serde_json::from_str(&out_read.stdout).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("no-secret-reads"));

    assert_eq!(repo.run(&["approve"]).code, 0);
    let out_read_ok = repo.pre_read(&repo.path().join(".env"), "tu-3");
    let read_ok_out = &out_read_ok.stdout;
    assert!(
        read_ok_out.contains("allowed once via approval") && !read_ok_out.contains("\"deny\""),
        "expected read allow after approve: {read_ok_out}"
    );

    // Gap 5: `when: tool` blocks destructive MCP tool call, allows benign args, and respects `ratchet approve`.
    let out_tool = repo.pre_tool("mcp__prod__sql", serde_json::json!({ "sql": "DROP TABLE users" }), "tu-4");
    let resp: serde_json::Value = serde_json::from_str(&out_tool.stdout).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("no-prod-mcp"));

    assert_eq!(repo.run(&["approve"]).code, 0);
    let out_tool_ok = repo.pre_tool("mcp__prod__sql", serde_json::json!({ "sql": "DROP TABLE users" }), "tu-4");
    let tool_ok_out = &out_tool_ok.stdout;
    assert!(
        tool_ok_out.contains("allowed once via approval") && !tool_ok_out.contains("\"deny\""),
        "expected tool allow after approve: {tool_ok_out}"
    );

    // Gap 6: Pre-write content scan blocks AWS key in Write content, allows clean content.
    let write_bad = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_use_id": "tu-5",
        "tool_input": {
            "file_path": format!("{cwd}/src/config.ts"),
            "content": "export const key = 'AKIAIOSFODNN7EXAMPLE';\n"
        }
    });
    let out_wc = repo.hook("PreToolUse", &[], &write_bad);
    let resp: serde_json::Value = serde_json::from_str(&out_wc.stdout).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("no-aws-keys"));

    let write_clean = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_use_id": "tu-6",
        "tool_input": {
            "file_path": format!("{cwd}/src/config.ts"),
            "content": "export const ok = true;\n"
        }
    });
    let out_wc_ok = repo.hook("PreToolUse", &[], &write_clean);
    assert!(out_wc_ok.stdout.trim().is_empty(), "expected clean write allow: {}", out_wc_ok.stdout);
}

#[test]
fn fail_closed_denies_corrupt_payload_while_default_stays_fail_open() {
    // 1. Default repo (fail_closed omitted -> false): corrupt PreToolUse payload fails OPEN.
    let open_repo = new_repo("fail-open");
    open_repo.write(
        "CLAUDE.md",
        "## pnpm-only\nNever use npm.\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n",
    );
    open_repo.commit("init");
    let out_open = open_repo.hook_raw("PreToolUse", &[], "{not valid json", &[]);
    assert_eq!(out_open.code, 0);
    assert!(out_open.stdout.trim().is_empty(), "default must fail open: {}", out_open.stdout);

    // 2. Opt-in `fail_closed: true`: corrupt PreToolUse payload fails CLOSED (denies).
    let closed_repo = new_repo("fail-closed");
    closed_repo.write(
        "CLAUDE.md",
        "## pnpm-only\nNever use npm.\n```rule\nwhen: run\nlevel: enforce\nfail_closed: true\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n",
    );
    closed_repo.commit("init");
    let out_closed = closed_repo.hook_raw("PreToolUse", &[], "{not valid json", &[]);
    assert_eq!(out_closed.code, 0);
    let resp: serde_json::Value = serde_json::from_str(&out_closed.stdout).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase()
        .contains("fail-closed"));
}

#[test]
fn stop_hook_runs_artifact_command_checks_end_to_end() {
    let repo = new_repo("stop-cmd");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## stop-lint
Linter must pass on finish.

```rule
when: finish
level: enforce
after: src/**/*.ts
command: sh -c 'grep -q BAD_CODE src/a.ts && echo \"BAD_CODE detected\" >&2 && exit 3 || exit 0'
timeout: 5
say: Stop linter failed.
```
",
    );
    repo.write("src/a.ts", "export const x = 1;\n");
    repo.commit("base");

    // Mutate in-scope file so Stop runs the command check.
    repo.write("src/a.ts", "export const x = 'BAD_CODE';\n");
    let stop_payload = serde_json::json!({
        "session_id": "s-stop",
        "cwd": repo.path().display().to_string(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    });

    let out_block = repo.hook("Stop", &[], &stop_payload);
    assert_eq!(out_block.code, 2, "stdout: {}\nstderr: {}", out_block.stdout, out_block.stderr);
    let err = &out_block.stderr;
    assert!(err.contains("stop-lint") && err.contains("BAD_CODE detected"), "{err}");

    // Fix the file -> Stop exits 0 cleanly.
    repo.write("src/a.ts", "export const x = 2;\n");
    let out_ok = repo.hook("Stop", &[], &stop_payload);
    assert_eq!(out_ok.code, 0, "stdout: {}\nstderr: {}", out_ok.stdout, out_ok.stderr);
}

