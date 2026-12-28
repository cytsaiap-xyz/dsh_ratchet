//! The hook on lines that once made the lexer lose its place or its time:
//! `$'...'` strings that end in an escaped backslash, and lines whose
//! reading cost grew faster than their length, so that the hook reached
//! its deadline and let a plain `npm i` through.

use std::path::PathBuf;

use ratchet_core::types::HookEventName;
use ratchet_hook::human_only_denial;

#[test]
fn a_command_after_an_ansi_c_string_with_a_control_backslash_is_seen_by_the_human_only_guard() {
    for line in ["echo $'\\c\\\\' ; ratchet off # '", "echo $'\\c\\' ' ; ratchet off # '", "echo $'\\c\\\\' && ratchet approve x # '"] {
        let denial = human_only_denial(line);
        assert!(denial.is_some_and(|d| d.command.starts_with("ratchet")), "{line}");
    }
    assert!(human_only_denial("echo $'\\c\\\\' ; echo off # '").is_none());
}

use crate::shell::{bash, deny_reason};
use crate::support::committed;

const CHECKS: &str = r#"ratchet: 1
checks:
  - id: no-npm
    kind: action
    from: { source: AGENTS.md, quote: "Use pnpm, never npm." }
    level: enforce
    match: { program: [npm] }
    message: "This repo uses pnpm."
    tests:
      match: ["npm i zod"]
      no_match: ["pnpm i zod"]

  - id: no-env-writes
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { write: ["**/.env*", ".env*"] }
    message: "{{file}} holds secrets and is edited by hand only."
    tests:
      match: [".env"]
      no_match: ["src/env.ts"]

  - id: no-migration-edits
    kind: action
    from: { source: AGENTS.md, quote: "Never edit a migration." }
    level: enforce
    match: { write: ["migrations/**", "**/migrations/**"] }
    message: "{{file}} is a migration."
    tests:
      match: ["migrations/001.sql"]
      no_match: ["src/a.ts"]
"#;

const AGENTS: &str = "# Rules\n\nUse pnpm, never npm.\nNever edit .env files.\nNever edit a migration.\n";

fn repo(name: &str) -> PathBuf {
    committed(name, &[
        (".ratchet/checks.yaml", CHECKS),
        ("AGENTS.md", AGENTS),
        ("migrations/001.sql", "create table a (id int);\n"),
        ("src/a.ts", "export const a = 1;\n"),
    ])
}

#[test]
fn a_plain_command_on_a_line_that_is_costly_to_read_is_denied() {
    let dir = repo("costly");
    let letters = "a b c d e f g h i j k l m n o p";
    let lines = [
        ("loop substitutions", format!("npm i; for f in {letters}; do : >\"$f$f$f/{}\"; done", "p".repeat(2400))),
        ("double parentheses", format!("npm i\n{})", "(( ".repeat(12_000))),
        // The arithmetic test reads a short line in full, here-document
        // and all, however its `((` nest in what the tokenizer skips.
        ("double parentheses in comments", format!("{}cat <<E\n'\nE\nnpm i\n{}", "(( a #\"$(\n".repeat(10), ")".repeat(20))),
        ("many double parentheses in comments", format!("{}cat <<E\n'\nE\nnpm i\n{}", "(( a #${\n".repeat(3000), ")".repeat(6000))),
        ("trims", format!("F={}; npm i; :{}", "a".repeat(128), " >\"${F%*aaaaaaaaaaaaaab}\"".repeat(2400))),
        ("deep braces", format!("npm i; {}{}", "{ ".repeat(15_000), "for f in a; do :; done; ".repeat(1300))),
        ("launcher readings", format!("{}npm i", "watch :;".repeat(1400))),
        ("piped readings", format!("{}npm i", "echo :|sh;".repeat(1400))),
        ("here-document readings", format!("cat <<E\n{}\nE\nnpm i", "$(:)".repeat(4100))),
        ("a text piped into nested groups", format!("echo '{}' | {}sh; {}; npm i", "a".repeat(30_000), "{ ".repeat(8000), "} ".repeat(8000))),
    ];
    for (what, line) in &lines {
        let reason = deny_reason(&bash(&dir, line), what);
        assert!(reason.contains("no-npm"), "{what}: {reason}");
    }
    // A protected path past the sixty-fourth word of a loop's list.
    let list: String = (0..100).map(|i| format!("src/gen{i}.rs ")).collect();
    let line = format!("for f in {list}migrations/001.sql; do rm \"$f\"; done");
    let reason = deny_reason(&bash(&dir, &line), "a long loop list");
    assert!(reason.contains("no-migration-edits"), "{reason}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `head` and then `body` as many times as a line of 64 KiB has room for.
fn filled(head: String, body: &str) -> String {
    let mut line = head;
    while line.len() + body.len() <= 64 * 1024 {
        line.push_str(body);
    }
    line
}

#[test]
fn a_plain_command_before_assignments_in_deep_groups_is_denied() {
    // Each assignment went through every group around it, and each group
    // copied what the shell carried: past the deadline, the default policy
    // let the `npm i` through.
    let dir = repo("deep-assignments");
    let deep = "{ ".repeat(15_000);
    let deeper = format!("npm i; A=1; {}", "{ ".repeat(16_000));
    let dir_of = |c: char| format!("/{}", c.to_string().repeat(1000));
    let cds: String = "abc".chars().map(|c| format!("cd {}; ", dir_of(c))).collect();
    let pushds: String = "defghijk".chars().map(|c| format!("pushd {}; ", dir_of(c))).collect();
    let lines = [
        ("assignments", format!("npm i; {deep}{}", "A=1; ".repeat(1300))),
        ("exports", format!("npm i; {deep}{}", "export A=1; ".repeat(1300))),
        ("two assignments a statement", format!("npm i; {deep}{}", "A=1 B=2; ".repeat(1300))),
        ("unsets", format!("npm i; A=1; {deep}{}", "unset A; ".repeat(1300))),
        // The same to the end of the line.
        ("more assignments", filled(deeper.clone(), "A=1;")),
        ("more exports", filled(deeper.clone(), "export A=1;")),
        ("more statements of two assignments", filled(deeper.clone(), "A=1 B=2;")),
        ("more unsets", filled(deeper.clone(), "unset A;")),
        ("appends", filled(deeper.clone(), "A+=x;")),
        ("set -o pipefail", filled(deeper, "set -o pipefail;")),
        ("a long assignment, then groups", filled(format!("npm i; A={}; ", "a".repeat(30_000)), "{ ")),
        ("a long assignment, then subshells", filled(format!("npm i; A={}; ", "a".repeat(30_000)), "( ")),
        ("long directories, then groups", filled(format!("npm i; {cds}{pushds}"), "{ ")),
    ];
    // `handle` runs without the watchdog that answers at the deadline, so
    // the deadline is checked here: twenty times the published one, for a
    // debug build.
    let deadline = ratchet_hook::deadline_for(HookEventName::PreToolUse) * 20;
    for (what, line) in &lines {
        let started = std::time::Instant::now();
        let out = bash(&dir, line);
        let took = started.elapsed();
        let reason = deny_reason(&out, what);
        assert!(reason.contains("no-npm"), "{what}: {reason}");
        assert!(took < deadline, "{what}: {took:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
