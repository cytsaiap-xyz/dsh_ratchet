import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const name = "ratchet";

const real = (path) => {
  try {
    return realpathSync(path);
  } catch {
    return resolve(path);
  }
};

// The repository this file is in. One dsh process can serve sessions of many
// projects, and this plugin speaks for this one alone.
const ROOT = real(resolve(dirname(fileURLToPath(import.meta.url)), "..", ".."));

const inRoot = (path) => {
  if (!path) return false;
  const rel = relative(ROOT, real(path));
  return rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel);
};

// A `ratchet` that is gone lets every call run, so say it, once. On stderr:
// `dsh headless` shows no log of a plugin.
let told = false;
const tellMissing = (error) => {
  if (told || !["ENOENT", "EACCES", "ENOEXEC"].includes(error?.code)) return;
  told = true;
  console.error(
    `ratchet: cannot run ${RATCHET_BIN} (${error.code}), so NO rule is enforced in ${ROOT}. ` +
      "Install ratchet and run `ratchet sync --harness dsh` there, or take this plugin out of the dsh patch.",
  );
};

// The answer of the hook, or null: whatever goes wrong here lets the call run.
function runRatchet(event, payload, timeout, signal) {
  return new Promise((done) => {
    try {
      const child = spawn(
        RATCHET_BIN,
        ["hook", event, "--harness", "dsh", "--stamp", RATCHET_STAMP],
        { cwd: ROOT, stdio: ["pipe", "pipe", "ignore"], timeout, killSignal: "SIGKILL", signal, windowsHide: true },
      );
      const out = [];
      child.on("error", (error) => {
        tellMissing(error);
        done(null);
      });
      child.stdout.on("data", (chunk) => out.push(chunk));
      child.on("close", () => {
        try {
          const reply = JSON.parse(Buffer.concat(out).toString("utf8"));
          done(reply && typeof reply === "object" ? reply : null);
        } catch {
          done(null);
        }
      });
      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify(payload));
    } catch (error) {
      tellMissing(error);
      done(null);
    }
  });
}

// The same plugin can come from two patches, `--patch` and the one in
// $DSH_HOME. The oldest instance answers, so that a call is judged once.
const instances = new Set();

export function apply(ctx) {
  const self = {};
  ctx.effect(() => {
    instances.add(self);
    return () => instances.delete(self);
  });
  const answers = () => instances.values().next().value === self;

  const log = (reply) => {
    try {
      if (typeof reply?.systemMessage === "string") ctx.logger.warn(reply.systemMessage);
    } catch {}
  };

  // A subagent works for the session that started it: its commands and tests
  // count there, and that session's end is the one that is checked.
  const parents = new Map();
  const sessionOf = (header) => {
    if (header.origin !== "subagent" || !header.parentSession) return header.id;
    return parents.get(header.parentSession) ?? header.parentSession;
  };

  // The session of a call and where it works, or undefined outside ROOT.
  const place = (agent) => {
    try {
      const header = agent?.session?.header;
      if (!header || !answers()) return undefined;
      const dir = ctx.get("workingDirectory")?.get(agent.session) ?? header.cwd;
      const cwd = [dir, header.cwd].find(inRoot);
      return cwd && { sessionId: sessionOf(header), cwd, dir };
    } catch {
      return undefined;
    }
  };

