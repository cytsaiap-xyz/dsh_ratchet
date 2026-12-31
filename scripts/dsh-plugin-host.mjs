// Loads the generated dsh plugin as dsh 0.4 does, and gives it the events,
// payloads and results dsh gives. Run by scripts/e2e.sh:
//   node scripts/dsh-plugin-host.mjs <plugin> <project> <another directory>
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [file, project, elsewhere] = process.argv.slice(2);
const plugin = await import(pathToFileURL(file).href);

const instance = () => {
  const on = {};
  let undo;
  plugin.apply({
    on: (name, run) => { on[name] = run; },
    effect: (run) => { undo = run(); },
    get: (name) => (name === "workingDirectory" ? { get: (session) => session.now } : undefined),
    logger: { warn: () => {} },
  });
  return { on, dispose: () => undo() };
};
const agentOf = (id, cwd, more) => {
  const steered = [];
  return { steered, steer: (m) => steered.push(m), session: { now: cwd, header: { id, cwd, ...more } } };
};
const signal = new AbortController().signal;
const pass = async () => "passed on";
const call = async (on, agent, name, args, extra) => {
  const verdict = await on["tools/pre-execute"]({ agent, name, arguments: args, callId: "c", signal, ...extra }, pass);
  return verdict === "passed on" ? "allowed" : verdict.kind;
};
const ran = (on, agent, command, exitCode) => {
  const value = { kind: "foreground", exitCode, stdout: { text: "" }, stderr: { text: "" } };
  return on["tools/post-execute"]({ agent, name: "bash", arguments: { command }, callId: "c", signal }, { isError: false, value }, pass);
};
const stop = async (on, agent, turn) => {
  const before = agent.steered.length;
  await on["agent/turn-stopping"]({ agent, turn, signal });
  return agent.steered.length > before ? "held" : "ended";
};

const first = instance();
const { on } = first;
console.log("events", Object.keys(on).sort().join());
const a = agentOf("dsh-a", project);
await on["agent/created"]({ agent: a, signal });
console.log(
  "calls",
  await call(on, a, "bash", { command: "npm i" }),
  await call(on, a, "bash", { command: "pnpm i" }),
  await call(on, a, "write", { file_path: ".env", content: "" }),
);
console.log(
  "not ours",
  await call(on, agentOf("dsh-b", elsewhere), "bash", { command: "npm i" }),
  await call(on, a, "bash", { command: "npm i" }, { host: {} }),
);

mkdirSync(`${project}/src`, { recursive: true });
writeFileSync(`${project}/src/a.ts`, "export const a = 1;\n");
console.log("untested", await stop(on, a, 1));
await ran(on, a, "pnpm test", 1);
console.log("failed", await stop(on, a, 2));
const child = agentOf("dsh-c", project, { origin: "subagent", parentSession: "dsh-a" });
await on["agent/created"]({ agent: child, signal });
await ran(on, child, "pnpm test", 0);
console.log("tested by a subagent", await stop(on, child, 1), await stop(on, a, 3));
const m = a.steered[0];
console.log("message", m?.role, m?.source.kind, typeof m?.id, m?.content[0].text.includes("pnpm test"));

const second = instance();
console.log("loaded twice", await call(second.on, a, "bash", { command: "npm i" }));
first.dispose();
console.log("the first gone", await call(second.on, a, "bash", { command: "npm i" }));

// The same plugin where the `ratchet` it names is gone: calls run, and that is said once.
const broken = file.replace(/ratchet\.mjs$/, "missing.mjs");
writeFileSync(broken, readFileSync(file, "utf8").replace(/^const RATCHET_BIN = .*$/m, 'const RATCHET_BIN = "/nonexistent/ratchet";'));
const said = [];
console.error = (line) => said.push(line);
try {
  const lost = {};
  (await import(pathToFileURL(broken).href)).apply({
    on: (name, run) => { lost[name] = run; },
    effect: (run) => run(),
    get: () => undefined,
    logger: { warn: () => {} },
  });
  const other = await call(lost, agentOf("dsh-b", elsewhere), "bash", { command: "npm i" });
  const quiet = said.length;
  const calls = [await call(lost, a, "bash", { command: "npm i" }), await call(lost, a, "bash", { command: "npm i" })];
  console.log("no ratchet", other, quiet, calls.join(" "), said.length, said[0]?.includes("NO rule is enforced"));
} finally {
  rmSync(broken);
}
