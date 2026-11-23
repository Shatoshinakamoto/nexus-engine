/**
 * File: claude-electron/test/supervisor.test.ts
 * Purpose: Unit tests for the service supervisor (./src/main/supervisor.ts) on a manual clock with fake child
 *          processes, and for the process helpers in ./src/main/spawn.ts (environment scrubbing, program lookup).
 * Inputs: scripted health answers, crashing children, ports taken by other programs, orphan records.
 * Security: checks plan sections 4.4 and 4.8: services bind 127.0.0.1 only, a process the app did not start is
 *           never stopped (CWE-283), restarts are bounded (CWE-400), a planted program in a relative PATH entry is
 *           never run (CWE-427), children do not inherit NODE_OPTIONS / ELECTRON_* / NEXUS_* (CWE-15, CWE-454),
 *           and secrets never appear in logs (CWE-532).
 * Dependencies: node:test, node:assert, node:fs; test/support/fakes.ts.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { DesktopConfig, LogEntry, ServiceStatus } from "../../claude-ui/src/bridge/types.ts";
import type { NewAuditEntry } from "../../claude-ui/src/shared/audit.ts";
import { defaultConfig } from "../../claude-ui/src/shared/config.ts";
import { BridgeError } from "../src/main/errors.ts";
import { childEnv, noProxyWithLoopback, resolveProgram } from "../src/main/spawn.ts";
import { Supervisor, type PidRecord } from "../src/main/supervisor.ts";
import type { ChildHandle } from "../src/main/spawn.ts";
import { fakeSpawner, flush, ManualClock, tempDir } from "./support/fakes.ts";

/** Lets real file writes (pids.json) finish between steps of the manual clock. */
const settle = () => new Promise((r) => setTimeout(r, 20));

function harness(t: { after(fn: () => void): void }, opts: { config?: DesktopConfig; healthy?: Set<number>; taken?: Set<number>; programs?: Record<string, string | null>; adopt?: (id: string, r: PidRecord) => Promise<ChildHandle | null>; dieOnTerm?: boolean; gatewayScript?: string | null; secrets?: () => Promise<Map<string, string | null>>; version?: (program: string) => Promise<string | null>; identify?: (pid: number) => Promise<{ exe: string; startTicks: string } | null> } = {}) {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  mkdirSync(join(dir, "services"));
  const clock = new ManualClock();
  const spawner = fakeSpawner({ dieOnTerm: opts.dieOnTerm });
  const healthy = opts.healthy ?? new Set<number>();
  const taken = opts.taken ?? new Set<number>();
  const statuses: ServiceStatus[] = [];
  const logs: LogEntry[] = [];
  const audits: NewAuditEntry[] = [];
  const running: string[] = [];
  let config = opts.config ?? defaultConfig();
  const sup = new Supervisor({
    config: () => config,
    dataDir: dir,
    spawner,
    gatewayScript: opts.gatewayScript === undefined ? join(dir, "gateway.js") : opts.gatewayScript,
    probe: async (port) => ({ ok: healthy.has(port), body: healthy.has(port) ? { status: "ok", version: "2.9.0" } : null }),
    portInUse: async (port) => taken.has(port),
    resolveProgram: async (name) => (opts.programs && name in opts.programs ? opts.programs[name] : `/usr/bin/${name}`),
    programVersion: opts.version ?? (async () => "nexus 2.9.0"),
    resolveSecrets: opts.secrets ?? (async () => new Map()),
    audit: async (f) => void audits.push(f),
    emitStatus: (s) => void statuses.push(s),
    emitLog: (e) => void logs.push(e),
    onRunning: (id) => void running.push(id),
    adopt: opts.adopt,
    identify: opts.identify,
    pidsFile: join(dir, "services", "pids.json"),
    clock,
  });
  return { sup, clock, spawner, healthy, taken, statuses, logs, audits, running, dir, setConfig: (c: DesktopConfig) => void (config = c) };
}

const state = (sup: Supervisor, id: string) => sup.list().find((s) => s.id === id)!;

/** Starts a service and makes it answer health checks once its child exists (a port that answers before the start
 *  would make it External instead). */
async function startRunning(h: ReturnType<typeof harness>, id: "proxy" | "runtime" | "gateway", port: number): Promise<ServiceStatus> {
  const p = h.sup.start(id);
  await flush();
  h.healthy.add(port);
  await h.clock.advance(250);
  return p;
}

test("a start runs the program bound to 127.0.0.1 and reaches Running when healthy", async (t) => {
  const h = harness(t);
  const pending = h.sup.start("proxy");
  await flush();
  assert.equal(state(h.sup, "proxy").state, "starting");
  const child = h.spawner.children[0];
  assert.equal(child.program, "/usr/bin/nexus-proxy");
  assert.deepEqual(child.plan.args.slice(0, 4), ["--host", "127.0.0.1", "--port", "11435"]);
  assert.ok(child.plan.args.includes("--mock-ollama"), "the default keeps everything offline");
  h.healthy.add(11435);
  await h.clock.advance(250);
  const s = await pending;
  assert.equal(s.state, "running");
  assert.equal(s.version, "nexus 2.9.0");
  assert.deepEqual(h.running, ["proxy"]);
  assert.deepEqual(h.audits.map((a) => a.action), ["services.start"]);
  assert.ok(h.logs.some((l) => l.line.startsWith("Starting /usr/bin/nexus-proxy --host 127.0.0.1")));
  await assert.rejects(Promise.resolve().then(() => h.sup.start("bogus")), (e: unknown) => e instanceof BridgeError && e.code === "E_BAD_REQUEST");
});

test("a port taken by another program stops nothing and says what to do", async (t) => {
  const h = harness(t, { taken: new Set([11435]) });
  const s = await h.sup.start("proxy");
  assert.equal(s.state, "stopped");
  assert.match(s.lastError ?? "", /Port 11435 is used by another program/);
  assert.equal(h.spawner.children.length, 0);
});

test("a service that already answers is External and is never stopped by the app", async (t) => {
  const h = harness(t, { healthy: new Set([11435]) });
  await h.sup.init();
  assert.equal(state(h.sup, "proxy").state, "external");
  const s = await h.sup.stop("proxy");
  assert.equal(s.state, "external");
  assert.match(s.lastError ?? "", /Started outside NEXUS Desktop/);
  assert.equal(h.spawner.children.length, 0, "nothing was started or signalled");
  h.healthy.delete(11435);
  await h.clock.advance(2_000);
  assert.equal(state(h.sup, "proxy").state, "stopped", "External goes back to Stopped when the port frees");
  await h.sup.shutdown();
});

test("a missing program is Unavailable with the next step", async (t) => {
  const h = harness(t, { programs: { "nexus-proxy": null } });
  const s = await h.sup.start("proxy");
  assert.equal(s.state, "unavailable");
  assert.match(s.lastError ?? "", /nexus-proxy was not found/);
});

test("crashes restart with back-off and the crash-loop guard stops after 5 restarts", async (t) => {
  const h = harness(t);
  await startRunning(h, "proxy", 11435);
  h.healthy.delete(11435);
  const delays: number[] = [];
  for (let i = 0; i < 6; i++) {
    const child = h.spawner.children.at(-1)!;
    child.line("stderr", "panicked at 'boom'");
    child.exit(101);
    await flush();
    await settle();
    const s = state(h.sup, "proxy");
    if (i < 5) {
      assert.equal(s.state, "crashed");
      assert.match(s.lastError ?? "", /exited with code 101: panicked/);
      const before = h.spawner.children.length;
      let waited = 0;
      while (h.spawner.children.length === before && waited < 40_000) {
        await h.clock.advance(500);
        waited += 500;
      }
      delays.push(waited);
      h.healthy.add(11435);
      await h.clock.advance(250);
      h.healthy.delete(11435);
    }
  }
  assert.deepEqual(delays, [1000, 2000, 4000, 8000, 16000], "1, 2, 4, 8, 16 s");
  const s = state(h.sup, "proxy");
  assert.equal(s.state, "stopped");
  assert.match(s.lastError ?? "", /Stopped after 6 crashes in 10 minutes/);
  assert.ok(h.audits.some((a) => a.action === "services.crashLoop"));
  assert.equal(s.restarts, 5);
});

test("stop sends SIGTERM to the group, then SIGKILL after 5 seconds", async (t) => {
  const h = harness(t, { dieOnTerm: false });
  await startRunning(h, "proxy", 11435);
  const stopping = h.sup.stop("proxy");
  await flush();
  const child = h.spawner.children[0];
  assert.deepEqual(child.signals, ["SIGTERM"]);
  await h.clock.advance(5_000);
  const s = await stopping;
  assert.deepEqual(child.signals, ["SIGTERM", "SIGKILL"]);
  assert.equal(s.state, "stopped");
  assert.equal(h.audits.at(-1)?.action, "services.stop");
});

test("one state change at a time per service", async (t) => {
  const h = harness(t);
  const p = h.sup.start("proxy");
  await flush();
  // A second start while the first is still starting is refused as busy (plan section 4.6, E_BUSY).
  await assert.rejects(h.sup.start("proxy"), (e: unknown) => e instanceof BridgeError && e.code === "E_BUSY");
  h.healthy.add(11435);
  await h.clock.advance(250);
  assert.equal((await p).state, "running");
  await h.sup.shutdown();
});

test("three failed health checks make a service Unhealthy until it answers again", async (t) => {
  const h = harness(t);
  await startRunning(h, "proxy", 11435);
  h.healthy.delete(11435);
  await h.clock.advance(6_000);
  assert.equal(state(h.sup, "proxy").state, "unhealthy");
  h.healthy.add(11435);
  await h.clock.advance(2_000);
  assert.equal(state(h.sup, "proxy").state, "running");
  h.sup.setBackground(true);
  await h.sup.shutdown();
});

test("a service left running is adopted only when the orphan check matches", async (t) => {
  const record: PidRecord = { pid: 4242, startedAt: 1, exe: "/usr/bin/nexus-proxy", startTicks: "777" };
  const exits: (() => void)[] = [];
  const adopted: ChildHandle = { pid: 4242, onExit: (cb) => void exits.push(() => cb(0, null)), onLine: () => undefined, kill: () => exits.forEach((f) => f()) };
  const h = harness(t, { healthy: new Set([11435, 11436]), adopt: async (id) => (id === "proxy" ? adopted : null) });
  writeFileSync(join(h.dir, "services", "pids.json"), JSON.stringify({ v: 1, services: { proxy: record, runtime: { ...record, pid: 4243 } } }));
  await h.sup.init();
  assert.equal(state(h.sup, "proxy").state, "running");
  assert.equal(state(h.sup, "proxy").managed, true);
  assert.equal(state(h.sup, "runtime").state, "external", "no match: left alone");
  assert.ok(h.audits.some((a) => a.action === "services.adopt" && a.target === "proxy"));
  await settle();
  const pids = JSON.parse(readFileSync(join(h.dir, "services", "pids.json"), "utf8"));
  assert.deepEqual(pids.services.proxy, record, "the adopted record is kept, so the next launch can adopt it again");
  assert.equal(pids.services.runtime, undefined, "a record that did not match is dropped");
  await h.sup.shutdown();
});

test("a child that ends while its version is read is shown as crashed, never as Running", async (t) => {
  let release: (v: string) => void = () => undefined;
  const h = harness(t, { version: () => new Promise<string>((r) => (release = r)) });
  const pending = h.sup.start("proxy");
  await flush();
  h.healthy.add(11435);
  await h.clock.advance(250);
  // Healthy, and now waiting for `--version`: the child ends in that window.
  h.healthy.delete(11435);
  h.spawner.children[0].exit(1, null);
  await flush();
  release("nexus 2.9.0");
  const s = await pending;
  assert.equal(s.state, "crashed");
  assert.equal(state(h.sup, "proxy").state, "crashed");
  assert.deepEqual(h.running, [], "a service that ended is not reported as running");
  await h.sup.shutdown();
});

test("a start still looking up keys when the app quits starts nothing", async (t) => {
  let release: (m: Map<string, string | null>) => void = () => undefined;
  const h = harness(t, { secrets: () => new Promise((r) => (release = r)) });
  const cfg = defaultConfig();
  cfg.services.gateway.enabled = true;
  cfg.mcp.servers = [{ name: "github", type: "stdio", command: "/usr/bin/gh-mcp", args: [], env: { GITHUB_TOKEN: "${secret:GH_TOKEN}" } }];
  cfg.mcp.allowedTools = ["github:list_issues"];
  h.setConfig(cfg);
  const pending = h.sup.start("gateway");
  await flush();
  const quit = h.sup.shutdown();
  release(new Map([["GH_TOKEN", "ghp_supersecret1234567890"]]));
  const s = await pending;
  await quit;
  assert.equal(h.spawner.children.length, 0, "no child outlives the shutdown");
  assert.equal(s.state, "stopped");
});

test("the gateway needs its bundled script, a server and a tool; secrets never reach the log", async (t) => {
  const none = harness(t, { gatewayScript: null });
  const cfg = defaultConfig();
  cfg.services.gateway.enabled = true;
  none.setConfig(cfg);
  assert.equal((await none.sup.start("gateway")).state, "unavailable");

  const h = harness(t, { secrets: async () => new Map([["GH_TOKEN", "ghp_supersecret1234567890"]]) });
  h.setConfig(cfg);
  const empty = await h.sup.start("gateway");
  assert.equal(empty.state, "stopped");
  assert.match(empty.lastError ?? "", /Add at least one MCP server/);
  const withServer = structuredClone(cfg);
  withServer.mcp.servers = [{ name: "github", type: "stdio", command: "/usr/bin/gh-mcp", args: [], env: { GITHUB_TOKEN: "${secret:GH_TOKEN}" } }];
  withServer.mcp.allowedTools = ["github:list_issues"];
  h.setConfig(withServer);
  const p = h.sup.start("gateway");
  await flush();
  const child = h.spawner.children[0];
  assert.ok(child, "the gateway was started");
  assert.ok(child.plan.env.some((e) => e.value.includes("ghp_supersecret")), "the resolved value reaches the child only");
  assert.ok(child.plan.env.find((e) => e.name === "NEXUS_MCP_GATEWAY_HOST")?.value === "127.0.0.1");
  assert.doesNotMatch(JSON.stringify(h.logs), /ghp_supersecret/);
  h.healthy.add(11437);
  await h.clock.advance(250);
  assert.equal((await p).state, "running");
  await h.sup.shutdown();
});

test("a utility process's PID is recorded once it has spawned (the gateway runs in one)", async (t) => {
  const h = harness(t, { identify: async () => ({ exe: "/usr/bin/nexus-proxy", startTicks: "123" }) });
  // Like Electron's utilityProcess: the PID is known only after the child's `spawn` event.
  let release!: () => void;
  const spawned = new Promise<void>((r) => (release = r));
  let ready = false;
  void spawned.then(() => (ready = true));
  const original = h.spawner.spawn.bind(h.spawner);
  h.spawner.spawn = (plan, program) => {
    const child = original(plan, program);
    const pid = child.pid;
    return { get pid() { return ready ? pid : null; }, spawned, onExit: child.onExit, onLine: child.onLine, kill: child.kill };
  };
  const p = h.sup.start("proxy");
  await flush();
  assert.equal(h.spawner.children.length, 1, "the process was started");
  assert.notEqual(state(h.sup, "proxy").state, "starting", "the status waits for the PID");
  release();
  await flush();
  await settle();
  assert.equal(state(h.sup, "proxy").pid, h.spawner.children[0].pid);
  const pids = JSON.parse(readFileSync(join(h.dir, "services", "pids.json"), "utf8"));
  assert.equal(pids.services.proxy.pid, h.spawner.children[0].pid, "pids.json carries the PID for the orphan check");
  h.healthy.add(11435);
  await h.clock.advance(250);
  assert.equal((await p).state, "running");
  await h.sup.shutdown();
});

test("a utility process that ends before it has spawned is a crash with a restart, never left as Starting", async (t) => {
  const h = harness(t);
  // Like a utilityProcess whose start failed: `exit` comes and the `spawn` event never does.
  let fail!: () => void;
  const spawned = new Promise<void>((r) => (fail = r));
  const original = h.spawner.spawn.bind(h.spawner);
  h.spawner.spawn = (plan, program) => {
    const child = original(plan, program);
    return { get pid() { return null; }, spawned, onExit: child.onExit, onLine: child.onLine, kill: child.kill };
  };
  const p = h.sup.start("proxy");
  await flush();
  h.spawner.children[0].exit(1, null);
  fail();
  const s = await p;
  assert.equal(s.state, "crashed", "the exit is what the status shows");
  assert.equal(state(h.sup, "proxy").state, "crashed");
  assert.match(state(h.sup, "proxy").lastError ?? "", /exited with code 1/);
  assert.equal(h.audits.filter((a) => a.action === "services.start").length, 0, "no start was logged for a process that never ran");
  await h.sup.shutdown();
});

test("children never inherit NODE_OPTIONS, ELECTRON_* or NEXUS_* from the app", () => {
  const env = childEnv({ PATH: "/usr/bin", HOME: "/home/u", NODE_OPTIONS: "--require /tmp/evil.js", ELECTRON_RUN_AS_NODE: "1", NEXUS_PROXY_HOST: "0.0.0.0", LANG: "C" }, { service: "proxy", program: "p", args: [], env: [{ name: "NEXUS_MCP_GATEWAY_URL", value: "http://127.0.0.1:11437", secret: false }], cwd: "/", port: 1, healthUrl: "" });
  const loopback = "127.0.0.1,localhost,::1";
  assert.deepEqual(env, { PATH: "/usr/bin", HOME: "/home/u", LANG: "C", NEXUS_MCP_GATEWAY_URL: "http://127.0.0.1:11437", NO_PROXY: loopback, no_proxy: loopback });
});

test("on Windows names are compared without case, so other spellings of dropped variables are dropped too", () => {
  const plan = { service: "proxy" as const, program: "p", args: [], env: [{ name: "NEXUS_MCP_GATEWAY_URL", value: "http://127.0.0.1:11437", secret: false }, { name: "RUST_LOG", value: "info", secret: false }], cwd: "C:\\", port: 1, healthUrl: "" };
  const base = { Path: "C:\\Windows", node_options: "--require evil.js", Electron_Run_As_Node: "1", Nexus_Proxy_Host: "0.0.0.0", No_Proxy: "corp.example", Rust_Log: "trace" };
  const env = childEnv(base, plan, true);
  const loopback = "corp.example,127.0.0.1,localhost,::1";
  assert.deepEqual(env, { Path: "C:\\Windows", NO_PROXY: loopback, NEXUS_MCP_GATEWAY_URL: "http://127.0.0.1:11437", RUST_LOG: "info", no_proxy: loopback }, "the person's bypass entries are kept, the plan's value is the only spelling left");
  // POSIX names are case-sensitive: a lower-case variant is another variable, which Node and Electron never read.
  assert.equal(childEnv({ node_options: "x" }, plan, false).node_options, "x");
});

test("an HTTP proxy from the environment is kept for internet hosts but never gets loopback traffic", () => {
  const plan = { service: "proxy" as const, program: "p", args: [], env: [], cwd: "/", port: 1, healthUrl: "" };
  const env = childEnv({ HTTPS_PROXY: "http://proxy.corp.example:3128", NO_PROXY: "corp.example, LOCALHOST", no_proxy: "intranet.example" }, plan);
  assert.equal(env.HTTPS_PROXY, "http://proxy.corp.example:3128", "the person's proxy still applies to internet hosts");
  assert.equal(env.NO_PROXY, "corp.example,LOCALHOST,intranet.example,127.0.0.1,::1");
  assert.equal(env.no_proxy, env.NO_PROXY);
  assert.equal(noProxyWithLoopback([undefined, " , ,"]), "127.0.0.1,localhost,::1");
});

test("bare program names are found only in absolute PATH entries", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  if (process.platform === "win32") return;
  const good = join(dir, "bin");
  mkdirSync(good);
  writeFileSync(join(good, "nexus-proxy"), "#!/bin/sh\n");
  chmodSync(join(good, "nexus-proxy"), 0o755);
  const prev = process.cwd();
  process.chdir(dir);
  try {
    mkdirSync("rel");
    writeFileSync("rel/nexus-proxy", "#!/bin/sh\n");
    chmodSync("rel/nexus-proxy", 0o755);
    assert.equal(await resolveProgram("nexus-proxy", [], `rel:.::${good}`), join(good, "nexus-proxy"), "relative, empty and . entries are skipped");
    assert.equal(await resolveProgram("nexus-proxy", [], "rel:."), null);
    writeFileSync(join(good, "not-exec"), "x");
    assert.equal(await resolveProgram(join(good, "not-exec")), null, "an absolute path must be executable");
  } finally {
    process.chdir(prev);
  }
});
