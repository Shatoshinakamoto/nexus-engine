/**
 * File: scripts/build-gateway-bundle.test.mjs
 * Purpose: Tests of scripts/build-gateway-bundle.mjs, the MCP gateway bundle the redesigned desktop apps ship (plan
 *          section 4.9): the refusals that protect the repository and the build's integrity, the four output files
 *          and their SHA-256 lines, byte-identical output from two builds, and that the bundle runs on its own
 *          outside the repository (no node_modules) and answers like the gateway: health, the token check, the tool
 *          list, a tool call through the echo MCP server, and the argument check.
 * Usage: node --test scripts/build-gateway-bundle.test.mjs (from the repository root, after
 *        `npm ci --ignore-scripts` there). Node.js 22.13 or newer runs the bundle test; on an older Node.js that test
 *        is skipped with the reason, because the gateway needs `node:sqlite` without a flag.
 * Inputs: the repository (read only); temporary folders under the system temporary folder, removed afterwards.
 *         Outputs: TAP on stdout; exit code 0 when every test passed.
 * Security: test code only, never bundled into an app.
 *  - Hostile arguments: the repository root, packages/, node_modules/, .git/, a non-empty folder and a symbolic
 *    link must each be refused with nothing created or changed (CWE-73, CWE-59); ESBUILD_BINARY_PATH must be
 *    refused before esbuild loads (CWE-114).
 *  - The bundle runs with an environment of only PATH and the gateway's own variables (no NODE_PATH, no
 *    NODE_OPTIONS), from a folder without node_modules above it, so a hidden run-time dependency would fail.
 *  - Child processes are started with argument arrays, never a shell (CWE-78); the gateway binds 127.0.0.1 only and
 *    its token comes from the CSPRNG (node:crypto randomBytes) and lives only in this process (CWE-798).
 * Dependencies: Node.js built-ins only (node:test, node:assert, node:child_process, node:crypto, node:fs, node:http,
 *               node:net, node:os, node:path, node:url); claude-ui/tests/support/mcp-echo-server.mjs as the MCP
 *               server; scripts/media-mcp-server.mjs as the media capability server (UNX-API-11).
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, parse, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const script = join(repo, "scripts", "build-gateway-bundle.mjs");
const echoServer = join(repo, "claude-ui", "tests", "support", "mcp-echo-server.mjs");
const mediaServer = join(repo, "scripts", "media-mcp-server.mjs");
const FILES = ["gateway.js", "re2.wasm", "gateway-packages.json", "THIRD-PARTY-NOTICES.txt"];
const [major, minor] = process.versions.node.split(".").map(Number);
const nodeRunsGateway = major >= 24 || (major === 23 && minor >= 4) || (major === 22 && minor >= 13);

/**
 * Runs the bundle script with an argument list (no shell) and returns its exit code and output.
 * @param {string[]} args arguments after the script path.
 * @param {Record<string, string>} [env] extra environment variables.
 */
function run(args, env = {}) {
  const r = spawnSync(process.execPath, [script, ...args], { cwd: repo, env: { ...process.env, ...env }, encoding: "utf8", shell: false, timeout: 120_000 });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

/** A new empty temporary folder, removed when the test ends. */
function tempDir(t, prefix = "nexus-gw-test-") {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** A path inside the repository that does not exist yet (the test asserts it is never created). */
function unusedPathIn(...parts) {
  return join(repo, ...parts, `nexus-gw-test-${randomBytes(6).toString("hex")}`);
}

test("the dependencies the bundle needs are installed (npm ci --ignore-scripts in the repository root)", () => {
  assert.ok(existsSync(join(repo, "node_modules", "esbuild", "package.json")), "run `npm ci --ignore-scripts` in the repository root first");
});

test("a missing or extra argument is refused with the usage line", () => {
  for (const args of [[], ["a", "b"]]) {
    const r = run(args);
    assert.equal(r.code, 1, JSON.stringify(args));
    assert.match(r.stderr, /usage: node scripts\/build-gateway-bundle\.mjs <out-folder>/);
  }
});

test("the repository root, packages/, node_modules/ and .git/ are refused and nothing is created there", () => {
  const r = run([repo]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /refusing to write into the repository root/);
  for (const dir of ["packages", "node_modules", ".git"]) {
    const target = unusedPathIn(dir);
    const refused = run([target]);
    assert.equal(refused.code, 1, `${dir}: ${refused.stderr}`);
    assert.match(refused.stderr, /refusing to write into/);
    assert.equal(existsSync(target), false, `${target} was created`);
    // The folder itself, not only what is below it.
    assert.equal(run([join(repo, dir)]).code, 1, `${dir} itself`);
  }
});

test("a folder that is not empty is refused and its files stay as they were", (t) => {
  const dir = tempDir(t);
  writeFileSync(join(dir, "keep.txt"), "do not touch\n");
  const r = run([dir]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /must not exist yet or be an empty folder/);
  assert.deepEqual(readdirSync(dir), ["keep.txt"]);
  assert.equal(readFileSync(join(dir, "keep.txt"), "utf8"), "do not touch\n");
});

test("a symbolic link as the output folder is refused, even to an empty folder", { skip: process.platform === "win32" ? "symbolic links need extra rights on Windows" : false }, (t) => {
  const dir = tempDir(t);
  mkdirSync(join(dir, "empty"));
  symlinkSync(join(dir, "empty"), join(dir, "link"));
  const r = run([join(dir, "link")]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /must not exist yet or be an empty folder/);
  assert.deepEqual(readdirSync(join(dir, "empty")), [], "nothing was written through the link");
});

test("ESBUILD_BINARY_PATH is refused before esbuild loads, and nothing is created", (t) => {
  const target = join(tempDir(t), "out");
  const r = run([target], { ESBUILD_BINARY_PATH: process.execPath });
  assert.equal(r.code, 1);
  assert.match(r.stderr, /ESBUILD_BINARY_PATH is set/);
  assert.equal(existsSync(target), false);
});

/** Builds into a new folder and returns it with the run's output. */
function build(t) {
  const out = join(tempDir(t), "gateway");
  const r = run([out]);
  assert.equal(r.code, 0, r.stderr);
  return { out, ...r };
}

test("a build writes the four files, prints their SHA-256 and lists every bundled package from the lockfile", (t) => {
  const { out, stdout } = build(t);
  assert.deepEqual(readdirSync(out).sort(), [...FILES].sort());
  for (const f of FILES) {
    const data = readFileSync(join(out, f));
    const line = `${createHash("sha256").update(data).digest("hex")}  ${f} (${data.length} bytes)`;
    assert.ok(stdout.includes(line), `stdout lacks ${line}`);
    assert.ok(lstatSync(join(out, f)).isFile(), `${f} is a regular file`);
  }
  if (process.platform !== "win32") assert.equal(statSync(join(out, "re2.wasm")).mode & 0o777, 0o644, "re2.wasm is data, not a program");

  const lock = JSON.parse(readFileSync(join(repo, "package-lock.json"), "utf8")).packages;
  const list = JSON.parse(readFileSync(join(out, "gateway-packages.json"), "utf8"));
  assert.equal(list.entry, "packages/mcp-gateway/src/host/service.ts");
  assert.equal(list.format, "cjs");
  assert.equal(list.target, "node22");
  assert.ok(list.packages.length > 0);
  assert.ok(list.packages.some((p) => p.name === "re2-wasm"), "re2-wasm is bundled");
  assert.ok(list.packages.some((p) => p.name === "@modelcontextprotocol/sdk"), "the MCP SDK is bundled");
  for (const p of list.packages) {
    const locked = lock[`node_modules/${p.name}`];
    assert.ok(locked, `${p.name} is in the root package-lock.json`);
    assert.equal(p.version, locked.version, `${p.name} has the locked version`);
    assert.match(p.integrity ?? "", /^sha512-/, `${p.name} carries the lockfile's integrity hash`);
    assert.match(p.resolved ?? "", /^https:\/\/registry\.npmjs\.org\//, `${p.name} comes from the npm registry`);
  }
  assert.match(stdout, new RegExp(`${list.packages.length} packages bundled`));

  const notices = readFileSync(join(out, "THIRD-PARTY-NOTICES.txt"), "utf8");
  for (const p of list.packages) assert.ok(notices.includes(`${p.name} ${p.version} (`), `the notices name ${p.name}`);
  const js = readFileSync(join(out, "gateway.js"), "utf8");
  assert.ok(js.startsWith('"use strict";'), "CommonJS output");
  assert.equal(js.includes("sourceMappingURL"), false, "no source map reference");
  assert.equal(js.includes(repo), false, "no path of the build machine in the bundle");
});

test("two builds give byte-identical files", (t) => {
  const a = build(t);
  const b = build(t);
  for (const f of FILES) assert.ok(readFileSync(join(a.out, f)).equals(readFileSync(join(b.out, f))), `${f} differs between two builds`);
});

/** A free TCP port on 127.0.0.1 (closed again before it is returned). */
async function freePort() {
  const server = net.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  return port;
}

test("the bundle runs alone outside the repository and answers like the gateway", { skip: nodeRunsGateway ? false : `Node.js ${process.versions.node} has no node:sqlite without a flag (22.13+ needed)`, timeout: 60_000 }, async (t) => {
  const { out } = build(t);
  // No node_modules anywhere above the bundle, so a module it failed to include could not be found.
  for (let dir = out; ; dir = dirname(dir)) {
    assert.equal(existsSync(join(dir, "node_modules")), false, `${dir} has a node_modules folder; the test needs a clean temporary folder`);
    if (dir === parse(dir).root) break;
  }
  const port = await freePort();
  // SECURITY: a fresh random token for this run only (CWE-798); the environment holds nothing else of the caller's.
  const token = randomBytes(32).toString("hex");
  const env = {
    PATH: process.env.PATH ?? "",
    ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "" } : {}),
    NEXUS_MCP_GATEWAY_TOKEN: token,
    NEXUS_MCP_GATEWAY_HOST: "127.0.0.1",
    NEXUS_MCP_GATEWAY_PORT: String(port),
    NEXUS_MCP_SERVERS: JSON.stringify([{ name: "fixture", options: { type: "stdio", command: process.execPath, args: [echoServer], env: {} } }]),
    NEXUS_MCP_ALLOWED_TOOLS: "fixture:echo",
    NEXUS_MCP_TOOL_POLICIES: JSON.stringify({ "fixture:echo": "readonly" }),
    NEXUS_DB_PATH: join(dirname(out), "gateway_state.db"),
  };
  const child = spawn(process.execPath, [join(out, "gateway.js")], { cwd: dirname(out), env, shell: false, stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  child.stdout.on("data", (c) => (output += c));
  child.stderr.on("data", (c) => (output += c));
  const exited = new Promise((r) => child.once("exit", (code, signal) => r({ code, signal })));
  t.after(() => child.kill("SIGKILL"));

  const deadline = Date.now() + 30_000;
  while (!/listening on 127\.0\.0\.1:/.test(output)) {
    if (child.exitCode !== null) assert.fail(`the gateway ended early: ${output.slice(-800)}`);
    if (Date.now() > deadline) assert.fail(`the gateway did not start within 30 s: ${output.slice(-800)}`);
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.match(output, /1 configured server/);
  const base = `http://127.0.0.1:${port}`;
  const auth = { authorization: `Bearer ${token}` };

  const health = await fetch(`${base}/health`);
  assert.equal(health.status, 200);
  // Protocol v1 (RUN-22): the health answer carries the API level and the
  // gateway version (pinned by packages/mcp-gateway/tests/version.test.ts).
  const healthBody = await health.json();
  assert.equal(healthBody.status, "ok");
  assert.equal(healthBody.service, "nexus-mcp-gateway");
  assert.equal(healthBody.api_version, 1);
  assert.ok(healthBody.version, "the health answer carries the gateway version");
  assert.equal((await fetch(`${base}/v1/tools`)).status, 401, "the tool list needs the token");
  assert.equal((await fetch(`${base}/v1/tools`, { headers: { authorization: `Bearer ${"0".repeat(64)}` } })).status, 401, "a wrong token is refused");

  const tools = await (await fetch(`${base}/v1/tools`, { headers: auth })).json();
  const echo = tools.tools.find((c) => c.server_name === "fixture" && c.tool_name === "echo");
  assert.ok(echo, JSON.stringify(tools).slice(0, 500));
  assert.equal(echo.side_effect_level, "readonly");

  const call = (args) => fetch(`${base}/v1/tools/call`, { method: "POST", headers: { ...auth, "content-type": "application/json" }, body: JSON.stringify({ server: "fixture", tool: "echo", arguments: args }) });
  const ok = await call({ value: "hello from the bundle" });
  assert.equal(ok.status, 200);
  assert.match(JSON.stringify(await ok.json()), /echo: hello from the bundle/);
  // The argument check (ajv with the RE2 engine from re2.wasm) refuses what the tool's schema does not allow.
  const bad = await call({ value: "x", extra: true });
  assert.equal(bad.status, 422);
  assert.deepEqual(await bad.json(), { error: "Tool arguments do not satisfy the input schema" });

  child.kill("SIGTERM");
  const end = await Promise.race([exited, new Promise((r) => setTimeout(() => r({ code: "still running" }), 10_000))]);
  assert.notEqual(end.code, "still running", "the gateway stops on SIGTERM");
  assert.ok(existsSync(env.NEXUS_DB_PATH), "the gateway kept its state in node:sqlite");
});

test("the media tools are exposed under gateway policy (UNX-API-11)", { skip: nodeRunsGateway ? false : `Node.js ${process.versions.node} has no node:sqlite without a flag (22.13+ needed)`, timeout: 60_000 }, async (t) => {
  const { out } = build(t);
  // A mock nexus-runtime answering exactly the routes the media server
  // bridges to (the real routes are UNX-RUN-09/UNX-API-08; the Rust
  // tests prove them - here the bridge and the policy are under test).
  let refused = false;
  const runtime = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const json = (status, body) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
      };
      const path = (req.url ?? "/").split("?")[0];
      if (req.method === "GET" && path === "/v1/nexus/image/contract") {
        return json(200, { tasks: [{ task: "text-to-image" }, { task: "image-to-image" }, { task: "instruction-editing" }, { task: "image-adapters" }], samplers: ["Euler a"], worker_dialect: { api: "the AUTOMATIC1111-compatible image API" } });
      }
      if (req.method === "POST" && path === "/v1/nexus/jobs/image") {
        const body = JSON.parse(raw || "{}");
        if (body.prompt === "refuse-me") {
          refused = true;
          return json(400, { error: "the image request was refused: prompt-not-display-safe" });
        }
        return json(200, { job: { id: "job-n1", state: "queued", progress_done: 0, progress_total: 3 }, note: "the image job reports progress per stage and can be cancelled (UNX-API-08)" });
      }
      if (req.method === "GET" && path === "/v1/nexus/jobs/job-n1") {
        return json(200, { state: "running", progress_done: 1, progress_total: 3 });
      }
      if (req.method === "POST" && path === "/v1/nexus/jobs/job-n1/cancel") {
        return json(200, { state: "cancelled" });
      }
      json(404, { error: "not found" });
    });
  });
  await new Promise((r) => runtime.listen(0, "127.0.0.1", r));
  const runtimePort = runtime.address().port;
  t.after(() => runtime.close());

  const port = await freePort();
  // SECURITY: a fresh random token for this run only (CWE-798).
  const token = randomBytes(32).toString("hex");
  const env = {
    PATH: process.env.PATH ?? "",
    ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "" } : {}),
    NEXUS_MCP_GATEWAY_TOKEN: token,
    NEXUS_MCP_GATEWAY_HOST: "127.0.0.1",
    NEXUS_MCP_GATEWAY_PORT: String(port),
    NEXUS_MCP_SERVERS: JSON.stringify([
      { name: "media", options: { type: "stdio", command: process.execPath, args: [mediaServer], env: { NEXUS_RUNTIME_URL: `http://127.0.0.1:${runtimePort}` } } },
    ]),
    NEXUS_MCP_ALLOWED_TOOLS: "media:image-contract,media:image-generate,media:job-status,media:job-cancel",
    NEXUS_MCP_TOOL_POLICIES: JSON.stringify({
      "media:image-contract": "readonly",
      "media:image-generate": "write",
      "media:job-status": "readonly",
      "media:job-cancel": "destructive",
    }),
    NEXUS_DB_PATH: join(dirname(out), "gateway_media_state.db"),
  };
  const child = spawn(process.execPath, [join(out, "gateway.js")], { cwd: dirname(out), env, shell: false, stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  child.stdout.on("data", (c) => (output += c));
  child.stderr.on("data", (c) => (output += c));
  t.after(() => child.kill("SIGKILL"));

  const deadline = Date.now() + 30_000;
  while (!/listening on 127\.0\.0\.1:/.test(output)) {
    if (child.exitCode !== null) assert.fail(`the gateway ended early: ${output.slice(-800)}`);
    if (Date.now() > deadline) assert.fail(`the gateway did not start within 30 s: ${output.slice(-800)}`);
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.match(output, /1 configured server/);
  const base = `http://127.0.0.1:${port}`;
  const auth = { authorization: `Bearer ${token}` };
  const call = (tool, args) =>
    fetch(`${base}/v1/tools/call`, {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ server: "media", tool, arguments: args }),
    });

  // 1. The tool list carries the media tools under their policies.
  const tools = await (await fetch(`${base}/v1/tools`, { headers: auth })).json();
  const levels = Object.fromEntries(tools.tools.map((c) => [`${c.server_name}:${c.tool_name}`, c.side_effect_level]));
  assert.equal(levels["media:image-contract"], "readonly", JSON.stringify(tools).slice(0, 400));
  assert.equal(levels["media:image-generate"], "write");
  assert.equal(levels["media:job-status"], "readonly");
  assert.equal(levels["media:job-cancel"], "destructive");

  // 2. The agent requests an image under gateway policy: the call
  //    starts a real job (queued) on the runtime's queue.
  const gen = await call("image-generate", { task: "text-to-image", prompt: "a lighthouse at dusk", width: 512, height: 512, steps: 20, sampler_name: "Euler a" });
  assert.equal(gen.status, 200, JSON.stringify(await gen.text()));
  const genBody = await (await call("image-generate", { task: "text-to-image", prompt: "a lighthouse at dusk", width: 512, height: 512, steps: 20, sampler_name: "Euler a" })).json();
  assert.match(JSON.stringify(genBody), /queued/);
  assert.match(JSON.stringify(genBody), /UNX-API-08/);

  // 3. The gateway's schema check refuses what the tool's schema does
  //    not allow (an unknown task) before the media server runs.
  const bad = await call("image-generate", { task: "make-tea", prompt: "x" });
  assert.equal(bad.status, 422);
  assert.deepEqual(await bad.json(), { error: "Tool arguments do not satisfy the input schema" });

  // 4. Progress and cancel through the tools.
  const status = await call("job-status", { job_id: "job-n1" });
  const statusBody = JSON.stringify(await status.json());
  assert.match(statusBody, /progress_done\\?":1/, statusBody.slice(0, 400));
  assert.match(statusBody, /progress_total\\?":3/);
  const cancel = await call("job-cancel", { job_id: "job-n1" });
  assert.match(JSON.stringify(await cancel.json()), /cancelled/);

  // 5. The runtime's named refusal rides to the agent as isError
  //    content - the honest refusal, never a fake success.
  const refusedCall = await call("image-generate", { task: "text-to-image", prompt: "refuse-me" });
  assert.equal(refusedCall.status, 200);
  const refusedBody = await refusedCall.json();
  assert.equal(refusedBody.result.isError, true, JSON.stringify(refusedBody).slice(0, 400));
  assert.match(JSON.stringify(refusedBody), /prompt-not-display-safe/);
  assert.ok(refused, "the mock runtime answered the refusal");

  // 6. The contract tool serves the runtime's contract.
  const contract = await call("image-contract", {});
  const contractBody = JSON.stringify(await contract.json());
  assert.match(contractBody, /text-to-image/);
  assert.match(contractBody, /AUTOMATIC1111-compatible image API/);

  // 7. The loopback rule: a non-loopback runtime URL is refused at call
  //    time by the media server itself (SSRF rule, like the gateway's
  //    SSE rule). Driven directly over stdio, no gateway.
  const direct = spawn(process.execPath, [mediaServer], {
    env: { PATH: process.env.PATH ?? "", NEXUS_RUNTIME_URL: "https://runtime.example.com" },
    shell: false,
    stdio: ["pipe", "pipe", "pipe"],
  });
  t.after(() => direct.kill("SIGKILL"));
  let answer = "";
  direct.stdout.on("data", (c) => (answer += c));
  direct.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } })}\n`);
  direct.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "image-generate", arguments: { task: "text-to-image", prompt: "x" } } })}\n`);
  const directDeadline = Date.now() + 10_000;
  while (!answer.includes("loopback host")) {
    if (Date.now() > directDeadline) assert.fail(`the media server did not answer: ${answer.slice(-500)}`);
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.match(answer, /NEXUS_MEDIA_ALLOW_REMOTE=true/);
  assert.ok(answer.includes('"id":1'), "initialize answered");
  assert.ok(answer.includes('"id":2'), "the call answered with the refusal");
  direct.kill("SIGTERM");

  child.kill("SIGTERM");
  await new Promise((r) => setTimeout(r, 200));
});
