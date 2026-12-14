/**
 * File: scripts/fast-anything-gateway.test.mjs
 * Purpose: NTI-42 gate (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the fast-anything entry of
 *          registry/mcp-toolkits.json, turned into gateway settings the way `nexus-cli tools add --preset` does,
 *          runs the REAL fast-anything MCP server (built from the pinned fork in third_party/fast-anything) behind the
 *          REAL NEXUS MCP gateway service, and the gateway holds `fast_enable` (and `fast_scan`) for the owner's
 *          approval while read-only tools run at once.
 * Inputs: the registry file; the fast-anything program from FAST_ANYTHING_BIN (absolute) or
 *         target/fast-anything/release/fast-anything (CARGO_TARGET_DIR=target/fast-anything, so the pinned tree stays clean; skipped when neither exists);
 *         packages/mcp-gateway/dist (npm run build in packages/mcp-gateway first).
 * Outputs: node:test results only; a temporary project folder and gateway database, both removed afterwards.
 * Security: tokens are random per run (CWE-798); the gateway binds to 127.0.0.1 only; the test checks that the
 *           gateway token can neither list nor approve held calls (NIST AC-5), that a held call changed nothing,
 *           that an approval runs exactly one identical call (CWE-294, CWE-345), and that the child environment
 *           carries only PATH plus the gateway settings (CWE-526).
 * Dependencies: Node.js 22.13+ built-ins (node:sqlite for the gateway); no npm packages in this file.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const service = join(repo, "packages", "mcp-gateway", "dist", "host", "service.js");
const exe = process.platform === "win32" ? "fast-anything.exe" : "fast-anything";
// SECURITY: only an absolute override is accepted, so a relative name cannot pick a program from the working folder (CWE-426).
const envBin = process.env.FAST_ANYTHING_BIN;
const faBin = envBin && isAbsolute(envBin) ? envBin : join(repo, "target", "fast-anything", "release", exe);
const skip = !existsSync(faBin)
  ? "fast-anything is not built (CARGO_TARGET_DIR=target/fast-anything cargo build --release --locked --manifest-path third_party/fast-anything/Cargo.toml)"
  : !existsSync(service)
    ? "the gateway is not built (npm run build in packages/mcp-gateway)"
    : false;

/**
 * The gateway settings for one catalog entry, exactly as packages/nexus-cli `tools add --preset` derives them.
 * @param {object} entry a toolkit from registry/mcp-toolkits.json. @param {string} command the program to start.
 * @returns {{servers: object[], allowed: string[], policies: Record<string,string>, approval: string[]}}
 */
export function gatewaySettings(entry, command) {
  const tools = entry.sample_tools ?? [];
  const policies = {};
  for (const t of tools) policies[`${entry.id}:${t.name}`] = t.side_effect_level ?? entry.default_side_effect_level;
  return {
    servers: [{ name: entry.id, options: { type: "stdio", command, args: entry.args, env: {} } }],
    allowed: tools.map((t) => `${entry.id}:${t.name}`),
    policies,
    approval: tools.filter((t) => t.requires_approval === true && policies[`${entry.id}:${t.name}`] !== "readonly").map((t) => `${entry.id}:${t.name}`),
  };
}

/** A free TCP port on 127.0.0.1 (closed again before it is returned). */
async function freePort() {
  const server = net.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  return port;
}

test("fast-anything from the catalog runs behind the gateway, and fast_enable waits for approval (NTI-42)", { skip, timeout: 120_000 }, async (t) => {
  const registry = JSON.parse(readFileSync(join(repo, "registry", "mcp-toolkits.json"), "utf8"));
  const entry = registry.toolkits.find((k) => k.id === "fast-anything");
  assert.ok(entry, "the catalog lists fast-anything");
  assert.deepEqual(entry.args, ["mcp"]);
  const s = gatewaySettings(entry, faBin);
  assert.deepEqual([...s.approval].sort(), ["fast-anything:fast_cuda_trace", "fast-anything:fast_enable", "fast-anything:fast_scan"]);

  const work = mkdtempSync(join(tmpdir(), "nti42-"));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const project = join(work, "app");
  // A tiny Python app: what a person would point fast-anything at. Its file must not change while enable is held.
  const appFile = join(project, "app.py");
  mkdirSync(project);
  writeFileSync(appFile, "def add(a, b):\n    return a + b\n\nprint(add(1, 2))\n");

  const port = await freePort();
  const token = randomBytes(32).toString("hex");
  const approver = randomBytes(32).toString("hex");
  // SECURITY: the child gets PATH and the gateway's own settings only (CWE-526).
  const env = {
    PATH: process.env.PATH ?? "",
    ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "" } : {}),
    NEXUS_MCP_GATEWAY_TOKEN: token,
    NEXUS_MCP_GATEWAY_HOST: "127.0.0.1",
    NEXUS_MCP_GATEWAY_PORT: String(port),
    NEXUS_MCP_SERVERS: JSON.stringify(s.servers),
    NEXUS_MCP_ALLOWED_TOOLS: s.allowed.join(","),
    NEXUS_MCP_TOOL_POLICIES: JSON.stringify(s.policies),
    NEXUS_MCP_APPROVAL_TOOLS: s.approval.join(","),
    NEXUS_MCP_APPROVER_TOKEN: approver,
    NEXUS_DB_PATH: join(work, "gateway_state.db"),
  };
  const child = spawn(process.execPath, [service], { cwd: work, env, shell: false, stdio: ["ignore", "pipe", "pipe"] });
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
  const base = `http://127.0.0.1:${port}`;
  const as = (secret, path, body) =>
    fetch(`${base}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${secret}` },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const call = (tool, args, extra = {}) => as(token, "/v1/tools/call", { server: "fast-anything", tool, arguments: args, ...extra });

  // The real server's tool list reached the gateway with the catalog's levels.
  const tools = (await (await as(token, "/v1/tools")).json()).tools.filter((c) => c.server_name === "fast-anything");
  assert.equal(tools.length, 12, JSON.stringify(tools.map((c) => c.tool_name)));
  const level = Object.fromEntries(tools.map((c) => [c.tool_name, c.side_effect_level]));
  assert.equal(level.fast_status, "readonly");
  assert.equal(level.fast_enable, "write");

  // Read-only tools run at once against the real program.
  const status = await call("fast_status", { path: project });
  assert.equal(status.status, 200);
  const langs = await call("fast_languages", {});
  assert.equal(langs.status, 200);
  assert.match(JSON.stringify(await langs.json()), /python/i, "the real fast-anything answered");

  // fast_enable is held: 202, nothing ran, the gateway token cannot approve it.
  const before = readFileSync(appFile, "utf8");
  const enableArgs = { path: project, id: "app.add" };
  const held = await call("fast_enable", enableArgs);
  assert.equal(held.status, 202);
  const { approval } = await held.json();
  assert.match(approval.id, /^[0-9a-f]{32}$/);
  assert.equal(readFileSync(appFile, "utf8"), before, "a held enable changed nothing");
  assert.equal((await as(token, "/v1/approvals")).status, 401, "the gateway token cannot list approvals");
  assert.equal((await as(token, "/v1/approvals/decide", { id: approval.id, decision: "approve" })).status, 401, "nor approve");
  assert.equal((await call("fast_enable", enableArgs, { approval_id: approval.id })).status, 403, "not approved yet");

  // fast_scan (runs a program the caller names) is held too.
  const scanHeld = await call("fast_scan", { path: project, command: ["python3", "app.py"] });
  assert.equal(scanHeld.status, 202);
  assert.equal(existsSync(join(project, ".fast", "scan.json")), false, "a held scan ran nothing");

  // The owner approves: the same call runs once and reaches the real tool (no port exists, so the tool says so).
  const list = (await (await as(approver, "/v1/approvals")).json()).approvals;
  assert.deepEqual(list.map((a) => a.tool).sort(), ["fast_enable", "fast_scan"]);
  assert.equal((await as(approver, "/v1/approvals/decide", { id: approval.id, decision: "approve" })).status, 200);
  const changed = await call("fast_enable", { ...enableArgs, force: true }, { approval_id: approval.id });
  assert.equal(changed.status, 403, "a changed argument is not covered");
  // The mismatched try spent that approval (CWE-294): ask again and approve again.
  const again = (await (await call("fast_enable", enableArgs)).json()).approval;
  await as(approver, "/v1/approvals/decide", { id: again.id, decision: "approve" });
  const ran = await call("fast_enable", enableArgs, { approval_id: again.id });
  assert.equal(ran.status, 200);
  const ranBody = JSON.stringify(await ran.json());
  if (process.env.NTI42_SHOW) console.log(`enable answer: ${ranBody.slice(0, 400)}`);
  assert.match(ranBody, /isError|no port|not found|unknown|scan/i, "the real tool answered");
  assert.equal((await call("fast_enable", enableArgs, { approval_id: again.id })).status, 403, "an approval is used once");
  assert.equal(readFileSync(appFile, "utf8"), before);
  assert.deepEqual(readdirSync(project).filter((f) => f !== ".fast"), ["app.py"]);
});
