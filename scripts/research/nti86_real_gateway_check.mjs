#!/usr/bin/env node
/**
 * NTI-86 real-gateway check: the desktop's "Held tool calls" reader against the real MCP gateway.
 *
 * Purpose: the desktop shell (claude-rust core, gateway_approvals_bridge.rs) reads the gateway's list of held tool
 * calls with a strict, field-by-field parser and refuses the whole list on any surprise. Unit tests feed it a list
 * written by hand. This script starts the REAL gateway (packages/mcp-gateway, built with `npm run build`) with a
 * small stdio MCP server from the gateway's own test fixtures, holds two calls, saves the gateway's own answer,
 * runs the ignored Rust test `a_list_from_the_real_gateway_parses` on it, then sends decisions in exactly the shape
 * the desktop sends them and checks the gateway's answers (200 approve, 200 decline, 404 when no longer waiting).
 *
 * Inputs: --out DIR (required; created when missing). Reads nothing else from the person.
 * Outputs: DIR/approvals.json (the gateway's list, no secrets in it), DIR/result.json (checks and outcomes),
 *          exit code 0 when every check passed, 1 when one failed, 2 on a usage or setup error.
 *
 * Security:
 *   - Both bearer tokens are fresh CSPRNG values (crypto.randomBytes, CWE-330), live only in this process and the
 *     gateway child, and are never printed or written to DIR (CWE-532, NIST AU-9).
 *   - The gateway listens on 127.0.0.1 on a free port only (NIST SC-7); the child gets PATH and its own settings,
 *     not this shell's environment (CWE-526), and is started without a shell (CWE-78).
 *   - The cargo child gets this environment plus one path; it never sees either token.
 *
 * Dependencies: Node 22+ standard library only; the gateway's own npm dependencies (already pinned in
 * package-lock.json) for the gateway and its fixture.
 */
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const service = join(repo, "packages", "mcp-gateway", "dist", "host", "service.js");
const fixture = join(repo, "packages", "mcp-gateway", "tests", "fixtures", "mock-mcp-stdio.mjs");

/** Reads `--out DIR`; anything else is a usage error. */
function parseArgs(argv) {
  if (argv.length !== 2 || argv[0] !== "--out" || !argv[1]) {
    console.error("usage: node scripts/research/nti86_real_gateway_check.mjs --out DIR");
    process.exit(2);
  }
  return resolve(argv[1]);
}

/** A free loopback port: bind 0, read it, release it. */
async function freePort() {
  const server = net.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  return port;
}

const out = parseArgs(process.argv.slice(2));
if (!existsSync(service)) {
  console.error("the gateway is not built: run `npm ci --ignore-scripts --workspace packages/mcp-gateway` and `npm run build` in packages/mcp-gateway");
  process.exit(2);
}
mkdirSync(out, { recursive: true });

const checks = [];
/** Records one named check; the run fails if any is false. */
function check(name, ok, detail = "") {
  checks.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
}

const work = mkdtempSync(join(tmpdir(), "nti86-"));
const port = await freePort();
// SECURITY: fresh CSPRNG tokens, different from each other, 32 bytes each (CWE-330, CWE-798).
const token = randomBytes(32).toString("hex");
const approver = randomBytes(32).toString("hex");
const env = {
  PATH: process.env.PATH ?? "",
  NEXUS_MCP_GATEWAY_TOKEN: token,
  NEXUS_MCP_GATEWAY_HOST: "127.0.0.1",
  NEXUS_MCP_GATEWAY_PORT: String(port),
  NEXUS_MCP_SERVERS: JSON.stringify([{ name: "fixture", options: { type: "stdio", command: process.execPath, args: [fixture] } }]),
  NEXUS_MCP_ALLOWED_TOOLS: "fixture:echo_read",
  NEXUS_MCP_TOOL_POLICIES: JSON.stringify({ "fixture:echo_read": "write" }),
  // The same two settings the desktop launch sets when a tool is switched to "Ask me first" (launch.rs approval_env).
  NEXUS_MCP_APPROVAL_TOOLS: "fixture:echo_read",
  NEXUS_MCP_APPROVER_TOKEN: approver,
  NEXUS_DB_PATH: join(work, "gateway_state.db"),
};
// SECURITY: no shell; the child's output is kept in memory and never written out, since it could echo settings.
const child = spawn(process.execPath, [service], { cwd: work, env, shell: false, stdio: ["ignore", "pipe", "pipe"] });
let output = "";
child.stdout.on("data", (c) => (output += c));
child.stderr.on("data", (c) => (output += c));
let failedEarly = false;
try {
  const deadline = Date.now() + 30_000;
  while (!/listening on 127\.0\.0\.1:/.test(output)) {
    if (child.exitCode !== null || Date.now() > deadline) {
      failedEarly = true;
      throw new Error("the gateway did not start");
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  const base = `http://127.0.0.1:${port}`;
  const as = (secret, path, body) =>
    fetch(`${base}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${secret}` },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const call = (args, extra = {}) => as(token, "/v1/tools/call", { server: "fixture", tool: "echo_read", arguments: args, ...extra });

  // Two held calls: one long, with characters outside ASCII, so the parser and the dialog see the whole of it.
  const first = { value: `${"~".repeat(3000)} ünïcødé ✓` };
  const second = { value: "second" };
  const h1 = await call(first);
  const h2 = await call(second);
  check("both calls are held (202)", h1.status === 202 && h2.status === 202, `${h1.status}, ${h2.status}`);
  const id1 = (await h1.json()).approval?.id;
  const id2 = (await h2.json()).approval?.id;

  check("the gateway token cannot list held calls", (await as(token, "/v1/approvals")).status === 401);
  const listed = await as(approver, "/v1/approvals");
  const text = await listed.text();
  check("the approver token lists them (200)", listed.status === 200, String(listed.status));
  // The list holds tool names and the test arguments only: no token is in it.
  check("the saved list holds neither token", !text.includes(token) && !text.includes(approver));
  writeFileSync(join(out, "approvals.json"), text);

  // The desktop's own parser on the gateway's own answer.
  const cargo = spawnSync(
    "cargo",
    ["test", "-q", "-p", "claude-rust-core", "--lib", "a_list_from_the_real_gateway_parses", "--", "--ignored"],
    { cwd: join(repo, "claude-rust"), env: { ...process.env, NEXUS_REAL_GATEWAY_APPROVALS: join(out, "approvals.json") }, encoding: "utf8", shell: false },
  );
  const ran = /test result: ok\. 1 passed/.test(cargo.stdout ?? "");
  check("the desktop parser reads the real list (Rust test)", cargo.status === 0 && ran, `exit ${cargo.status}`);
  if (!ran) console.log((cargo.stdout ?? "").slice(-2000), (cargo.stderr ?? "").slice(-2000));

  // Decisions in the desktop's shape: {id, decision}.
  check("approve answers 200", (await as(approver, "/v1/approvals/decide", { id: id1, decision: "approve" })).status === 200);
  const rerun = await call(first, { approval_id: id1 });
  const rerunBody = await rerun.text();
  check("the waiting caller runs the approved call once (200)", rerun.status === 200 && rerunBody.includes("ünïcødé"), String(rerun.status));
  check("the approval is used once (403 again)", (await call(first, { approval_id: id1 })).status === 403);
  check("decline answers 200", (await as(approver, "/v1/approvals/decide", { id: id2, decision: "decline" })).status === 200);
  check("a declined call cannot run (403)", (await call(second, { approval_id: id2 })).status === 403);
  const again = await as(approver, "/v1/approvals/decide", { id: id2, decision: "decline" });
  check("a call no longer waiting answers 404 (the desktop shows 'no longer waiting')", again.status === 404, String(again.status));
  const empty = await (await as(approver, "/v1/approvals")).json();
  check("nothing is left waiting", Array.isArray(empty.approvals) && empty.approvals.length === 0);
} catch (e) {
  check("the check ran to the end", false, failedEarly ? "the gateway did not start" : String(e?.message ?? e));
} finally {
  child.kill("SIGKILL");
  rmSync(work, { recursive: true, force: true });
}
const passed = checks.filter((c) => c.ok).length;
writeFileSync(join(out, "result.json"), `${JSON.stringify({ passed, total: checks.length, checks }, null, 2)}\n`);
console.log(`${passed}/${checks.length} checks passed`);
process.exit(passed === checks.length ? 0 : 1);
