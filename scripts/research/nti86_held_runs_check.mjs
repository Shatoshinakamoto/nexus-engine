#!/usr/bin/env node
/**
 * NTI-86 check of runs that the person starts: the desktop shell's own code against the real proxy and gateway.
 *
 * Purpose: when a person runs a tool from Tools, a macro or a workflow and the tool is set to "Ask me first", the
 * shell (claude-rust core, gateway_approvals_bridge.rs `answer_held`) asks, sends the decision to the MCP gateway and
 * sends the call again through nexus-proxy. Its unit tests use answers written by hand. This script starts the REAL
 * gateway with the fixture MCP server and the REAL proxy, then runs the ignored Rust test
 * `held_runs_work_with_the_real_gateway_and_proxy`, which plays the person's answers. The fixture tool `write_large`
 * adds one line to a file per run, so the check counts what really ran, not what an answer claims.
 *
 * Inputs: --out DIR (required; created when missing), --proxy FILE (required: a built nexus-proxy).
 * Outputs: DIR/result.json (checks and outcomes), DIR/test.log (the Rust test's output), exit code 0 when every check
 *          passed, 1 when one failed, 2 on a usage or setup error.
 *
 * Security:
 *   - Both bearer tokens are fresh CSPRNG values (CWE-330), are never printed and never written to DIR (CWE-532,
 *     NIST AU-9). The gateway token goes to the gateway and the proxy, the approver token to the gateway and to the
 *     Rust test, as in the app: the proxy cannot approve (NIST AC-5).
 *   - Both services listen on 127.0.0.1 on free ports (NIST SC-7), get PATH and their own settings instead of this
 *     shell's environment (CWE-526), and are started without a shell (CWE-78).
 *
 * Dependencies: Node 22+ standard library; the gateway's own npm dependencies (pinned in package-lock.json); cargo.
 */
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const service = join(repo, "packages", "mcp-gateway", "dist", "host", "service.js");
const fixture = join(repo, "packages", "mcp-gateway", "tests", "fixtures", "mock-mcp-bridge-stdio.mjs");

/** Ends with the usage text and exit code 2. */
function usage(message) {
  console.error(`${message}\nusage: node scripts/research/nti86_held_runs_check.mjs --out DIR --proxy FILE`);
  process.exit(2);
}

/** Reads `--out DIR --proxy FILE`; anything else is a usage error. */
function parseArgs(argv) {
  const got = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!["--out", "--proxy"].includes(argv[i]) || !argv[i + 1]) usage(`unknown or incomplete option ${argv[i]}`);
    got[argv[i].slice(2)] = resolve(argv[i + 1]);
  }
  if (!got.out || !got.proxy) usage("both options are needed");
  if (!existsSync(got.proxy)) usage("the proxy is not built: cargo build -p nexus-proxy");
  if (!existsSync(service)) usage("the gateway is not built: run `npm ci --ignore-scripts` and `npm run build` in packages/mcp-gateway");
  return got;
}

/** A free loopback port: bind 0, read it, release it. */
async function freePort() {
  const server = net.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  return port;
}

const { out, proxy } = parseArgs(process.argv.slice(2));
mkdirSync(out, { recursive: true });
const checks = [];
/** Records one named check; the run fails if any is false. */
function check(name, ok, detail = "") {
  checks.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
}

const work = mkdtempSync(join(tmpdir(), "nti86-held-"));
const marker = join(work, "writes.txt");
const children = [];
/** Starts one service and waits for its /health answer (at most 35 s). */
async function start(name, file, args, env, port) {
  // SECURITY: no shell; the output stays in memory, since it could echo settings.
  const child = spawn(file, args, { cwd: work, env: { PATH: process.env.PATH ?? "", ...env }, shell: false, stdio: ["ignore", "pipe", "pipe"] });
  children.push(child);
  child.stdout.resume();
  child.stderr.resume();
  let error;
  child.on("error", (e) => (error = e));
  for (const end = Date.now() + 35_000; Date.now() < end; await new Promise((r) => setTimeout(r, 150))) {
    if (error || child.exitCode !== null) break;
    const ok = await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(1500) }).then((r) => r.ok, () => false);
    if (ok) return check(`${name} started`, true);
  }
  throw new Error(`${name} did not start`);
}

try {
  // SECURITY: fresh CSPRNG tokens, different from each other, 32 bytes each (CWE-330, CWE-798).
  const token = randomBytes(32).toString("hex");
  const approver = randomBytes(32).toString("hex");
  const gatewayPort = await freePort();
  let proxyPort = await freePort();
  while (proxyPort === gatewayPort) proxyPort = await freePort();
  const policies = JSON.stringify({ "fixture:echo_read": "readonly", "fixture:write_large": "write" });
  await start("the gateway", process.execPath, [service], {
    NEXUS_MCP_GATEWAY_TOKEN: token,
    NEXUS_MCP_GATEWAY_HOST: "127.0.0.1",
    NEXUS_MCP_GATEWAY_PORT: String(gatewayPort),
    NEXUS_MCP_SERVERS: JSON.stringify([{ name: "fixture", options: {
      type: "stdio", command: process.execPath, args: [fixture], env: { NEXUS_BRIDGE_WRITE_MARKER: marker } } }]),
    NEXUS_MCP_ALLOWED_TOOLS: "fixture:echo_read,fixture:write_large",
    NEXUS_MCP_TOOL_POLICIES: policies,
    // The two settings that the desktop sets when a tool is switched to "Ask me first" (launch.rs approval_env).
    NEXUS_MCP_APPROVAL_TOOLS: "fixture:write_large",
    NEXUS_MCP_APPROVER_TOKEN: approver,
    NEXUS_DB_PATH: join(work, "gateway.db"),
  }, gatewayPort);
  await start("the proxy", proxy, [], {
    HOME: work,
    NEXUS_PROXY_HOST: "127.0.0.1",
    NEXUS_PROXY_PORT: String(proxyPort),
    NEXUS_DB_PATH: join(work, "proxy.db"),
    NEXUS_MOCK_OLLAMA: "true", // no model is asked in this check
    NEXUS_MCP_GATEWAY_URL: `http://127.0.0.1:${gatewayPort}`,
    NEXUS_MCP_GATEWAY_TOKEN: token,
    NEXUS_MCP_TOOL_POLICIES: policies,
    NEXUS_ALLOW_WRITE_TOOLS: "fixture:write_large",
  }, proxyPort);

  const cargo = spawnSync(
    "cargo",
    ["test", "-q", "--locked", "-p", "claude-rust-core", "--lib", "held_runs_work_with_the_real_gateway_and_proxy", "--", "--ignored"],
    {
      cwd: join(repo, "claude-rust"),
      env: {
        ...process.env,
        NEXUS_HELD_PROXY_PORT: String(proxyPort),
        NEXUS_HELD_GATEWAY_PORT: String(gatewayPort),
        NEXUS_HELD_APPROVER_TOKEN: approver,
        NEXUS_HELD_MARKER: marker,
      },
      encoding: "utf8",
      shell: false,
    },
  );
  const text = `${cargo.stdout ?? ""}\n${cargo.stderr ?? ""}`;
  check("the test's output holds neither token", !text.includes(token) && !text.includes(approver));
  writeFileSync(join(out, "test.log"), text.replaceAll(token, "[token]").replaceAll(approver, "[token]"));
  check("the shell's runs through the real services (Rust test)", cargo.status === 0 && /test result: ok\. 1 passed/.test(text), `exit ${cargo.status}`);
  if (cargo.status !== 0) console.log(text.slice(-3000).replaceAll(token, "[token]").replaceAll(approver, "[token]"));
  const lines = existsSync(marker) ? readFileSync(marker, "utf8").trim().split("\n") : [];
  check("the tool ran exactly as often as it was approved", lines.join() === "one,two,two,three", lines.join());
} catch (e) {
  check("the check ran to the end", false, String(e?.message ?? e));
} finally {
  // Only the two services started above.
  for (const child of children) child.kill("SIGKILL");
  rmSync(work, { recursive: true, force: true });
}
const passed = checks.filter((c) => c.ok).length;
writeFileSync(join(out, "result.json"), `${JSON.stringify({ passed, total: checks.length, checks }, null, 2)}\n`);
console.log(`${passed}/${checks.length} checks passed`);
process.exit(passed === checks.length ? 0 : 1);
