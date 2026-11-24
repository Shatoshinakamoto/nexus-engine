#!/usr/bin/env node
/**
 * File: claude-electron/test/package-check.mjs
 * Purpose: Checks a packaged NEXUS Desktop (Electron variant) the way an installer ships it (plan PR 5, section 9.3):
 *          the fuses in the binary, the packed app.asar against build/manifest.json, that the turned-off fuses really
 *          have no effect (ELECTRON_RUN_AS_NODE, NODE_OPTIONS, --inspect), and that the app starts, stays up and
 *          creates its owner-only data folder, and that the MCP gateway runs from inside app.asar. The Playwright smoke test cannot drive a packaged app, because
 *          Playwright needs the --inspect and remote-debugging switches that the fuses turn off; this test covers
 *          the packaged form instead.
 * Usage: xvfb-run -a node test/package-check.mjs --app <folder with the app binary> [--out <folder>]
 *        (for example pkg-work/out/linux-unpacked, or "/opt/NEXUS Desktop" after installing the .deb). Run it as an
 *        ordinary user, not root: Chromium's sandbox stays on.
 * Inputs: the app folder (binary nexus-desktop-electron, resources/app.asar, resources/bin/ when bundled),
 *         build/manifest.json of the same build.
 * Outputs: TAP lines ("ok N - name") on stdout; results.json and the app's stderr in --out. Exit code 0 when every
 *          check passes, 1 otherwise, 2 when the test cannot start.
 * Security: test-only code, not packed into the app. It starts the app with temporary data folders under a new
 *           temporary folder and stops every process it started (SIGTERM, then SIGKILL).
 * Dependencies: Node.js 22.13+ built-ins; @electron/asar and @electron/fuses as installed with electron-builder
 *               (package-lock.json in this folder).
 */

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);

function option(name, fallback) {
  const i = process.argv.indexOf(name);
  return i > 1 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
function cannotStart(message) {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}

const appDir = resolve(option("--app", join(here, "pkg-work", "out", "linux-unpacked")));
const out = resolve(option("--out", join(here, "test-output", "package-check")));
if (process.platform !== "linux") cannotStart("This check runs on Linux; on Windows the release workflow checks the signed app.");
if (!process.env.DISPLAY) cannotStart("No X display: run it under xvfb-run -a.");
if (process.getuid && process.getuid() === 0) cannotStart("Run this as an ordinary user, not root (Chromium's sandbox must stay on).");
const binary = join(appDir, "nexus-desktop-electron");
const asarPath = join(appDir, "resources", "app.asar");
if (!existsSync(binary)) cannotStart(`The app binary is missing: ${binary}`);
if (!existsSync(asarPath)) cannotStart(`The packed app is missing: ${asarPath}`);
mkdirSync(out, { recursive: true });
const scratch = mkdtempSync(join(tmpdir(), "nexus-package-check-"));

const results = [];
let n = 0;
function check(name, ok, detail = "") {
  n += 1;
  results.push({ name, ok, detail });
  process.stdout.write(`${ok ? "ok" : "not ok"} ${n} - ${name}${detail ? ` # ${detail}` : ""}\n`);
}

/**
 * Starts the app, waits, then stops it.
 * @param {string} tag a name for the run. @param {string[]} args extra arguments. @param {object} env extra variables.
 * @param {number} ms how long to let it run. @returns {Promise<{alive: boolean, code: number|null, stdout: string, stderr: string, dataDir: string}>}
 */
function launch(tag, args, env, ms) {
  const dataDir = join(scratch, `data-${tag}`);
  return new Promise((done) => {
    // A small environment: no proxy variables, no inherited ELECTRON_* or NODE_* settings beyond the ones tested.
    const childEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: join(scratch, `home-${tag}`), DISPLAY: process.env.DISPLAY, XAUTHORITY: process.env.XAUTHORITY ?? "", ...env };
    mkdirSync(childEnv.HOME, { recursive: true });
    const child = spawn(binary, [`--nexus-data-dir=${dataDir}`, ...args], { env: childEnv, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let code = null;
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("exit", (c) => { code = c; });
    setTimeout(() => {
      const alive = code === null;
      child.kill("SIGTERM");
      const hard = setTimeout(() => child.kill("SIGKILL"), 5000);
      child.on("close", () => {
        clearTimeout(hard);
        writeFileSync(join(out, `${tag}.stderr.txt`), stderr);
        done({ alive, code, stdout, stderr, dataDir });
      });
      if (child.exitCode !== null || child.signalCode !== null) {
        clearTimeout(hard);
        writeFileSync(join(out, `${tag}.stderr.txt`), stderr);
        done({ alive, code, stdout, stderr, dataDir });
      }
    }, ms);
  });
}

/** True when something accepts a TCP connection on 127.0.0.1:port. */
function listening(port) {
  return new Promise((done) => {
    const s = connect({ host: "127.0.0.1", port });
    s.once("connect", () => { s.destroy(); done(true); });
    s.once("error", () => done(false));
    s.setTimeout(1000, () => { s.destroy(); done(false); });
  });
}

// 1. Fuses in the binary.
const { getCurrentFuseWire } = require("@electron/fuses");
const wire = await getCurrentFuseWire(binary);
const expected = { 0: false, 1: true, 2: false, 3: false, 4: true, 5: true, 7: false };
const names = { 0: "RunAsNode", 1: "EnableCookieEncryption", 2: "EnableNodeOptionsEnvironmentVariable", 3: "EnableNodeCliInspectArguments", 4: "EnableEmbeddedAsarIntegrityValidation", 5: "OnlyLoadAppFromAsar", 7: "GrantFileProtocolExtraPrivileges" };
for (const [pos, want] of Object.entries(expected)) {
  const on = wire[pos] === 49 ? true : wire[pos] === 48 ? false : null;
  check(`fuse ${names[pos]} is ${want ? "on" : "off"}`, on === want, `wire ${wire[pos]}`);
}

// 2. app.asar holds exactly the build, byte for byte.
const asar = require("@electron/asar");
const manifest = JSON.parse(readFileSync(join(here, "build", "manifest.json"), "utf8"));
const listed = Object.entries(manifest.files);
const packed = new Set(asar.listPackage(asarPath, { isPack: false }).map((p) => p.replace(/\\/g, "/").replace(/^\//, "")));
let same = 0;
const differ = [];
for (const [path, hash] of listed) {
  const inAsar = `build/${path}`;
  if (!packed.has(inAsar)) { differ.push(`${inAsar} missing`); continue; }
  const digest = createHash("sha256").update(asar.extractFile(asarPath, inAsar)).digest("hex");
  if (digest === hash) same += 1;
  else differ.push(`${inAsar} differs`);
}
check(`app.asar holds every file of build/manifest.json with the same SHA-256 (${same} of ${listed.length})`, differ.length === 0, differ.slice(0, 3).join(", "));
const extra = [...packed].filter((p) => !p.startsWith("build") && p !== "package.json" && !/^build$/.test(p));
check("app.asar holds nothing but build/ and package.json (no node_modules)", extra.length === 0, extra.slice(0, 3).join(", "));
const bundledBin = join(appDir, "resources", "bin");
if (existsSync(bundledBin)) {
  check("the bundled service programs are in resources/bin", ["nexus-proxy", "nexus-runtime"].every((p) => existsSync(join(bundledBin, p))));
}

// 3. A normal start: the app stays up and creates its owner-only data folder.
const normal = await launch("normal", [], {}, 12000);
check("the packaged app starts and is still running after 12 seconds", normal.alive, normal.alive ? "" : `exit ${normal.code}`);
const st = existsSync(normal.dataDir) ? statSync(normal.dataDir) : null;
check("its data folder exists and is owner-only (0700)", st !== null && (st.mode & 0o777) === 0o700, st ? (st.mode & 0o777).toString(8) : "missing");
check("it wrote its settings and activity log there", existsSync(join(normal.dataDir, "claude-desktop.json")) || existsSync(join(normal.dataDir, "audit.jsonl")));

// 3b. The MCP gateway runs from inside app.asar: with setup marked done and only the gateway turned on, it answers
// GET /health on its port. SECURITY: the settings file is written owner-only (0600) like the app writes it.
const gatewayPort = 30000 + Math.floor(Math.random() * 9000);
const gwData = join(scratch, "data-gateway");
mkdirSync(gwData, { recursive: true, mode: 0o700 });
writeFileSync(join(gwData, "claude-desktop.json"), `${JSON.stringify({
  version: 1,
  services: {
    proxy: { enabled: false, autoStart: false, binary: "nexus-proxy", port: gatewayPort + 1, args: [] },
    runtime: { enabled: false, autoStart: false, binary: "nexus-runtime", port: gatewayPort + 2, args: [] },
    gateway: { enabled: true, autoStart: true, binary: "node", port: gatewayPort, args: [] },
    ollama: { port: gatewayPort + 3 },
  },
  mockUpstream: true,
  setupDone: true,
  modelRoots: [],
  appearance: { theme: "system", density: "comfortable", reduceMotion: true },
  chat: { defaultModel: "", temperature: 0.7, showReceipts: true, keepHistory: true },
  privacy: { allowCatalogSearch: false, allowUpdateChecks: false },
  shortcuts: { quickAsk: null },
  // The gateway refuses to start with no tool allowed, so it gets the echo fixture, run with this test's Node.js.
  mcp: {
    servers: [{ name: "fixture", type: "stdio", command: process.execPath, args: [join(here, "..", "claude-ui", "tests", "support", "mcp-echo-server.mjs")], env: {} }],
    allowedTools: ["fixture:echo"],
    toolPolicies: { "fixture:echo": "readonly" },
  },
  tuning: {},
}, null, 2)}\n`, { mode: 0o600 });
let gatewayAnswered = "";
const gwRun = launch("gateway", [], {}, 15000);
for (let i = 0; i < 26 && !gatewayAnswered; i += 1) {
  await new Promise((r) => setTimeout(r, 500));
  try {
    const res = await fetch(`http://127.0.0.1:${gatewayPort}/health`, { signal: AbortSignal.timeout(1000) });
    gatewayAnswered = `HTTP ${res.status}`;
  } catch { /* not up yet */ }
}
await gwRun;
check("the MCP gateway runs from inside app.asar and answers on its port", gatewayAnswered !== "", gatewayAnswered || "no answer");

// 4. ELECTRON_RUN_AS_NODE has no effect: the app starts as the app, and the script is not run.
const marker1 = join(scratch, "ran-as-node");
const asNode = await launch("run-as-node", ["-e", `require("fs").writeFileSync(${JSON.stringify(marker1)}, "x")`], { ELECTRON_RUN_AS_NODE: "1" }, 8000);
// Positive control: the stock Electron binary (no fuses flipped) does run the same script, so the check above
// would notice if the marker approach stopped working.
const stock = join(here, "node_modules", "electron", "dist", "electron");
if (existsSync(stock)) {
  const marker0 = join(scratch, "stock-ran-as-node");
  await new Promise((done) => {
    const c = spawn(stock, ["-e", `require("fs").writeFileSync(${JSON.stringify(marker0)}, "x")`], { env: { PATH: process.env.PATH ?? "/usr/bin:/bin", ELECTRON_RUN_AS_NODE: "1" }, stdio: "ignore" });
    const t = setTimeout(() => c.kill("SIGKILL"), 15000);
    c.on("close", () => { clearTimeout(t); done(); });
  });
  check("control: the stock Electron binary does run the script with ELECTRON_RUN_AS_NODE=1", existsSync(marker0));
}
check("ELECTRON_RUN_AS_NODE=1 does not run a Node.js script (RunAsNode fuse)", !existsSync(marker1) && !asNode.stdout.includes("x"), asNode.alive ? "the app started instead" : `exit ${asNode.code}`);

// 5. NODE_OPTIONS is ignored: a --require file is never loaded.
const marker2 = join(scratch, "node-options-loaded");
const preload = join(scratch, "preload.cjs");
writeFileSync(preload, `require("fs").writeFileSync(${JSON.stringify(marker2)}, "x");\n`);
await launch("node-options", [], { NODE_OPTIONS: `--require ${preload}` }, 8000);
check("NODE_OPTIONS --require is ignored (EnableNodeOptionsEnvironmentVariable fuse)", !existsSync(marker2));

// 6. --inspect opens no debugger port.
const port = 20000 + Math.floor(Math.random() * 9000);
const inspectRun = launch("inspect", [`--inspect=127.0.0.1:${port}`, `--inspect-brk=127.0.0.1:${port + 1}`], {}, 8000);
await new Promise((r) => setTimeout(r, 6000));
const open = (await listening(port)) || (await listening(port + 1));
const inspected = await inspectRun;
check("--inspect and --inspect-brk open no debugger port (EnableNodeCliInspectArguments fuse)", !open && !/Debugger listening/.test(inspected.stderr));

writeFileSync(join(out, "results.json"), `${JSON.stringify({ app: appDir, checks: results }, null, 2)}\n`);
const failed = results.filter((r) => !r.ok).length;
process.stdout.write(`# tests ${results.length}\n# pass ${results.length - failed}\n# fail ${failed}\n`);
process.exit(failed === 0 ? 0 : 1);
