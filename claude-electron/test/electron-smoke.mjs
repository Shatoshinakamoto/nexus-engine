/**
 * File: claude-electron/test/electron-smoke.mjs
 * Purpose: Headless end-to-end smoke test of the built Electron app (plan PR 2 "Done when"). Starts NEXUS Desktop
 *          from build/ with Playwright, against the real nexus-proxy from target/release in mock-upstream mode, and
 *          checks the window, the bridge, a streamed chat reply, native approvals, the renderer's isolation, the
 *          network rules, the bundled MCP gateway in a utility process (with the echo MCP server from
 *          ../claude-ui/tests/support/mcp-echo-server.mjs) and a clean quit. A second launch with fresh data, as
 *          on a new install, checks that the first-run wizard opens, that nothing starts by itself before setup
 *          is finished or skipped (plan section 5.5), and that skipping it starts the proxy.
 * Inputs: the built app (npm run build, with build/gateway/), the service programs in ../target/release, a fresh temporary data folder
 *         with a pre-written claude-desktop.json whose ports are free loopback ports between 20000 and 29999 (none
 *         used twice in a run). Run under a display (xvfb-run) as a normal user so
 *         Chromium's sandbox is on: `xvfb-run -a node test/electron-smoke.mjs --out <folder>`.
 * Outputs: TAP lines on stdout ("ok N - name"), and in --out: results.json, summary.txt, main-process.log,
 *          netlog.json and netlog-first-run.json (Chromium's network logs of the two launches). Exit code 0 when every check passed, 1 otherwise,
 *          2 when the run could not start or hit the watchdog.
 * Security: test-only code; it is not bundled into the app.
 *  - Checks the controls of plan section 9.3: sandboxed renderer without Node.js (CWE-94), the CSP and request
 *    filter (no network from the page, not even to the local services; CWE-918), blocked navigation, windows and
 *    frames (CWE-601, CWE-1021), denied permissions (CWE-250), DevTools off, method allow-list and payload caps
 *    (CWE-749, CWE-400), native confirmations defaulting to Cancel (CWE-451), owner-only data files (CWE-276),
 *    and no program started before the first-run setup is done (CWE-427, CWE-829).
 *  - Privacy: every proxy variable points at a local canary server and NODE_USE_ENV_PROXY=1 is set; the run fails
 *    if anything (Chromium, the shell or a service) sends a request to it or if the network log shows any host
 *    other than loopback (NIST SC-7, CWE-359).
 *  - The approval dialog is answered by replacing `dialog.showMessageBox` in the main process through Playwright,
 *    so the product has no test hook.
 * Dependencies: playwright (preinstalled in the test machine, resolved with require), node:http, node:fs, node:net,
 *               node:crypto (randomInt, for the first port tried).
 */

import { randomInt } from "node:crypto";
import { createRequire } from "node:module";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const appDir = resolve(here, "..");
const repo = resolve(appDir, "..");

/* ------------------------------------------------------------------ arguments and set-up */

const outArg = process.argv.indexOf("--out");
const out = resolve(outArg > 0 ? process.argv[outArg + 1] : join(appDir, "test-output", "smoke"));
mkdirSync(out, { recursive: true });
if (!existsSync(join(appDir, "build", "main.cjs"))) {
  console.error("build/main.cjs is missing: run `npm run build` first.");
  process.exit(2);
}
if (typeof process.getuid === "function" && process.getuid() === 0) {
  console.error("Run the smoke test as a normal user: Chromium's sandbox is off for root.");
  process.exit(2);
}

const { _electron: electron } = require("playwright");
/** The electron package exports the path of its binary. */
const electronBinary = require(join(appDir, "node_modules", "electron"));
const electronVersion = require(join(appDir, "node_modules", "electron", "package.json")).version;
const started = Date.now();

/** First and last port the test hands out, and how many that is. */
const PORT_FIRST = 20000;
const PORT_LAST = 29999;
const PORT_COUNT = PORT_LAST - PORT_FIRST + 1;
/** Ports this run has handed out already; no port is given twice. */
const handedOut = new Set();

/** The range the kernel takes "any free port" and outgoing connections from (Linux), or null when it is unknown. */
function ephemeralRange() {
  try {
    const [low, high] = readFileSync("/proc/sys/net/ipv4/ip_local_port_range", "utf8").trim().split(/\s+/).map(Number);
    return Number.isInteger(low) && Number.isInteger(high) && low <= high ? [low, high] : null;
  } catch {
    return null;
  }
}

/** True when nothing holds the loopback port right now (bound once, then released). */
function canBind(port) {
  return new Promise((res) => {
    const s = net.createServer();
    s.once("error", () => res(false));
    s.listen(port, "127.0.0.1", () => s.close(() => res(true)));
  });
}

/**
 * A loopback port for a service: between 20000 and 29999, free right now, outside the kernel's own
 * range where that is known, and never handed out twice in one run.
 * Why not "any free port" (port 0): the kernel picks those from its ephemeral range and may hand the same number
 * out again as soon as it is released, to the next caller here or as the source port of an outgoing connection,
 * before the app has bound it. A run of the Tauri end-to-end test on 2026-11-23 failed that way (its WebDriver was
 * given the port written into the settings for the proxy), so both tests choose their ports like this.
 * The start of the search is random (CSPRNG), so two runs on one computer rarely try the same port first.
 */
async function freePort() {
  const kernel = ephemeralRange();
  const start = randomInt(PORT_COUNT);
  // Second pass without the kernel-range rule, for a computer whose ephemeral range covers all of 20000-29999.
  for (const avoidKernelRange of [true, false]) {
    for (let i = 0; i < PORT_COUNT; i++) {
      const port = PORT_FIRST + ((start + i) % PORT_COUNT);
      if (handedOut.has(port)) continue;
      if (avoidKernelRange && kernel && port >= kernel[0] && port <= kernel[1]) continue;
      if (await canBind(port)) {
        handedOut.add(port);
        return port;
      }
    }
  }
  throw new Error(`no free loopback port between ${PORT_FIRST} and ${PORT_LAST}`);
}

/** True when something accepts connections on the port. */
function portOpen(port) {
  return new Promise((res) => {
    const sock = net.connect({ host: "127.0.0.1", port });
    sock.once("connect", () => {
      sock.destroy();
      res(true);
    });
    sock.once("error", () => res(false));
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------------------------------------------------ check bookkeeping */

const checks = [];
let counter = 0;
async function check(name, fn) {
  const started = Date.now();
  const n = ++counter;
  try {
    const detail = await fn();
    checks.push({ n, name, ok: true, ms: Date.now() - started, detail: detail ?? null });
    console.log(`ok ${n} - ${name}`);
  } catch (error) {
    const message = String(error?.message ?? error).slice(0, 4000);
    checks.push({ n, name, ok: false, ms: Date.now() - started, error: message });
    console.log(`not ok ${n} - ${name}`);
    console.log(`  # ${message.split("\n").join("\n  # ")}`);
  }
}
function expect(condition, message) {
  if (!condition) throw new Error(message);
}

/* ------------------------------------------------------------------ the run */

const data = mkdtempSync(join(tmpdir(), "nexus-smoke-data-"));
const echoServer = join(repo, "claude-ui", "tests", "support", "mcp-echo-server.mjs");
if (!existsSync(join(appDir, "build", "gateway", "gateway.js"))) {
  console.error("build/gateway/gateway.js is missing: build the app with the gateway (npm run build)");
  process.exit(2);
}
const netlog = join(out, "netlog.json");
const ports = { proxy: await freePort(), runtime: await freePort(), gateway: await freePort(), ollama: await freePort() };

// Canary: every proxy variable points here; any request it receives is a privacy failure.
const canaryHits = [];
const canary = http.createServer((req, res) => {
  canaryHits.push(`${req.method} ${req.url}`);
  res.statusCode = 502;
  res.end();
});
canary.on("connect", (req, socket) => {
  canaryHits.push(`CONNECT ${req.url}`);
  socket.destroy();
});
await new Promise((r) => canary.listen(0, "127.0.0.1", r));
const canaryUrl = `http://127.0.0.1:${canary.address().port}`;

/**
 * Writes a settings file on the given free ports, with the mock upstream so no model is needed. Catalog search
 * stays off. `setupDone` says whether the first-run wizard was finished (plan section 5.5).
 */
function writeSettings(folder, p, setupDone) {
  writeFileSync(
    join(folder, "claude-desktop.json"),
    JSON.stringify(
      {
        version: 1,
        services: {
          proxy: { enabled: true, autoStart: true, binary: "nexus-proxy", port: p.proxy, args: [] },
          runtime: { enabled: true, autoStart: false, binary: "nexus-runtime", port: p.runtime, args: [] },
          gateway: { enabled: true, autoStart: true, binary: "node", port: p.gateway, args: [] },
          ollama: { port: p.ollama },
        },
        mockUpstream: true,
        setupDone,
        modelRoots: [],
        appearance: { theme: "system", density: "comfortable", reduceMotion: true },
        chat: { defaultModel: "", temperature: 0.7, showReceipts: true, keepHistory: true },
        privacy: { allowCatalogSearch: false, allowUpdateChecks: false },
        shortcuts: { quickAsk: null },
        // The echo fixture: the gateway runs it with this test's own Node.js and allows its one read-only tool.
        mcp: {
          servers: [{ name: "fixture", type: "stdio", command: process.execPath, args: [echoServer], env: {} }],
          allowedTools: ["fixture:echo"],
          toolPolicies: { "fixture:echo": "readonly" },
        },
        tuning: {},
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );
}
// Setup counts as done here, so the services auto-start as they do after the first-run wizard.
writeSettings(data, ports, true);

const env = { ...process.env };
// The app must not depend on, or be changed by, the test machine's Node.js options.
delete env.NODE_OPTIONS;
delete env.NEXUS_DESKTOP_DEV;
for (const k of Object.keys(env)) if (k.startsWith("NEXUS_") || k.startsWith("ELECTRON_")) delete env[k];
Object.assign(env, { HTTP_PROXY: canaryUrl, HTTPS_PROXY: canaryUrl, ALL_PROXY: canaryUrl, http_proxy: canaryUrl, https_proxy: canaryUrl, all_proxy: canaryUrl, NO_PROXY: "", no_proxy: "", NODE_USE_ENV_PROXY: "1" });

const mainLog = [];
let electronApp;
let firstRunApp;
let exitCode = 2;
const watchdog = setTimeout(() => {
  console.error("watchdog: the smoke test took longer than 240 s");
  for (const a of [electronApp, firstRunApp]) {
    try {
      a?.process().kill("SIGKILL");
    } catch {
      // already gone
    }
  }
  finish(2);
}, 240_000);

let finished = false;
function finish(code) {
  if (finished) return;
  finished = true;
  clearTimeout(watchdog);
  canary.close();
  const passed = checks.filter((c) => c.ok).length;
  const failed = checks.length - passed;
  const result = { startedAt: new Date(started).toISOString(), durationMs: Date.now() - started, electron: electronVersion, ports, passed, failed, checks, canaryHits };
  writeFileSync(join(out, "results.json"), `${JSON.stringify(result, null, 2)}\n`);
  writeFileSync(join(out, "main-process.log"), mainLog.join(""));
  writeFileSync(join(out, "summary.txt"), [`NEXUS Desktop (Electron) smoke test`, `electron ${electronVersion}`, `passed ${passed}, failed ${failed}`, ...checks.map((c) => `${c.ok ? "PASS" : "FAIL"} ${c.n}. ${c.name}${c.ok ? "" : ` — ${c.error.split("\n")[0]}`}`), ""].join("\n"));
  console.log(`1..${checks.length}`);
  console.log(`# tests ${checks.length}`);
  console.log(`# pass ${passed}`);
  console.log(`# fail ${failed}`);
  process.exit(code === 0 && failed === 0 ? 0 : code === 2 ? 2 : 1);
}

try {
  electronApp = await electron.launch({
    executablePath: electronBinary,
    args: [appDir, `--nexus-data-dir=${data}`, `--log-net-log=${netlog}`],
    env,
    cwd: appDir,
    timeout: 60_000,
  });
} catch (error) {
  console.error(`The app did not start: ${error?.message ?? error}`);
  finish(2);
}
electronApp.process().stdout?.on("data", (c) => mainLog.push(c.toString("utf8")));
electronApp.process().stderr?.on("data", (c) => mainLog.push(c.toString("utf8")));

const page = await electronApp.firstWindow({ timeout: 60_000 });
const consoleErrors = [];
page.on("console", (m) => {
  if (m.type() === "error") consoleErrors.push(m.text());
});
page.on("pageerror", (e) => consoleErrors.push(`pageerror: ${e.message}`));

/** Calls the bridge from page `pg`; returns `{ value }` or `{ error }` instead of throwing. */
const callIn = (pg, method, payload) =>
  pg.evaluate(
    async ([m, p]) => {
      try {
        return { value: await window.nexusTransport.call(m, p) };
      } catch (e) {
        return { error: String(e?.message ?? e) };
      }
    },
    [method, payload],
  );
/** Calls the bridge from the first launch's window. */
const call = (method, payload) => callIn(page, method, payload);

/* ------------------------------------------------------------------ checks: window and isolation */

await check("the window shows the shared UI from app://nexus/", async () => {
  await page.waitForSelector('nav[aria-label="Main"]', { timeout: 30_000 });
  await page.waitForSelector("main#main", { timeout: 10_000 });
  expect(page.url() === "app://nexus/index.html", `unexpected URL ${page.url()}`);
  expect((await page.title()) === "NEXUS Desktop", `unexpected title ${await page.title()}`);
  return { url: page.url() };
});

await check("the page has no Node.js and sees only the two transport functions", async () => {
  const r = await page.evaluate(() => ({
    require: typeof globalThis.require,
    process: typeof globalThis.process,
    module: typeof globalThis.module,
    Buffer: typeof globalThis.Buffer,
    electron: typeof globalThis.electron,
    ipcRenderer: typeof globalThis.ipcRenderer,
    transport: Object.keys(window.nexusTransport ?? {}).sort(),
  }));
  expect(r.require === "undefined" && r.process === "undefined" && r.module === "undefined" && r.Buffer === "undefined" && r.electron === "undefined" && r.ipcRenderer === "undefined", JSON.stringify(r));
  expect(JSON.stringify(r.transport) === JSON.stringify(["call", "subscribe"]), JSON.stringify(r.transport));
  return r;
});

await check("the window runs sandboxed with context isolation, no Node integration and no DevTools", async () => {
  const r = await electronApp.evaluate(async ({ app, BrowserWindow }) => {
    const w = BrowserWindow.getAllWindows()[0];
    const prefs = w.webContents.getLastWebPreferences?.() ?? {};
    w.webContents.openDevTools({ mode: "detach" });
    await new Promise((res) => setTimeout(res, 500));
    return { windows: BrowserWindow.getAllWindows().length, devtools: w.webContents.isDevToolsOpened(), sandbox: prefs.sandbox, contextIsolation: prefs.contextIsolation, nodeIntegration: prefs.nodeIntegration, webviewTag: prefs.webviewTag, noSandboxSwitch: app.commandLine.hasSwitch("no-sandbox"), rendererPid: w.webContents.getOSProcessId() };
  });
  expect(r.devtools === false, "DevTools opened in a production run");
  expect(r.sandbox === true && r.contextIsolation === true && r.nodeIntegration === false && r.webviewTag === false, JSON.stringify(r));
  expect(r.noSandboxSwitch === false, "the app was started with --no-sandbox");
  expect(r.windows === 1, `expected one window, found ${r.windows}`);
  if (process.platform === "linux") {
    // Chromium's Linux renderer sandbox: a seccomp-bpf filter (mode 2) and no new privileges.
    const status = readFileSync(`/proc/${r.rendererPid}/status`, "utf8");
    r.seccomp = /^Seccomp:\s*(\d)/m.exec(status)?.[1] ?? null;
    r.noNewPrivs = /^NoNewPrivs:\s*(\d)/m.exec(status)?.[1] ?? null;
    expect(r.seccomp === "2" && r.noNewPrivs === "1", `renderer process is not sandboxed: Seccomp ${r.seccomp}, NoNewPrivs ${r.noNewPrivs}`);
  }
  return r;
});

await check("every app:// response carries the strict CSP and eval is blocked", async () => {
  const r = await page.evaluate(async () => {
    const res = await fetch(location.href);
    let evalBlocked = false;
    try {
      // eslint-disable-next-line no-new-func
      new Function("return 1")();
    } catch (e) {
      evalBlocked = e instanceof EvalError;
    }
    return { csp: res.headers.get("content-security-policy"), nosniff: res.headers.get("x-content-type-options"), evalBlocked };
  });
  expect(typeof r.csp === "string" && r.csp.includes("script-src 'self'") && r.csp.includes("frame-ancestors 'none'") && r.csp.includes("object-src 'none'"), `CSP: ${r.csp}`);
  expect(r.nosniff === "nosniff", "nosniff header missing");
  expect(r.evalBlocked, "new Function() ran");
  return r;
});

/* ------------------------------------------------------------------ checks: services, bridge, chat */

let proxyStatus = null;
await check("the app starts nexus-proxy on its own port and reports it running", async () => {
  const end = Date.now() + 45_000;
  for (;;) {
    const r = await call("services.list");
    proxyStatus = r.value?.find?.((s) => s.id === "proxy") ?? null;
    if (proxyStatus?.state === "running") break;
    if (Date.now() > end) throw new Error(`proxy did not reach running: ${JSON.stringify(proxyStatus)}`);
    await sleep(250);
  }
  expect(proxyStatus.port === ports.proxy && proxyStatus.managed === true && Number.isInteger(proxyStatus.pid), JSON.stringify(proxyStatus));
  return { port: proxyStatus.port, pid: proxyStatus.pid, version: proxyStatus.version };
});

let gatewayStatus = null;
await check("the bundled MCP gateway runs in a utility process and answers on loopback", async () => {
  const end = Date.now() + 45_000;
  for (;;) {
    const r = await call("services.list");
    gatewayStatus = r.value?.find?.((s) => s.id === "gateway") ?? null;
    if (gatewayStatus?.state === "running") break;
    if (["crashed", "unavailable"].includes(gatewayStatus?.state) || Date.now() > end) {
      throw new Error(`the gateway did not reach running: ${JSON.stringify(gatewayStatus)}`);
    }
    await sleep(250);
  }
  expect(gatewayStatus.port === ports.gateway && gatewayStatus.managed === true && Number.isInteger(gatewayStatus.pid), JSON.stringify(gatewayStatus));
  // Its health route needs no token; everything else does, and the token never leaves the app.
  const health = await fetch(`http://127.0.0.1:${ports.gateway}/health`).then((r) => r.json());
  expect(health?.status === "ok" && health?.service === "nexus-mcp-gateway", JSON.stringify(health));
  const tools = await fetch(`http://127.0.0.1:${ports.gateway}/v1/tools`);
  expect(tools.status === 401, `the tool list answered ${tools.status} without a token`);
  const log = await call("services.logs", { id: "gateway" });
  const text = JSON.stringify(log.value ?? log.error);
  expect(/listening on 127\.0\.0\.1:/.test(text) && /1 configured server/.test(text), "the gateway log does not show the fixture server");
  return { port: gatewayStatus.port, pid: gatewayStatus.pid, unauthenticatedTools: tools.status };
});

await check("a proxy call goes through the bridge to the running proxy", async () => {
  const r = await call("proxy.call", { action: "health", body: null });
  expect(r.value?.ok === true, JSON.stringify(r).slice(0, 500));
  return { data: r.value.data };
});

await check("a chat reply streams from the real proxy (mock upstream) as meta, deltas and done", async () => {
  const r = await page.evaluate(async () => {
    const events = [];
    let resolveDone;
    const done = new Promise((res) => (resolveDone = res));
    const off = window.nexusTransport.subscribe((ev) => {
      if (ev && ev.type === "chat") {
        events.push(ev.event);
        if (ev.event.type === "done" || ev.event.type === "error") resolveDone();
      }
    });
    const start = await window.nexusTransport.call("chat.start", { model: "llama3.2", messages: [{ role: "user", content: "Say hello in five words." }] });
    if (!start?.ok) {
      off();
      return { start, events };
    }
    await Promise.race([done, new Promise((res) => setTimeout(res, 30_000))]);
    off();
    return { start, events: events.filter((e) => e.streamId === start.streamId) };
  });
  expect(r.start?.ok === true, JSON.stringify(r.start));
  const types = r.events.map((e) => e.type);
  expect(types[0] === "meta", `first event ${types[0]}`);
  expect(types.includes("delta"), `no delta: ${types.join(",")}`);
  expect(types.at(-1) === "done", `last event ${types.at(-1)}: ${JSON.stringify(r.events.at(-1))}`);
  const text = r.events.filter((e) => e.type === "delta").map((e) => e.content).join("");
  return { types: [...new Set(types)], deltas: types.filter((t) => t === "delta").length, text: text.slice(0, 200), headers: r.events[0].headers };
});

/* ------------------------------------------------------------------ checks: approvals and audit */

// Answer the native dialog from the main process; record what the person would have seen.
await electronApp.evaluate(({ dialog }) => {
  globalThis.__smokeDialogs = [];
  globalThis.__smokeAnswer = 0;
  dialog.showMessageBox = async (...args) => {
    const opts = args.length > 1 ? args[1] : args[0];
    globalThis.__smokeDialogs.push({ title: opts.title, message: opts.message, detail: opts.detail, buttons: opts.buttons, defaultId: opts.defaultId, cancelId: opts.cancelId, noLink: opts.noLink });
    return { response: globalThis.__smokeAnswer, checkboxChecked: false };
  };
});

await check("a sensitive proxy action asks first; Cancel is the default and a decline does nothing", async () => {
  const r = await call("proxy.call", { action: "statePrune", body: {} });
  expect(r.value?.ok === false && r.value?.declined === true && r.value?.code === "E_DECLINED", JSON.stringify(r));
  const dialogs = await electronApp.evaluate(() => globalThis.__smokeDialogs);
  expect(dialogs.length === 1, `dialogs: ${dialogs.length}`);
  const d = dialogs[0];
  expect(d.buttons[0] === "Cancel" && d.defaultId === 0 && d.cancelId === 0 && d.noLink === true, JSON.stringify(d));
  return { message: d.message, buttons: d.buttons };
});

await check("an allowed sensitive action runs once and both decisions are in the verified audit chain", async () => {
  await electronApp.evaluate(() => {
    globalThis.__smokeAnswer = 1;
  });
  const r = await call("proxy.call", { action: "statePrune", body: {} });
  expect(r.value && r.value.declined !== true, JSON.stringify(r));
  const audit = await call("audit.list", { limit: 50 });
  const prune = (audit.value ?? []).filter((e) => e.action === "proxy.statePrune");
  const decisions = prune.map((e) => e.decision);
  expect(decisions.includes("declined") && (decisions.includes("allowed") || decisions.includes("failed")), `decisions: ${decisions.join(",")}`);
  expect(prune.every((e) => /^[0-9a-f]{64}$/.test(e.digest)), "every decision carries a request digest");
  const verify = await call("audit.verify");
  expect(verify.value?.ok === true, JSON.stringify(verify));
  await electronApp.evaluate(() => {
    globalThis.__smokeAnswer = 0;
  });
  return { decisions, proxyOk: r.value.ok, entries: verify.value.entries };
});

/* ------------------------------------------------------------------ checks: hostile renderer */

await check("unknown and prototype method names are refused", async () => {
  for (const m of ["evil.method", "__proto__", "constructor", "toString", ""]) {
    const r = await call(m, null);
    expect(r.error === "That feature does not exist in this version of NEXUS Desktop.", `${m}: ${JSON.stringify(r)}`);
  }
});

await check("the main process caps payloads per method and refuses non-JSON data", async () => {
  const big = await call("app.info", { pad: "x".repeat(5000) });
  expect(/larger than 4 KiB/.test(big.error ?? ""), JSON.stringify(big));
  const bigint = await page.evaluate(async () => {
    try {
      await window.nexusTransport.call("app.info", { n: 10n });
      return "accepted";
    } catch (e) {
      return e.message;
    }
  });
  expect(bigint === "The request contains values that are not plain data.", bigint);
});

await check("catalog search is refused while the privacy switch is off", async () => {
  const r = await call("catalog.search", { source: "huggingface", query: "llama" });
  expect(r.value?.ok === false && /turned off/.test(r.value?.error ?? ""), JSON.stringify(r));
});

const errorsBeforeHostile = [...consoleErrors];

await check("the page cannot reach the internet, the local services or files outside the app", async () => {
  const r = await page.evaluate(async ([proxyPort]) => {
    const attempt = async (url) => {
      try {
        await fetch(url);
        return "reached";
      } catch {
        return "blocked";
      }
    };
    const img = await new Promise((res) => {
      const i = new Image();
      i.onload = () => res("reached");
      i.onerror = () => res("blocked");
      i.src = "https://example.com/pixel.gif";
    });
    let ws = "blocked";
    try {
      const s = new WebSocket(`ws://127.0.0.1:${proxyPort}/`);
      ws = await new Promise((res) => {
        s.onopen = () => res("reached");
        s.onerror = () => res("blocked");
      });
    } catch {
      ws = "blocked";
    }
    const statusOf = (u) => fetch(u).then((x) => x.status, () => "blocked");
    const outsideCodes = [await statusOf("../../../../etc/passwd"), await statusOf("/..%2f..%2f..%2fetc%2fpasswd"), await statusOf("/%2e%2e/%2e%2e/etc/passwd"), await statusOf("/ui/../../package.json")];
    const outside = outsideCodes.every((c) => c === 404 || c === "blocked") ? 404 : outsideCodes;
    const missing = await fetch("/nope.js").then((x) => x.status, () => "blocked");
    return { https: await attempt("https://example.com/"), proxy: await attempt(`http://127.0.0.1:${proxyPort}/health`), img, ws, outside, missing };
  }, [ports.proxy]);
  expect(r.https === "blocked" && r.proxy === "blocked" && r.img === "blocked" && r.ws === "blocked", JSON.stringify(r));
  expect(r.outside === 404 && r.missing === 404, `app:// served a file outside ui/ or a missing one: ${JSON.stringify(r)}`);
  return r;
});

await check("navigation, new windows and frames to other sites are blocked", async () => {
  const opened = await page.evaluate(() => window.open("https://example.com/") === null);
  await page.evaluate(() => {
    const f = document.createElement("iframe");
    f.src = "https://example.com/";
    document.body.appendChild(f);
    setTimeout(() => {
      location.href = "https://example.com/";
    }, 0);
  });
  await sleep(1500);
  const windows = await electronApp.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows().length);
  expect(opened, "window.open returned a window");
  expect(windows === 1, `windows: ${windows}`);
  expect(page.url() === "app://nexus/index.html", `navigated to ${page.url()}`);
  const frames = page.frames().map((f) => f.url());
  expect(frames.every((u) => !u.startsWith("https://")), `frames: ${frames.join(", ")}`);
  await page.evaluate(() => document.querySelectorAll("iframe").forEach((f) => f.remove()));
  return { frames };
});

await check("permissions are denied (location, notifications, clipboard read, camera)", async () => {
  const r = await page.evaluate(async () => {
    const q = async (name) => {
      try {
        return (await navigator.permissions.query({ name })).state;
      } catch (e) {
        return `error:${e.name}`;
      }
    };
    let clip = "allowed";
    try {
      await navigator.clipboard.readText();
    } catch (e) {
      clip = `refused:${e.name}`;
    }
    let cam = "allowed";
    try {
      const s = await navigator.mediaDevices.getUserMedia({ video: true });
      s.getTracks().forEach((t) => t.stop());
    } catch (e) {
      cam = `refused:${e.name}`;
    }
    return { geolocation: await q("geolocation"), notifications: await q("notifications"), notification: typeof Notification === "undefined" ? "none" : Notification.permission, clip, cam };
  });
  expect(r.geolocation === "denied" && r.notifications === "denied", JSON.stringify(r));
  expect(r.clip.startsWith("refused") && r.cam.startsWith("refused"), JSON.stringify(r));
  return r;
});

await check("no console errors or page errors during normal use", async () => {
  expect(errorsBeforeHostile.length === 0, errorsBeforeHostile.join("\n"));
  return { afterHostileChecks: consoleErrors.length - errorsBeforeHostile.length };
});

/* ------------------------------------------------------------------ checks: data folder, quit, network */

await check("the data folder and its files are owner-only", async () => {
  if (process.platform === "win32") return { skipped: "POSIX modes" };
  const modes = {};
  for (const p of ["", "audit.jsonl", "claude-desktop.json", "services", "services/pids.json", "services/nexus_state.db", "services/gateway_state.db", "logs", "logs/proxy.log", "logs/gateway.log", "vault", "config-history", "Local State", "Preferences", "Partitions"]) {
    const full = join(data, p);
    if (!existsSync(full)) continue;
    modes[p || "."] = (statSync(full).mode & 0o777).toString(8);
  }
  const bad = Object.entries(modes).filter(([, m]) => (Number.parseInt(m, 8) & 0o077) !== 0);
  expect(bad.length === 0, `group/other access: ${JSON.stringify(bad)}`);
  expect(modes["audit.jsonl"] === "600" && modes["."] === "700", JSON.stringify(modes));
  expect(modes["services/nexus_state.db"] === "600", `the proxy's database is ${modes["services/nexus_state.db"]}, not owner-only`);
  expect(modes["services/gateway_state.db"] === "600", `the gateway's database is ${modes["services/gateway_state.db"]}, not owner-only`);
  return modes;
});

await check("quitting stops the services the app started", async () => {
  const pid = proxyStatus?.pid;
  const gatewayPid = gatewayStatus?.pid;
  expect(Number.isInteger(pid), "no proxy pid recorded");
  const child = electronApp.process();
  await electronApp.close();
  const end = Date.now() + 15_000;
  let alive = true;
  while (Date.now() < end) {
    try {
      process.kill(pid, 0);
    } catch {
      alive = false;
      break;
    }
    await sleep(100);
  }
  expect(!alive, `nexus-proxy (pid ${pid}) still runs after quit`);
  expect(!(await portOpen(ports.proxy)), `port ${ports.proxy} still answers`);
  if (Number.isInteger(gatewayPid)) {
    let gatewayAlive = true;
    try {
      process.kill(gatewayPid, 0);
    } catch {
      gatewayAlive = false;
    }
    expect(!gatewayAlive, `the gateway (pid ${gatewayPid}) still runs after quit`);
    expect(!(await portOpen(ports.gateway)), `port ${ports.gateway} still answers`);
  }
  const proxyLog = readFileSync(join(data, "logs", "proxy.log"), "utf8");
  expect(/Stopped \(ended by signal SIGTERM\)/.test(proxyLog), "the proxy log does not show a graceful stop");
  const pids = JSON.parse(readFileSync(join(data, "services", "pids.json"), "utf8"));
  expect(Object.keys(pids.services ?? {}).length === 0, `pids.json still lists ${JSON.stringify(pids.services)}`);
  expect(child.exitCode === 0, `the app exited with ${child.exitCode}`);
  return { pid, gatewayPid, exitCode: child.exitCode };
});

/* ------------------------------------------------------------------ checks: a fresh install (plan section 5.5) */

// A second launch with its own data folder whose settings say setup is not done, as on a new install. Nothing may
// start by itself before the person finishes or skips the wizard (CWE-427, CWE-829); skipping starts the proxy.
const firstRunData = mkdtempSync(join(tmpdir(), "nexus-smoke-first-run-"));
const firstRunPorts = { proxy: await freePort(), runtime: await freePort(), gateway: await freePort(), ollama: await freePort() };
const firstRunNetlog = join(out, "netlog-first-run.json");
writeSettings(firstRunData, firstRunPorts, false);
const firstRunErrors = [];
let firstRunPage = null;
let firstRunProxy = null;
let firstRunGateway = null;

await check("a fresh install opens the setup wizard and starts nothing by itself", async () => {
  firstRunApp = await electron.launch({
    executablePath: electronBinary,
    args: [appDir, `--nexus-data-dir=${firstRunData}`, `--log-net-log=${firstRunNetlog}`],
    env,
    cwd: appDir,
    timeout: 60_000,
  });
  firstRunApp.process().stdout?.on("data", (c) => mainLog.push(c.toString("utf8")));
  firstRunApp.process().stderr?.on("data", (c) => mainLog.push(c.toString("utf8")));
  firstRunPage = await firstRunApp.firstWindow({ timeout: 60_000 });
  firstRunPage.on("console", (m) => {
    if (m.type() === "error") firstRunErrors.push(m.text());
  });
  firstRunPage.on("pageerror", (e) => firstRunErrors.push(`pageerror: ${e.message}`));
  await firstRunPage.getByRole("heading", { level: 2, name: "Welcome to NEXUS Desktop" }).waitFor({ timeout: 30_000 });
  // Give a wrongly started service time to show, then look from the bridge, the ports and the log.
  await sleep(2_000);
  const list = await callIn(firstRunPage, "services.list");
  const state = (id) => list.value?.find?.((s) => s.id === id)?.state;
  expect(state("proxy") === "stopped" && state("gateway") === "stopped", `services before setup: ${JSON.stringify(list).slice(0, 600)}`);
  const answering = [];
  for (const id of ["proxy", "gateway"]) if (await portOpen(firstRunPorts[id])) answering.push(`${id} (port ${firstRunPorts[id]})`);
  expect(answering.length === 0, `a service port answers before setup is done: ${answering.join(", ")}`);
  const log = await callIn(firstRunPage, "services.logs", { id: "proxy" });
  expect(/Not started automatically: the first-run setup is not finished yet\./.test(JSON.stringify(log.value ?? log.error)), "the proxy log does not say why it did not start");
  return { proxy: state("proxy"), gateway: state("gateway") };
});

await check("skipping the setup saves only that it is done, then starts the proxy and the gateway", async () => {
  expect(firstRunPage, "the fresh-install window did not open");
  await firstRunPage.getByRole("button", { name: "Skip setup" }).click();
  const dialog = firstRunPage.getByRole("dialog", { name: "Skip setup?" });
  await dialog.waitFor({ timeout: 10_000 });
  await dialog.getByRole("button", { name: "Skip setup" }).click();
  await firstRunPage.getByRole("heading", { level: 1, name: "Home", exact: true }).waitFor({ timeout: 15_000 });
  const end = Date.now() + 45_000;
  for (;;) {
    const r = await callIn(firstRunPage, "services.list");
    firstRunProxy = r.value?.find?.((s) => s.id === "proxy") ?? null;
    firstRunGateway = r.value?.find?.((s) => s.id === "gateway") ?? null;
    if (firstRunProxy?.state === "running" && firstRunGateway?.state === "running") break;
    if (Date.now() > end) throw new Error(`the services did not start after the setup was skipped: ${JSON.stringify([firstRunProxy, firstRunGateway])}`);
    await sleep(250);
  }
  expect(firstRunProxy.port === firstRunPorts.proxy && Number.isInteger(firstRunProxy.pid), JSON.stringify(firstRunProxy));
  const saved = JSON.parse(readFileSync(join(firstRunData, "claude-desktop.json"), "utf8"));
  expect(saved.setupDone === true, "the settings file does not say the setup is done");
  expect(saved.mockUpstream === true && saved.services.proxy.port === firstRunPorts.proxy && saved.privacy.allowCatalogSearch === false, "skipping changed other settings");
  return { proxyPid: firstRunProxy.pid, gatewayPid: firstRunGateway.pid };
});

await check("quitting after the setup stops what it started, with no page errors", async () => {
  expect(firstRunApp, "the fresh-install app did not start");
  const pids = [firstRunProxy?.pid, firstRunGateway?.pid].filter(Number.isInteger);
  const child = firstRunApp.process();
  await firstRunApp.close();
  const end = Date.now() + 15_000;
  const running = () =>
    pids.filter((pid) => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    });
  while (running().length && Date.now() < end) await sleep(100);
  expect(running().length === 0, `still running after quit: ${running().join(", ")}`);
  expect(!(await portOpen(firstRunPorts.proxy)) && !(await portOpen(firstRunPorts.gateway)), "a service port still answers");
  const left = JSON.parse(readFileSync(join(firstRunData, "services", "pids.json"), "utf8"));
  expect(Object.keys(left.services ?? {}).length === 0, `pids.json still lists ${JSON.stringify(left.services)}`);
  expect(child.exitCode === 0, `the app exited with ${child.exitCode}`);
  expect(firstRunErrors.length === 0, firstRunErrors.join("\n"));
  return { stopped: pids, exitCode: child.exitCode };
});

await check("nothing was sent to an outside host or to the environment's HTTP proxy", async () => {
  expect(canaryHits.length === 0, `the canary proxy received: ${canaryHits.join(", ")}`);
  const end = Date.now() + 5_000;
  while (!(existsSync(netlog) && existsSync(firstRunNetlog)) && Date.now() < end) await sleep(100);
  expect(existsSync(netlog) && existsSync(firstRunNetlog), "a network log was not written");
  const text = readFileSync(netlog, "utf8") + readFileSync(firstRunNetlog, "utf8");
  const urls = new Set();
  for (const m of text.matchAll(/"(?:url|original_url|host|proxy_server|server)"\s*:\s*"([^"]{1,2048})"/g)) urls.add(m[1]);
  for (const m of text.matchAll(/\b(?:https?|wss?):\/\/[^\s"'\\]{1,512}/g)) urls.add(m[0]);
  const hostOf = (u) => {
    try {
      return new URL(u.includes("://") ? u : `http://${u}`).hostname;
    } catch {
      return u;
    }
  };
  const external = [...urls].filter((u) => !/^(app|blob|data|file|chrome|devtools|about):/i.test(u)).filter((u) => !["127.0.0.1", "localhost", "[::1]", "::1", ""].includes(hostOf(u)));
  expect(external.length === 0, `outside hosts in the network log: ${external.slice(0, 20).join(", ")}`);
  return { netlogBytes: Buffer.byteLength(text), distinctUrls: urls.size, sample: [...urls].slice(0, 15) };
});

exitCode = 0;
// Keep a copy of the settings the run used next to the results (no secrets: the file has none by design).
copyFileSync(join(data, "claude-desktop.json"), join(out, "claude-desktop.json"));
// The temporary data folders are removed when every check passed and kept for inspection otherwise.
if (checks.every((c) => c.ok)) for (const folder of [data, firstRunData]) rmSync(folder, { recursive: true, force: true });
else console.log(`# data folders kept for inspection: ${data} ${firstRunData}`);
finish(exitCode);
