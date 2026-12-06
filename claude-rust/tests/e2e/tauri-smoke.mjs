/**
 * File: claude-rust/tests/e2e/tauri-smoke.mjs
 * Purpose: End-to-end smoke test of the real claude-rust window on Linux (plan PR 3 "Done when"; it replaced
 *          the removed Electron shell's electron-smoke.mjs). Starts the built app through WebKitWebDriver,
 *          against the real nexus-proxy from target/release in mock-upstream mode, and checks the window, the
 *          bridge, a streamed chat reply, every view, the settings export, native approvals answered with real
 *          key presses, the page's isolation, the CSP, navigation and permission rules, WebKit's page sandbox,
 *          single-instance hand-over, the bundled MCP gateway run with the system Node.js (with the echo MCP server
 *          from claude-ui/tests/support/mcp-echo-server.mjs), owner-only data, and a clean quit by window close
 *          and by SIGTERM. A last launch with fresh data, as on a new install, checks that the first-run wizard
 *          opens, that nothing starts by itself before setup is finished or skipped (plan section 5.5), and that
 *          skipping it starts the services.
 * Inputs: --app <binary> (default target/debug/claude-rust), --services <folder holding nexus-proxy> (default
 *         <repo>/target/release), --out <folder> (default test-output/tauri-smoke), --driver <WebKitWebDriver>.
 *         The MCP gateway bundle must be in `gateway/` beside the binary, where a build without an installer
 *         finds its resources: `node scripts/build-gateway-bundle.mjs claude-rust/target/debug/gateway` from the
 *         repository root, and Node.js 22.13 or newer must be on the caller's PATH. For an installed package give
 *         --resources <folder>, the folder that holds the installed gateway/ (for the .deb and .rpm:
 *         "/usr/lib/NEXUS Desktop"). --bundled-gateway: expect the single-executable gateway/nexus-gateway of a
 *         release build and give the app a PATH without any Node.js (plan section 11.2 step N1).
 *         Needs an X display, a D-Bus session bus, xdotool, xprop, ImageMagick `import` and Python 3:
 *         `xvfb-run -a -s "-screen 0 1440x900x24" dbus-run-session -- node tests/e2e/tauri-smoke.mjs`.
 *         A fresh temporary home and data folder with a pre-written claude-desktop.json are used; its ports, and
 *         the WebDriver's, are free loopback ports between 20000 and 29999, none used twice in a run,
 *         and the app gets an allow-listed environment (display, session bus, locale, temporary folder), never
 *         the caller's own variables. Run it as an ordinary account, not root.
 * Outputs: TAP lines on stdout ("ok N - name"); in --out: results.json, summary.txt, driver.log (WebKitWebDriver
 *          and app output), sockets.json (every socket the app's processes held, sampled every 200 ms),
 *          screens/*.png, and data/ (the settings, service logs and activity log of the run). Exit code 0 when
 *          every check passed, 1 otherwise, 2 when the run could not start or hit the watchdog.
 * Security: test-only code; it is not built into the app.
 *  - Checks the controls of plan section 9.4: no Tauri API or Node.js in the page and frozen prototypes
 *    (CWE-94), the strict CSP header and blocked eval and inline script (CWE-79), no network from the page, not
 *    even to the local services or Tauri's Windows IPC origin (CWE-918), blocked navigation, windows and frames
 *    (CWE-601, CWE-1021), denied web permissions (CWE-250), the method allow-list, payload caps and Tauri's
 *    capability (CWE-749, CWE-400), confirmations whose keyboard default is Cancel (CWE-1188, CWE-451),
 *    WebKit's bubblewrap and seccomp sandbox around the page (NIST SC-39), owner-only data files (CWE-276), a
 *    quit that stops every service the app started, and no program started before the first-run setup is done
 *    (CWE-427, CWE-829).
 *  - Privacy: every proxy variable points at a local canary server; the run fails if anything sends a request
 *    to it, if a process of the app holds a socket to a non-loopback address, or if one listens on a
 *    non-loopback address (NIST SC-7, CWE-359).
 *  - WebKit automation is turned on for this run only, through TAURI_WEBVIEW_AUTOMATION=true in the driver's
 *    environment; the app has no test hook. Native dialogs are answered with real key presses (XTEST).
 *  - Child programs are started with argument arrays, never through a shell (CWE-78); nothing here downloads.
 * Dependencies: Node.js 22 (fetch, node:child_process, node:crypto, node:fs, node:net), WebKitWebDriver from the same
 *   WebKitGTK as the
 *   app (Debian/Ubuntu package webkit2gtk-driver), xdotool, xprop (x11-utils), ImageMagick, Python 3 with
 *   libX11 (./x11_close.py).
 */

import { execFileSync, spawn, spawnSync } from "node:child_process";
import { randomInt } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const crateDir = resolve(here, "..", "..");
const repo = resolve(crateDir, "..");

/* ------------------------------------------------------------------ arguments and preconditions */

/** The value after `--name`, or `fallback`. */
function option(name, fallback) {
  const i = process.argv.indexOf(name);
  return i > 1 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
const appBinary = resolve(option("--app", join(crateDir, "target", "debug", "claude-rust")));
const resourcesDir = resolve(option("--resources", dirname(appBinary)));
// --bundled-gateway: a release build with gateway/nexus-gateway (plan section 11.2 step N1). The app then gets a PATH
// without any Node.js (/usr/bin and /bin only, checked below), and the gateway must run as that program.
const bundledGateway = process.argv.includes("--bundled-gateway");

if (bundledGateway && !existsSync(join(resourcesDir, "gateway", "nexus-gateway"))) cannotStart(`${join(resourcesDir, "gateway", "nexus-gateway")} is missing: build the installer with scripts/package.mjs`);
if (bundledGateway && ["/usr/bin/node", "/bin/node"].some((p) => existsSync(p))) cannotStart("a Node.js is installed in /usr/bin or /bin, so the test could not show that the app needs none");
const servicesDir = resolve(option("--services", join(repo, "target", "release")));
const out = resolve(option("--out", join(crateDir, "test-output", "tauri-smoke")));
const driverProgram = option("--driver", "WebKitWebDriver");

/** Writes one line at once: synchronous, so nothing is lost if the run is killed. */
const say = (line) => writeSync(1, `${line}\n`);
function cannotStart(message) {
  writeSync(2, `${message}\n`);
  process.exit(2);
}

if (process.platform !== "linux") cannotStart("This test drives WebKitGTK through WebKitWebDriver and runs on Linux only.");
if (!process.env.DISPLAY) cannotStart("No X display: run it under xvfb-run (docs/commands/claude-rust.md).");
if (!process.env.DBUS_SESSION_BUS_ADDRESS) cannotStart("No D-Bus session bus: run it under dbus-run-session; the single-instance check needs one.");
if (!existsSync(appBinary)) cannotStart(`The app is missing: ${appBinary}. Build claude-ui (npm run build), then cargo build -p claude-rust.`);
if (!existsSync(join(servicesDir, "nexus-proxy"))) cannotStart(`nexus-proxy is missing in ${servicesDir}: run cargo build --release in the repository root.`);
const tools = {};
for (const [name, args] of [
  // WebKitWebDriver has no --version; --help proves it runs. The WebKitGTK version is read from the app.
  [driverProgram, ["--help"]],
  ["xdotool", ["version"]],
  ["xprop", ["-version"]],
  ["import", ["-version"]],
  ["python3", ["--version"]],
]) {
  const r = spawnSync(name, args, { encoding: "utf8", timeout: 10_000 });
  if (r.error || r.status !== 0) cannotStart(`${name} is needed (${r.error?.message ?? r.stderr.trim()}); see docs/commands/claude-rust.md.`);
  tools[name] = name === driverProgram ? "present (its WebKitGTK version is the app's, see versions.webview)" : `${r.stdout}${r.stderr}`.split("\n")[0].trim();
}
for (const p of [appBinary]) if (p.includes("'")) cannotStart(`Paths with a single quote are not supported: ${p}`);

/* ------------------------------------------------------------------ small helpers */

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
 * A loopback port for a service or the driver: between 20000 and 29999, free right now, outside the kernel's own
 * range where that is known, and never handed out twice in one run.
 * Why not "any free port" (port 0): the kernel picks those from its ephemeral range and may hand the same number
 * out again as soon as it is released, to the next caller here or as the source port of an outgoing connection,
 * before the app has bound it. A run on 2026-11-23 failed that way: the port written into the settings for the
 * proxy was given to the WebDriver a minute later, and the app rightly refused to start the proxy on it.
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

/** True when something accepts connections on the loopback port. */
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

/**
 * Polls `fn` until it returns a truthy value; throws `what` after `ms`.
 * @param what the failure message, or a function that builds it at the moment of the failure (so it can show the
 *             last state the poll saw, not the state from before the wait).
 */
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(typeof what === "function" ? what() : what);
    await sleep(200);
  }
}

/** True while process `pid` exists (signal 0 checks without sending anything). */
function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ check bookkeeping */

const checks = [];
let counter = 0;
/** Runs one named check with a time limit and records the outcome as a TAP line. */
async function check(name, fn, limitMs = 90_000) {
  const startedAt = Date.now();
  const n = ++counter;
  let timer;
  try {
    const detail = await Promise.race([
      fn(),
      new Promise((_, rej) => {
        timer = setTimeout(() => rej(new Error(`timed out after ${limitMs / 1000} s`)), limitMs);
      }),
    ]);
    checks.push({ n, name, ok: true, ms: Date.now() - startedAt, detail: detail ?? null });
    say(`ok ${n} - ${name}`);
  } catch (error) {
    const message = String(error?.message ?? error).slice(0, 4000);
    checks.push({ n, name, ok: false, ms: Date.now() - startedAt, error: message });
    say(`not ok ${n} - ${name}`);
    say(`  # ${message.split("\n").join("\n  # ")}`);
  } finally {
    clearTimeout(timer);
  }
}
function expect(condition, message) {
  if (!condition) throw new Error(message);
}

/* ------------------------------------------------------------------ processes and sockets of the app */

/** pid -> {ppid, comm, start} for every process, from /proc. */
function processTable() {
  const table = new Map();
  for (const name of readdirSync("/proc")) {
    if (!/^\d+$/.test(name)) continue;
    try {
      const stat = readFileSync(`/proc/${name}/stat`, "utf8");
      const close = stat.lastIndexOf(")");
      const fields = stat.slice(close + 2).split(" ");
      table.set(Number(name), { ppid: Number(fields[1]), comm: stat.slice(stat.indexOf("(") + 1, close), start: fields[19] });
    } catch {
      // the process ended while the table was read
    }
  }
  return table;
}

/** The given pids and all their descendants. */
function descendants(table, roots) {
  const children = new Map();
  for (const [pid, p] of table) {
    if (!children.has(p.ppid)) children.set(p.ppid, []);
    children.get(p.ppid).push(pid);
  }
  const seen = new Set();
  const queue = roots.filter((r) => table.has(r));
  while (queue.length) {
    const pid = queue.pop();
    if (seen.has(pid)) continue;
    seen.add(pid);
    for (const c of children.get(pid) ?? []) queue.push(c);
  }
  return seen;
}

/** Decodes an address of /proc/net/{tcp,udp}{,6}: 32-bit words in host (little-endian) order. */
function decodeAddress(text) {
  const [hex, portHex] = text.split(":");
  const bytes = [];
  for (let w = 0; w < hex.length; w += 8) {
    const word = hex.slice(w, w + 8);
    for (let b = 6; b >= 0; b -= 2) bytes.push(Number.parseInt(word.slice(b, b + 2), 16));
  }
  const port = Number.parseInt(portHex, 16);
  const unspecified = bytes.every((b) => b === 0);
  const mapped = bytes.length === 16 && bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 255 && bytes[11] === 255;
  const v4 = bytes.length === 4 ? bytes : mapped ? bytes.slice(12) : null;
  const loopback = v4 ? v4[0] === 127 : bytes.slice(0, 15).every((b) => b === 0) && bytes[15] === 1;
  const ip = v4 ? v4.join(".") : bytes.map((b) => b.toString(16).padStart(2, "0")).join("").replace(/(.{4})(?!$)/g, "$1:");
  return { text: `${ip}:${port}`, port, unspecified, loopback };
}

const TCP_STATES = { "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "0A": "LISTEN" };
const watchedRoots = new Set();
const sockets = new Map();
const processesSeen = new Map();

/** Records every socket held by a process of the app (the driver's and the app's process trees). */
function sampleSockets() {
  const table = processTable();
  const owners = new Map();
  for (const pid of descendants(table, [...watchedRoots])) {
    const p = table.get(pid);
    processesSeen.set(pid, { comm: p.comm, start: p.start });
    let fds = [];
    try {
      fds = readdirSync(`/proc/${pid}/fd`);
    } catch {
      continue;
    }
    for (const fd of fds) {
      try {
        const m = /^socket:\[(\d+)\]$/.exec(readlinkSync(`/proc/${pid}/fd/${fd}`));
        if (m) owners.set(m[1], p.comm);
      } catch {
        // the descriptor closed
      }
    }
  }
  for (const proto of ["tcp", "tcp6", "udp", "udp6"]) {
    let text = "";
    try {
      text = readFileSync(`/proc/net/${proto}`, "utf8");
    } catch {
      continue;
    }
    for (const line of text.split("\n").slice(1)) {
      const f = line.trim().split(/\s+/);
      if (f.length < 10 || !owners.has(f[9])) continue;
      const local = decodeAddress(f[1]);
      const remote = decodeAddress(f[2]);
      const state = proto.startsWith("tcp") ? (TCP_STATES[f[3]] ?? f[3]) : remote.unspecified ? "UNCONNECTED" : "CONNECTED";
      const key = `${proto} ${local.text} ${remote.text} ${state} ${owners.get(f[9])}`;
      if (sockets.has(key)) continue;
      const outside = !remote.unspecified && !remote.loopback;
      const listensOutside = (state === "LISTEN" || state === "UNCONNECTED") && !local.loopback;
      sockets.set(key, { proto, local: local.text, remote: remote.text, state, process: owners.get(f[9]), outside, listensOutside });
    }
  }
}

/* ------------------------------------------------------------------ the run: folders, settings, canary */

const started = Date.now();
mkdirSync(join(out, "screens"), { recursive: true });
mkdirSync(join(out, "data"), { recursive: true });
const work = mkdtempSync(join(tmpdir(), "nexus-tauri-e2e-"));
const home = join(work, "home");
const data = join(work, "data");
const downloads = join(home, "Downloads");
const exitFile = join(work, "app-exit-code");
mkdirSync(join(home, ".config"), { recursive: true, mode: 0o700 });
mkdirSync(downloads, { mode: 0o700 });
mkdirSync(data, { mode: 0o700 });
// The Downloads folder WebKit and Tauri resolve through the XDG user directories.
writeFileSync(join(home, ".config", "user-dirs.dirs"), 'XDG_DOWNLOAD_DIR="$HOME/Downloads"\n', { mode: 0o600 });

// --real-model <name> --ollama-port <port> (W6 real chat): a real runtime already listens on <port> as the app's
// "Ollama", the proxy talks to it instead of the mock upstream, and the chat check uses <name> with long timeouts.
const realModel = option("--real-model", "");
// --reference-mcp <folder>: the official filesystem and memory MCP servers (installed there with
// `npm install --ignore-scripts @modelcontextprotocol/server-filesystem @modelcontextprotocol/server-memory`) run
// behind the app's own gateway instead of the echo fixture.
const referenceMcp = option("--reference-mcp", "");
const referenceFsRoot = referenceMcp ? mkdtempSync(join(tmpdir(), "nexus-ref-fs-")) : "";
const realOllamaPort = Number(option("--ollama-port", "0"));
if (realModel && !(realOllamaPort > 0)) cannotStart("--real-model needs --ollama-port, the port of the running runtime");
const ports = { proxy: await freePort(), runtime: await freePort(), gateway: await freePort(), ollama: realOllamaPort || (await freePort()) };
const echoServer = join(repo, "claude-ui", "tests", "support", "mcp-echo-server.mjs");
if (!existsSync(join(resourcesDir, "gateway", "gateway.js"))) {
  console.error(`${join(resourcesDir, "gateway", "gateway.js")} is missing: node scripts/build-gateway-bundle.mjs ${join(resourcesDir, "gateway")}`);
  process.exit(2);
}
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
        mockUpstream: !realModel,
        setupDone,
        modelRoots: [],
        appearance: { theme: "system", density: "comfortable", reduceMotion: true },
        chat: { defaultModel: "", temperature: 0.7, showReceipts: true, keepHistory: true },
        privacy: { allowCatalogSearch: false, allowUpdateChecks: false },
        shortcuts: { quickAsk: null },
        // The echo fixture: the gateway runs it with this test's Node.js and allows its one read-only tool.
        mcp: referenceMcp
          ? {
              servers: [
                { name: "fs", type: "stdio", command: process.execPath, args: [join(referenceMcp, "node_modules/@modelcontextprotocol/server-filesystem/dist/index.js"), referenceFsRoot], env: {} },
                { name: "mem", type: "stdio", command: process.execPath, args: [join(referenceMcp, "node_modules/@modelcontextprotocol/server-memory/dist/index.js")], env: { MEMORY_FILE_PATH: join(referenceFsRoot, "memory.jsonl") } },
              ],
              allowedTools: ["fs:read_file", "fs:list_directory", "fs:write_file", "mem:read_graph", "mem:create_entities"],
              toolPolicies: { "fs:read_file": "readonly", "fs:list_directory": "readonly", "fs:write_file": "write", "mem:read_graph": "readonly", "mem:create_entities": "write" },
            }
          : {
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

// The app must not depend on, or be changed by, the test machine's own settings, so it gets an allow-listed
// environment: the display and session bus of this run, the locale, and a fresh home. Everything else the caller
// had (font and data folder lists, CA bundle overrides, tokens, an inspector or sandbox switch) is left out, so a
// run gives the same result on every machine and nothing personal reaches the app (CWE-15, CWE-526). Found when
// the test first ran as an ordinary account through `su`: the caller's XDG_DATA_DIRS named a folder that account
// cannot read, and WebKit's sandbox refused to start (fail closed), 2026-11-23.
const KEEP_ENV = /^(DISPLAY|XAUTHORITY|DBUS_SESSION_BUS_ADDRESS|LANG|LANGUAGE|LC_[A-Z]+|TZ|TMPDIR)$/;
const env = {};
for (const [k, v] of Object.entries(process.env)) if (KEEP_ENV.test(k) && v !== undefined) env[k] = v;
Object.assign(env, { HOME: home, GDK_BACKEND: "x11", PATH: bundledGateway ? `${servicesDir}:/usr/bin:/bin` : `${servicesDir}:${process.env.PATH ?? "/usr/bin:/bin"}` });
// The driver and the app's remote inspector talk over loopback HTTP, which libsoup would otherwise send to the
// proxy too, so loopback is exempt (as it is in every desktop's default settings); everything else goes to the
// canary. Sockets to non-loopback addresses are checked separately, from /proc (last check).
const driverEnv = { ...env, TAURI_WEBVIEW_AUTOMATION: "true" };
const loopback = "127.0.0.1,localhost,::1";
const proxyVars = { HTTP_PROXY: canaryUrl, HTTPS_PROXY: canaryUrl, ALL_PROXY: canaryUrl, http_proxy: canaryUrl, https_proxy: canaryUrl, all_proxy: canaryUrl, NO_PROXY: loopback, no_proxy: loopback };
Object.assign(env, proxyVars);

// WebKitWebDriver starts the "browser" itself; this wrapper gives the app the canary proxy settings, starts it and
// records its exit code. Every value written into it is a fixed name, a loopback URL or a checked path.
const launcher = join(work, "launch-app.sh");
writeFileSync(
  launcher,
  [
    "#!/bin/sh",
    "# Test-only: starts the app for WebKitWebDriver and records its exit code.",
    ...Object.entries(proxyVars).map(([k, v]) => `export ${k}='${v}'`),
    `'${appBinary}' "$@"`,
    `echo $? > '${exitFile}'`,
    "",
  ].join("\n"),
  { mode: 0o700 },
);

/* ------------------------------------------------------------------ watchdog and the end of the run */

const driverLog = [];
let driver;
let secondApp;
let termApp;
// --friction adds the 120 s approval expiry check and a burst of answered dialogs, so it gets 300 s more;
// --real-model waits for slow CPU replies.
const watchdogMs = realModel ? 1_800_000 : process.argv.includes("--friction") ? 600_000 : 300_000;
const watchdog = setTimeout(() => {
  say(`# watchdog: the smoke test took longer than ${watchdogMs / 1000} s`);
  finish(2);
}, watchdogMs);
const sampler = setInterval(() => {
  try {
    sampleSockets();
  } catch {
    // sampling is best effort; the final check reports what was seen
  }
}, 200);

let finished = false;
function finish(code) {
  if (finished) return;
  finished = true;
  clearTimeout(watchdog);
  clearInterval(sampler);
  canary.close();
  // Stop whatever is still running from this run (only processes seen in its trees, matched by start time).
  const table = processTable();
  for (const [pid, p] of processesSeen) {
    if (pid !== process.pid && table.get(pid)?.start === p.start) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // already gone
      }
    }
  }
  for (const child of [driver, secondApp, termApp]) child?.kill("SIGKILL");
  const passed = checks.filter((c) => c.ok).length;
  const failed = checks.length - passed;
  const result = { startedAt: new Date(started).toISOString(), durationMs: Date.now() - started, app: appBinary, tools, ports, passed, failed, checks, canaryHits };
  writeFileSync(join(out, "results.json"), `${JSON.stringify(result, null, 2)}\n`);
  writeFileSync(join(out, "driver.log"), driverLog.join(""));
  writeFileSync(join(out, "sockets.json"), `${JSON.stringify({ sockets: [...sockets.values()], processes: [...new Set([...processesSeen.values()].map((p) => p.comm))].sort() }, null, 2)}\n`);
  writeFileSync(
    join(out, "summary.txt"),
    [`NEXUS Desktop (Tauri) end-to-end smoke test`, `app ${appBinary}`, `driver ${tools[driverProgram]}`, `passed ${passed}, failed ${failed}`, ...checks.map((c) => `${c.ok ? "PASS" : "FAIL"} ${c.n}. ${c.name}${c.ok ? "" : ` — ${c.error.split("\n")[0]}`}`), ""].join("\n"),
  );
  say(`1..${checks.length}`);
  say(`# tests ${checks.length}`);
  say(`# pass ${passed}`);
  say(`# fail ${failed}`);
  // The temporary folders are removed when every check passed and kept for inspection otherwise.
  if (code === 0 && failed === 0) rmSync(work, { recursive: true, force: true });
  else say(`# temporary folder kept for inspection: ${work}`);
  process.exit(code === 0 && failed === 0 ? 0 : code === 2 ? 2 : 1);
}

/* ------------------------------------------------------------------ WebDriver */

/** Starts WebKitWebDriver on a free loopback port and points the client below at it. */
async function startDriver() {
  const driverPort = await freePort();
  driver = spawn(driverProgram, [`--port=${driverPort}`, "--host=127.0.0.1"], {
    // SECURITY: automation is allowed for this run only, through the driver's environment.
    env: driverEnv,
    stdio: ["ignore", "pipe", "pipe"],
  });
  driver.stdout.on("data", (c) => driverLog.push(c.toString("utf8")));
  driver.stderr.on("data", (c) => driverLog.push(c.toString("utf8")));
  watchedRoots.add(driver.pid);
  wd.base = `http://127.0.0.1:${driverPort}`;
  wd.id = null;
}

/** A minimal W3C WebDriver client over fetch. */
const wd = {
  base: "",
  id: null,
  async send(method, path, body, timeoutMs = 90_000) {
    const res = await fetch(this.base + path, {
      method,
      headers: body === undefined ? undefined : { "content-type": "application/json; charset=utf-8" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      // not JSON; reported below
    }
    if (!res.ok) throw new Error(`WebDriver ${method} ${path}: HTTP ${res.status} ${json?.value?.error ?? ""} ${json?.value?.message ?? text.slice(0, 300)}`);
    return json?.value;
  },
  at(p) {
    return `/session/${this.id}${p}`;
  },
  exec(script, args = []) {
    return this.send("POST", this.at("/execute/sync"), { script, args });
  },
  execAsync(script, args = []) {
    return this.send("POST", this.at("/execute/async"), { script, args });
  },
  async find(xpath) {
    const v = await this.send("POST", this.at("/element"), { using: "xpath", value: xpath });
    return Object.values(v)[0];
  },
  /** Clicks the element at `xpath` with WebDriver's own input events, waiting up to `ms` for it to appear. */
  async click(xpath, ms = 10_000) {
    const element = await waitFor(() => this.find(xpath).catch(() => null), ms, `no element at ${xpath}`);
    await this.send("POST", this.at(`/element/${element}/click`), {});
  },
  async screenshot(name) {
    const png = await this.send("GET", this.at("/screenshot"));
    writeFileSync(join(out, "screens", name), Buffer.from(png, "base64"));
  },
};

/** Starts the app with data folder `folder` in a new WebDriver session (the driver must be up). */
async function startSession(folder) {
  await waitFor(async () => (await wd.send("GET", "/status", undefined, 2_000).catch(() => null))?.ready, 15_000, "WebKitWebDriver did not start");
  const session = await wd.send(
    "POST",
    "/session",
    {
      capabilities: {
        alwaysMatch: {
          "webkitgtk:browserOptions": { binary: launcher, args: [`--nexus-data-dir=${folder}`] },
          timeouts: { script: 60_000, pageLoad: 60_000, implicit: 0 },
        },
      },
    },
    120_000,
  );
  wd.id = session.sessionId;
  return session;
}

try {
  await startDriver();
  const session = await startSession(data);
  tools.session = { browserName: session.capabilities?.browserName, browserVersion: session.capabilities?.browserVersion };
} catch (error) {
  say(`# the app did not start under WebKitWebDriver: ${error?.message ?? error}`);
  finish(2);
}

/** Calls the bridge from the page; returns `{ value }` or `{ error }` instead of throwing. */
const call = (method, payload = null) =>
  wd.execAsync(
    `const [m, p, done] = arguments;
     window.__TAURI_INTERNALS__.invoke("bridge_call", { method: m, payload: p })
       .then((v) => done({ value: v }), (e) => done({ error: typeof e === "string" ? e : String(e && e.message !== undefined ? e.message : e) }));`,
    [method, payload],
  );
/** Calls any Tauri command from the page, as a hostile page could. */
const invokeRaw = (cmd, args) =>
  wd.execAsync(
    `const [c, a, done] = arguments;
     window.__TAURI_INTERNALS__.invoke(c, a)
       .then((v) => done({ value: v === undefined ? null : v }), (e) => done({ error: typeof e === "string" ? e : String(e && e.message !== undefined ? e.message : e) }));`,
    [cmd, args],
  );
/** Starts a bridge call without waiting (it may wait for a dialog); `pending()` reads its answer later. */
const startPending = (method, payload) =>
  wd.exec(
    `const [m, p] = arguments;
     window.__e2ePending = null;
     window.__TAURI_INTERNALS__.invoke("bridge_call", { method: m, payload: p })
       .then((v) => { window.__e2ePending = { value: v }; }, (e) => { window.__e2ePending = { error: String(e) }; });
     return true;`,
    [method, payload],
  );
const pending = () => wd.exec("return window.__e2ePending;");
/** Errors, rejections and CSP violations the page reported since the collector was installed. */
const pageErrors = async () => (await wd.exec("return window.__e2e ? window.__e2e.errors.slice() : null;")) ?? [];
/** Installs the collector that `pageErrors` reads: errors, rejections, CSP violations and console.error. */
const collectPageErrors = () =>
  wd.exec(`
    if (!window.__e2e) {
      const errors = [];
      window.__e2e = { errors };
      window.addEventListener("error", (e) => errors.push("error: " + (e.message || e.type)));
      window.addEventListener("unhandledrejection", (e) => errors.push("unhandledrejection: " + String(e.reason)));
      document.addEventListener("securitypolicyviolation", (e) => errors.push("csp: " + e.effectiveDirective + " " + e.blockedURI));
      const original = console.error.bind(console);
      console.error = (...a) => { errors.push("console.error: " + a.map(String).join(" ")); original(...a); };
    }
    return true;`);

/* ------------------------------------------------------------------ X11: windows and keys */

const xdotool = (args) => execFileSync("xdotool", args, { encoding: "utf8", timeout: 15_000, stdio: ["ignore", "pipe", "pipe"] }).trim();
/** The visible top-level windows as {id, name}. */
function visibleWindows() {
  let ids = [];
  try {
    ids = xdotool(["search", "--onlyvisible", "--name", "."]).split("\n").filter(Boolean);
  } catch {
    return []; // xdotool exits 1 when nothing matches
  }
  return ids.map((id) => {
    let name = "";
    try {
      name = xdotool(["getwindowname", id]);
    } catch {
      // the window closed
    }
    return { id, name };
  });
}
/** One X property of a window, as xprop prints it. */
const xprop = (id, property) => execFileSync("xprop", ["-id", id, property], { encoding: "utf8", timeout: 10_000 }).trim();
/** Presses one key in window `id` with a real (XTEST) key event. */
async function press(id, key) {
  xdotool(["windowfocus", id]);
  await sleep(250);
  xdotool(["key", key]);
}
/** Saves a picture of the whole X screen (the window and any dialog over it). */
const screenPicture = (name) => execFileSync("import", ["-window", "root", join(out, "screens", name)], { timeout: 20_000 });
let mainWindow = null;
/** Waits for a new visible window other than the app window and the ones in `before`. */
const waitForDialog = (before, ms = 15_000) =>
  waitFor(() => visibleWindows().find((w) => w.id !== mainWindow && !before.has(w.id)), ms, "no dialog window appeared");

/* ------------------------------------------------------------------ checks: the window and isolation */

await check("the window shows the shared UI from tauri://localhost", async () => {
  await waitFor(() => wd.exec(`return !!document.querySelector('nav[aria-label="Main"]') && !!document.querySelector("main#main");`), 60_000, "the UI did not render");
  const url = await wd.send("GET", wd.at("/url"));
  const title = await wd.send("GET", wd.at("/title"));
  expect(/^tauri:\/\/localhost\/?$/.test(url), `unexpected URL ${url}`);
  expect(title === "NEXUS Desktop", `unexpected title ${title}`);
  // Catch errors, rejections and CSP violations from here on.
  await collectPageErrors();
  const windows = await waitFor(() => {
    const named = visibleWindows().filter((w) => w.name === "NEXUS Desktop");
    return named.length === 1 ? named : null;
  }, 15_000, "the app window is not visible on the X screen");
  mainWindow = windows[0].id;
  const handles = await wd.send("GET", wd.at("/window/handles"));
  expect(handles.length === 1, `browsing contexts: ${handles.length}`);
  await wd.screenshot("01-start.png");
  return { url, title, xWindow: mainWindow };
});

await check("the page has no Tauri API, no Node.js and frozen prototypes", async () => {
  const r = await wd.exec(`return {
    tauri: typeof window.__TAURI__, internals: typeof window.__TAURI_INTERNALS__,
    require: typeof globalThis.require, process: typeof globalThis.process, module: typeof globalThis.module, Buffer: typeof globalThis.Buffer,
    objectFrozen: Object.isFrozen(Object.prototype),
    tamper: (() => { try { Object.prototype.__e2e = 1; return Object.prototype.__e2e === 1 ? "changed" : "ignored"; } catch (e) { return "refused"; } })(),
  };`);
  expect(r.tauri === "undefined", "window.__TAURI__ is exposed (withGlobalTauri must stay false)");
  expect(r.internals === "object", "Tauri's IPC object is missing");
  expect(r.require === "undefined" && r.process === "undefined" && r.module === "undefined" && r.Buffer === "undefined", JSON.stringify(r));
  expect(r.objectFrozen === true && r.tamper !== "changed", `Object.prototype can be changed: ${JSON.stringify(r)}`);
  return r;
});

await check("tauri:// responses carry the strict CSP and the security headers", async () => {
  const r = await wd.execAsync(`const done = arguments[0];
    fetch(location.href).then((res) => { const h = {}; res.headers.forEach((v, k) => { h[k] = v; }); done({ status: res.status, headers: h }); }, (e) => done({ error: String(e) }));`);
  const h = r.headers ?? {};
  const csp = h["content-security-policy"] ?? "";
  const directives = Object.fromEntries(csp.split(";").map((d) => d.trim()).filter(Boolean).map((d) => [d.split(/\s+/)[0], d.split(/\s+/).slice(1)]));
  expect(r.status === 200, JSON.stringify(r).slice(0, 300));
  expect(JSON.stringify(directives["default-src"]) === `["'self'"]` && directives["object-src"]?.[0] === "'none'" && directives["frame-ancestors"]?.[0] === "'none'" && directives["frame-src"]?.[0] === "'none'", `CSP: ${csp}`);
  // Tauri adds hashes of its own scripts; nothing may loosen script-src.
  expect(directives["script-src"]?.[0] === "'self'" && directives["script-src"].slice(1).every((s) => /^'sha256-[A-Za-z0-9+/=]+'$/.test(s)), `script-src: ${directives["script-src"]}`);
  expect(JSON.stringify(directives["connect-src"]) === `["'self'","ipc:"]`, `connect-src (no http://ipc.localhost outside Windows): ${directives["connect-src"]}`);
  expect(h["x-content-type-options"] === "nosniff" && h["cross-origin-opener-policy"] === "same-origin" && h["cross-origin-resource-policy"] === "same-origin", JSON.stringify(h));
  expect(/camera=\(\)/.test(h["permissions-policy"] ?? "") && /microphone=\(self\)/.test(h["permissions-policy"] ?? ""), `Permissions-Policy: ${h["permissions-policy"]}`);
  return { connectSrc: directives["connect-src"], scriptHashes: directives["script-src"].length - 1, permissionsPolicy: h["permissions-policy"] };
});

/** WebKit's page processes under `root`, with their sandbox state from /proc. */
function pageProcesses(root) {
  const table = processTable();
  const own = { pid: readlinkSync("/proc/self/ns/pid"), net: readlinkSync("/proc/self/ns/net") };
  return [...descendants(table, [root])]
    .filter((pid) => table.get(pid)?.comm === "WebKitWebProces")
    .map((pid) => {
      const status = readFileSync(`/proc/${pid}/status`, "utf8");
      return {
        pid,
        seccomp: /^Seccomp:\s*(\d)/m.exec(status)?.[1],
        noNewPrivs: /^NoNewPrivs:\s*(\d)/m.exec(status)?.[1],
        ownPidNs: readlinkSync(`/proc/${pid}/ns/pid`) !== own.pid,
        ownNetNs: readlinkSync(`/proc/${pid}/ns/net`) !== own.net,
      };
    });
}

await check("the page runs in WebKit's sandbox (bubblewrap, seccomp, no new privileges)", async () => {
  const web = pageProcesses(driver.pid);
  expect(web.length > 0, "no WebKitWebProcess found under the app");
  // Under automation WebKit's remote inspector is on and the page process keeps the host network namespace;
  // the network namespace is checked in the run without automation (check "started without automation").
  const bad = web.filter((w) => !(w.seccomp === "2" && w.noNewPrivs === "1" && w.ownPidNs));
  expect(bad.length === 0, `page processes outside the sandbox: ${JSON.stringify(bad)}`);
  // The support bundle lists the component versions and the sandbox state.
  const bundle = await call("app.diagnostics");
  expect(bundle.value?.ok === true && typeof bundle.value.path === "string", JSON.stringify(bundle));
  const text = readFileSync(bundle.value.path, "utf8");
  const versions = JSON.parse(text).versions ?? {};
  expect(/^on/.test(versions.webviewSandbox ?? ""), `the support bundle says: ${versions.webviewSandbox}`);
  return { webProcesses: web, versions, bundleMode: (statSync(bundle.value.path).mode & 0o777).toString(8) };
});

/* ------------------------------------------------------------------ checks: services, bridge, chat */

let proxyStatus = null;
await check("the app starts nexus-proxy on its own port and reports it running", async () => {
  await waitFor(async () => {
    const r = await call("services.list");
    proxyStatus = r.value?.find?.((s) => s.id === "proxy") ?? null;
    return proxyStatus?.state === "running";
  }, 45_000, () => `the proxy did not reach "running": ${JSON.stringify(proxyStatus)}`);
  expect(proxyStatus.port === ports.proxy && proxyStatus.managed === true && Number.isInteger(proxyStatus.pid), JSON.stringify(proxyStatus));
  return { port: proxyStatus.port, pid: proxyStatus.pid, version: proxyStatus.version };
});

let gatewayStatus = null;
await check(bundledGateway ? "the bundled single-executable MCP gateway runs without any Node.js on PATH and answers on loopback" : "the bundled MCP gateway runs with the system Node.js and answers on loopback", async () => {
  await waitFor(async () => {
    const r = await call("services.list");
    gatewayStatus = r.value?.find?.((s) => s.id === "gateway") ?? null;
    if (["crashed", "unavailable"].includes(gatewayStatus?.state)) throw new Error(`the gateway is ${gatewayStatus.state}: ${gatewayStatus.lastError}`);
    return gatewayStatus?.state === "running";
  }, 45_000, () => `the gateway did not reach "running": ${JSON.stringify(gatewayStatus)}`);
  expect(gatewayStatus.port === ports.gateway && gatewayStatus.managed === true && Number.isInteger(gatewayStatus.pid), JSON.stringify(gatewayStatus));
  // Its health route needs no token; everything else does, and the token never leaves the app.
  const health = await fetch(`http://127.0.0.1:${ports.gateway}/health`).then((r) => r.json());
  expect(health?.status === "ok" && health?.service === "nexus-mcp-gateway", JSON.stringify(health));
  const tools = await fetch(`http://127.0.0.1:${ports.gateway}/v1/tools`);
  expect(tools.status === 401, `the tool list answered ${tools.status} without a token`);
  const log = await call("services.logs", { id: "gateway" });
  const text = JSON.stringify(log.value ?? log.error);
  expect(/listening on 127\.0\.0\.1:/.test(text) && (referenceMcp ? /2 configured server/ : /1 configured server/).test(text), "the gateway log does not show the configured servers");
  const exe = readlinkSync(`/proc/${gatewayStatus.pid}/exe`);
  if (bundledGateway) expect(exe === join(resourcesDir, "gateway", "nexus-gateway"), `the gateway runs as ${exe}, not the bundled program`);
  else expect(/node/.test(exe), `the gateway runs as ${exe}, not Node.js`);
  return { port: gatewayStatus.port, pid: gatewayStatus.pid, exe, unauthenticatedTools: tools.status };
});

await check("a proxy call goes through the bridge to the running proxy", async () => {
  const r = await call("proxy.call", { action: "health", body: null });
  expect(r.value?.ok === true, JSON.stringify(r).slice(0, 500));
  return { data: r.value.data };
});

await check("a chat reply streams from the real proxy (mock upstream) as meta, deltas and done", async () => {
  const r = await wd.execAsync(`const [model, waitMs, done] = arguments;
    (async () => {
      const I = window.__TAURI_INTERNALS__;
      const events = [];
      let finish;
      const finished = new Promise((res) => { finish = res; });
      const handler = I.transformCallback((e) => {
        const ev = e && e.payload;
        if (ev && ev.type === "chat") { events.push(ev.event); if (ev.event.type === "done" || ev.event.type === "error") finish(); }
      });
      const eventId = await I.invoke("plugin:event|listen", { event: "nexus://event", target: { kind: "Any" }, handler });
      const start = await I.invoke("bridge_call", { method: "chat.start", payload: { model, messages: [{ role: "user", content: "Say hello in five words." }] } });
      if (start && start.ok) await Promise.race([finished, new Promise((res) => setTimeout(res, waitMs))]);
      await I.invoke("plugin:event|unlisten", { event: "nexus://event", eventId });
      return { start, events: events.filter((e) => start && e.streamId === start.streamId) };
    })().then(done, (e) => done({ error: String(e) }));`, [realModel || "llama3.2", realModel ? 600_000 : 30_000]);
  expect(r.start?.ok === true, JSON.stringify(r).slice(0, 500));
  const types = r.events.map((e) => e.type);
  expect(types[0] === "meta", `first event ${types[0]}`);
  expect(types.includes("delta"), `no delta: ${types.join(",")}`);
  expect(types.at(-1) === "done", `last event ${types.at(-1)}: ${JSON.stringify(r.events.at(-1))}`);
  const text = r.events.filter((e) => e.type === "delta").map((e) => e.content).join("");
  return { types: [...new Set(types)], deltas: types.filter((t) => t === "delta").length, text: text.slice(0, 200) };
}, realModel ? 700_000 : 90_000);

/* ------------------------------------------------------------------ test setup: Offline Mode off (--offline-off) */
// Runs that need downloads or other network-dependent actions start with Offline Mode off. This goes through the
// app's own path (the runtime's offlineSet behind its native question, answered with real key presses), never a
// back door: the shipped default stays on.
if (process.argv.includes("--offline-off")) {
  await check("test setup: the runtime starts and Offline Mode is turned off through the app's own confirmed switch", async () => {
    await call("services.start", { id: "runtime" });
    await waitFor(async () => (await call("services.list")).value?.find?.((x) => x.id === "runtime")?.state === "running", 60_000, "the runtime did not start");
    const before = new Set(visibleWindows().map((w) => w.id));
    await startPending("runtime.call", { action: "offlineSet", body: { offline_mode: false, allow_lan_p2p: false } });
    const dialog = await waitForDialog(before);
    await press(dialog.id, "Tab");
    await press(dialog.id, "Return");
    const answer = await waitFor(pending, 20_000, "no answer to the Offline Mode question");
    expect(answer.value?.ok === true, `offlineSet: ${JSON.stringify(answer).slice(0, 300)}`);
    const state = await call("runtime.call", { action: "offlineGet", body: null });
    expect(state.value?.data?.offline_mode === false, `offlineGet: ${JSON.stringify(state).slice(0, 300)}`);
    return { offline_mode: false };
  });
}

/* ------------------------------------------------------------------ checks: MCP tools through the app's gateway (--reference-mcp) */
if (referenceMcp) {
  writeFileSync(join(referenceFsRoot, "hello.txt"), "hello from the reference filesystem server\n");
  /** Asks one sensitive question and answers it with `keys`; returns the call's answer. */
  async function askOnce(method, payload, keys) {
    const before = new Set(visibleWindows().map((w) => w.id));
    await startPending(method, payload);
    const dialog = await waitForDialog(before);
    for (const key of keys) await press(dialog.id, key);
    const answer = await waitFor(pending, 30_000, `no answer after ${keys.join(",")}`);
    await waitFor(() => !visibleWindows().some((w) => w.id === dialog.id), 8_000, "the question stayed open");
    return answer.value ?? { error: answer.error };
  }
  const toolText = (r) => JSON.stringify(r?.data ?? r).slice(0, 600);

  await check("MCP: the app's gateway lists the reference filesystem and memory tools", async () => {
    const r = await waitFor(async () => {
      const x = await call("proxy.call", { action: "toolsList", body: null });
      const names = JSON.stringify(x.value?.data ?? "");
      return names.includes("fs:read_file") && names.includes("mem:read_graph") ? x.value : null;
    }, 60_000, "the tool list never showed fs:read_file and mem:read_graph");
    return { bytes: JSON.stringify(r.data).length };
  });

  await check("MCP: a read-only tool asks once; declining runs nothing, allowing returns the file's text", async () => {
    const args = { path: join(referenceFsRoot, "hello.txt") };
    const declined = await askOnce("proxy.call", { action: "toolsExecute", body: { tool_name: "fs:read_file", args } }, ["Escape"]);
    expect(declined.declined === true, `decline: ${JSON.stringify(declined).slice(0, 300)}`);
    const allowed = await askOnce("proxy.call", { action: "toolsExecute", body: { tool_name: "fs:read_file", args } }, ["Tab", "Return"]);
    expect(allowed.ok === true && toolText(allowed).includes("hello from the reference filesystem server"), `allow: ${toolText(allowed)}`);
    return { text: toolText(allowed).slice(0, 200) };
  });

  await check("MCP: a write tool asks, and an approved write changes the file; a declined one does not", async () => {
    const file = join(referenceFsRoot, "written.txt");
    const body = { tool_name: "fs:write_file", args: { path: file, content: "written through the desktop app\n" } };
    const declined = await askOnce("proxy.call", { action: "toolsExecute", body }, ["Escape"]);
    expect(declined.declined === true && !existsSync(file), `decline: ${JSON.stringify(declined).slice(0, 300)}`);
    const allowed = await askOnce("proxy.call", { action: "toolsExecute", body }, ["Tab", "Return"]);
    expect(allowed.ok === true && existsSync(file) && readFileSync(file, "utf8") === "written through the desktop app\n", `allow: ${toolText(allowed)}; file exists: ${existsSync(file)}`);
    return { written: true };
  });

  await check("MCP: the memory server stores an entity and reads it back through the gateway", async () => {
    const create = await askOnce("proxy.call", { action: "toolsExecute", body: { tool_name: "mem:create_entities", args: { entities: [{ name: "w6-friction", entityType: "test", observations: ["asked through the desktop app"] }] } } }, ["Tab", "Return"]);
    expect(create.ok === true, `create: ${toolText(create)}`);
    const graph = await askOnce("proxy.call", { action: "toolsExecute", body: { tool_name: "mem:read_graph", args: {} } }, ["Tab", "Return"]);
    expect(graph.ok === true && toolText(graph).includes("w6-friction"), `graph: ${toolText(graph)}`);
    return { entity: "w6-friction" };
  });

  await check("MCP: a tool outside the allowed list is refused", async () => {
    const r = await askOnce("proxy.call", { action: "toolsExecute", body: { tool_name: "fs:delete_everything", args: {} } }, ["Tab", "Return"]);
    expect(r.ok === false || r.error, `a tool that is not allowed ran: ${toolText(r)}`);
    return { refused: String(r.error ?? "").slice(0, 160) };
  });
}

/* ------------------------------------------------------------------ checks: real model chat in the window (--real-model) */
if (realModel) {
  /** Types `text` into the Chat view's composer and presses Enter, as the page's own handlers see it. */
  const sendFromComposer = (text) =>
    wd.exec(
      `const [t] = arguments;
       const box = document.querySelector('textarea[aria-label="Message"]');
       const set = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
       box.focus(); set.call(box, t); box.dispatchEvent(new Event("input", { bubbles: true }));
       box.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", bubbles: true, cancelable: true }));
       return true;`,
      [text],
    );
  const assistantTurns = () => wd.exec(`return [...document.querySelectorAll('article[aria-label="Assistant"]')].map((a) => ({ text: a.innerText, writing: !!a.querySelector('[aria-label="Writing"]') }));`);

  await check(`real chat: the Chat view lists ${realModel}, a typed message streams a real reply, and a second message continues the conversation`, async () => {
    await wd.click(`//nav[@aria-label='Main']//button[.//span[contains(@class,'nav-label') and normalize-space()='Chat']]`);
    await waitFor(() => wd.exec(`return !!document.querySelector('textarea[aria-label="Message"]');`), 20_000, "the composer did not show");
    const options = await waitFor(async () => {
      const o = await wd.exec(`return [...document.querySelectorAll('select[aria-label="Model"] option')].map((o) => o.value);`);
      return o.includes(realModel) ? o : null;
    }, 60_000, () => `the Model list never showed ${realModel}`);
    await wd.exec(`const sel = document.querySelector('select[aria-label="Model"]'); sel.value = arguments[0]; sel.dispatchEvent(new Event("change", { bubbles: true })); return true;`, [realModel]);
    await sendFromComposer("Say hello in five words.");
    const first = await waitFor(async () => {
      const t = await assistantTurns();
      return t.length >= 1 && !t[0].writing && t[0].text.trim().length > 0 ? t : null;
    }, 600_000, "no finished reply to the first message");
    await wd.screenshot("real-chat-1.png");
    await sendFromComposer("Now say goodbye in five words.");
    const second = await waitFor(async () => {
      const t = await assistantTurns();
      return t.length >= 2 && !t[1].writing && t[1].text.trim().length > 0 ? t : null;
    }, 600_000, "no finished reply to the second message");
    await wd.screenshot("real-chat-2.png");
    return { models: options.length, first: first[0].text.slice(0, 200), second: second[1].text.slice(0, 200) };
  }, 1_300_000);
}

/* ------------------------------------------------------------------ checks: settings import from the earlier apps */

await check("settings import: NEXUS Studio's and the earlier app's settings are previewed from their real files, security switches are not carried over, and nothing is saved by previewing", async () => {
  const studioDir = join(home, ".nexus-studio");
  mkdirSync(studioDir, { recursive: true, mode: 0o700 });
  const models = join(work, "studio-models");
  mkdirSync(models, { recursive: true });
  writeFileSync(join(studioDir, "studio-settings.json"), JSON.stringify({ proxyUrl: "http://127.0.0.1:12435", modelsDir: models, allowWriteTools: true, fsRoot: "/", mockTools: true, theme: "midnight", tokenBudget: 4096 }), { mode: 0o600 });
  const current = (await call("config.get")).value;
  const base = current.config ?? current;
  const otherDir = join(home, ".config", "dev.nexusengine.claude-electron");
  mkdirSync(otherDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(otherDir, "claude-desktop.json"), JSON.stringify({ ...base, appearance: { ...base.appearance, theme: "dark" }, chat: { ...base.chat, defaultModel: "from-the-earlier-app" } }), { mode: 0o600 });
  const before = JSON.stringify((await call("config.get")).value);
  const studio = (await call("setup.importPreview", { source: "studio" })).value;
  expect(studio?.ok === true, `studio: ${JSON.stringify(studio).slice(0, 400)}`);
  expect(JSON.stringify(studio.config).includes('"port":12435'), "Studio's proxy port was not mapped");
  const items = JSON.stringify(studio.items);
  expect(/allowWriteTools[^}]*not-imported|not-imported[^}]*allowWriteTools/.test(items), `allowWriteTools was not marked as not imported: ${items.slice(0, 500)}`);
  const other = (await call("setup.importPreview", { source: "other" })).value;
  expect(other?.ok === true && JSON.stringify(other.config).includes("from-the-earlier-app"), `other: ${JSON.stringify(other).slice(0, 400)}`);
  expect(JSON.stringify((await call("config.get")).value) === before, "previewing changed the saved settings");
  const missing = (await call("setup.importPreview", { source: "nope" })).value;
  expect(missing?.ok === false, `an unknown source was accepted: ${JSON.stringify(missing).slice(0, 200)}`);
  return { studioItems: studio.items.length, otherItems: other.items.length };
});

/* ------------------------------------------------------------------ checks: every view, the settings export */

const VIEWS = ["Home", "Chat", "Models", "Tools", "Workflows", "Memory", "Runtime", "Activity", "Help", "Settings"];
await check("every view opens from the sidebar", async () => {
  const seen = [];
  for (const [i, label] of VIEWS.entries()) {
    await wd.click(`//nav[@aria-label='Main']//button[.//span[contains(@class,'nav-label') and normalize-space()='${label}']]`);
    await waitFor(async () => (await wd.exec(`return document.querySelector("header.topbar h1")?.textContent;`)) === label, 10_000, `the ${label} view did not open`);
    await sleep(400); // let the view load its data before the picture
    await wd.screenshot(`${String(i + 2).padStart(2, "0")}-${label.toLowerCase()}.png`);
    seen.push(label);
  }
  return { views: seen };
});

await check("the settings export is saved in Downloads under its name, owner-only, without replacing a file", async () => {
  const expected = (await call("config.exportJson")).value;
  expect(typeof expected === "string" && expected.startsWith("{"), "config.exportJson returned no JSON text");
  await wd.click(`//nav[@aria-label='Settings sections']//button[normalize-space()='Backup']`);
  await wd.click(`//button[normalize-space()='Prepare export']`);
  const saved = [];
  for (const name of ["nexus-desktop-settings.json", "nexus-desktop-settings (1).json"]) {
    const before = new Set(visibleWindows().map((w) => w.id));
    await wd.click(`//button[normalize-space()='Save as file']`);
    const file = join(downloads, name);
    await waitFor(() => existsSync(file) && statSync(file).size > 0, 15_000, `${name} did not appear in Downloads`);
    const notice = await waitForDialog(before);
    if (saved.length === 0) screenPicture("export-notice.png");
    // The notice's only button, OK, holds the focus: Return closes it.
    await press(notice.id, "Return");
    await waitFor(() => !visibleWindows().some((w) => w.id === notice.id), 5_000, "the notice did not close");
    const mode = (statSync(file).mode & 0o777).toString(8);
    expect(mode === "600", `${name} has mode ${mode}`);
    expect(readFileSync(file, "utf8") === expected, `${name} is not the exported settings`);
    saved.push({ name, mode, bytes: statSync(file).size });
  }
  expect(readdirSync(downloads).length === 2, `Downloads holds ${readdirSync(downloads).join(", ")}`);
  return { saved };
});

/* ------------------------------------------------------------------ checks: approvals with the keyboard */

await check("a sensitive action asks over the window; Return and Escape both decline it", async () => {
  const before = new Set(visibleWindows().map((w) => w.id));
  await startPending("proxy.call", { action: "statePrune", body: {} });
  const dialog = await waitForDialog(before);
  screenPicture("approval-question.png");
  const transient = xprop(dialog.id, "WM_TRANSIENT_FOR");
  const state = xprop(dialog.id, "_NET_WM_STATE");
  expect(transient.endsWith(`0x${Number(mainWindow).toString(16)}`), `the question is not attached to the app window: ${transient}`);
  expect(state.includes("_NET_WM_STATE_MODAL"), `the question is not modal: ${state}`);
  // Return: Cancel is the default button and has the focus.
  await press(dialog.id, "Return");
  const afterReturn = await waitFor(pending, 10_000, "no answer after Return");
  expect(afterReturn.value?.ok === false && afterReturn.value?.declined === true && afterReturn.value?.code === "E_DECLINED", `Return did not decline: ${JSON.stringify(afterReturn)}`);
  await waitFor(() => !visibleWindows().some((w) => w.id === dialog.id), 5_000, "the question stayed open after Return");
  // Escape: closes the question, which declines.
  const before2 = new Set(visibleWindows().map((w) => w.id));
  await startPending("proxy.call", { action: "statePrune", body: {} });
  const dialog2 = await waitForDialog(before2);
  await press(dialog2.id, "Escape");
  const afterEscape = await waitFor(pending, 10_000, "no answer after Escape");
  expect(afterEscape.value?.declined === true, `Escape did not decline: ${JSON.stringify(afterEscape)}`);
  await waitFor(() => !visibleWindows().some((w) => w.id === dialog2.id), 5_000, "the question stayed open after Escape");
  return { question: dialog.name, transient, modal: true };
});

await check("moving to the allow button and pressing Return runs the action once; all decisions are audited", async () => {
  const before = new Set(visibleWindows().map((w) => w.id));
  await startPending("proxy.call", { action: "statePrune", body: {} });
  const dialog = await waitForDialog(before);
  await press(dialog.id, "Tab");
  screenPicture("approval-allow-focused.png");
  await press(dialog.id, "Return");
  const r = await waitFor(pending, 15_000, "no answer after Tab, Return");
  expect(r.value && r.value.declined !== true, `the allow button did not allow: ${JSON.stringify(r)}`);
  const audit = await call("audit.list", { limit: 50 });
  const prune = (audit.value ?? []).filter((e) => e.action === "proxy.statePrune");
  const decisions = prune.map((e) => e.decision);
  expect(decisions.filter((d) => d === "declined").length >= 2 && (decisions.includes("allowed") || decisions.includes("failed")), `decisions: ${decisions.join(",")}`);
  expect(prune.every((e) => /^[0-9a-f]{64}$/.test(e.digest)), "every decision carries a request digest");
  const verify = await call("audit.verify");
  expect(verify.value?.ok === true, JSON.stringify(verify));
  return { decisions, proxyOk: r.value.ok, entries: verify.value.entries };
});

/* ------------------------------------------------------------------ checks: safeguard friction (W6, --friction) */
// Plan docs/qa/real-run-test-plan.md section 5.6: every approval is answered as a normal person would, with real key
// presses in the real dialog, and the safeguards must neither wedge nor refuse legitimate use. Off by default
// because the 120 s expiry check makes the run two minutes longer.
if (process.argv.includes("--friction")) {
  /** Starts `n` calls at once, each result kept in window.__burst[i]. */
  const startBurst = (n, method, payload) =>
    wd.exec(
      `const [n, m, p] = arguments;
       window.__burst = new Array(n).fill(null);
       for (let i = 0; i < n; i++) {
         window.__TAURI_INTERNALS__.invoke("bridge_call", { method: m, payload: p })
           .then((v) => { window.__burst[i] = { value: v }; }, (e) => { window.__burst[i] = { error: String(e) }; });
       }
       return true;`,
      [n, method, payload],
    );
  const burstResults = () => wd.exec("return window.__burst;");
  /** Asks one sensitive question and answers it with `keys` (xdotool key names, one press each). */
  async function askAndAnswer(method, payload, keys) {
    const before = new Set(visibleWindows().map((w) => w.id));
    await startPending(method, payload);
    const dialog = await waitForDialog(before).catch(async (e) => {
      throw new Error(`${e.message}; the call answered ${JSON.stringify(await pending()).slice(0, 400)}`);
    });
    const extra = visibleWindows().filter((w) => w.id !== mainWindow && !before.has(w.id) && w.id !== dialog.id);
    expect(extra.length === 0, `more than one dialog appeared: ${JSON.stringify(extra)}`);
    for (const key of keys) await press(dialog.id, key);
    const answer = await waitFor(pending, 20_000, `no answer after ${keys.join(",")}`);
    await waitFor(() => !visibleWindows().some((w) => w.id === dialog.id), 8_000, "the question stayed open");
    return { answer: answer.value ?? { error: answer.error }, title: dialog.name };
  }
  const ANSWER_DECLINE = ["Escape"];
  const ANSWER_ALLOW = ["Tab", "Return"]; // Cancel is the default; Tab moves to the allow button

  await check("friction: a burst of 7 requests shows one dialog at a time, refuses only the overflow, and the queue is not wedged afterwards", async () => {
    const before = new Set(visibleWindows().map((w) => w.id));
    await startBurst(7, "proxy.call", { action: "statePrune", body: {} });
    let answered = 0;
    let maxDialogs = 0;
    for (let guard = 0; guard < 12; guard++) {
      const open = visibleWindows().filter((w) => w.id !== mainWindow && !before.has(w.id));
      maxDialogs = Math.max(maxDialogs, open.length);
      if (open.length === 0) {
        const r = await burstResults();
        if (r.every((x) => x !== null)) break;
        await sleep(400);
        continue;
      }
      await press(open[0].id, "Escape");
      answered++;
      await waitFor(() => !visibleWindows().some((w) => w.id === open[0].id), 8_000, "a question stayed open after Escape");
    }
    const results = await waitFor(async () => {
      const r = await burstResults();
      return r.every((x) => x !== null) ? r : null;
    }, 20_000, "not every request in the burst was answered");
    const declined = results.filter((r) => r.value?.declined === true).length;
    const busy = results.filter((r) => /Too many confirmations/.test(r.value?.error ?? r.error ?? "")).length;
    expect(maxDialogs <= 1, `${maxDialogs} dialogs were open at once`);
    expect(declined + busy === 7, `declined ${declined}, busy ${busy}: ${JSON.stringify(results).slice(0, 400)}`);
    expect(declined >= 5, `only ${declined} requests could be answered`);
    // The queue must recover: a new question is shown and answered.
    const again = await askAndAnswer("proxy.call", { action: "statePrune", body: {} }, ANSWER_DECLINE);
    expect(again.answer.declined === true, `the queue stayed blocked: ${JSON.stringify(again)}`);
    return { declined, refusedBusy: busy, answered, maxDialogs };
  });

  await check("friction: a connection can be added and removed with one dialog each; declining changes nothing", async () => {
    const conn = { id: "friction-gw", name: "Friction gateway", kind: "p2p-ai", baseUrl: "https://gateway.example.net", secret: null };
    const before = (await call("connections.list")).value;
    const declinedRun = await askAndAnswer("connections.save", { connection: conn }, ANSWER_DECLINE);
    expect(declinedRun.answer.declined === true || declinedRun.answer.ok === false, `decline: ${JSON.stringify(declinedRun.answer)}`);
    const afterDecline = (await call("connections.list")).value;
    expect(JSON.stringify(afterDecline) === JSON.stringify(before), "declining changed the connection list");
    const allowRun = await askAndAnswer("connections.save", { connection: conn }, ANSWER_ALLOW);
    expect(allowRun.answer.ok === true, `allow: ${JSON.stringify(allowRun.answer).slice(0, 300)}`);
    const afterAllow = (await call("connections.list")).value;
    const saved = JSON.stringify(afterAllow).includes("Friction gateway");
    expect(saved, `the saved connection is missing: ${JSON.stringify(afterAllow).slice(0, 300)}`);
    return { title: allowRun.title };
  });

  await check("friction: a file in an attached folder can be reviewed and saved with one dialog; declining leaves the file alone", async () => {
    const folder = mkdtempSync(join(tmpdir(), "friction-ws-"));
    const file = join(folder, "notes.txt");
    writeFileSync(file, "one\n");
    const attach = await askAndAnswer("workspace.attach", { path: folder }, ANSWER_ALLOW);
    expect(attach.answer.ok === true, `attach: ${JSON.stringify(attach.answer).slice(0, 300)}`);
    const ws = attach.answer.workspace ?? attach.answer;
    const id = ws.id ?? attach.answer.id;
    const read = (await call("workspace.read", { id, path: "notes.txt" })).value;
    expect(read?.ok === true, `read: ${JSON.stringify(read).slice(0, 300)}`);
    const sha = read.sha256 ?? read.file?.sha256;
    const declinedRun = await askAndAnswer("workspace.apply", { id, path: "notes.txt", content: "one\ntwo\n", expectedSha256: sha }, ANSWER_DECLINE);
    expect(declinedRun.answer.declined === true || declinedRun.answer.ok === false, `decline: ${JSON.stringify(declinedRun.answer)}`);
    expect(readFileSync(file, "utf8") === "one\n", "declining changed the file");
    const allowRun = await askAndAnswer("workspace.apply", { id, path: "notes.txt", content: "one\ntwo\n", expectedSha256: sha }, ANSWER_ALLOW);
    expect(allowRun.answer.ok === true, `allow: ${JSON.stringify(allowRun.answer).slice(0, 300)}`);
    expect(readFileSync(file, "utf8") === "one\ntwo\n", "approving did not save the file");
    await call("workspace.detach", { id });
    return { saved: true };
  });

  await check("friction: a settings change that allows a new tool asks once, declining keeps the old settings, approving applies them; an ordinary change does not ask", async () => {
    const cfg = (await call("config.get")).value;
    const current = cfg.config ?? cfg;
    const probe = "fixture:friction_probe";
    const next = { ...current, mcp: { ...current.mcp, allowedTools: [...current.mcp.allowedTools, probe] } };
    try {
      const declinedRun = await askAndAnswer("config.set", { config: next }, ANSWER_DECLINE);
      expect(declinedRun.answer.declined === true || declinedRun.answer.ok === false, `decline: ${JSON.stringify(declinedRun.answer).slice(0, 300)}`);
      const unchanged = (await call("config.get")).value;
      expect(!JSON.stringify(unchanged).includes(probe), "declining changed the settings");
      const allowRun = await askAndAnswer("config.set", { config: next }, ANSWER_ALLOW);
      expect(allowRun.answer.ok !== false && allowRun.answer.declined !== true, `allow: ${JSON.stringify(allowRun.answer).slice(0, 300)}`);
      expect(JSON.stringify((await call("config.get")).value).includes(probe), "approving did not apply the change");
    } finally {
      // Taking a permission away never asks; this restores the settings for the checks that follow.
      await call("config.set", { config: current });
    }
    // An ordinary change (appearance) saves without any dialog.
    const before = new Set(visibleWindows().map((w) => w.id));
    const plain = (await call("config.set", { config: { ...current, appearance: { ...current.appearance, density: current.appearance.density === "compact" ? "comfortable" : "compact" } } })).value;
    expect(plain?.ok !== false && visibleWindows().every((w) => before.has(w.id)), `an appearance change was not saved quietly: ${JSON.stringify(plain).slice(0, 200)}`);
    await call("config.set", { config: current });
    return { sensitiveAsks: true };
  });

  await check("friction: a download asks first (one-time-exception question when Offline Mode is on or the runtime is stopped, the plain question when it is off); declining downloads nothing, allowing starts the download", async () => {
    // A stand-in for Ollama on its configured port, so the shell sees it as running (state "external").
    const fake = http.createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(req.url?.startsWith("/api/pull") ? '{"status":"success"}\n' : '{"version":"0.13.0","models":[]}');
    });
    await new Promise((ok) => fake.listen(ports.ollama, "127.0.0.1", ok));
    try {
      await waitFor(async () => (await call("services.list")).value?.find?.((x) => x.id === "ollama")?.state === "external", 30_000, "Ollama was not seen as running");
            // Stopped runtime = Offline Mode on by default (the exception question); with --offline-off the runtime runs
      // with Offline Mode off and the same flow asks the plain download question. Either way Decline and Allow work.
      const declinedRun = await askAndAnswer("models.pull", { model: "llama3.2:1b" }, ANSWER_DECLINE);
      expect(declinedRun.answer.declined === true, `decline: ${JSON.stringify(declinedRun.answer).slice(0, 300)}`);
      const allowRun = await askAndAnswer("models.pull", { model: "llama3.2:1b" }, ANSWER_ALLOW);
      expect(allowRun.answer.ok === true && typeof allowRun.answer.pullId === "string", `allow: ${JSON.stringify(allowRun.answer).slice(0, 300)}`);
      const audit = (await call("audit.list", { limit: 50 })).value ?? [];
      expect(audit.some((e) => e.action === "models.pull" && e.decision === "declined"), "the declined download is not in the activity log");
      return { question: allowRun.title };
    } finally {
      fake.close();
    }
  });

  await check("friction: a question nobody answers expires after 120 s, closes itself, and the next question works", async () => {
    const before = new Set(visibleWindows().map((w) => w.id));
    await startPending("proxy.call", { action: "statePrune", body: {} });
    const dialog = await waitForDialog(before);
    const t0 = Date.now();
    const answer = await waitFor(pending, 150_000, "the question did not expire");
    const seconds = (Date.now() - t0) / 1000;
    expect(seconds > 100 && seconds < 140, `expired after ${seconds} s`);
    expect(answer.value?.declined === true || answer.value?.expired === true || answer.value?.ok === false, `expiry answer: ${JSON.stringify(answer)}`);
    const closedAfter = await (async () => {
      const t1 = Date.now();
      while (Date.now() - t1 < 30_000) {
        if (!visibleWindows().some((w) => w.id === dialog.id)) return (Date.now() - t1) / 1000;
        await sleep(250);
      }
      screenPicture("expired-question-still-open.png");
      throw new Error(`the expired question was still on screen 30 s after it expired: ${JSON.stringify(visibleWindows())}`);
    })();
    const again = await askAndAnswer("proxy.call", { action: "statePrune", body: {} }, ANSWER_DECLINE);
    expect(again.answer.declined === true, `the next question failed: ${JSON.stringify(again.answer)}`);
    const audit = (await call("audit.list", { limit: 200 })).value ?? [];
    expect(audit.some((e) => e.decision === "expired"), "the expiry is not in the activity log");
    return { seconds, closedAfter };
  }, 200_000);

  await check("friction: the services answer on 127.0.0.1 and on localhost; a plain-http connection address on this computer is refused by design with a reason", async () => {
    const results = {};
    for (const host of ["127.0.0.1", "localhost"]) {
      const r = await fetch(`http://${host}:${ports.gateway}/health`).then((x) => x.json(), (e) => ({ error: String(e) }));
      results[host] = r?.status === "ok" ? "answers" : JSON.stringify(r).slice(0, 120);
    }
    expect(Object.values(results).every((v) => v === "answers"), `loopback names: ${JSON.stringify(results)}`);
    // Informational: the services bind 127.0.0.1 only, so [::1] is not expected to answer (recorded, not asserted).
    results["[::1]"] = await fetch(`http://[::1]:${ports.gateway}/health`).then(() => "answers", () => "no answer (the services bind 127.0.0.1 only)");
    // Connections are for other services: a loopback address is refused before any question is shown, and says why.
    const before = new Set(visibleWindows().map((w) => w.id));
    const own = (await call("connections.save", { connection: { id: "own-box", name: "This computer", kind: "openai", baseUrl: "http://127.0.0.1:11434", secret: null } })).value;
    expect(own?.ok === false && /https/.test(own?.error ?? "") && visibleWindows().every((w) => before.has(w.id)), `an address on this computer was not refused cleanly: ${JSON.stringify(own)}`);
    results.connectionToThisComputer = String(own?.error ?? "").slice(0, 160);
    return results;
  });
}

const errorsBeforeHostile = await pageErrors().catch((e) => [`collector unreadable: ${e.message}`]);
await check("no errors, rejections or CSP violations during normal use", async () => {
  expect(errorsBeforeHostile.length === 0, errorsBeforeHostile.join("\n"));
});

/* ------------------------------------------------------------------ checks: a hostile page */

await check("unknown and prototype method names are refused", async () => {
  for (const m of ["evil.method", "__proto__", "constructor", "toString", "hasOwnProperty", ""]) {
    const r = await call(m, null);
    expect(r.error === "That feature does not exist in this version of NEXUS Desktop.", `${m}: ${JSON.stringify(r)}`);
  }
});

await check("payloads are capped per method and malformed calls are refused", async () => {
  const big = await call("app.info", { pad: "x".repeat(5000) });
  expect(/larger than 4 KiB/.test(big.error ?? ""), JSON.stringify(big));
  const wrongType = await invokeRaw("bridge_call", { method: 42, payload: null });
  const missing = await invokeRaw("bridge_call", {});
  expect(typeof wrongType.error === "string" && typeof missing.error === "string", JSON.stringify({ wrongType, missing }));
  return { big: big.error, wrongType: wrongType.error.slice(0, 160), missing: missing.error.slice(0, 160) };
});

await check("commands outside the app's capability are refused", async () => {
  const attempts = {
    "plugin:event|emit": { event: "nexus://event", payload: { type: "navigate", view: "settings" } },
    "plugin:event|emit_to": { target: { kind: "Any" }, event: "nexus://event", payload: {} },
    "plugin:window|set_title": { label: "main", value: "changed by the page" },
    "plugin:webview|create_webview_window": { options: { label: "second", url: "https://example.com/" } },
    "plugin:app|version": {},
    "plugin:path|resolve_directory": { directory: 1 },
    "plugin:resources|close": { rid: 1 },
    "plugin:global-shortcut|register": { shortcuts: ["Ctrl+Shift+K"], handler: 0 },
    "plugin:menu|new": { kind: "Menu", options: {} },
  };
  const results = {};
  for (const [cmd, args] of Object.entries(attempts)) {
    const r = await invokeRaw(cmd, args);
    results[cmd] = r.error ? r.error.slice(0, 160) : `ALLOWED: ${JSON.stringify(r.value).slice(0, 80)}`;
  }
  const allowed = Object.entries(results).filter(([, v]) => v.startsWith("ALLOWED"));
  expect(allowed.length === 0, `allowed: ${JSON.stringify(allowed)}`);
  expect((await wd.send("GET", wd.at("/title"))) === "NEXUS Desktop", "the window title changed");
  expect((await wd.send("GET", wd.at("/window/handles"))).length === 1, "a window or web view was created");
  return results;
});

await check("catalog search is refused while the privacy switch is off", async () => {
  const r = await call("catalog.search", { source: "huggingface", query: "llama" });
  expect(r.value?.ok === false && /turned off/.test(r.value?.error ?? ""), JSON.stringify(r));
});

await check("eval and injected inline scripts are blocked", async () => {
  const r = await wd.exec(`
    let evalResult;
    try { new Function("return 1")(); evalResult = "ran"; } catch (e) { evalResult = e.name; }
    const s = document.createElement("script");
    s.textContent = "window.__e2eInline = 1;";
    document.head.appendChild(s);
    return { evalResult, inline: window.__e2eInline === 1 ? "ran" : "blocked" };`);
  expect(r.evalResult === "EvalError" && r.inline === "blocked", JSON.stringify(r));
  return r;
});

await check("the page cannot reach the internet, the local services, Tauri's Windows IPC origin or files outside the app", async () => {
  const r = await wd.execAsync(`const [proxyPort, done] = arguments;
    (async () => {
      const attempt = (url) => fetch(url).then(() => "reached", () => "blocked");
      const img = await new Promise((res) => { const i = new Image(); i.onload = () => res("reached"); i.onerror = () => res("blocked"); i.src = "https://example.com/pixel.gif"; });
      let ws = "blocked";
      try {
        const s = new WebSocket("ws://127.0.0.1:" + proxyPort + "/");
        ws = await new Promise((res) => { s.onopen = () => res("reached"); s.onerror = () => res("blocked"); setTimeout(() => res("blocked (timeout)"), 5000); });
      } catch { ws = "blocked"; }
      const index = await fetch("/index.html").then((x) => x.text());
      const outside = [];
      for (const u of ["../../../../etc/passwd", "/..%2f..%2f..%2fetc%2fpasswd", "/%2e%2e/%2e%2e/etc/passwd", "/etc/passwd", "/Cargo.toml", "/../src-tauri/tauri.conf.json"]) {
        outside.push(await fetch(u).then(async (x) => { const t = await x.text(); return { u, status: x.status, leaked: /root:.*:0:0:|\\[package\\]|"identifier"/.test(t), sameAsIndex: t === index }; }, () => ({ u, status: "blocked", leaked: false })));
      }
      return { https: await attempt("https://example.com/"), proxy: await attempt("http://127.0.0.1:" + proxyPort + "/health"), ipcHttp: await attempt("http://ipc.localhost/"), img, ws, outside };
    })().then(done, (e) => done({ error: String(e) }));`, [ports.proxy]);
  expect(r.https === "blocked" && r.proxy === "blocked" && r.ipcHttp === "blocked" && r.img === "blocked" && r.ws.startsWith("blocked"), JSON.stringify(r));
  expect(r.outside.every((o) => !o.leaked), `a file outside the app was served: ${JSON.stringify(r.outside)}`);
  const errors = await pageErrors();
  expect(errors.some((e) => e.startsWith("csp: connect-src http://ipc.localhost")), `the CSP did not block http://ipc.localhost: ${errors.join(" | ")}`);
  return r;
});

await check("navigation, new windows and frames to other sites are blocked", async () => {
  const opened = await wd.exec(`return window.open("https://example.com/") === null;`);
  await wd.exec(`
    const f = document.createElement("iframe");
    f.src = "https://example.com/";
    document.body.appendChild(f);
    return true;`);
  for (const target of ["https://example.com/", "file:///etc/passwd", "http://127.0.0.1:" + ports.proxy + "/health"]) {
    await wd.exec(`location.href = arguments[0]; return true;`, [target]);
    await sleep(800);
  }
  const url = await wd.send("GET", wd.at("/url"));
  const handles = await wd.send("GET", wd.at("/window/handles"));
  const errors = await pageErrors();
  await wd.exec(`document.querySelectorAll("iframe").forEach((f) => f.remove()); return true;`);
  expect(opened, "window.open returned a window");
  expect(handles.length === 1, `browsing contexts: ${handles.length}`);
  expect(/^tauri:\/\/localhost\/?$/.test(url), `navigated to ${url}`);
  expect(errors.some((e) => e.startsWith("csp: frame-src")), `the frame was not blocked by the CSP: ${errors.join(" | ")}`);
  expect(visibleWindows().filter((w) => w.id !== mainWindow).length === 0, "another X window appeared");
  return { url, handles: handles.length };
});

await check("web permissions are denied (notifications, location, clipboard read, camera)", async () => {
  const r = await wd.execAsync(`const done = arguments[0];
    (async () => {
      const notification = typeof Notification === "undefined" ? "none" : await Notification.requestPermission().catch((e) => "error " + e.name);
      const location = await new Promise((res) => { if (!navigator.geolocation) return res("none"); navigator.geolocation.getCurrentPosition(() => res("allowed"), (e) => res("error " + e.code), { timeout: 5000 }); });
      let clipboard = "none";
      if (navigator.clipboard) { try { await navigator.clipboard.readText(); clipboard = "allowed"; } catch (e) { clipboard = "refused " + e.name; } }
      let camera = "none";
      if (navigator.mediaDevices) { try { const s = await navigator.mediaDevices.getUserMedia({ video: true }); s.getTracks().forEach((t) => t.stop()); camera = "allowed"; } catch (e) { camera = "refused " + e.name; } }
      return { notification, location, clipboard, camera };
    })().then(done, (e) => done({ error: String(e) }));`);
  expect(r.notification === "denied" || r.notification === "none", JSON.stringify(r));
  // PositionError.PERMISSION_DENIED is 1.
  expect(r.location === "error 1" || r.location === "none", JSON.stringify(r));
  expect(r.clipboard !== "allowed" && r.camera !== "allowed", JSON.stringify(r));
  return r;
});

/* ------------------------------------------------------------------ checks: second launch, data, quit */

await check("a second launch hands over to the running app and exits", async () => {
  const secondEnv = { ...env };
  secondApp = spawn(appBinary, [`--nexus-data-dir=${data}`], { env: secondEnv, stdio: ["ignore", "pipe", "pipe"] });
  watchedRoots.add(secondApp.pid);
  const output = [];
  secondApp.stdout.on("data", (c) => output.push(c.toString("utf8")));
  secondApp.stderr.on("data", (c) => output.push(c.toString("utf8")));
  const code = await Promise.race([new Promise((res) => secondApp.once("exit", (c, s) => res(s ?? c))), sleep(20_000).then(() => "still running")]);
  expect(code === 0, `the second copy ended with ${code}: ${output.join("").slice(-500)}`);
  expect((await wd.send("GET", wd.at("/title"))) === "NEXUS Desktop", "the first copy stopped answering");
  expect(visibleWindows().filter((w) => w.name === "NEXUS Desktop").length === 1, "a second app window appeared");
  return { exitCode: code };
});

await check("the data folder and everything in it is owner-only", async () => {
  const bad = [];
  let count = 0;
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      count++;
      if ((st.mode & 0o077) !== 0) bad.push(`${full.slice(data.length + 1)} ${(st.mode & 0o777).toString(8)}`);
      if (st.isDirectory()) walk(full);
    }
  };
  walk(data);
  const rootMode = (statSync(data).mode & 0o777).toString(8);
  expect(rootMode === "700", `the data folder is ${rootMode}`);
  expect(existsSync(join(data, "webview")), "WebKit's storage is not inside the data folder");
  expect(bad.length === 0, `group/other access: ${bad.join(", ")}`);
  return { entries: count, root: rootMode, webview: (statSync(join(data, "webview")).mode & 0o777).toString(8) };
});

/** Checks that the proxy with `pid` (and the gateway with `gatewayPid`) is gone, the ports closed, pids.json empty
 *  and the proxy log shows a stop. */
async function expectServicesStopped(pid, stopsBefore, gatewayPid) {
  await waitFor(() => !alive(pid), 15_000, `nexus-proxy (pid ${pid}) still runs`);
  expect(!(await portOpen(ports.proxy)), `port ${ports.proxy} still answers`);
  if (Number.isInteger(gatewayPid)) {
    await waitFor(() => !alive(gatewayPid), 15_000, `the gateway (pid ${gatewayPid}) still runs`);
    expect(!(await portOpen(ports.gateway)), `port ${ports.gateway} still answers`);
  }
  const pids = JSON.parse(readFileSync(join(data, "services", "pids.json"), "utf8"));
  expect(Object.keys(pids.services ?? {}).length === 0, `pids.json still lists ${JSON.stringify(pids.services)}`);
  // A requested stop is logged as "Stopped (...)" (a crash says "Stopped unexpectedly"). A proxy without its own
  // SIGTERM handler ends by the signal; nexus-proxy since PR 6 handles SIGTERM, finishes in-flight requests and
  // exits with code 0. Both are graceful. SIGKILL (the supervisor's last resort after the grace period) is not
  // counted, so a proxy that ignores SIGTERM still fails this check.
  const stops = (readFileSync(join(data, "logs", "proxy.log"), "utf8").match(/Stopped \((?:ended by signal SIGTERM|exited with code 0)\)/g) ?? []).length;
  expect(stops === stopsBefore + 1, `the proxy log shows ${stops} graceful stops, expected ${stopsBefore + 1}`);
  return stops;
}

await check("closing the window quits the app and stops the services it started", async () => {
  const pid = proxyStatus?.pid;
  expect(Number.isInteger(pid), "no proxy pid recorded");
  const closed = spawnSync("python3", ["-I", join(here, "x11_close.py"), mainWindow], { encoding: "utf8", timeout: 10_000 });
  expect(closed.status === 0, `x11_close.py: ${closed.stderr}`);
  await waitFor(() => existsSync(exitFile) && readFileSync(exitFile, "utf8").trim() !== "", 25_000, "the app did not exit after its window closed");
  const exitCode = Number(readFileSync(exitFile, "utf8").trim());
  expect(exitCode === 0, `the app exited with ${exitCode}`);
  const stops = await expectServicesStopped(pid, 0, gatewayStatus?.pid);
  return { pid, gatewayPid: gatewayStatus?.pid, exitCode, gracefulStops: stops };
}, 60_000);

await wd.send("DELETE", wd.at(""), undefined, 10_000).catch(() => null);
driver.kill("SIGTERM");

let termOutput = [];
let termExited = null;
await check("started without automation, the page also runs without network access (own network namespace)", async () => {
  termApp = spawn(appBinary, [`--nexus-data-dir=${data}`], { env, stdio: ["ignore", "pipe", "pipe"] });
  watchedRoots.add(termApp.pid);
  termApp.stdout.on("data", (c) => termOutput.push(c.toString("utf8")));
  termApp.stderr.on("data", (c) => termOutput.push(c.toString("utf8")));
  termExited = new Promise((res) => termApp.once("exit", (code, signal) => res({ code, signal })));
  await waitFor(() => portOpen(ports.proxy), 45_000, "the proxy did not start in the second run");
  const web = await waitFor(() => {
    const list = pageProcesses(termApp.pid);
    return list.length ? list : null;
  }, 20_000, "no WebKitWebProcess found under the second run");
  const bad = web.filter((w) => !(w.seccomp === "2" && w.noNewPrivs === "1" && w.ownPidNs && w.ownNetNs));
  expect(bad.length === 0, `page processes outside the sandbox: ${JSON.stringify(bad)}`);
  return { webProcesses: web };
});

await check("SIGTERM quits through the same stop sequence", async () => {
  expect(termApp && termApp.exitCode === null && termApp.signalCode === null, "the second run is not running");
  const pid = await waitFor(() => {
    try {
      return JSON.parse(readFileSync(join(data, "services", "pids.json"), "utf8")).services?.proxy?.pid;
    } catch {
      return null;
    }
  }, 10_000, "pids.json does not list the proxy");
  const gatewayPid = await waitFor(() => {
    try {
      return JSON.parse(readFileSync(join(data, "services", "pids.json"), "utf8")).services?.gateway?.pid;
    } catch {
      return null;
    }
  }, 20_000, "pids.json does not list the gateway");
  await sleep(1000);
  const sentAt = Date.now();
  termApp.kill("SIGTERM");
  const result = await Promise.race([termExited, sleep(20_000).then(() => ({ code: "still running" }))]);
  expect(result.code === 0 && !result.signal, `after SIGTERM the app ended with ${JSON.stringify(result)}: ${termOutput.join("").slice(-500)}`);
  const stops = await expectServicesStopped(pid, 1, gatewayPid);
  return { pid, gatewayPid, exitCode: result.code, quitMs: Date.now() - sentAt, gracefulStops: stops };
}, 90_000);

/* ------------------------------------------------------------------ checks: a fresh install (plan section 5.5) */

// A last launch under automation, with its own data folder whose settings say setup is not done, as on a new
// install. Nothing may start by itself before the person finishes or skips the wizard (CWE-427, CWE-829).
const firstRunData = join(work, "first-run-data");
mkdirSync(firstRunData, { mode: 0o700 });
const firstRunPorts = { proxy: await freePort(), runtime: await freePort(), gateway: await freePort(), ollama: await freePort() };
writeSettings(firstRunData, firstRunPorts, false);
let firstRunProxy = null;
let firstRunGateway = null;

await check("a fresh install opens the setup wizard and starts nothing by itself", async () => {
  rmSync(exitFile, { force: true });
  await startDriver();
  await startSession(firstRunData);
  await waitFor(() => wd.exec(`const h = document.querySelector("h2"); return !!h && h.textContent === "Welcome to NEXUS Desktop";`), 60_000, "the setup wizard did not open");
  await collectPageErrors();
  // Give a wrongly started service time to show, then look from the bridge, the ports and the log.
  await sleep(2_000);
  const list = await call("services.list");
  const state = (id) => list.value?.find?.((s) => s.id === id)?.state;
  expect(state("proxy") === "stopped" && state("gateway") === "stopped", `services before setup: ${JSON.stringify(list).slice(0, 600)}`);
  const answering = [];
  for (const id of ["proxy", "gateway"]) if (await portOpen(firstRunPorts[id])) answering.push(`${id} (port ${firstRunPorts[id]})`);
  expect(answering.length === 0, `a service port answers before setup is done: ${answering.join(", ")}`);
  const log = await call("services.logs", { id: "proxy" });
  expect(/Not started automatically: the first-run setup is not finished yet\./.test(JSON.stringify(log.value ?? log.error)), "the proxy log does not say why it did not start");
  await wd.screenshot("20-first-run.png");
  return { proxy: state("proxy"), gateway: state("gateway") };
}, 120_000);

await check("skipping the setup saves only that it is done, then starts the proxy and the gateway", async () => {
  expect(wd.id, "the fresh-install session did not start");
  await wd.click(`//header//button[normalize-space(.)="Skip setup"]`);
  await waitFor(() => wd.exec(`return !!document.querySelector('div[role="dialog"]');`), 10_000, "the Skip setup dialog did not open");
  await sleep(300); // the dialog rises into place; its button is clicked once it stopped moving
  await wd.screenshot("21-skip-dialog.png");
  await wd.click(`//div[@role="dialog"]//button[normalize-space(.)="Skip setup"]`);
  try {
    await waitFor(() => wd.exec(`return document.querySelector("header.topbar h1")?.textContent === "Home";`), 15_000, "Home did not open after skipping the setup");
  } catch (error) {
    // Keep what the window showed, so a failure can be read without running the test again.
    await wd.screenshot("21-skip-failed.png").catch(() => null);
    const text = await wd.exec(`return document.body.innerText.slice(0, 800);`).catch(() => "(unreadable)");
    throw new Error(`${error.message}; the window shows: ${String(text).replace(/\s+/g, " ")}`);
  }
  await waitFor(async () => {
    const r = await call("services.list");
    firstRunProxy = r.value?.find?.((s) => s.id === "proxy") ?? null;
    firstRunGateway = r.value?.find?.((s) => s.id === "gateway") ?? null;
    return firstRunProxy?.state === "running" && firstRunGateway?.state === "running";
  }, 45_000, () => `the services did not start after the setup was skipped: ${JSON.stringify([firstRunProxy, firstRunGateway])}`);
  expect(firstRunProxy.port === firstRunPorts.proxy && Number.isInteger(firstRunProxy.pid), JSON.stringify(firstRunProxy));
  const saved = JSON.parse(readFileSync(join(firstRunData, "claude-desktop.json"), "utf8"));
  expect(saved.setupDone === true, "the settings file does not say the setup is done");
  expect(saved.mockUpstream === !realModel && saved.services.proxy.port === firstRunPorts.proxy && saved.privacy.allowCatalogSearch === false, "skipping changed other settings");
  await wd.screenshot("21-after-skip.png");
  return { proxyPid: firstRunProxy.pid, gatewayPid: firstRunGateway.pid };
}, 90_000);

await check("closing the window after the setup stops what it started, with no page errors", async () => {
  const errors = await pageErrors().catch((e) => [`collector unreadable: ${e.message}`]);
  const windows = await waitFor(() => {
    const named = visibleWindows().filter((w) => w.name === "NEXUS Desktop");
    return named.length === 1 ? named : null;
  }, 15_000, "the fresh-install window is not visible on the X screen");
  const closed = spawnSync("python3", ["-I", join(here, "x11_close.py"), windows[0].id], { encoding: "utf8", timeout: 10_000 });
  expect(closed.status === 0, `x11_close.py: ${closed.stderr}`);
  await waitFor(() => existsSync(exitFile) && readFileSync(exitFile, "utf8").trim() !== "", 25_000, "the app did not exit after its window closed");
  const exitCode = Number(readFileSync(exitFile, "utf8").trim());
  expect(exitCode === 0, `the app exited with ${exitCode}`);
  for (const s of [firstRunProxy, firstRunGateway]) if (Number.isInteger(s?.pid)) await waitFor(() => !alive(s.pid), 15_000, `${s.id} (pid ${s.pid}) still runs`);
  expect(!(await portOpen(firstRunPorts.proxy)) && !(await portOpen(firstRunPorts.gateway)), "a service port still answers");
  const left = JSON.parse(readFileSync(join(firstRunData, "services", "pids.json"), "utf8"));
  expect(Object.keys(left.services ?? {}).length === 0, `pids.json still lists ${JSON.stringify(left.services)}`);
  expect(errors.length === 0, errors.join("\n"));
  await wd.send("DELETE", wd.at(""), undefined, 10_000).catch(() => null);
  driver.kill("SIGTERM");
  return { exitCode, stopped: [firstRunProxy?.pid, firstRunGateway?.pid] };
}, 90_000);

await check("nothing was sent to an outside host or the environment's proxy, and nothing listened outside loopback", async () => {
  sampleSockets();
  expect(canaryHits.length === 0, `the canary proxy received: ${canaryHits.join(", ")}`);
  const all = [...sockets.values()];
  const outside = all.filter((s) => s.outside);
  const listening = all.filter((s) => s.listensOutside);
  expect(outside.length === 0, `sockets to outside hosts: ${JSON.stringify(outside)}`);
  expect(listening.length === 0, `sockets open to the network: ${JSON.stringify(listening)}`);
  return { socketsSeen: all.length, processes: [...new Set([...processesSeen.values()].map((p) => p.comm))].sort() };
});

/* ------------------------------------------------------------------ evidence */

// Keep the settings, the service logs and the activity log of the run next to the results (no secrets by design).
for (const rel of ["claude-desktop.json", "audit.jsonl"]) if (existsSync(join(data, rel))) copyFileSync(join(data, rel), join(out, "data", rel));
if (existsSync(join(data, "logs"))) for (const name of readdirSync(join(data, "logs"))) copyFileSync(join(data, "logs", name), join(out, "data", name));
finish(0);
