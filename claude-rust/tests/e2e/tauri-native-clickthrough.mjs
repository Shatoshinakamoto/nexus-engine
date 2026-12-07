/**
 * File: claude-rust/tests/e2e/tauri-native-clickthrough.mjs
 * Purpose: Real-window click-through of NEXUS Desktop on the NATIVE NEXUS runtime with a real model (owner request
 *          2026-11-30, thread "Bring all new features into the desktop app"; testing through Ollama or llama.cpp
 *          counts as a mock, so none is started here). It drives the real Tauri app through WebKitWebDriver and
 *          answers native dialogs with real key presses:
 *            1. the app starts its real nexus-proxy and nexus-runtime (no mock upstream, no Ollama);
 *            2. Models › Model Workshop › Convert: "Browse folder…" (the GTK folder dialog) adds the model folder,
 *               the GGUF is converted to `.nexus` through the confirmed job;
 *            3. Chat lists the converted model (it reaches the runtime through the proxy's runtime upstream) and a
 *               typed message gets a real streamed reply;
 *            4. Model Workshop › Train LoRA: native LoRA training job (confirmed) to the end, Inspect update,
 *               Use in chat (confirmed), the adapter is listed, chat answers with it;
 *            5. Merge: two copies of the model merged (SLERP) with the confirmed fuse job;
 *            6. Grow: Scan lists the model, a depth up-scaling job (26 layers) writes a deeper .gguf into the models
 *               folder; the Passive training step loads;
 *            7. Updates (.nxu): the trained update is verified against the model and inspected; three peers' updates
 *               (made from it by the test-only `peer_updates` example, each with its own throwaway key) plus a junk
 *               file are combined from an inbox folder by the confirmed aggregate job; the junk is refused and the
 *               combined update is installed and used in chat;
 *            8. (since 2026-12-01, thread "Desktop parity part 2") the screens of tools that were command-line only:
 *               Swarm › Peer swarm (opt-in consent through the native confirmation, the peer list and relay row
 *               (SWM-10), then the kill switch),
 *               Model Workshop › Big models (slice plan, confirmed slice run, confirmed slice fuse of two copies),
 *               Runtime › GPU (List GPUs runs nothing; Test GPUs is confirmed; the offload benchmark only when an
 *               adapter passed),
 *               Model Workshop › Updates (.nxu) sign / pack / unpack (when --lora and --lora-base are given),
 *               Studio music and speech streamed from the native runtime (when --audio-models is given);
 *            9. Add to answer (MPI-12): a message added while a reply streams is read by the native model;
 *           10. (2026-12-07) Chat with the GGUF loaded directly (no conversion), and Runtime › Retrieval "Try a sweep":
 *               an incremental sweep runs on the native runtime and "Next cycle" resumes it from the saved state;
 *           11. every main view opens without page errors.
 *          --mpi-only runs only the start check, Add to answer (on the GGUF loaded directly) and the views check.
 *          --only "<prefix>[,<prefix>…]" runs only the checks whose text starts with a prefix, plus the start and views
 *          checks (SWM-13: --only "Peer swarm:").
 *          Screenshots of each step go to <out>/screens.
 * Inputs: --model <absolute .gguf> (required), --app <binary> (default target/debug/claude-rust),
 *         --services <folder with nexus-proxy and nexus-runtime> (default <repo>/target/release),
 *         --out <folder> (default test-output/native-clickthrough), --driver <WebKitWebDriver>, --skip-merge,
 *         --keep-work (keep the temporary home, data and models folder; removed by default),
 *         --peer-tool <peer_updates example binary> (default <repo>/target/release/examples/peer_updates; the
 *         Updates check is skipped with a failure note when it is missing),
 *         --lora <PEFT adapter .safetensors> and --lora-base <its base model .safetensors> (the sign/pack/unpack
 *         check; reported as a failure when missing), --audio-models <folder holding musicgen-small/ and
 *         parler-tts-tiny/> (copied into the run's models folder for the Studio checks; failure when missing).
 *         Needs an X display and a D-Bus session bus, xdotool, ImageMagick `import`; run as an ordinary account:
 *         `xvfb-run -a -s "-screen 0 1440x1000x24" dbus-run-session -- node tests/e2e/tauri-native-clickthrough.mjs --model /abs/model.gguf`.
 * Outputs: TAP lines on stdout; results.json, summary.txt, driver.log and screens/*.png in --out. Exit 0 when every
 *          check passed, 1 otherwise, 2 when the run could not start.
 * Security: test-only, not built into the app. A fresh home and data folder; the app gets an allow-listed
 *          environment (display, bus, locale) and never the caller's variables (CWE-15, CWE-526). WebKit automation
 *          is enabled for this run only (TAURI_WEBVIEW_AUTOMATION in the driver's environment). Child programs are
 *          started with argument arrays, never a shell (CWE-78). Nothing here downloads; the model is the caller's.
 *          WINDOWS (owner's PC, 2026-11-30): the same checks run against the real WebView2 window. The app is started
 *          with WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=<free loopback port> (this run only) and
 *          driven over the Chrome DevTools Protocol (scripts/win/cdp.mjs); native confirmations are read and answered
 *          through UI Automation for this app's process only (scripts/win/dialog.ps1). The folder dialog is not driven
 *          on Windows: Convert takes the model from "Or add a detected model" and Merge ticks both detected copies.
 *          Synopsis on Windows (PowerShell, from claude-rust):
 *          `node tests/e2e/tauri-native-clickthrough.mjs --model A:\m\model.gguf --app target\release\claude-rust.exe
 *           --services ..\target\release --peer-tool ..\target\release\examples\peer_updates.exe --work A:\nexus-tests\ct`
 *          --work <folder> (Windows: required on the drive the tests may use; Linux: default the system temp folder).
 * Dependencies: Node.js 22, WebKitWebDriver (webkit2gtk-driver), xdotool, ImageMagick (Linux); PowerShell 7 and
 *          WebView2 (Windows).
 */

import { execFileSync, spawn } from "node:child_process";
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
/** Windows runs drive the WebView2 window over CDP; Linux runs use WebKitWebDriver (see the header). */
const WIN = process.platform === "win32";
const EXE = WIN ? ".exe" : "";
const crateDir = resolve(here, "..", "..");
const repo = resolve(crateDir, "..");

/** The value after `--name`, or `fallback`. */
function option(name, fallback) {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
const modelFile = option("--model", "");
const appBinary = resolve(option("--app", join(crateDir, "target", "debug", `claude-rust${EXE}`)));
const servicesDir = resolve(option("--services", join(repo, "target", "release")));
const out = resolve(option("--out", join(repo, "test-output", "native-clickthrough")));
const driverProgram = option("--driver", "WebKitWebDriver");
const skipMerge = process.argv.includes("--skip-merge");
const keepWork = process.argv.includes("--keep-work");
const peerTool = resolve(option("--peer-tool", join(repo, "target", "release", "examples", `peer_updates${EXE}`)));
const workRoot = option("--work", "");
// Since 2026-12-01: inputs of the sign / Studio checks (optional; a missing one fails only its own check).
const loraAdapter = option("--lora", "");
const loraBase = option("--lora-base", "");
const audioModels = option("--audio-models", "");
// MPI-12: --mpi-only runs just the start check and the mid-prompt injection check (Add to answer) on the GGUF as it
// is (the runtime loads it directly), skipping Convert, Train, Merge, Grow and Updates.
const mpiOnly = process.argv.includes("--mpi-only");
// SWM-13 (2026-12-06): --only "<prefix>[,<prefix>…]" runs just the checks whose text starts with one of the prefixes,
// plus the start check and the views check (for example --only "Peer swarm:" re-verifies one screen without the
// training, merge or Studio models). SECURITY: the prefixes only select checks by name; nothing from them reaches a
// shell, a path or the app (CWE-78).
const onlyPrefixes = option("--only", "").split(",").map((p) => p.trim()).filter(Boolean);
// DEV-11 (2026-12-07): --develop runs the start check, the Develop-tab checks of develop-checks.mjs and the views
// check, and nothing that converts, trains or needs the audio models. --low-integrity also passes
// NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1 to the app (Windows local-connector test mode, DEV-36c).
const developMode = process.argv.includes("--develop");
const lowIntegrity = process.argv.includes("--low-integrity");
const DEVELOP_PREFIXES = ["Develop", "Settings › Backup:", "Connections on:", "Local connectors:"];
const ALWAYS_RUN = ["the app starts its real proxy", "every main view opens"];
if (!modelFile || !isAbsolute(modelFile) || !existsSync(modelFile)) {
  console.error("--model must be the absolute path of an existing .gguf model");
  process.exit(2);
}
// Owner rule 2026-11-29: PC test files live on the A: drive, so Windows runs must name their work folder.
if (WIN && (!workRoot || !isAbsolute(workRoot))) {
  console.error("--work must be an absolute folder on Windows (for example A:\\nexus-tests\\ct)");
  process.exit(2);
}
for (const p of [appBinary, join(servicesDir, `nexus-proxy${EXE}`), join(servicesDir, `nexus-runtime${EXE}`)]) {
  if (!existsSync(p)) {
    console.error(`missing: ${p}`);
    process.exit(2);
  }
}
mkdirSync(join(out, "screens"), { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** Polls `fn` until it returns a truthy value or `ms` passes. */
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    try {
      last = await fn();
      if (last) return last;
    } catch (e) {
      last = e;
    }
    await sleep(300);
  }
  throw new Error(typeof what === "function" ? what(last) : what);
}
/** A free loopback port. */
function freePort() {
  return new Promise((res, rej) => {
    const s = net.createServer();
    s.once("error", rej);
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => res(p));
    });
  });
}

const results = [];
let n = 0;
/** Steps skipped by --mpi-only (named by the start of their check text). */
// Since 2026-12-01 the command-line tool checks (swarm, big models, GPU, Studio) are skipped too.
const MPI_SKIPS = ["Convert:", "Chat lists the converted", "Train LoRA:", "Merge:", "Grow:", "Updates (.nxu):", "Peer swarm:", "Big models:", "Runtime › GPU:", "Studio:", "Chat (direct load):", "Runtime › Retrieval:"];
/** Runs one check, prints a TAP line, keeps going after a failure. */
async function check(name, fn) {
  if (mpiOnly && MPI_SKIPS.some((p) => name.startsWith(p))) return;
  if (onlyPrefixes.length && ![...onlyPrefixes, ...ALWAYS_RUN].some((p) => name.startsWith(p))) return;
  if (developMode && ![...DEVELOP_PREFIXES, ...ALWAYS_RUN].some((p) => name.startsWith(p))) return;
  n += 1;
  const t0 = Date.now();
  try {
    const detail = await fn();
    results.push({ n, name, ok: true, ms: Date.now() - t0, detail: detail ?? null });
    console.log(`ok ${n} - ${name}`);
  } catch (e) {
    results.push({ n, name, ok: false, ms: Date.now() - t0, error: String(e?.message ?? e) });
    console.log(`not ok ${n} - ${name}\n  # ${String(e?.message ?? e).split("\n").join("\n  # ")}`);
    await wd.screenshot(`fail-${n}.png`).catch(() => {});
    // The whole X screen too: a native dialog is not in the webview screenshot (Linux only).
    if (!WIN) try {
      execFileSync("import", ["-window", "root", join(out, "screens", `fail-${n}-screen.png`)], { timeout: 20_000 });
    } catch {
      /* no X screen grab available */
    }
  }
}
const expect = (c, m) => {
  if (!c) throw new Error(m);
};

/* ------------------------------------------------------------------ fresh home, data, models folder */

if (workRoot) mkdirSync(workRoot, { recursive: true });
const work = mkdtempSync(join(workRoot || tmpdir(), "nexus-native-ct-"));
const home = join(work, "home");
const data = join(work, "data");
const models = join(work, "models");
for (const d of [home, data, models]) mkdirSync(d, { recursive: true, mode: 0o700 });
// The model is copied (not linked: links are refused by design) into the runtime's models folder; a second copy is
// the second input of the Merge step.
const modelName = basename(modelFile);
copyFileSync(modelFile, join(models, modelName));
const browseDir = join(work, "browse");
mkdirSync(browseDir, { recursive: true });
copyFileSync(modelFile, join(browseDir, modelName.replace(/\.gguf$/i, "-copy.gguf")));
// Studio: the music and speech models are copied (not linked: the runtime refuses links) into the models folder.
const audioCopied = [];
if (audioModels && isAbsolute(audioModels)) {
  for (const name of ["musicgen-small", "parler-tts-tiny"]) {
    const src = join(audioModels, name);
    if (existsSync(src)) {
      cpSync(src, join(models, name), { recursive: true, dereference: false });
      audioCopied.push(name);
    }
  }
}
// Training data: short answer pairs, held-out the same style.
const rows = (k) =>
  Array.from({ length: k }, (_, i) => JSON.stringify({ prompt: `What colour is item ${i}?`, answer: `Item ${i} is blue.` })).join("\n") + "\n";
writeFileSync(join(work, "train.jsonl"), rows(16));
writeFileSync(join(work, "eval.jsonl"), rows(4));

const ports = { proxy: await freePort(), runtime: await freePort(), gateway: await freePort(), ollama: await freePort() };
writeFileSync(
  join(data, "claude-desktop.json"),
  JSON.stringify({
    version: 1,
    services: {
      proxy: { enabled: true, autoStart: true, binary: "nexus-proxy", port: ports.proxy, args: [] },
      runtime: { enabled: true, autoStart: true, binary: "nexus-runtime", port: ports.runtime, args: [] },
      gateway: { enabled: false, autoStart: false, binary: "node", port: ports.gateway, args: [] },
      // No Ollama runs on this port: every answer must come from the native runtime.
      ollama: { port: ports.ollama },
    },
    mockUpstream: false,
    setupDone: true,
    // Windows: the browsed copy is found by detection (the folder dialog is not driven there).
    modelRoots: WIN ? [models, browseDir] : [models],
    appearance: { theme: "system", density: "comfortable", reduceMotion: true },
    chat: { defaultModel: "", temperature: 0.2, showReceipts: true, keepHistory: true },
    privacy: { allowCatalogSearch: false, allowUpdateChecks: false },
    shortcuts: { quickAsk: null },
    mcp: { servers: [], allowedTools: [], toolPolicies: {} },
    tuning: {},
  }),
  { mode: 0o600 },
);

// SECURITY: allow-listed environment only (CWE-526). Windows needs its system variables to start processes.
const KEEP_ENV = WIN
  ? /^(SystemRoot|SystemDrive|windir|ComSpec|PATHEXT|NUMBER_OF_PROCESSORS|PROCESSOR_ARCHITECTURE|OS|LANG|TZ)$/i
  : /^(DISPLAY|XAUTHORITY|DBUS_SESSION_BUS_ADDRESS|LANG|LANGUAGE|LC_[A-Z]+|TZ|TMPDIR)$/;
const env = {};
for (const [k, v] of Object.entries(process.env)) if (KEEP_ENV.test(k) && v !== undefined) env[k] = v;
Object.assign(env, WIN ? {
  // The person's profile folders are replaced by the run's own, so keys, limits and WebView2 data stay in --work.
  USERPROFILE: home,
  APPDATA: join(home, "AppData", "Roaming"),
  LOCALAPPDATA: join(home, "AppData", "Local"),
  TEMP: join(work, "tmp"),
  TMP: join(work, "tmp"),
  PATH: `${servicesDir};${process.env.SystemRoot ?? "C:\\Windows"}\\System32;${process.env.SystemRoot ?? "C:\\Windows"}`,
} : {
  HOME: home,
  GDK_BACKEND: "x11",
  PATH: `${servicesDir}:/usr/bin:/bin`,
  // A CPU runtime can take minutes for a first reply; the proxy's upstream timeout is raised for this run.
  NEXUS_UPSTREAM_TIMEOUT_SECS: "900",
});
if (WIN) for (const d of [env.APPDATA, env.LOCALAPPDATA, env.TEMP]) mkdirSync(d, { recursive: true });
if (developMode) {
  // The Develop checks run `git --version` as an approved check and start an npx local connector, so the folders
  // holding git, node and npx are added to the app's PATH (found on the caller's PATH; nothing else is passed).
  // SECURITY: only directories of those named programs are added, never the caller's whole PATH (CWE-427).
  const sep = WIN ? ";" : ":";
  const dirs = [];
  for (const prog of WIN ? ["git.exe", "node.exe", "npx.cmd"] : ["git", "node", "npx", "bwrap"]) {
    for (const d of (process.env.PATH ?? "").split(sep)) {
      if (d && isAbsolute(d) && existsSync(join(d, prog))) {
        if (!dirs.includes(d)) dirs.push(d);
        break;
      }
    }
  }
  env.PATH = [env.PATH, ...dirs].join(sep);
  // A proxied network (the cloud box) needs its proxy settings for npx and the upstream fetch; a PC usually has none.
  for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"]) {
    if (process.env[k]) env[k] = process.env[k];
  }
  if (WIN) env.ProgramFiles = process.env.ProgramFiles ?? "C:\\Program Files";
  if (lowIntegrity) env.NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY = "1";
}

/* ------------------------------------------------------------------ WebDriver */

const driverLog = [];
const driverPort = await freePort();
// Windows: the "driver" is the app itself with a WebView2 debugging port (SECURITY-WARNING: any local process can
// drive the window while it is open; this run uses a throwaway profile and closes the app at the end).
const driver = WIN
  ? spawn(appBinary, [`--nexus-data-dir=${data}`], { env: { ...env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${driverPort}` }, stdio: ["ignore", "pipe", "pipe"] })
  : spawn(driverProgram, [`--port=${driverPort}`, "--host=127.0.0.1"], {
  // SECURITY: automation is allowed for this run only, through the driver's environment.
  env: { ...env, TAURI_WEBVIEW_AUTOMATION: "true" },
  stdio: ["ignore", "pipe", "pipe"],
});
driver.stdout.on("data", (c) => driverLog.push(c.toString("utf8")));
driver.stderr.on("data", (c) => driverLog.push(c.toString("utf8")));

const wd = {
  base: `http://127.0.0.1:${driverPort}`,
  id: null,
  async send(method, path, body, timeoutMs = 120_000) {
    const res = await fetch(this.base + path, {
      method,
      headers: body === undefined ? undefined : { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      // reported below
    }
    if (!res.ok) throw new Error(`WebDriver ${method} ${path}: HTTP ${res.status} ${json?.value?.message ?? text.slice(0, 300)}`);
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
  async click(xpath, ms = 20_000) {
    const el = await waitFor(() => this.find(xpath).catch(() => null), ms, `no element at ${xpath}`);
    await this.send("POST", this.at(`/element/${el}/click`), {});
  },
  async screenshot(name) {
    if (!this.id) return;
    const png = await this.send("GET", this.at("/screenshot"));
    writeFileSync(join(out, "screens", name), Buffer.from(png, "base64"));
  },
};

/** The CDP twin of `wd` (Windows): same methods, driven through scripts/win/cdp.mjs. */
if (WIN) {
  const { connect } = await import(pathToFileURL(join(repo, "scripts", "win", "cdp.mjs")).href);
  let c = null;
  const run = async (script, args, isAsync) => {
    const body = isAsync
      ? `new Promise((done) => { (function () { ${script} }).apply(null, [...${JSON.stringify(args)}, done]); })`
      : `(function () { ${script} }).apply(null, ${JSON.stringify(args)})`;
    return c.evaluate(body);
  };
  Object.assign(wd, {
    async start() {
      c = await connect(driverPort, 120_000);
      await c.send("Page.enable");
      this.id = "cdp";
    },
    exec(script, args = []) {
      return run(script, args, false);
    },
    execAsync(script, args = []) {
      return run(script, args, true);
    },
    async find(xpath) {
      const ok = await run(`return !!document.evaluate(arguments[0], document, null, 9, null).singleNodeValue;`, [xpath], false);
      return ok ? xpath : null;
    },
    async click(xpath, ms = 20_000) {
      await waitFor(() => this.find(xpath).catch(() => null), ms, `no element at ${xpath}`);
      await run(`const e = document.evaluate(arguments[0], document, null, 9, null).singleNodeValue; e.scrollIntoView({ block: "center" }); e.click(); return true;`, [xpath], false);
    },
    async screenshot(name) {
      if (!c) return;
      const { data: png } = await c.send("Page.captureScreenshot", { format: "png" });
      writeFileSync(join(out, "screens", name), Buffer.from(png, "base64"));
    },
  });
}
/** Native dialogs of the app's process (Windows, UI Automation): `{count, dialogs:[{title, texts, buttons}], pressed}`. */
function winDialogs(press = "", waitSeconds = 1) {
  const args = ["-NoProfile", "-File", join(repo, "scripts", "win", "dialog.ps1"), "-ProcessId", String(driver.pid), "-WaitSeconds", String(waitSeconds)];
  if (press) args.push("-Press", press);
  return JSON.parse(execFileSync("pwsh", args, { encoding: "utf8", timeout: 60_000 }).trim() || "{}");
}

const launcher = join(work, "launch-app.sh");
if (!WIN) writeFileSync(launcher, ["#!/bin/sh", "# Test-only: starts the app for WebKitWebDriver.", `exec '${appBinary}' "$@"`, ""].join("\n"), { mode: 0o700 });

function finish(code) {
  const summary = `${results.filter((r) => r.ok).length} passed, ${results.filter((r) => !r.ok).length} failed`;
  writeFileSync(join(out, "results.json"), JSON.stringify({ model: modelName, ports, results }, null, 2));
  writeFileSync(join(out, "summary.txt"), summary + "\n");
  writeFileSync(join(out, "driver.log"), driverLog.join(""));
  console.log(`# ${summary}`);
  try {
    // Windows: the app and the services it started (proxy, runtime) and its WebView2 processes, as one tree.
    if (WIN) execFileSync("taskkill", ["/PID", String(driver.pid), "/T", "/F"], { stdio: "ignore", timeout: 30_000 });
    else driver.kill("SIGTERM");
  } catch {
    // already gone
  }
  // The run's home, data and models folder hold copies of the model (gigabytes): remove them unless asked to keep
  // them for debugging (found 2026-11-30: seven runs left 7 GB behind).
  if (!keepWork) {
    try {
      rmSync(work, { recursive: true, force: true, maxRetries: 3 });
    } catch {
      console.log(`# could not remove ${work}`);
    }
  }
  process.exit(code);
}
const watchdog = setTimeout(() => {
  console.log("# watchdog: the click-through took longer than 3 hours");
  finish(2);
}, 3 * 3600_000);

try {
  if (WIN) await wd.start();
  else {
  await waitFor(async () => (await wd.send("GET", "/status", undefined, 2_000).catch(() => null))?.ready, 20_000, "WebKitWebDriver did not start");
  const session = await wd.send("POST", "/session", {
    capabilities: { alwaysMatch: { "webkitgtk:browserOptions": { binary: launcher, args: [`--nexus-data-dir=${data}`] }, timeouts: { script: 900_000, pageLoad: 60_000, implicit: 0 } } },
  });
  wd.id = session.sessionId;
  }
} catch (e) {
  console.log(`# the app did not start: ${e?.message ?? e}`);
  finish(2);
}

/* ------------------------------------------------------------------ page helpers */

const call = (method, payload = null) =>
  wd.execAsync(
    `const [m, p, done] = arguments;
     window.__TAURI_INTERNALS__.invoke("bridge_call", { method: m, payload: p }).then((v) => done({ value: v }), (e) => done({ error: String(e) }));`,
    [method, payload],
  );
/** Sets a React-controlled input, textarea or select by its aria-label (or id) the way typing would. */
const setField = (selector, value) =>
  wd.exec(
    `const [sel, v] = arguments;
     const el = document.querySelector(sel);
     if (!el) return false;
     const proto = el.tagName === "SELECT" ? HTMLSelectElement.prototype : el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
     Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
     el.dispatchEvent(new Event(el.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
     return true;`,
    [selector, value],
  );
const bodyText = () => wd.exec("return document.body.innerText;");
/** Whether the first element at `xpath` is a disabled control (null when there is none). */
const isDisabled = (xpath) =>
  wd.exec(
    `const n = document.evaluate(arguments[0], document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue;
     return n ? n.disabled === true : null;`,
    [xpath],
  );
const xdotool = (args) => execFileSync("xdotool", args, { encoding: "utf8", timeout: 15_000 }).trim();
function visibleWindows() {
  try {
    return xdotool(["search", "--onlyvisible", "--name", "."]).split("\n").filter(Boolean);
  } catch {
    return [];
  }
}
let mainWindow = null;
const waitForDialog = (before, ms = 30_000) => waitFor(() => visibleWindows().find((w) => w !== mainWindow && !before.has(w)), ms, "no dialog window appeared");
/** Picks `dir` in the open GTK folder dialog `dialog`: Ctrl+L, the path, Return (Return again if it only entered
 *  the folder); presses Escape and fails when the dialog does not close. */
async function chooseFolder(dialog, dir) {
  await keys(dialog, ["ctrl+l", `type:${dir}`, "Return"]);
  await sleep(1000);
  if (visibleWindows().includes(dialog)) await keys(dialog, ["Return"]);
  await sleep(1000);
  if (visibleWindows().includes(dialog)) {
    execFileSync("import", ["-window", "root", join(out, "screens", `folder-dialog-stuck-${Date.now()}.png`)], { timeout: 20_000 });
    await keys(dialog, ["Escape"]);
    throw new Error("the folder dialog did not accept the typed folder");
  }
}
async function keys(win, list) {
  for (const k of list) {
    xdotool(["windowfocus", win]);
    await sleep(300);
    if (k.startsWith("type:")) xdotool(["type", "--delay", "20", k.slice(5)]);
    else xdotool(["key", k]);
  }
}
/** Clicks `xpath`, waits for the native confirmation and approves it (Tab to Confirm, Return; on Windows the
 *  dialog's one non-Cancel button is pressed through UI Automation). */
async function clickAndApprove(xpath) {
  return approveAfter(() => wd.click(xpath), 30_000, xpath);
}
/** Runs `trigger` (which makes the app open a native confirmation) and approves that confirmation within `ms`.
 *  Used for clicks and for bridge calls that ask (develop-checks.mjs). */
async function approveAfter(trigger, ms = 30_000, xpath = "", alreadyOpen = false) {
  if (WIN) {
    await trigger();
    const seen = await waitFor(() => {
      const d = winDialogs("", 2);
      return d.count ? d : null;
    }, ms, "no confirmation dialog appeared");
    const buttons = (seen.dialogs?.[0]?.buttons ?? []).map((b) => b.name).filter((x) => x && x !== "Cancel");
    expect(buttons.length === 1, `unexpected dialog buttons: ${JSON.stringify(seen.dialogs)}`);
    expect(winDialogs(buttons[0], 2).pressed, `could not press ${buttons[0]}`);
    await waitFor(() => winDialogs("", 0).count === 0, 15_000, "the confirmation stayed open");
    return;
  }
  // alreadyOpen: a confirmation that may be on screen already (one that follows another) counts too.
  const before = alreadyOpen ? new Set() : new Set(visibleWindows());
  await trigger();
  const dialog = await waitForDialog(before, ms).catch(async (e) => {
    if (!xpath) throw e;
    // Say what was clicked, so a missing dialog can be told apart from a disabled or wrong button.
    const html = await wd.exec(`const r = document.evaluate(arguments[0], document, null, 9, null).singleNodeValue; return r ? r.outerHTML.slice(0, 300) : "(gone)";`, [xpath]).catch(() => "?");
    throw new Error(`${e.message}; clicked ${html}`);
  });
  execFileSync("import", ["-window", "root", join(out, "screens", `approve-${Date.now()}.png`)], { timeout: 20_000 });
  await keys(dialog, ["Tab", "Return"]);
  await waitFor(() => !visibleWindows().includes(dialog), 10_000, "the confirmation stayed open");
}
const nav = (label) => wd.click(`//nav[@aria-label='Main']//button[.//span[contains(@class,'nav-label') and normalize-space()='${label}']]`);
async function openWorkshop(step) {
  await nav("Models");
  await wd.click(`//*[@role='tab' or self::button][normalize-space()='Model Workshop']`);
  await wd.click(`//*[@role='radio' or @role='tab' or self::button][normalize-space()='${step}']`);
}

/* ------------------------------------------------------------------ checks */

await check("the app starts its real proxy and native runtime (no mock upstream, no Ollama)", async () => {
  await waitFor(() => wd.exec(`return !!document.querySelector('nav[aria-label="Main"]');`), 90_000, "the UI did not render");
  if (!WIN) mainWindow = await waitFor(() => {
    try {
      return xdotool(["search", "--onlyvisible", "--name", "^NEXUS Desktop$"]).split("\n")[0];
    } catch {
      return null;
    }
  }, 20_000, "the app window is not on the X screen");
  const svc = await waitFor(async () => {
    const l = (await call("services.list")).value;
    const st = (id) => l?.find?.((x) => x.id === id)?.state;
    return st("proxy") === "running" && st("runtime") === "running" ? l : null;
  }, 120_000, "proxy and runtime did not both reach running");
  // Offline Mode on is fine: everything here is loopback.
  await wd.screenshot("01-start.png");
  return svc.map((s) => `${s.id}:${s.state}`);
});

let convertedName = "";
await check(WIN ? "Convert: the detected model is queued and the GGUF converts to .nexus (the Windows folder dialog is not driven)" : "Convert: Browse folder… adds the model folder through the GTK dialog, and the GGUF converts to .nexus", async () => {
  await openWorkshop("Convert");
  if (WIN) {
    // Windows: the folder dialog is not driven; the browsed copy is a detected model (see the header).
    const v = await waitFor(
      () => wd.exec(`const o = [...document.querySelectorAll('#ws-model option')].find((o) => /-copy\\.gguf$/i.test(o.value)); return o ? o.value : null;`),
      120_000,
      "the browse folder's model is not in the detected list",
    );
    await setField("#ws-model", v);
    await waitFor(async () => /Conversion queue|waiting/.test(await bodyText()), 10_000, "the detected model was not queued");
  } else {
  const before = new Set(visibleWindows());
  await wd.click(`//button[normalize-space()='Browse folder…']`);
  const dialog = await waitForDialog(before);
  execFileSync("import", ["-window", "root", join(out, "screens", "02-browse-folder.png")], { timeout: 20_000 });
  await chooseFolder(dialog, browseDir);
  const added = await waitFor(async () => ((await bodyText()).match(/(\d+) models? added/) ?? [])[1], 30_000, "no 'models added' report after Browse folder");
  expect(Number(added) >= 1, `added ${added}`);
  }
  // The Browse folder copy is enough to prove the dialog path; convert the copy in the runtime's own folder too
  // would double the time, so the queue keeps only the browsed model.
  await wd.screenshot("03-convert-queue.png");
  await setField("#ws-container", "nexus-v1");
  await setField("#ws-policy", "q8_0");
  await clickAndApprove(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Convert']`);
  const state = await waitFor(async () => {
    const t = await wd.exec(`const q = document.querySelector('[aria-label="Conversion queue"]'); return q ? q.innerText : "";`);
    return /completed|failed|cancelled|refused/.test(t) ? t : null;
  }, 3_600_000, "the conversion did not finish");
  await wd.screenshot("04-converted.png");
  expect(/completed/.test(state), `queue: ${state}`);
  // The queue shows the file name ("x.nexus"); the runtime serves the model under its bare name ("x").
  convertedName = ((state.match(/→\s*(\S+)/) ?? [])[1] ?? "").replace(/\.nexus$/, "");
  expect(convertedName, `no output name in: ${state}`);
  return { queue: state.replace(/\s+/g, " ").slice(0, 300) };
});

/** Picks `model` in Chat, sends `text`, waits for a finished reply; returns its text. */
async function chatOnce(model, text, shot) {
  await nav("Chat");
  await waitFor(() => wd.exec(`return !!document.querySelector('textarea[aria-label="Message"]');`), 20_000, "no composer");
  await waitFor(async () => {
    const o = await wd.exec(`return [...document.querySelectorAll('select[aria-label="Model"] option')].map((o) => o.value);`);
    return o.find((v) => v === model || v === `${model}:latest`);
  }, 120_000, () => `the Model list never showed ${model}`);
  await wd.exec(`const sel = document.querySelector('select[aria-label="Model"]'); const v = [...sel.options].map(o=>o.value).find(x => x === arguments[0] || x === arguments[0] + ":latest"); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(sel, v); sel.dispatchEvent(new Event("change", { bubbles: true })); return v;`, [model]);
  const before = (await wd.exec(`return document.querySelectorAll('article[aria-label="Assistant"]').length;`)) ?? 0;
  await wd.exec(
    `const [t] = arguments; const box = document.querySelector('textarea[aria-label="Message"]');
     Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(box, t);
     box.dispatchEvent(new Event("input", { bubbles: true }));
     box.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", bubbles: true, cancelable: true })); return true;`,
    [text],
  );
  const reply = await waitFor(async () => {
    const t = await wd.exec(`return [...document.querySelectorAll('article[aria-label="Assistant"]')].map((a) => ({ text: a.innerText, writing: !!a.querySelector('[aria-label="Writing"]') }));`);
    const last = t[t.length - 1];
    return t.length > before && last && !last.writing && last.text.trim() ? last.text : null;
  }, 1_200_000, "no finished reply");
  await wd.screenshot(shot);
  return reply;
}

await check("Chat lists the converted .nexus model (served by the native runtime) and answers a typed message", async () => {
  expect(convertedName, "nothing was converted");
  const reply = await chatOnce(convertedName, "Reply with one short sentence: what is the capital of France?", "05-chat-native.png");
  expect(!/unreachable|HTTP 5\d\d|error/i.test(reply.slice(0, 80)), `reply looks like an error: ${reply.slice(0, 200)}`);
  return { reply: reply.slice(0, 300) };
});

await check("Train LoRA: a native training job runs to the end, the update is inspected and installed as the chat adapter", async () => {
  expect(convertedName, "nothing was converted");
  await openWorkshop("Train LoRA");
  const modelPath = await wd.exec(
    `const sel = document.querySelector('select[aria-label="LoRA model"]'); const o = [...sel.options].find((o) => o.value.replace(/\\\\/g, "/").endsWith("/" + arguments[0] + ".nexus")); return o ? o.value : null;`,
    [convertedName],
  );
  expect(modelPath, `the converted model is not in the Train LoRA list`);
  await setField('select[aria-label="LoRA model"]', modelPath);
  await setField('input[aria-label="LoRA training data"]', join(work, "train.jsonl"));
  await setField('input[aria-label="LoRA held-out data"]', join(work, "eval.jsonl"));
  await setField('input[aria-label="LoRA output name"]', "blue-adapter");
  await setField('input[aria-label="LoRA rank"]', "4");
  await setField('input[aria-label="LoRA steps"]', "8");
  await setField('input[aria-label="LoRA batch"]', "2");
  await setField('input[aria-label="LoRA learning rate"]', "0.0002");
  await wd.screenshot("06-train-form.png");
  await clickAndApprove(`//button[normalize-space()='Start training']`);
  const done = await waitFor(async () => {
    const t = await bodyText();
    // "Held-out data" is a field label, so only a lone "Held" badge counts.
    return /Adapter kept|\bHeld\b(?!-)|LoRA training: (failed|cancelled)/.test(t) ? t : null;
  }, 3_600_000, "the training job did not finish");
  await wd.screenshot("07-trained.png");
  expect(/Adapter kept/.test(done), `training: ${(done.match(/LoRA training:[^\n]*\n?[^\n]*/) ?? [done.slice(-400)])[0]}`);
  await wd.click(`//button[normalize-space()='Inspect update']`);
  await waitFor(async () => /update_id/.test(await bodyText()), 30_000, "no manifest after Inspect update");
  await clickAndApprove(`//button[normalize-space()='Use in chat']`);
  const listed = await waitFor(async () => {
    const t = await bodyText();
    return new RegExp(`${convertedName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s+adapter `).test(t) ? t : null;
  }, 60_000, "the adapter is not listed on the model");
  await wd.screenshot("08-adapter-installed.png");
  const losses = (listed.match(/Loss [^\n]*/) ?? [""])[0];
  const reply = await chatOnce(convertedName, "What colour is item 3?", "09-chat-with-adapter.png");
  return { losses, replyWithAdapter: reply.slice(0, 200) };
});

if (!skipMerge) {
  await check("Merge: two copies of the model merge (SLERP) through the confirmed fuse job", async () => {
    await openWorkshop("Merge");
    // The runtime's copy and the browsed copy: add both through the detected list / Browse.
    if (WIN) {
      // Windows: both copies are detected models; tick the browsed copy here, the runtime's copy below.
      await wd.exec(
        `const b = [...document.querySelectorAll('fieldset label input[type="checkbox"]')].find((x) => (x.closest('label')?.innerText || '').includes('-copy') && !x.checked); if (b) b.click(); return !!b;`,
      );
    } else {
    const before = new Set(visibleWindows());
    await wd.click(`//button[normalize-space()='Browse folder…']`);
    const dialog = await waitForDialog(before);
    await chooseFolder(dialog, browseDir);
    await waitFor(async () => /\d+ models? added/.test(await bodyText()), 30_000, "Browse folder added nothing to Merge");
    }
    // Tick the runtime folder's copy too.
    await wd.exec(
      `const boxes = [...document.querySelectorAll('fieldset label input[type="checkbox"]')]; const b = boxes.find((x) => { const t = x.closest('label')?.innerText || ''; return t.includes(arguments[0]) && !t.includes('-copy') && !x.checked; }); if (b) b.click(); return !!b;`,
      [modelName.replace(/\.gguf$/i, "")],
    );
    await wd.screenshot("10-merge-form.png");
    await clickAndApprove(`//button[normalize-space()='Merge models']`);
    const t = await waitFor(async () => {
      const s = await bodyText();
      return /Merge job: (completed|failed|cancelled)/.test(s) ? s : null;
    }, 3_600_000, "the merge job did not finish");
    await wd.screenshot("11-merged.png");
    expect(/Merge job: completed/.test(t), (t.match(/Merge job: [^\n]*/) ?? [""])[0]);
    return { status: (t.match(/Merge job: [^\n]*/) ?? [""])[0] };
  });
}

await check("Grow: the scan lists the model and a depth grow job writes a deeper model into the models folder", async () => {
  await openWorkshop("Grow");
  await wd.click(`//button[normalize-space()='Scan']`);
  await waitFor(async () => /\d+ models, \d+ groups/.test(await bodyText()), 120_000, "the grow scan did not answer");
  const basePath = await wd.exec(
    `const sel = document.querySelector('select[aria-label="Grow base model"]'); const o = [...sel.options].find((o) => o.value.replace(/\\\\/g, "/").endsWith("/" + arguments[0])); return o ? o.value : null;`,
    [modelName],
  );
  expect(basePath, "the runtime's model is not in the Grow base list");
  await setField('select[aria-label="Grow base model"]', basePath);
  await setField('input[aria-label="Grow keep layers"]', "13");
  await wd.click(`//button[normalize-space()='Fill layer ranges']`);
  await waitFor(async () => /The grown model will have 26 layers/.test(await bodyText()), 10_000, "the layer ranges were not filled");
  await setField('input[aria-label="Grow output name"]', "qwen-deeper");
  await setField('input[aria-label="Grow disk cap"]', "8");
  await wd.screenshot("12-grow-form.png");
  await clickAndApprove(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Grow model']`);
  const t = await waitFor(async () => {
    const s = await bodyText();
    return /Grow job: (completed|failed|cancelled)/.test(s) && (/In the models folder as|Not placed/.test(s) || /Grow job: (failed|cancelled)/.test(s)) ? s : null;
  }, 3_600_000, "the grow job did not finish");
  await wd.screenshot("13-grown.png");
  expect(/Grow job: completed/.test(t), (t.match(/Grow job: [^\n]*\n?[^\n]*/) ?? [""])[0]);
  expect(/In the models folder as/.test(t), "the grown model was not placed in the models folder");
  // Passive training: the step shows the scheduler state (no models are listed in a fresh home).
  await openWorkshop("Passive training");
  await waitFor(async () => /Scheduler (on|off)|No passive training policy yet/.test(await bodyText()), 20_000, "the passive training step did not load");
  await wd.screenshot("14-passive.png");
  return { grow: (t.match(/depth: [^\n]*/) ?? [""])[0] };
});

/** The `<name>.nexus` file under `dir` (bounded walk), or null. */
function findNexus(dir, name, depth = 0) {
  if (depth > 6) return null;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isFile() && e.name === `${name}.nexus`) return p;
    if (e.isDirectory()) {
      const f = findNexus(p, name, depth + 1);
      if (f) return f;
    }
  }
  return null;
}

/** The `.nxu` files under `dir` (depth-first, bounded), for finding the training job's output. */
function findNxu(dir, depth = 0, found = []) {
  if (depth > 6 || found.length > 50) return found;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) findNxu(p, depth + 1, found);
    else if (e.isFile() && e.name.endsWith(".nxu")) found.push(p);
  }
  return found;
}

await check("Updates (.nxu): verify and inspect the trained update, combine three peers' updates from an inbox, use the result in chat", async () => {
  expect(convertedName, "nothing was converted");
  expect(existsSync(peerTool), `the peer_updates example is missing: build it with cargo build -p nexus-runtime --release --example peer_updates`);
  const trained = findNxu(work).find((p) => p.includes("blue-adapter"));
  expect(trained, "the trained blue-adapter.nxu was not found under the test folder");
  const inbox = join(work, "inbox");
  mkdirSync(inbox, { recursive: true });
  const modelPath = findNexus(work, convertedName);
  expect(modelPath, "the converted .nexus file was not found");
  // Three signed updates from three throwaway keys (test fixture), plus a junk file that must be refused.
  execFileSync(peerTool, [modelPath, trained, inbox, "3"], { timeout: 600_000 });
  writeFileSync(join(inbox, "junk.nxu"), "not an update");
  await openWorkshop("Updates (.nxu)");
  const opt = await wd.exec(
    `const sel = document.querySelector('select[aria-label="Updates model"]'); const o = [...sel.options].find((o) => o.value.replace(/\\\\/g, "/").endsWith("/" + arguments[0] + ".nexus")); return o ? o.value : null;`,
    [convertedName],
  );
  expect(opt, "the converted model is not in the Updates list");
  await setField('select[aria-label="Updates model"]', opt);
  await setField('input[aria-label="Update file to check"]', trained);
  await wd.click(`//button[normalize-space()='Verify against model']`);
  const verified = await waitFor(async () => {
    const t = await bodyText();
    return /\bVerified\b|Refused:/.test(t) ? t : null;
  }, 300_000, "no answer from Verify");
  expect(/\bVerified\b/.test(verified), (verified.match(/Refused:[^\n]*/) ?? [""])[0]);
  await wd.screenshot("15-update-verified.png");
  await wd.click(`//button[normalize-space()='Inspect']`);
  await waitFor(async () => /Signature and manifest OK/.test(await bodyText()), 60_000, "no answer from Inspect");
  await setField('input[aria-label="Updates inbox folder"]', inbox);
  await setField('input[aria-label="Combine rank"]', "4");
  await setField('input[aria-label="Combine output name"]', "combined-blue");
  await wd.screenshot("16-combine-form.png");
  await clickAndApprove(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Combine updates']`);
  const t = await waitFor(async () => {
    const s = await bodyText();
    return /Combined \d+ of \d+ updates|Combine job: (failed|cancelled)/.test(s) ? s : null;
  }, 3_600_000, "the combine job did not finish");
  await wd.screenshot("17-combined.png");
  // The job's error (shown next to its state) is part of the failure message.
  expect(/Combined 3 of 4 updates/.test(t), (t.match(/Combine job: [^\n]*\n?[^\n]*|Combined [^\n]*/) ?? [""])[0]);
  expect(/Refused junk\.nxu/.test(t), "the junk file was not reported as refused");
  await clickAndApprove(`//button[normalize-space()='Use in chat']`);
  await waitFor(async () => /Combined update installed/.test(await bodyText()), 60_000, "the combined update was not installed");
  const reply = await chatOnce(convertedName, "What colour is item 5?", "18-chat-with-combined.png");
  return { combined: (t.match(/Combined [^\n]*/) ?? [""])[0], reply: reply.slice(0, 200) };
});

/* ------------------------------------------------------------------ tools that were command-line only (2026-12-01) */

/** The text of the TaskStatus badge `<label>: <state>` once the task is no longer running, or null. */
async function taskEnded(label) {
  const t = await bodyText();
  const m = t.match(new RegExp(`${label}: (done|failed|cancelled)`));
  return m ? { state: m[1], text: t } : null;
}
/** Waits for the task `label` to end and returns the page text; fails with the task's error line when not done. */
async function waitTaskDone(label, ms) {
  const r = await waitFor(() => taskEnded(label), ms, `${label} did not finish`);
  if (r.state !== "done") {
    const line = (r.text.match(new RegExp(`${label}: ${r.state}[^\\n]*\\n?[^\\n]*\\n?[^\\n]*`)) ?? [""])[0];
    throw new Error(line.replace(/\s+/g, " ").slice(0, 400));
  }
  return r.text;
}

await check("Peer swarm: shows the opt-in consent, turns on through the native confirmation, the kill switch turns it off", async () => {
  await nav("Swarm & Graph");
  await waitFor(async () => /Swarm (off|on|killed)/.test(await bodyText()), 30_000, "the Peer swarm card did not load");
  const before = await bodyText();
  expect(/Swarm off/.test(before), `the swarm is not off by default: ${(before.match(/Swarm \w+/) ?? [""])[0]}`);
  expect(/Before you turn it on/.test(before), "no consent text before turning the swarm on");
  await wd.screenshot("20-swarm-off.png");
  await clickAndApprove(`//button[normalize-space()='Turn on peer swarm']`);
  const on = await waitFor(async () => {
    await wd.click(`//button[normalize-space()='Refresh']`).catch(() => {});
    const t = await bodyText();
    return /Swarm on/.test(t) ? t : null;
  }, 60_000, "the swarm did not report on after the confirmation");
  await wd.screenshot("21-swarm-on.png");
  // SWM-10: with the swarm on, the card lists known peers and the relay state; the peer list route answers through
  // the bridge (management token added by the shell) and carries no addresses.
  expect(/Known peers/.test(on), "no Known peers section with the swarm on");
  expect(/Relay/.test(on), "no Relay row in the status");
  const peersAns = await call("runtime.call", { action: "swarmPeers", body: {} });
  const peersData = peersAns.value?.data ?? peersAns.value;
  expect(Array.isArray(peersData?.peers), `swarmPeers did not answer a list: ${JSON.stringify(peersAns).slice(0, 200)}`);
  expect(!/"(addr|addrs|observed|address)"/.test(JSON.stringify(peersData)), "the peer list carries an address");
  // SWM-11: the split-generation form shows with the swarm on; it stays disabled until the form is valid and says
  // why (a model path with a folder is refused before anything is sent).
  expect(/Run a model split across peers/.test(on), "no split-generation section with the swarm on");
  const splitBtn = `//button[normalize-space()='Run split across peers']`;
  expect((await isDisabled(splitBtn)) === true, "the split run button is enabled with an empty form");
  await setField('input[aria-label="Split model file"]', "../model.gguf");
  await setField('textarea[aria-label="Split message"]', "Name a planet.");
  const why = await waitFor(async () => (/no folders/.test(await bodyText()) ? true : null), 10_000, "no reason shown for a model path with a folder");
  expect(why && ((await isDisabled(splitBtn)) === true), "the split run button is enabled for a bad model path");
  await wd.exec(`document.querySelector('[aria-label="Run a model split across peers"]')?.scrollIntoView({ block: "center" }); return true;`, []);
  await wd.screenshot("21b-swarm-split-form.png");
  await wd.click(`//button[normalize-space()='Kill switch']`);
  const killed = await waitFor(async () => {
    await wd.click(`//button[normalize-space()='Refresh']`).catch(() => {});
    const t = await bodyText();
    // SWM-13 (PC run 2026-12-06): "Swarm off" can show for one refresh before the badge settles on "Swarm killed",
    // so wait for the kill switch's own state rather than accepting either word.
    return /Swarm killed/.test(t) ? t : null;
  }, 60_000, "the kill switch did not report Swarm killed");
  await wd.screenshot("22-swarm-killed.png");
  const settingsAns = await call("runtime.call", { action: "swarmSettingsGet", body: {} });
  const settings = settingsAns.value?.data ?? settingsAns.value;
  return { on: (on.match(/Swarm on/) ?? [""])[0], peers: peersData.peers.length, after: (killed.match(/Swarm (killed|off)/) ?? [""])[0], savedEnabled: settings?.settings?.enabled ?? null };
});

await check("Big models: slice plan, a confirmed slice run with every check passing, a confirmed slice fuse of two copies", async () => {
  await openWorkshop("Big models");
  const a = join(models, modelName);
  const b = join(browseDir, modelName.replace(/\.gguf$/i, "-copy.gguf"));
  await setField("#big-model", a);
  await setField("#big-slice", "64");
  await wd.click(`//button[normalize-space()='Plan slices']`);
  const plan = await waitFor(async () => ((await bodyText()).match(/Slices\s+(\d+) \(largest[^\n]*/) ?? [])[0], 60_000, "no slice plan");
  await setField('input[aria-label="Slice workers"]', "2");
  await setField('input[aria-label="Slice sweeps"]', "2");
  await setField('input[aria-label="RAM kept free"]', "256");
  await wd.screenshot("23-big-plan.png");
  await clickAndApprove(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Load every slice']`);
  const ran = await waitTaskDone("Slice run", 1_800_000);
  expect(/Every check passed/.test(ran), "the slice run did not report every check passed");
  await wd.screenshot("24-big-run.png");
  await setField("#big-a", a);
  await setField("#big-b", b);
  await setField("#big-out", "ct-fused");
  await setField("#big-fw", "2");
  await clickAndApprove(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Merge models']`);
  const fused = await waitTaskDone("Slice fuse", 3_600_000);
  await wd.screenshot("25-big-fused.png");
  const written = (fused.match(/Written to\s+([^\n]+)/) ?? [])[1] ?? "";
  expect(written && existsSync(written.trim()), `the fused folder is not on disk: ${written}`);
  return { plan, speed: (ran.match(/Speed\s+([^\n]+)/) ?? [])[1] ?? "", fused: written.trim(), similarity: (fused.match(/Similarity to A \/ B\s+([^\n]+)/) ?? [])[1] ?? "" };
});

await check("Runtime › GPU: List GPUs runs nothing on them; Test GPUs needs the native confirmation; the benchmark runs when an adapter passed", async () => {
  expect(convertedName, "nothing was converted");
  await nav("Runtime");
  await wd.click(`//*[@role='tab' or @role='radio' or self::button][normalize-space()='GPU']`);
  // GPU safety (2026-12-01): listing creates no device and runs no kernel, so no adapter may report a test result.
  const listedAns = await call("runtime.call", { action: "gpuAdapters", body: {} });
  const listed = listedAns.value?.data ?? listedAns.value;
  expect(Array.isArray(listed?.adapters), `no adapter list: ${JSON.stringify(listedAns).slice(0, 300)}`);
  const ran = listed.adapters.filter((a) => !/listed_not_tested|skipped_software_or_unknown/.test(a.status));
  expect(!ran.length, `listing ran a GPU kernel: ${JSON.stringify(ran)}`);
  await wd.click(`//button[normalize-space()='List GPUs']`);
  await clickAndApprove(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Test GPUs']`);
  const checked = await waitTaskDone("GPU check", 600_000);
  await wd.screenshot("26-gpu-check.png");
  const result = (checked.match(/Result: (\w+)/) ?? [])[1] ?? "none";
  const adapters = await wd.exec(`return [...document.querySelectorAll('#gpu-adapter option')].map((o) => o.value).filter(Boolean);`);
  if (!adapters.length) return { check: result, adapters: 0, bench: "skipped: no adapter passed the strict parity check (software adapters are skipped)" };
  await setField("#gpu-model", convertedName);
  await wd.click(`//button[normalize-space()='List matrices']`);
  await waitFor(() => wd.exec(`return document.querySelectorAll('#gpu-tensor option').length > 0;`), 60_000, "no Q8_0 matrices listed");
  await setField("#gpu-adapter", adapters[0]);
  await setField('input[aria-label="Benchmark tokens"]', "8");
  await clickAndApprove(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Run benchmark']`);
  const bench = await waitTaskDone("GPU benchmark", 1_800_000);
  await wd.screenshot("27-gpu-bench.png");
  expect(/Same answer on CPU and GPU/.test(bench), "the CPU and GPU answers differ");
  return { check: result, adapters: adapters.length, cpu: (bench.match(/(?:^|\n)CPU\s+(\d[^\n]*)/) ?? [])[1], gpu: (bench.match(/With GPU matrix\s+([^\n]+)/) ?? [])[1] };
});

await check("Updates (.nxu): a LoRA adapter is signed (confirmed), packed to .nxz and unpacked back to the same bytes", async () => {
  expect(loraAdapter && loraBase && existsSync(loraAdapter) && existsSync(loraBase), "--lora and --lora-base were not given (or are missing)");
  await openWorkshop("Updates (.nxu)");
  await setField("#nxu-adapter", loraAdapter);
  await setField("#nxu-base", loraBase);
  await setField('input[aria-label="Update family id"]', "llama");
  await setField('input[aria-label="Update alpha"]', "16");
  await setField("#nxu-out", "ct-signed");
  await wd.screenshot("28-sign-form.png");
  await clickAndApprove(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Sign update']`);
  await waitTaskDone("Signing", 900_000);
  const signed = join(models, "updates", "ct-signed.nxu");
  expect(existsSync(signed), `no signed update at ${signed}`);
  await wd.screenshot("29-signed.png");
  await setField("#nxz-file", signed);
  await setField("#nxz-out", "ct-packed");
  await wd.click(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Pack update']`);
  const packAns = await waitFor(async () => {
    const t = await bodyText();
    return /"nxz_bytes"|Packing was refused/.test(t) ? t : null;
  }, 300_000, "no pack result");
  // The result block's label is not visible text, so the JSON itself is matched.
  expect(/"nxz_bytes"/.test(packAns), (packAns.match(/Packing was refused[^\n]*\n?[^\n]*/) ?? [""])[0]);
  const packed = join(models, "updates", "ct-packed.nxz");
  expect(existsSync(packed), "no .nxz written");
  await wd.click(`//*[@role='radio' or @role='tab' or self::button][normalize-space()='Unpack .nxz → .nxu']`);
  await setField("#nxz-file", packed);
  await setField("#nxz-out", "ct-unpacked");
  await wd.click(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='Unpack update']`);
  const unpackAns = await waitFor(async () => {
    const t = await bodyText();
    return /"checked":|Unpacking was refused/.test(t) ? t : null;
  }, 300_000, "no unpack result");
  expect(/"checked":/.test(unpackAns), (unpackAns.match(/Unpacking was refused[^\n]*\n?[^\n]*/) ?? [""])[0]);
  await wd.screenshot("30-unpacked.png");
  const unpacked = join(models, "updates", "ct-unpacked.nxu");
  const same = readFileSync(signed).equals(readFileSync(unpacked));
  expect(same, "the unpacked update differs from the signed one");
  return { signedBytes: statSync(signed).size, packedBytes: statSync(packed).size, identical: same };
});

/** Studio: makes one clip of `kind` ("music" | "speech") and checks the AI label and the stored record. */
async function studioClip(kind, label, button, promptValue, shot) {
  await nav("Studio");
  await setField(`#studio-${kind}-prompt`, promptValue);
  if (kind === "music") await setField("#studio-music-seconds", "4");
  await setField(`#studio-${kind}-seed`, "7");
  await wd.click(`//button[contains(concat(' ',@class,' '),' primary ') and normalize-space()='${button}']`);
  await waitTaskDone(label, 2_400_000);
  await wd.screenshot(shot);
  // Read only this kind's card: both Studio cards are on one page, so the page text would hold the music card's
  // result while the speech check runs (PC run 2026-12-01 recorded the music detail for speech).
  const t = await wd.exec(`return document.getElementById("studio-${kind}-prompt").closest("section.card").innerText;`);
  expect(/AI-generated/.test(t), "no AI-generated label");
  const secs = Number((t.match(/([\d.]+) s received/) ?? [])[1] ?? 0);
  expect(secs > 0, "no audio received");
  expect(/SHA-256/.test(t), "no stored output record (SHA-256)");
  const model = ((t.match(/Model\s+([^\n]+)/) ?? [])[1] ?? "").trim();
  const want = kind === "music" ? "musicgen-small" : "parler-tts-tiny";
  expect(model.includes(want), `the ${kind} card reports model "${model}", expected ${want}`);
  return { seconds: secs, firstAudio: (t.match(/First audio after\s+([^\n]+)/) ?? [])[1] ?? "", model };
}

await check("Studio: music (MusicGen small) streams from the native runtime, labelled AI-generated and stored", async () => {
  expect(audioCopied.includes("musicgen-small"), "--audio-models did not hold musicgen-small/");
  return studioClip("music", "Music", "Make music", "calm lo-fi piano with soft drums", "31-studio-music.png");
});

await check("Studio: speech (Parler-TTS tiny) streams from the native runtime, labelled AI-generated and stored", async () => {
  expect(audioCopied.includes("parler-tts-tiny"), "--audio-models did not hold parler-tts-tiny/");
  return studioClip("speech", "Speech", "Speak", "Hello from the NEXUS desktop test.", "32-studio-speech.png");
});

/** MPI-12: Add to answer in the real window. While a long reply streams, a typed message is added with **Add to answer**;
 *  the reply must say it adds live (native runtime), the message must show as its own turn, and the model must follow it. */
await check("Add to answer: a message added while the reply streams is read by the native model (MPI-12)", async () => {
  const model = mpiOnly ? modelName.replace(/\.gguf$/i, "") : convertedName;
  expect(model, "no model to chat with");
  // A long reply leaves time to click: raise the runtime's default reply length for this run (loopback). A fast PC
  // finished 400 tokens of a 0.5B model before the click landed (PC run 2026-12-01), so allow 4000 (runtime max 65536).
  await fetch(`http://127.0.0.1:${ports.runtime}/v1/nexus/runtime/config`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ default_max_tokens: 4000 }) }).catch(() => {});
  await nav("Chat");
  await waitFor(() => wd.exec(`return !!document.querySelector('textarea[aria-label="Message"]');`), 20_000, "no composer");
  await waitFor(async () => {
    const o = await wd.exec(`return [...document.querySelectorAll('select[aria-label="Model"] option')].map((o) => o.value);`);
    return o.find((v) => v === model || v === `${model}:latest`);
  }, 120_000, () => `the Model list never showed ${model}`);
  await wd.exec(`const sel = document.querySelector('select[aria-label="Model"]'); const v = [...sel.options].map(o=>o.value).find(x => x === arguments[0] || x === arguments[0] + ":latest"); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(sel, v); sel.dispatchEvent(new Event("change", { bubbles: true })); return v;`, [model]);
  const typeAndEnter = (t, enter) => wd.exec(
    `const [t, enter] = arguments; const box = document.querySelector('textarea[aria-label="Message"]');
     Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(box, t);
     box.dispatchEvent(new Event("input", { bubbles: true }));
     if (enter) box.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", bubbles: true, cancelable: true })); return true;`,
    [t, enter],
  );
  await typeAndEnter("Write the numbers from 1 to 1000 in words, one per line, without stopping.", true);
  // Wait until the button shows and some of the reply is on screen (the runtime's output gate releases text in windows).
  await waitFor(async () => wd.exec(
    `const b = [...document.querySelectorAll('button')].some((x) => x.innerText.trim() === 'Add to answer');
     const a = [...document.querySelectorAll('article[aria-label="Assistant"]')].pop();
     return b && a && a.querySelector('[aria-label="Writing"]') && a.innerText.replace(/\s+/g, '').length > 30;`), 600_000, "no streaming reply with Add to answer");
  const live = /Adds live/.test(await bodyText());
  await wd.screenshot("mpi-01-streaming.png");
  const added = "Stop counting now and reply with only the single word BANANA.";
  // Type and click in one page call, so the reply cannot end between the two driver round trips. The click is the
  // button's own click(), the same handler a mouse click runs.
  const clicked = await wd.exec(
    `const box = document.querySelector('textarea[aria-label="Message"]');
     Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(box, arguments[0]);
     box.dispatchEvent(new Event("input", { bubbles: true }));
     return new Promise((done) => setTimeout(() => {
       const b = [...document.querySelectorAll('button')].find((x) => x.innerText.trim() === 'Add to answer');
       const writing = !!document.querySelector('article[aria-label="Assistant"] [aria-label="Writing"]');
       if (b && !b.disabled) b.click();
       done({ button: !!b, enabled: !!b && !b.disabled, writing });
     }, 50));`,
    [added],
  );
  // Toasts close after a few seconds, so read them right after the click too (PC run 3: a refusal toast was gone
  // by the end of the 9-minute reply).
  await sleep(1500);
  const toastsAfterClick = await wd.exec(`return [...document.querySelectorAll('[role="status"], [role="alert"], .toast')].map((t) => t.innerText).join(" | ").slice(0, 300);`).catch(() => "");
  const turns = await waitFor(async () => {
    const t = await wd.exec(`return [...document.querySelectorAll('article')].map((a) => ({ who: a.getAttribute('aria-label'), text: a.innerText, writing: !!a.querySelector('[aria-label="Writing"]') }));`);
    return t.length && !t.some((x) => x.writing) && t[t.length - 1].who === "Assistant" ? t : null;
  }, 1_200_000, "the reply did not finish after Add to answer");
  await wd.screenshot("mpi-02-after.png");
  const userIdx = turns.map((x) => x.who === "You" && x.text.includes(added)).lastIndexOf(true);
  expect(live, "the badge did not say the message is added live (native)");
  // On failure say why: whether the reply was still writing at the click, any toast, and the turn order seen.
  const why = async () => {
    const toastText = await wd.exec(`return [...document.querySelectorAll('[role="status"], [role="alert"], .toast')].map((t) => t.innerText).join(" | ").slice(0, 300);`).catch(() => "");
    const order = turns.map((x) => `${x.who}(${x.text.length})`).join(" > ");
    return `at the click: ${JSON.stringify(clicked)}; toasts after the click: ${toastsAfterClick || "none"}; toasts at the end: ${toastText || "none"}; turns: ${order}`;
  };
  expect(clicked.button && clicked.enabled && clicked.writing, `the reply was no longer writing when Add to answer was clicked (${await why()})`);
  expect(userIdx > 0 && turns[userIdx - 1].who === "Assistant", `the added message is not its own turn after the first part of the reply (${await why()})`);
  const after = turns[turns.length - 1].text;
  expect(/banana/i.test(after), `the model did not follow the added message: ${after.slice(-200)}`);
  return { before: turns[userIdx - 1].text.slice(-160), after: after.slice(-200) };
});

/** Native runtime parity (2026-12-07, thread "Build full native NEXUS runtime"): the GGUF in the models folder is
 *  chatted with as it is (direct load, no conversion step), so a family that only became native lately (for example
 *  Qwen 3.5 or Gemma 4) is proven to answer through the desktop's own chat path. */
const directName = modelName.replace(/\.gguf$/i, "");
await check("Chat (direct load): the GGUF answers in Chat without converting it first (native runtime)", async () => {
  const reply = await chatOnce(directName, "Reply with one short sentence: what is the capital of France?", "direct-01-chat.png");
  expect(!/unreachable|HTTP [45]\d\d|error/i.test(reply.slice(0, 80)), `reply looks like an error: ${reply.slice(0, 200)}`);
  expect(/paris/i.test(reply), `the reply does not name Paris: ${reply.slice(0, 200)}`);
  return { model: directName, reply: reply.slice(0, 300) };
});

/** Runtime › Retrieval "Try a sweep": an incremental, most-relevant-first sweep over pasted text runs on the native
 *  runtime, the report renders, and "Next cycle" resumes from the saved state. The text is the test's own (three
 *  short sections, one planted fact); nothing from it reaches a shell (CWE-78). */
await check("Runtime › Retrieval: Try a sweep runs an incremental sweep on the native runtime and Next cycle resumes it", async () => {
  const filler = (topic) => `${topic} `.repeat(1) + "The section describes routine maintenance, opening hours and visitor numbers for the season. ".repeat(4);
  const text = [
    filler("The harbour market is busy in summer."),
    filler("The city library added new reading rooms.") + "The archive room password is copper-otter-nine, written on the keeper's card.",
    filler("The ferry service changed its timetable."),
  ].join("\n\n");
  await nav("Runtime");
  await wd.click(`//*[@role='tab' or @role='radio' or self::button][normalize-space()='Retrieval']`);
  await waitFor(() => wd.exec(`return !!document.querySelector('#sw-q');`), 20_000, "no Try a sweep card");
  const model = await waitFor(async () => {
    const o = await wd.exec(`return [...document.querySelectorAll('#sw-model option')].map((o) => o.value);`);
    return o.find((v) => v === directName || v === `${directName}:latest`);
  }, 120_000, () => `the sweep Model list never showed ${directName}`);
  await setField("#sw-model", model);
  await setField("#sw-slice", "400");
  await setField("#sw-q", "What is the password for the archive room?");
  await setField("#sw-text", text);
  await wd.exec(`document.querySelector('#sw-mode').closest('details').open = true; return true;`);
  await setField("#sw-mode", "incremental");
  await setField("#sw-order", "sequential");
  await setField("#sw-slices_per_cycle", "1");
  await setField("#sw-max_new_tokens", "96");
  const cyclesShown = () => wd.exec(`const t = [...document.querySelectorAll('table.table')].find((x) => /Cycle/.test(x.innerText)); return t ? [...t.querySelectorAll('tbody tr')].map((r) => r.innerText.replace(/\s+/g, ' ')) : null;`);
  const waitReport = (prev) => waitFor(async () => {
    const rows = await cyclesShown();
    const busy = await wd.exec(`return [...document.querySelectorAll('button')].some((b) => /Run sweep|Next cycle/.test(b.innerText) && (b.disabled || b.getAttribute('aria-busy') === 'true'));`);
    return rows && rows.length && JSON.stringify(rows) !== JSON.stringify(prev) && !busy ? rows : null;
  }, 1_200_000, "no sweep report");
  await wd.click(`//button[normalize-space()='Run sweep']`);
  const first = await waitReport(null);
  await wd.screenshot("sweep-01-first.png");
  const body1 = await bodyText();
  const total = Number((body1.match(/Slices read\s*1 of (\d+)/) ?? [])[1]);
  expect(total >= 2, `the report does not show 1 of several slices read: ${body1.slice(-600)}`);
  const steps = [first];
  // Sequential order puts the fact in the middle: resume until it is answered or every slice was read.
  for (let i = 0; i < total - 1 && i < 5 && /More to sweep/.test(await bodyText()); i += 1) {
    await wd.click(`//button[normalize-space()='Next cycle']`);
    steps.push(await waitReport(steps[steps.length - 1]));
  }
  await wd.screenshot("sweep-02-resumed.png");
  const body = await bodyText();
  expect(steps.length >= 2, `Next cycle never ran (first report: ${first.join(" / ")})`);
  expect(/^2\s/.test(steps[1][0]), `the resumed call did not continue the cycle count: ${steps[1].join(" / ")}`);
  const status = (body.match(/Answered|More to sweep|Every slice read, no grounded answer|Cycle limit reached/) ?? [])[0];
  return { status, slices: total, answered: /copper-otter-nine/i.test(body), cycles: steps.map((r) => r.join(" / ").slice(0, 160)) };
});

if (developMode) {
  const { developChecks } = await import(pathToFileURL(join(here, "develop-checks.mjs")).href);
  await developChecks({ check, expect, wd, call, setField, bodyText, nav, sleep, waitFor, approveAfter, clickAndApprove, winDialogs: WIN ? winDialogs : null, WIN, work, out, repo, modelId: directName });
}

await check("every main view opens without page errors", async () => {
  await wd.exec(`window.__errs = []; window.addEventListener("error", (e) => window.__errs.push(String(e.message))); window.addEventListener("unhandledrejection", (e) => window.__errs.push(String(e.reason))); return true;`);
  const labels = await wd.exec(`return [...document.querySelectorAll('nav[aria-label="Main"] .nav-label')].map((s) => s.textContent.trim());`);
  for (const l of labels) {
    await nav(l);
    await sleep(700);
    await wd.screenshot(`view-${l.replace(/[^A-Za-z0-9]+/g, "-")}.png`);
  }
  const errs = await wd.exec("return window.__errs;");
  expect(errs.length === 0, `page errors: ${errs.join(" | ").slice(0, 500)}`);
  return { views: labels };
});

clearTimeout(watchdog);
finish(results.every((r) => r.ok) ? 0 : 1);
