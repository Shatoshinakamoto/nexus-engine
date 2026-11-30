/**
 * File: claude-ui/tests/setup-import.test.ts
 * Purpose: Unit tests for the first-run wizard's shared rules (src/shared/setup.ts), the Studio and other-variant
 *          import mapping (src/shared/studio-import.ts) and the two settings the wizard adds (`setupDone`,
 *          `engineStatePath`) in the validator, the change list and the proxy's launch plan.
 * Inputs: hand-written PATH values, folders, `--version` answers, Ollama replies and Studio files, including hostile
 *         ones (relative and network PATH entries, `..`, bidirectional characters, prototype keys, out-of-range values).
 * Outputs: node:test results.
 * Security: covers CWE-427 (only absolute PATH folders are searched), CWE-345 (a `--version` answer must name the
 *           expected program), CWE-22/CWE-451 (folder checks), CWE-915/CWE-1321 (allow-list import, own keys only),
 *           CWE-918 (loopback ports only), CWE-1188 (security switches never imported) and CWE-73 (engine state file
 *           checks and its confirmation as a sensitive change).
 * Dependencies: node:test, node:assert (built in); run with `npm test` (tsx).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { checkEngineStatePath, defaultConfig, validateConfig } from "../src/shared/config.ts";
import { configChanges } from "../src/shared/config-diff.ts";
import { buildLaunchPlan } from "../src/shared/launch.ts";
import {
  approxSize,
  candidatePaths,
  checkFolder,
  checkProgramPath,
  downloadBytes,
  isHiddenOrControl,
  isProgramPath,
  MAX_PATH_ENTRIES,
  MAX_PROGRAM_PATH_CHARS,
  parseOllamaTags,
  parseOllamaVersion,
  parseVersionOutput,
  programFileName,
  searchPathEntries,
  SUGGESTED_MODEL,
} from "../src/shared/setup.ts";
import { mapOtherVariant, mapStudioSettings, MAX_STUDIO_SETTINGS_BYTES, parseStudioJson, studioPaths } from "../src/shared/studio-import.ts";

/** A right-to-left override, built from its code point so this file holds no hidden character. */
const RLO = String.fromCodePoint(0x202e);

test("program file names follow the platform", () => {
  assert.equal(programFileName("proxy", false), "nexus-proxy");
  assert.equal(programFileName("runtime", true), "nexus-runtime.exe");
});

test("hidden and control characters are recognised by code point", () => {
  for (const cp of [0x00, 0x1f, 0x7f, 0x85, 0x200b, 0x200f, 0x2028, 0x202e, 0x2066, 0x2069, 0xfeff]) assert.ok(isHiddenOrControl(cp), cp.toString(16));
  for (const cp of [0x20, 0x41, 0xe9, 0x2014, 0x2026, 0x4e2d]) assert.ok(!isHiddenOrControl(cp), cp.toString(16));
});

test("a typed folder must be absolute, plain and without ..", () => {
  assert.deepEqual(checkFolder("/home/me/nexus-engine/", false), { ok: true, path: "/home/me/nexus-engine" });
  assert.deepEqual(checkFolder("  /  ", false), { ok: true, path: "/" });
  assert.deepEqual(checkFolder("D:/Github/nexus-engine\\", true), { ok: true, path: "D:\\Github\\nexus-engine" });
  assert.deepEqual(checkFolder("C:\\", true), { ok: true, path: "C:\\" });
  for (const bad of [null, 42, "", "   ", "nexus-engine", "./x", "~/x", "/a/../b", `/home/${RLO}gpj.exe`, `/a${"b".repeat(1024)}`]) {
    assert.equal(checkFolder(bad, false).ok, false, String(bad).slice(0, 40));
  }
  for (const bad of ["\\\\server\\share\\x", "//server/share", "nexus", "C:relative", "D:\\x\\..\\y"]) assert.equal(checkFolder(bad, true).ok, false, bad);
  const unc = checkFolder("\\\\server\\share", true);
  assert.ok(!unc.ok && /Network folders/.test(unc.error));
});

test("only absolute PATH folders are searched, once each (CWE-427)", () => {
  const unix = searchPathEntries("/usr/local/bin::.:bin:/usr/local/bin/:/opt/nexus/bin:/x/../y", false);
  assert.deepEqual(unix.dirs, ["/usr/local/bin", "/opt/nexus/bin"]);
  assert.equal(unix.skipped, 5, "empty, '.', relative, duplicate and '..' entries");
  const win = searchPathEntries('C:\\Windows\\system32;"C:\\Program Files\\NEXUS";.;\\\\server\\tools;c:\\windows\\SYSTEM32\\;;relative', true);
  assert.deepEqual(win.dirs, ["C:\\Windows\\system32", "C:\\Program Files\\NEXUS"]);
  assert.equal(win.skipped, 5);
  const many = searchPathEntries(Array.from({ length: 80 }, (_, i) => `/p${i}`).join(":"), false);
  assert.equal(many.dirs.length, MAX_PATH_ENTRIES);
  assert.equal(many.skipped, 80 - MAX_PATH_ENTRIES);
});

test("candidates come in the wizard's order: bundled, checkout, PATH; proxy first", () => {
  const r = candidatePaths({ bundledDir: "/opt/NEXUS Desktop/resources/bin", checkout: "/home/me/nexus-engine", pathValue: "/usr/bin:.", windows: false });
  assert.equal(r.skippedPathEntries, 1);
  assert.deepEqual(
    r.paths.map((c) => `${c.service} ${c.source} ${c.path}`),
    [
      "proxy bundled /opt/NEXUS Desktop/resources/bin/nexus-proxy",
      "proxy checkout /home/me/nexus-engine/target/release/nexus-proxy",
      "proxy path /usr/bin/nexus-proxy",
      "runtime bundled /opt/NEXUS Desktop/resources/bin/nexus-runtime",
      "runtime checkout /home/me/nexus-engine/target/release/nexus-runtime",
      "runtime path /usr/bin/nexus-runtime",
    ],
  );
  const w = candidatePaths({ bundledDir: null, checkout: "D:\\Github\\nexus-engine", pathValue: "C:\\Tools", windows: true });
  assert.deepEqual(w.paths.map((c) => c.path), [
    "D:\\Github\\nexus-engine\\target\\release\\nexus-proxy.exe",
    "C:\\Tools\\nexus-proxy.exe",
    "D:\\Github\\nexus-engine\\target\\release\\nexus-runtime.exe",
    "C:\\Tools\\nexus-runtime.exe",
  ]);
  assert.deepEqual(candidatePaths({ bundledDir: null, checkout: null, pathValue: "/", windows: false }).paths[0].path, "/nexus-proxy");
  // The checkout's target/release on PATH too: listed once, as the checkout.
  const twice = candidatePaths({ bundledDir: null, checkout: "C:\\src\\nexus", pathValue: "c:\\SRC\\nexus\\target\\release;C:\\bin", windows: true });
  assert.deepEqual(twice.paths.map((c) => `${c.source} ${c.path}`), [
    "checkout C:\\src\\nexus\\target\\release\\nexus-proxy.exe",
    "path C:\\bin\\nexus-proxy.exe",
    "checkout C:\\src\\nexus\\target\\release\\nexus-runtime.exe",
    "path C:\\bin\\nexus-runtime.exe",
  ]);
});

test("Ollama's version must be a plain version string", () => {
  assert.equal(parseOllamaVersion({ version: "0.13.0" }), "0.13.0");
  for (const bad of [null, [], { version: 13 }, { version: "" }, { version: "0.13.0 <script>" }, { version: "x".repeat(33) }]) assert.equal(parseOllamaVersion(bad), null);
});

test("only files named exactly like the program may be checked", () => {
  assert.ok(isProgramPath("/usr/bin/nexus-proxy", "proxy", false));
  assert.ok(!isProgramPath("/usr/bin/nexus-proxy", "runtime", false));
  assert.ok(!isProgramPath("/usr/bin/nexus-proxy.sh", "proxy", false));
  assert.ok(!isProgramPath("/usr/bin/NEXUS-PROXY", "proxy", false));
  assert.ok(isProgramPath("C:\\Tools\\NEXUS-PROXY.EXE", "proxy", true));
  assert.ok(isProgramPath("C:/Tools/nexus-runtime.exe", "runtime", true));
  assert.ok(!isProgramPath("C:\\Tools\\nexus-proxy", "proxy", true));
});

test("a typed program path must be absolute, plain and name the program (CWE-73, CWE-427)", () => {
  // SECURITY: the wizard runs only a file the user named in full, never one found through a relative or network path.
  assert.deepEqual(checkProgramPath("  /opt/nexus/bin/nexus-proxy  ", "proxy", false), { ok: true, path: "/opt/nexus/bin/nexus-proxy" });
  assert.deepEqual(checkProgramPath("D:/Tools/NEXUS-RUNTIME.EXE", "runtime", true), { ok: true, path: "D:\\Tools\\NEXUS-RUNTIME.EXE" });
  const cases: [unknown, boolean, string][] = [
    [null, false, "Enter the full path of nexus-proxy."],
    ["   ", false, "Enter the full path of nexus-proxy."],
    [`/${"a".repeat(1024)}/nexus-proxy`, false, "Paths can be at most 1024 characters."],
    [`/usr/bin/${RLO}nexus-proxy`, false, "The path contains control or invisible characters."],
    ["nexus-proxy", false, "Enter the full path of nexus-proxy, starting with /."],
    ["/usr/../bin/nexus-proxy", false, 'The path must not contain "..".'],
    ["/usr/bin/nexus-runtime", false, "Only a program named nexus-proxy can be checked here."],
    ["/usr/bin/nexus-proxy/", false, "Only a program named nexus-proxy can be checked here."],
    ["\\\\server\\share\\nexus-proxy.exe", true, "Programs on network folders are not run. Copy the program to this computer first."],
    ["//server/share/nexus-proxy.exe", true, "Programs on network folders are not run. Copy the program to this computer first."],
    ["C:nexus-proxy.exe", true, "Enter the full path of nexus-proxy.exe, starting with a drive letter (C:\\…)."],
    ["C:\\Tools\\nexus-proxy", true, "Only a program named nexus-proxy.exe can be checked here."],
  ];
  for (const [raw, windows, error] of cases) assert.deepEqual(checkProgramPath(raw, "proxy", windows), { ok: false, error }, String(raw).slice(0, 40));
});

test("a program path is at most 200 characters, so the confirmation shows all of it (CWE-451)", () => {
  // SECURITY: the dialog and the Activity log would cut a longer path, and the person would allow a program whose
  // folder they could not read in full.
  assert.equal(MAX_PROGRAM_PATH_CHARS, 200);
  const posix = `/${"p".repeat(187)}/nexus-proxy`;
  assert.equal(posix.length, 200);
  assert.deepEqual(checkProgramPath(posix, "proxy", false), { ok: true, path: posix });
  assert.deepEqual(checkProgramPath(`  ${posix}  `, "proxy", false), { ok: true, path: posix }, "spaces around the path do not count");
  const tooLong = "Only paths of up to 200 characters can be checked here, so that the confirmation shows the whole path. Move nexus-proxy to a shorter path.";
  assert.deepEqual(checkProgramPath(`/p${posix}`, "proxy", false), { ok: false, error: tooLong });
  const windows = ["C:", "w".repeat(181), "nexus-proxy.exe"].join("\\");
  assert.equal(windows.length, 200);
  assert.deepEqual(checkProgramPath(windows.split("\\").join("/"), "proxy", true), { ok: true, path: windows }, "either slash is accepted; the cleaned path uses backslashes");
  assert.deepEqual(checkProgramPath(["C:", "w".repeat(182), "nexus-proxy.exe"].join("\\"), "proxy", true), { ok: false, error: tooLong.replace("nexus-proxy to", "nexus-proxy.exe to") });
  // A long path that names another program gets the name message first.
  assert.deepEqual(checkProgramPath(`/${"p".repeat(300)}/nexus-runtime`, "proxy", false), { ok: false, error: "Only a program named nexus-proxy can be checked here." });
});

test("a --version answer must name the expected program (CWE-345)", () => {
  assert.deepEqual(parseVersionOutput("nexus-proxy 0.1.0\n", "proxy"), { ok: true, version: "0.1.0" });
  assert.deepEqual(parseVersionOutput("\n\r\n  nexus-runtime v1.2.3-rc.1 (abc)\n", "runtime"), { ok: true, version: "1.2.3-rc.1" });
  const other = parseVersionOutput("nexus-runtime 0.1.0", "proxy");
  assert.ok(!other.ok && other.error === "That program says it is nexus-runtime, not nexus-proxy.");
  for (const junk of ["", "usage: something", "nexus-proxy", "nexus-proxy 1.2", "Python 3.12.1", `nexus-proxy 0.1.0${RLO}`.replace("0.1.0", "x")]) {
    const r = parseVersionOutput(junk, "proxy");
    assert.equal(r.ok, false, junk);
  }
});

test("Ollama's model list is read with bounds", () => {
  const models = parseOllamaTags({
    models: [
      { name: "llama3.2:1b", size: 1_321_098_329 },
      { name: "bad name; rm -rf", size: 1 },
      { name: "qwen2.5:0.5b", size: -5 },
      { name: "x", size: 1.5 },
      "not an object",
      { size: 4 },
    ],
  });
  assert.deepEqual(models, [
    { name: "llama3.2:1b", sizeBytes: 1_321_098_329 },
    { name: "qwen2.5:0.5b", sizeBytes: null },
    { name: "x", sizeBytes: null },
  ]);
  assert.deepEqual(parseOllamaTags(null), []);
  assert.deepEqual(parseOllamaTags({ models: "x" }), []);
  assert.equal(parseOllamaTags({ models: Array.from({ length: 700 }, (_, i) => ({ name: `m${i}` })) }).length, 500);
});

test("the suggested model has a known download size", () => {
  assert.equal(SUGGESTED_MODEL, "llama3.2:1b");
  assert.equal(downloadBytes("llama3.2:1b"), 1_321_098_329);
  assert.equal(downloadBytes("llama3.2:latest"), downloadBytes("llama3.2"));
  assert.equal(downloadBytes("toString"), null);
  assert.equal(downloadBytes("unknown:7b"), null);
  assert.equal(approxSize(1_321_098_329), "1.3 GB");
  assert.equal(approxSize(2_019_393_189), "2.0 GB");
  assert.equal(approxSize(397_821_319), "398 MB");
  assert.equal(approxSize(12), "1 kB");
});

test("engine state paths: absolute SQLite file names only", () => {
  for (const good of ["/home/me/.nexus-studio/nexus_state.db", "C:\\Users\\me\\state.SQLITE3", "D:/data/x.sqlite"]) assert.deepEqual(checkEngineStatePath(good), { ok: true, path: good });
  assert.deepEqual(checkEngineStatePath(""), { ok: true, path: null });
  assert.deepEqual(checkEngineStatePath(null), { ok: true, path: null });
  for (const bad of ["state.db", "~/state.db", "/a/../b.db", "/etc/passwd", "/home/me/.bashrc", "/x/state.db-wal", `/x/${RLO}bd.state`, 12, `/${"a".repeat(1030)}.db`]) {
    assert.equal(checkEngineStatePath(bad).ok, false, String(bad).slice(0, 40));
  }
  // An ending spelled with a letter from another script is refused (ASCII-only case folding).
  assert.equal(checkEngineStatePath(`/x/state.${String.fromCodePoint(0x17f)}qlite`).ok, false);
});

test("new settings: setup is not done and both internet switches are off by default", () => {
  const d = defaultConfig();
  assert.equal(d.setupDone, false);
  assert.equal(d.engineStatePath, null);
  assert.equal(d.privacy.allowCatalogSearch, false);
  assert.equal(d.privacy.allowUpdateChecks, false);
  const r = validateConfig({ setupDone: true, engineStatePath: "/home/me/state.db" });
  assert.ok(r.ok && r.config.setupDone && r.config.engineStatePath === "/home/me/state.db");
  assert.equal(validateConfig({ setupDone: "yes" }).ok, false);
  assert.equal(validateConfig({ engineStatePath: "relative.db" }).ok, false);
});

test("choosing an engine state file is a sensitive change; clearing it and setup are not (CWE-73)", () => {
  const a = defaultConfig();
  const b = { ...a, engineStatePath: "/home/me/.nexus-studio/nexus_state.db", setupDone: true };
  const changes = configChanges(a, b);
  assert.deepEqual(changes.map((c) => [c.path, c.sensitive]), [
    ["engineStatePath", true],
    ["setupDone", false],
  ]);
  assert.equal(changes[0].label, "Engine state file: /home/me/.nexus-studio/nexus_state.db");
  const back = configChanges(b, { ...b, engineStatePath: null });
  assert.deepEqual(back.map((c) => [c.path, c.sensitive, c.label]), [["engineStatePath", false, "Engine state: back to this app's own file"]]);
});

test("the proxy runs with the chosen engine state file, or the app's own", () => {
  const paths = { dataDir: "/data" };
  const own = buildLaunchPlan(defaultConfig(), "proxy", paths, {}, true);
  assert.ok(own.ok);
  assert.equal(own.plan.args[own.plan.args.indexOf("--db-path") + 1], "/data/services/nexus_state.db");
  const kept = buildLaunchPlan({ ...defaultConfig(), engineStatePath: "/home/me/.nexus-studio/nexus_state.db" }, "proxy", paths, {}, true);
  assert.ok(kept.ok);
  assert.equal(kept.plan.args[kept.plan.args.indexOf("--db-path") + 1], "/home/me/.nexus-studio/nexus_state.db");
});

/** Studio's own defaults (deprecated/nexus-desktop/src/server.ts buildDefaultSettings) with a few changes. */
function studioFile(): Record<string, unknown> {
  return {
    proxyUrl: "http://127.0.0.1:11435",
    runtimeUrl: "http://localhost:11436",
    ollamaUrl: "http://[::1]:11434",
    modelsDir: "/home/me/models/",
    dbPath: "/home/me/.nexus-studio/nexus_state.db",
    ramBudgetMb: null,
    tokenBudget: 4096,
    airlockThreshold: 250,
    topKTools: 5,
    mockOllama: false,
    mockTools: false,
    fsRoot: null,
    allowWriteTools: true,
    telemetryPollMs: 15000,
    theme: "nord",
    accentColor: "cyan",
    uiScale: 100,
    compactMode: true,
    uiMode: "simple",
    layoutConfig: null,
    activePreset: "custom",
    activeModelMode: "native_nexus",
    activeQualityTier: "medium",
    workingMemoryMaxWords: 450,
    episodicRecallBudgetTokens: 256,
    systemInstructionsOverride: null,
    semanticCacheEnabled: true,
    semanticCacheThreshold: 0.9,
    readonlyCacheTtlMs: 300000,
    failureLoopGuard: true,
    strictSchemaValidation: true,
    requireFactProvenance: true,
    visionDedupEnabled: true,
    computeBackend: "auto",
    numThreads: 4,
    fourthModeSweepPolicy: "incremental_turns",
    updatedAt: null,
  };
}

const FACTS_OK = { modelsDirIsFolder: true, dbPathProblem: null };

test("a Studio file is mapped key by key, with the safe subset imported", () => {
  const r = mapStudioSettings(studioFile(), defaultConfig(), FACTS_OK, false);
  assert.ok(r.ok);
  const by = (key: string) => r.items.find((i) => i.key === key);
  assert.deepEqual(by("proxyUrl"), { key: "proxyUrl", status: "imported", detail: "Proxy port 11435 (no change)" });
  assert.equal(by("ollamaUrl")?.status, "imported");
  assert.deepEqual(r.config.modelRoots, ["/home/me/models"]);
  assert.equal(r.engineState, "/home/me/.nexus-studio/nexus_state.db");
  assert.equal(r.config.engineStatePath, null, "the engine state file is only offered");
  assert.equal(by("dbPath")?.status, "offer");
  assert.deepEqual(r.config.tuning, {
    token_budget: 4096,
    airlock_threshold: 250,
    top_k_tools: 5,
    working_memory_max_words: 450,
    episodic_recall_budget_tokens: 256,
    system_instructions_override: null,
    semantic_cache_enabled: true,
    semantic_cache_threshold: 0.9,
    readonly_cache_ttl_ms: 300000,
    failure_loop_guard: true,
    strict_schema_validation: true,
    require_fact_provenance: true,
    vision_dedup_enabled: true,
  });
  assert.equal(by("tokenBudget")?.detail, "Engine tuning: Prompt token budget 4096");
  assert.equal(r.config.mockUpstream, false);
  assert.equal(r.config.appearance.theme, "dark");
  assert.equal(by("theme")?.detail, "Theme: dark (nearest to nord)");
  assert.equal(r.config.appearance.density, "compact");
  for (const key of ["allowWriteTools", "fsRoot", "mockTools"]) assert.match(by(key)?.detail ?? "", /security-relevant/, key);
  for (const key of ["computeBackend", "numThreads", "fourthModeSweepPolicy"]) assert.match(by(key)?.detail ?? "", /Experimental/, key);
  assert.equal(by("activeModelMode")?.status, "not-imported");
  assert.equal(r.items.length, Object.keys(studioFile()).length, "one line per key in the file");
  assert.ok(validateConfig(r.config).ok);
  assert.equal(r.config.setupDone, false, "the import does not finish setup");
});

test("Studio values out of range, off loopback or clashing are reported, not guessed (CWE-918, CWE-20)", () => {
  const raw = {
    ...studioFile(),
    proxyUrl: "http://192.168.1.5:11435",
    runtimeUrl: "http://127.0.0.1:11437",
    ollamaUrl: "https://127.0.0.1:11434",
    tokenBudget: 100000,
    topKTools: 2.5,
    semanticCacheThreshold: "0.9",
    systemInstructionsOverride: `Be helpful${RLO}`,
    theme: "solarized",
    mockOllama: "no",
  };
  const r = mapStudioSettings(raw, defaultConfig(), FACTS_OK, false);
  assert.ok(r.ok);
  const detail = (key: string) => r.items.find((i) => i.key === key);
  assert.deepEqual(detail("proxyUrl"), { key: "proxyUrl", status: "skipped", detail: "Not a loopback http:// address (only 127.0.0.1, localhost or [::1] are taken)." });
  assert.deepEqual(detail("runtimeUrl"), { key: "runtimeUrl", status: "skipped", detail: "Port 11437 is already used by the MCP Gateway in this app." });
  assert.equal(detail("ollamaUrl")?.status, "skipped");
  assert.equal(detail("tokenBudget")?.detail, "Prompt token budget: 100000 is outside the proxy's range 64-32768.");
  assert.equal(detail("topKTools")?.detail, "Tools offered per prompt: not a whole number.");
  assert.equal(detail("semanticCacheThreshold")?.status, "skipped");
  assert.match(detail("systemInstructionsOverride")?.detail ?? "", /control or invisible/);
  assert.equal(detail("theme")?.status, "skipped");
  assert.equal(detail("mockOllama")?.status, "skipped");
  assert.equal(r.config.services.proxy.port, 11435);
  assert.equal(r.config.tuning.token_budget, undefined);
  assert.equal(r.config.mockUpstream, false, "unchanged (the default is real replies)");
});

test("Studio ports: no port, out of range and odd spellings", () => {
  const port = (v: unknown) => mapStudioSettings({ proxyUrl: v }, defaultConfig(), FACTS_OK, false).ok && (mapStudioSettings({ proxyUrl: v }, defaultConfig(), FACTS_OK, false) as { items: { detail: string }[] }).items[0].detail;
  assert.equal(port("http://127.0.0.1"), "The address has no port.");
  assert.equal(port("http://127.0.0.1:80"), "Port 80 is outside 1024-65535.");
  assert.equal(port("HTTP://LOCALHOST:12000/"), "Proxy port 12000");
  assert.equal(port("http://127.0.0.1:12000/v1"), "Not a loopback http:// address (only 127.0.0.1, localhost or [::1] are taken).");
  assert.equal(port("http://user:pw@127.0.0.1:12000"), "Not a loopback http:// address (only 127.0.0.1, localhost or [::1] are taken).");
  assert.equal(port("http://127.0.0.1:0123456"), "Not a loopback http:// address (only 127.0.0.1, localhost or [::1] are taken).");
  assert.equal(port(11435), "Not an address.");
  // A long s in "localhost": ASCII-only lower case does not turn it into an s.
  assert.equal(port(`http://localhost:12000`.replace("s", String.fromCodePoint(0x17f))), "Not a loopback http:// address (only 127.0.0.1, localhost or [::1] are taken).");
});

test("Studio paths: the shell's checks decide", () => {
  const raw = studioFile();
  assert.deepEqual(studioPaths(raw, false), { modelsDir: "/home/me/models", dbPath: "/home/me/.nexus-studio/nexus_state.db" });
  assert.deepEqual(studioPaths({ modelsDir: "models", dbPath: "/x/state.txt" }, false), { modelsDir: null, dbPath: null });
  const r = mapStudioSettings(raw, defaultConfig(), { modelsDirIsFolder: false, dbPathProblem: "That file belongs to another user." }, false);
  assert.ok(r.ok);
  assert.equal(r.items.find((i) => i.key === "modelsDir")?.detail, "That folder does not exist on this computer.");
  assert.deepEqual(r.items.find((i) => i.key === "dbPath"), { key: "dbPath", status: "skipped", detail: "That file belongs to another user." });
  assert.equal(r.engineState, null);
  assert.deepEqual(r.config.modelRoots, []);
  const win = mapStudioSettings({ modelsDir: "C:/Users/me/models" }, defaultConfig(), FACTS_OK, true);
  assert.ok(win.ok);
  assert.deepEqual(win.config.modelRoots, ["C:\\Users\\me\\models"]);
});

test("unknown and prototype keys are counted, never copied (CWE-915, CWE-1321)", () => {
  const raw = JSON.parse('{"__proto__": {"polluted": true}, "constructor": 1, "evil": "x", "tokenBudget": 512}') as Record<string, unknown>;
  const r = mapStudioSettings(raw, defaultConfig(), FACTS_OK, false);
  assert.ok(r.ok);
  assert.deepEqual(r.items.at(-1), { key: "other", status: "not-imported", detail: "3 keys this app does not know were left out." });
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.equal(r.config.tuning.token_budget, 512);
  const one = mapStudioSettings({ extra: 1 }, defaultConfig(), FACTS_OK, false);
  assert.ok(one.ok && one.items[0].detail === "1 key this app does not know was left out.");
  // Keys inherited from Object.prototype are not "present".
  const empty = mapStudioSettings({}, defaultConfig(), FACTS_OK, false);
  assert.ok(empty.ok && empty.items.length === 0);
});

test("the Studio file is size-capped and must be a JSON object", () => {
  assert.equal(parseStudioJson("x".repeat(MAX_STUDIO_SETTINGS_BYTES + 1)).ok, false);
  assert.equal(parseStudioJson("{not json").ok, false);
  assert.equal(parseStudioJson("[1,2]").ok, false);
  assert.equal(parseStudioJson("null").ok, false);
  assert.deepEqual(parseStudioJson('{"theme":"light"}'), { ok: true, value: { theme: "light" } });
});

test("the other variant's settings are imported whole, minus what each app keeps for itself", () => {
  const other = { ...defaultConfig(), setupDone: true, mockUpstream: true, services: { ...defaultConfig().services, proxy: { ...defaultConfig().services.proxy, binary: "/opt/nexus/nexus-proxy" } }, engineStatePath: "/home/me/state.db" };
  const base = defaultConfig();
  const r = mapOtherVariant(JSON.stringify(other), base, null);
  assert.ok(r.ok);
  assert.equal(r.config.setupDone, false, "the wizard's own state is kept");
  assert.equal(r.config.services.proxy.binary, "/opt/nexus/nexus-proxy");
  assert.equal(r.config.engineStatePath, "/home/me/state.db");
  assert.deepEqual(r.items.filter((i) => i.status === "imported").map((i) => i.key), ["services.proxy.binary", "engineStatePath", "mockUpstream"]);
  assert.deepEqual(r.items.filter((i) => i.status === "not-imported").map((i) => i.key), ["keys", "history", "activity"]);
  const refused = mapOtherVariant(JSON.stringify(other), base, "That file belongs to another user.");
  assert.ok(refused.ok);
  assert.equal(refused.config.engineStatePath, null);
  assert.deepEqual(refused.items[0], { key: "engineStatePath", status: "skipped", detail: "That file belongs to another user." });
  const bad = mapOtherVariant('{"version": 1, "services": {"proxy": {"binary": "rm -rf /"}}}', base, null);
  assert.ok(!bad.ok && /could not be read: services.proxy.binary/.test(bad.error));
});
