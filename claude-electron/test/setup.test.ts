/**
 * File: claude-electron/test/setup.test.ts
 * Purpose: Unit tests for the first-run wizard's disk and network helpers (./src/main/setup.ts): finding the NEXUS
 *          programs, the engine state file checks, reading the settings files to import, asking Ollama, and where
 *          Studio and the Rust variant keep their settings.
 * Inputs: real files in a temporary folder (programs, SQLite headers, settings files, links, open permissions) and a
 *         fake loopback HTTP client.
 * Security: checks CWE-427 (only absolute PATH folders, only executable files with the exact name), CWE-59 (links
 *           are never followed to a settings or engine state file), CWE-732 (files and folders others can change
 *           are refused), CWE-73 (only SQLite files are offered as engine state), CWE-400 (size caps) and that a
 *           Studio import never carries its security switches (CWE-1188).
 * Dependencies: node:test, node:assert, node:fs, node:path; test/support/fakes.ts.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { defaultConfig } from "../../claude-ui/src/shared/config.ts";
import { BridgeError } from "../src/main/errors.ts";
import type { HttpReply, HttpRequest } from "../src/main/http.ts";
import { engineStateProblem, findSetup, importPaths, importPreview, ollamaInfo, type SetupEnv } from "../src/main/setup.ts";
import { tempDir } from "./support/fakes.ts";

const POSIX = process.platform !== "win32";
const UID = process.getuid?.() ?? null;
/** A file that starts like a SQLite 3 database (the 16-byte header, then padding). */
const SQLITE = Buffer.concat([Buffer.from("SQLite format 3", "ascii"), Buffer.alloc(1), Buffer.alloc(84)]);

function envFor(dir: string, extra: Partial<SetupEnv> = {}): SetupEnv {
  return { windows: false, pathValue: "", bundledDir: null, home: dir, studioSettings: join(dir, "studio", "studio-settings.json"), other: { path: join(dir, "other", "claude-desktop.json"), app: "NEXUS Desktop (Rust version)" }, uid: UID, ...extra };
}

function program(path: string): string {
  writeFileSync(path, "#!/bin/sh\necho nexus\n");
  chmodSync(path, 0o755);
  return path;
}

/** A private folder (0700) with a SQLite file (0600) in it. */
function stateFile(dir: string, name = "nexus_state.db"): string {
  const folder = join(dir, "state");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  chmodSync(folder, 0o700);
  const path = join(folder, name);
  writeFileSync(path, SQLITE, { mode: 0o600 });
  chmodSync(path, 0o600);
  return path;
}

/* ------------------------------------------------------------------ finding programs */

test("programs are found in the bundled folder, the checkout and absolute PATH folders only (CWE-427)", async (t) => {
  if (!POSIX) return;
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  for (const d of ["bundled", "checkout/target/release", "bin", "rel"]) mkdirSync(join(dir, d), { recursive: true });
  program(join(dir, "bundled", "nexus-runtime"));
  program(join(dir, "checkout", "target", "release", "nexus-proxy"));
  program(join(dir, "checkout", "target", "release", "nexus-runtime"));
  program(join(dir, "bin", "nexus-proxy"));
  writeFileSync(join(dir, "bin", "nexus-runtime"), "not executable");
  const env = envFor(dir, { bundledDir: join(dir, "bundled"), pathValue: `rel:.::${join(dir, "bin")}:${join(dir, "bin")}` });
  mkdirSync(join(dir, "studio"));
  writeFileSync(env.studioSettings, "{}");
  const r = await findSetup(env, `  ${join(dir, "checkout")}/ `);
  assert.ok(r.ok);
  if (!r.ok) return;
  assert.deepEqual(
    r.programs.map((p) => [p.service, p.source, p.path.slice(dir.length)]),
    [
      ["proxy", "checkout", "/checkout/target/release/nexus-proxy"],
      ["proxy", "path", "/bin/nexus-proxy"],
      ["runtime", "bundled", "/bundled/nexus-runtime"],
      ["runtime", "checkout", "/checkout/target/release/nexus-runtime"],
    ],
    "a file without the execute bit is not a program",
  );
  assert.equal(r.skippedPathEntries, 4, "rel, ., the empty entry and the duplicate");
  assert.deepEqual(r.checkout, { path: join(dir, "checkout"), exists: true });
  assert.deepEqual(r.imports, { studio: env.studioSettings, other: null });
});

test("a checkout that is not a folder is reported; a bad one is refused before anything is looked at", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  // The checkout below is a real temporary path, so the path rules must be those of this system: on Windows it is a
  // drive-letter path, which the POSIX rule refuses as relative.
  const env = envFor(dir, { windows: !POSIX });
  const missing = await findSetup(env, join(dir, "nope"));
  assert.ok(missing.ok && missing.checkout?.exists === false && missing.programs.length === 0);
  const none = await findSetup(env, null);
  assert.ok(none.ok && none.checkout === null);
  for (const bad of ["relative/path", "/a/../b", 42]) {
    const r = await findSetup(env, bad);
    assert.equal(r.ok, false, String(bad));
    assert.equal(!r.ok && r.code, "E_BAD_REQUEST");
  }
});

test("a linked settings file is not offered for import (CWE-59)", async (t) => {
  if (!POSIX) return;
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const env = envFor(dir);
  mkdirSync(join(dir, "studio"));
  writeFileSync(join(dir, "elsewhere.json"), "{}");
  symlinkSync(join(dir, "elsewhere.json"), env.studioSettings);
  const r = await findSetup(env, null);
  assert.ok(r.ok && r.imports.studio === null);
  const preview = await importPreview(env, "studio", defaultConfig());
  assert.deepEqual(preview, { ok: false, error: "NEXUS Studio's settings file is a symbolic link, so it was not read.", code: "E_NOT_ALLOWED" });
});

/* ------------------------------------------------------------------ engine state file */

test("an engine state file must be the person's own SQLite file that no one else can change (CWE-73, CWE-732)", async (t) => {
  if (!POSIX) return;
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const env = envFor(dir);
  const good = stateFile(dir);
  assert.equal(await engineStateProblem(good, env), null);
  chmodSync(good, 0o644);
  assert.equal(await engineStateProblem(good, env), null, "readable by others is fine; writable is not");
  chmodSync(good, 0o664);
  assert.equal(await engineStateProblem(good, env), "Other users can change the file. Remove their write access first (chmod go-w).");
  chmodSync(good, 0o600);
  chmodSync(join(dir, "state"), 0o777);
  assert.equal(await engineStateProblem(good, env), "Other users can change the file's folder. Remove their write access first (chmod go-w).");
  chmodSync(join(dir, "state"), 0o1777);
  assert.equal(await engineStateProblem(good, env), null, "a sticky folder (like /tmp) keeps others from replacing the file");
  chmodSync(join(dir, "state"), 0o700);
  assert.equal(await engineStateProblem(good, { ...env, uid: (UID ?? 0) + 1 }), "The file belongs to another user.");
  const link = join(dir, "state", "link.db");
  symlinkSync(good, link);
  assert.equal(await engineStateProblem(link, env), "The file is a symbolic link. Choose the file it points to instead.");
  const text = join(dir, "state", "notes.db");
  writeFileSync(text, "these are not the droids", { mode: 0o600 });
  assert.equal(await engineStateProblem(text, env), "The file is not a SQLite database.");
  writeFileSync(join(dir, "state", "empty.sqlite"), "", { mode: 0o600 });
  assert.equal(await engineStateProblem(join(dir, "state", "empty.sqlite"), env), "The file is not a SQLite database.");
  mkdirSync(join(dir, "state", "folder.db"));
  assert.equal(await engineStateProblem(join(dir, "state", "folder.db"), env), "That is not a file.");
  assert.equal(await engineStateProblem(join(dir, "state", "missing.db"), env), "The file was not found.");
  // A drive-letter path is relative on Linux and macOS, so it is refused there even though its shape is accepted.
  for (const bad of ["relative.db", "/a/../b.db", `${good}.txt`, "", ["C:", "state", "nexus_state.db"].join("\\"), "C:/state/nexus_state.db"]) {
    assert.equal(await engineStateProblem(bad, env), "Not an absolute path to a .db, .sqlite or .sqlite3 file.", bad);
  }
});

test("every folder above the engine state file is checked, and a link on the way is refused (CWE-367, CWE-59)", async (t) => {
  if (!POSIX) return;
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const env = envFor(dir);
  // <dir>/shared/state/nexus_state.db: the file and its own folder are private; the folder above them is changed.
  const shared = join(dir, "shared");
  mkdirSync(shared, { mode: 0o700 });
  const good = stateFile(shared);
  assert.equal(await engineStateProblem(good, env), null);
  const above = `Other users can change the folder ${shared} above the file. Remove their write access first (chmod go-w).`;
  chmodSync(shared, 0o777);
  assert.equal(await engineStateProblem(good, env), above, "someone else could rename state/ and put their own file there");
  chmodSync(shared, 0o770);
  assert.equal(await engineStateProblem(good, env), above, "group write counts too");
  chmodSync(shared, 0o1777);
  assert.equal(await engineStateProblem(good, env), null, "a sticky folder keeps others from renaming what is in it");
  chmodSync(shared, 0o755);
  // A link on the way is refused even when it leads to the right file: it could be pointed elsewhere later.
  symlinkSync(join(shared, "state"), join(dir, "alias"));
  assert.equal(await engineStateProblem(join(dir, "alias", "nexus_state.db"), env), "The path goes through a symbolic link. Use the file's real path, without links.");
  // "//" and "/./" are not links.
  assert.equal(await engineStateProblem(good.replace("/state/", "//state/"), env), null);
  assert.equal(await engineStateProblem(good.replace("/state/", "/./state/"), env), null);
});

test("on Windows only a full drive-letter path is checked; network, device and drive-relative paths are refused (CWE-73)", async () => {
  // Path based: refused before the disk is touched, so this runs on every system.
  const env = envFor("C:\\Users\\person", { windows: true, uid: null });
  const message = "Enter the full path, starting with a drive letter (C:\\…).";
  assert.equal(await engineStateProblem("/state/nexus_state.db", env), message, "a path from the current drive's root is refused by the Windows rule");
  for (const bad of ["/state/nexus_state.db", "\\state\\nexus_state.db", "\\\\server\\share\\nexus_state.db", "\\\\?\\C:\\state\\nexus_state.db", "//server/share/nexus_state.db"]) {
    // The shared shape check already refuses some of these as not absolute; the rest meet the Windows rule.
    const problem = await engineStateProblem(bad, env);
    assert.ok(problem === message || problem === "Not an absolute path to a .db, .sqlite or .sqlite3 file.", `${bad}: ${problem}`);
  }
});

test("on Windows the engine state file must lie inside the person's own folder, with no junction or link on the way (CWE-59, CWE-367)", { skip: POSIX ? "junctions need Windows" : false }, async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  // The native real path, so the test folder is spelled as the check will see it (long names, the drive's case).
  const home = realpathSync.native(dir);
  const good = stateFile(home);
  const outside = tempDir();
  t.after(outside.cleanup);
  const far = stateFile(realpathSync.native(outside.dir));
  const env = envFor(home, { windows: true, uid: null });
  assert.equal(await engineStateProblem(good, env), null);
  assert.equal(await engineStateProblem(good.replace(/\\/g, "/"), env), null, "forward slashes are the same path");
  assert.equal(await engineStateProblem(far, env), "The file is outside your user folder. Move it into your user folder first.");
  // A junction inside the person's folder is refused wherever it leads: to their own folder or outside it.
  const link = "The path goes through a junction or link, or is not the file's real path. Use the file's real path.";
  symlinkSync(join(home, "state"), join(home, "inside"), "junction");
  assert.equal(await engineStateProblem(join(home, "inside", "nexus_state.db"), env), link);
  symlinkSync(join(realpathSync.native(outside.dir), "state"), join(home, "linked"), "junction");
  assert.equal(await engineStateProblem(join(home, "linked", "nexus_state.db"), env), link);
});

/* ------------------------------------------------------------------ import previews */

test("a Studio import offers the engine state only after the disk checks, and never its security switches", async (t) => {
  if (!POSIX) return;
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const env = envFor(dir);
  mkdirSync(join(dir, "studio"));
  mkdirSync(join(dir, "models"));
  const db = stateFile(dir);
  const studio = { proxyUrl: "http://127.0.0.1:12435", modelsDir: join(dir, "models"), dbPath: db, allowWriteTools: true, fsRoot: "/", mockTools: true, theme: "midnight", tokenBudget: 4096 };
  writeFileSync(env.studioSettings, JSON.stringify(studio));
  const r = await importPreview(env, "studio", defaultConfig());
  assert.ok(r.ok);
  if (!r.ok) return;
  assert.equal(r.source, "studio");
  assert.equal(r.path, env.studioSettings);
  assert.equal(r.engineState, db);
  assert.equal(r.config.engineStatePath, null, "offered, never set by the preview");
  assert.equal(r.config.services.proxy.port, 12435);
  assert.equal(r.config.modelRoots[0], join(dir, "models"));
  const status = Object.fromEntries(r.items.map((i) => [i.key, i.status]));
  assert.equal(status.dbPath, "offer");
  for (const key of ["allowWriteTools", "fsRoot", "mockTools"]) assert.equal(status[key], "not-imported", key);
  // The same file with a database others can change is skipped, with the reason.
  chmodSync(db, 0o666);
  const open = await importPreview(env, "studio", defaultConfig());
  assert.ok(open.ok && open.engineState === null);
  assert.deepEqual(open.ok && open.items.find((i) => i.key === "dbPath"), { key: "dbPath", status: "skipped", detail: "Other users can change the file. Remove their write access first (chmod go-w)." });
});

test("import files are size-capped and must hold JSON; unknown sources are refused (CWE-400, CWE-20)", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const env = envFor(dir);
  assert.deepEqual(await importPreview(env, "studio", defaultConfig()), { ok: false, error: "NEXUS Studio's settings were not found.", code: "E_UNAVAILABLE" });
  assert.deepEqual(await importPreview(env, "other", defaultConfig()), { ok: false, error: "The other app's settings were not found.", code: "E_UNAVAILABLE" });
  assert.equal((await importPreview(env, "../etc/passwd", defaultConfig())).ok, false);
  mkdirSync(join(dir, "studio"));
  writeFileSync(env.studioSettings, " ".repeat(128 * 1024 + 1));
  assert.deepEqual(await importPreview(env, "studio", defaultConfig()), { ok: false, error: "NEXUS Studio's settings file is larger than 128 KiB.", code: "E_TOO_LARGE" });
  writeFileSync(env.studioSettings, "[1, 2]");
  assert.deepEqual(await importPreview(env, "studio", defaultConfig()), { ok: false, error: "NEXUS Studio's settings file does not hold a JSON object.", code: "E_BAD_REQUEST" });
});

test("the other variant's settings come over whole, its engine state file checked again", async (t) => {
  if (!POSIX) return;
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const env = envFor(dir);
  mkdirSync(join(dir, "other"));
  const db = stateFile(dir);
  const theirs = { ...defaultConfig(), engineStatePath: db, setupDone: true, chat: { ...defaultConfig().chat, temperature: 0.2 } };
  writeFileSync(env.other.path, JSON.stringify(theirs));
  const base = defaultConfig();
  const r = await importPreview(env, "other", base);
  assert.ok(r.ok);
  if (!r.ok) return;
  assert.equal(r.config.engineStatePath, db);
  assert.equal(r.config.setupDone, false, "this app's own wizard state is kept");
  assert.equal(r.config.chat.temperature, 0.2);
  chmodSync(db, 0o666);
  const refused = await importPreview(env, "other", base);
  assert.ok(refused.ok && refused.config.engineStatePath === null);
  assert.deepEqual(refused.ok && refused.items[0], { key: "engineStatePath", status: "skipped", detail: "Other users can change the file. Remove their write access first (chmod go-w)." });
});

/* ------------------------------------------------------------------ Ollama */

function fakeHttp(replies: (Partial<HttpReply> & { status: number } | Error)[]): { http: (req: HttpRequest) => Promise<HttpReply>; sent: HttpRequest[] } {
  const sent: HttpRequest[] = [];
  return {
    sent,
    http: async (req) => {
      sent.push(req);
      const r = replies.shift();
      if (!r) throw new BridgeError("E_UNAVAILABLE", "Nothing answers.");
      if (r instanceof Error) throw r;
      return { headers: [], contentType: "application/json", text: "", ...r };
    },
  };
}

test("Ollama is asked on its loopback port with time limits and reply caps (CWE-918, CWE-400)", async () => {
  const tags = { models: [{ name: "llama3.2:1b", size: 1_321_098_329 }, { name: "bad name!", size: 1 }, { name: "qwen2.5:0.5b", size: -1 }] };
  const f = fakeHttp([{ status: 200, text: '{"version":"0.13.0"}' }, { status: 200, text: JSON.stringify(tags) }]);
  const r = await ollamaInfo(21434, f.http);
  assert.deepEqual(r, { running: true, version: "0.13.0", port: 21434, models: [{ name: "llama3.2:1b", sizeBytes: 1_321_098_329 }, { name: "qwen2.5:0.5b", sizeBytes: null }], error: null });
  assert.deepEqual(f.sent.map((s) => [s.port, s.method, s.path, s.timeoutMs, s.maxBytes]), [
    [21434, "GET", "/api/version", 3000, 64 * 1024],
    [21434, "GET", "/api/tags", 5000, 2 * 1024 * 1024],
  ]);
});

test("Ollama missing, slow, impostor or without a model list is explained in plain words", async () => {
  const down = await ollamaInfo(11434, fakeHttp([new BridgeError("E_UNAVAILABLE", "x")]).http);
  assert.deepEqual(down, { running: false, version: null, port: 11434, models: [], error: "Ollama is not running on port 11434. Install it from ollama.com or start it, then check again." });
  const slow = await ollamaInfo(11434, fakeHttp([new BridgeError("E_TIMEOUT", "x")]).http);
  assert.match(slow.error ?? "", /did not answer in time/);
  for (const impostor of [{ status: 200, text: '{"version":"<script>"}' }, { status: 404, text: "" }, { status: 200, text: "not json {" }]) {
    const r = await ollamaInfo(11434, fakeHttp([impostor]).http);
    assert.equal(r.running, false);
    assert.equal(r.error, "Something answers on port 11434, but not as Ollama. Check the Ollama port in Settings › Services.");
  }
  const noList = await ollamaInfo(11434, fakeHttp([{ status: 200, text: '{"version":"0.13.0"}' }, { status: 500, text: "{}" }]).http);
  assert.deepEqual(noList, { running: true, version: "0.13.0", port: 11434, models: [], error: "Ollama is running, but its list of models could not be read." });
});

/* ------------------------------------------------------------------ where the import files are */

test("Studio's and the Rust variant's settings files are where those apps keep them", () => {
  const id = "dev.nexusengine.claude-rust";
  assert.deepEqual(importPaths("linux", "/home/me", {}, id), { studioSettings: "/home/me/.nexus-studio/studio-settings.json", other: "/home/me/.local/share/dev.nexusengine.claude-rust/claude-desktop.json" });
  assert.equal(importPaths("linux", "/home/me", { XDG_DATA_HOME: "/data/me" }, id).other, "/data/me/dev.nexusengine.claude-rust/claude-desktop.json");
  assert.equal(importPaths("linux", "/home/me", { XDG_DATA_HOME: "relative/share" }, id).other, "/home/me/.local/share/dev.nexusengine.claude-rust/claude-desktop.json", "a relative XDG_DATA_HOME is ignored");
  assert.equal(importPaths("darwin", "/Users/me", {}, id).other, "/Users/me/Library/Application Support/dev.nexusengine.claude-rust/claude-desktop.json");
  assert.deepEqual(importPaths("win32", "C:\\Users\\me", { APPDATA: "C:\\Users\\me\\AppData\\Roaming" }, id), {
    studioSettings: "C:\\Users\\me\\.nexus-studio\\studio-settings.json",
    other: "C:\\Users\\me\\AppData\\Roaming\\dev.nexusengine.claude-rust\\claude-desktop.json",
  });
  assert.equal(importPaths("win32", "C:\\Users\\me", { APPDATA: "relative" }, id).other, "C:\\Users\\me\\AppData\\Roaming\\dev.nexusengine.claude-rust\\claude-desktop.json");
});
