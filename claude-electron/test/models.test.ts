/**
 * File: claude-electron/test/models.test.ts
 * Purpose: Unit tests for `models.scan` and `models.pull` (./src/main/models.ts): the folder walk over real
 *          temporary folders with symbolic links, and downloads through a loopback stand-in for the Ollama daemon.
 * Inputs: relative, oversized and control-character folder names; links that point outside the scanned folder;
 *         deep and wide folder trees; model references that try to be paths or URLs; Ollama progress streams that
 *         fail, stall or end early.
 * Security: checks that a scan never follows a folder link or reports a file outside its root (CWE-59, CWE-61,
 *           CWE-22), that walks are bounded (CWE-400), and that pulls need a valid reference, free disk space and a
 *           free slot, and always end with a final event (CWE-20, CWE-400).
 * Dependencies: node:test, node:assert, node:fs; test/support/fakes.ts.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { PullProgress } from "../../claude-ui/src/bridge/types.ts";
import { BridgeError } from "../src/main/errors.ts";
import { defaultModelRoots, formatOf, normaliseRoot, Pulls, scanModels } from "../src/main/models.ts";
import { MAX_SCAN_ROOTS, MIN_FREE_BYTES_FOR_PULL } from "../src/main/limits.ts";
import { loopbackServer, tempDir } from "./support/fakes.ts";

const isCode = (code: string) => (e: unknown) => e instanceof BridgeError && e.code === code;
const POSIX = process.platform !== "win32";
const LIMITS = { maxDepth: 6, maxEntries: 20_000, timeoutMs: 10_000 };

/** Writes a file of `size` bytes (model files under 1 KiB are ignored by the scan). */
function file(path: string, size = 2048, mtime?: Date): void {
  writeFileSync(path, Buffer.alloc(size, 1));
  if (mtime) utimesSync(path, mtime, mtime);
}

async function waitFor(check: () => boolean, ms = 3000, what = "condition"): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) assert.fail(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 10));
  }
}

test("model formats come from file names only", () => {
  const cases: [string, string | null][] = [
    ["llama.Q4_K_M.gguf", "gguf"],
    ["MODEL.GGUF", "gguf"],
    ["model-00001-of-00002.safetensors", "safetensors"],
    ["ternary.nexus", "nexus-ternary"],
    ["collection.nxm", "nxm"],
    ["vision.onnx", "onnx"],
    ["weights.pt", "pytorch"],
    ["weights.pth", "pytorch"],
    ["pytorch_model.bin", "pytorch"],
    ["pytorch_model-00001-of-00003.bin", "pytorch"],
    ["embeddings.npy", "numpy"],
    ["arrays.npz", "numpy"],
    ["model.bin", null],
    ["readme.md", null],
    ["gguf", null],
    ["notes.gguf.txt", null],
  ];
  for (const [name, format] of cases) assert.equal(formatOf(name), format, name);
});

test("scan roots must be absolute (or ~/…), short and free of control characters", () => {
  const home = POSIX ? "/home/tester" : "C:\\Users\\tester";
  assert.deepEqual(normaliseRoot("~", home), { ok: true, path: home });
  assert.deepEqual(normaliseRoot("~/models", home), { ok: true, path: join(home, "models") });
  if (POSIX) assert.deepEqual(normaliseRoot("/data/../data/models/", home), { ok: true, path: "/data/models" });
  for (const bad of ["models", "./models", "../etc", "~user/models", "", "/a\u0000b", "/a\nb", `/${"a".repeat(4100)}`, 42, null, ["/a"]]) {
    assert.equal(normaliseRoot(bad, home).ok, false, JSON.stringify(bad)?.slice(0, 40));
  }
  assert.deepEqual(defaultModelRoots(home).slice(0, 1), [join(home, "models")]);
});

test("a scan lists model files with sizes and dates, newest first, and skips small, non-model and .git files", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const root = join(dir, "models");
  mkdirSync(join(root, "sub", "deeper"), { recursive: true });
  mkdirSync(join(root, ".git", "objects"), { recursive: true });
  file(join(root, "old.gguf"), 4096, new Date("2026-01-01T00:00:00Z"));
  file(join(root, "sub", "new.safetensors"), 3000, new Date("2026-11-01T00:00:00Z"));
  file(join(root, "sub", "deeper", "mid.onnx"), 2048, new Date("2026-06-01T00:00:00Z"));
  file(join(root, "tiny.gguf"), 100);
  file(join(root, "readme.txt"));
  file(join(root, ".git", "objects", "hidden.gguf"));
  const result = await scanModels([root], [], LIMITS, dir);
  assert.deepEqual(result.roots, [{ path: root, exists: true, error: null }]);
  assert.equal(result.truncated, false);
  assert.deepEqual(
    result.models.map((m) => [m.name, m.format, m.sizeBytes]),
    [
      ["sub/new.safetensors", "safetensors", 3000],
      ["sub/deeper/mid.onnx", "onnx", 2048],
      ["old.gguf", "gguf", 4096],
    ],
  );
  assert.equal(result.models[0].root, root);
  assert.equal(result.models[0].path, join(root, "sub", "new.safetensors"));
  assert.equal(result.models[0].modifiedAt, Date.parse("2026-11-01T00:00:00Z"));
});

test("folder links are never entered and file links count only when they stay inside the root", { skip: !POSIX && "symbolic links need POSIX" }, async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const root = join(dir, "hub");
  const outside = join(dir, "private");
  mkdirSync(join(root, "blobs"), { recursive: true });
  mkdirSync(join(root, "snapshots"), { recursive: true });
  mkdirSync(outside);
  file(join(root, "blobs", "sha256-abc"), 8192);
  file(join(outside, "secret.gguf"), 8192);
  // Hugging Face cache layout: snapshot names link to blobs in the same cache.
  symlinkSync(join(root, "blobs", "sha256-abc"), join(root, "snapshots", "model.safetensors"));
  symlinkSync(join(outside, "secret.gguf"), join(root, "escape.gguf"));
  symlinkSync(outside, join(root, "linked-folder"));
  symlinkSync("/", join(root, "root-link"));
  symlinkSync(join(root, "nowhere.gguf"), join(root, "dangling.gguf"));
  const result = await scanModels([root], [], LIMITS, dir);
  assert.deepEqual(
    result.models.map((m) => m.name),
    ["snapshots/model.safetensors"],
  );
  assert.equal(result.models[0].sizeBytes, 8192, "the size is the target's");
  assert.ok(!JSON.stringify(result).includes("secret"), "nothing outside the root is reported");
});

test("the walk is bounded by depth and entry count, and reports when it stopped early", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const root = join(dir, "r");
  mkdirSync(join(root, "a", "b", "c"), { recursive: true });
  file(join(root, "top.gguf"));
  file(join(root, "a", "one.gguf"));
  file(join(root, "a", "b", "two.gguf"));
  file(join(root, "a", "b", "c", "three.gguf"));
  const shallow = await scanModels([root], [], { ...LIMITS, maxDepth: 2 }, dir);
  assert.deepEqual(shallow.models.map((m) => m.name).sort(), ["a/one.gguf", "top.gguf"]);
  const wide = join(dir, "wide");
  mkdirSync(wide);
  for (let i = 0; i < 20; i++) file(join(wide, `m${i}.gguf`));
  const capped = await scanModels([wide], [], { ...LIMITS, maxEntries: 5 }, dir);
  assert.equal(capped.truncated, true);
  assert.ok(capped.models.length <= 5);
  const timed = await scanModels([wide], [], { ...LIMITS, timeoutMs: -1 }, dir);
  assert.equal(timed.truncated, true, "a scan past its deadline stops");
});

test("bad, missing, duplicate and non-folder roots are reported per root; too many roots are refused", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const real = join(dir, "real");
  mkdirSync(real);
  file(join(dir, "plain.gguf"));
  const result = await scanModels(["relative/path", join(dir, "missing"), join(dir, "plain.gguf"), real, `${real}/`, "/bad\u0000name"], [], LIMITS, dir);
  assert.deepEqual(result.roots, [
    { path: "relative/path", exists: false, error: "Folders must be absolute paths." },
    { path: join(dir, "missing"), exists: false, error: null },
    { path: join(dir, "plain.gguf"), exists: false, error: "Not a folder." },
    { path: real, exists: true, error: null },
    { path: "/bad\u0000name", exists: false, error: "Invalid folder." },
  ]);
  await assert.rejects(scanModels("/models", [], LIMITS, dir), isCode("E_BAD_REQUEST"));
  await assert.rejects(scanModels(Array.from({ length: MAX_SCAN_ROOTS + 6 }, (_, i) => `/m${i}`), [], LIMITS, dir), isCode("E_TOO_LARGE"));
  const sixteen = await scanModels(Array.from({ length: MAX_SCAN_ROOTS + 5 }, (_, i) => join(dir, `none${i}`)), [], LIMITS, dir);
  assert.equal(sixteen.roots.length, MAX_SCAN_ROOTS, "only the first 16 roots are walked");
});

test("with no folders given, the scan uses the configured folders and then the common model caches in the home folder", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const home = join(dir, "home");
  mkdirSync(join(home, "models"), { recursive: true });
  mkdirSync(join(home, ".ollama", "models", "blobs"), { recursive: true });
  const configured = join(dir, "configured");
  mkdirSync(configured);
  file(join(home, "models", "a.gguf"));
  file(join(configured, "b.gguf"));
  const result = await scanModels(null, [configured], LIMITS, home);
  assert.equal(result.roots[0].path, configured);
  assert.deepEqual(result.roots.map((r) => r.path), [configured, ...defaultModelRoots(home)]);
  assert.deepEqual(result.models.map((m) => m.name).sort(), ["a.gguf", "b.gguf"]);
});

// ---------------------------------------------------------------------------------------------------------------
// Pulls through a loopback stand-in for Ollama
// ---------------------------------------------------------------------------------------------------------------

test("only plain Ollama model references can be pulled", () => {
  for (const ok of ["llama3.2", "qwen2.5-coder:7b", "library/llama3.2:latest", "hf.co-user/model_x:Q4_K_M"]) assert.equal(Pulls.check(ok), ok);
  for (const bad of ["", "../etc/passwd", "UPPER", "a b", "http://evil.example/model", "a/b/c", "name:", "-flag", "x".repeat(200), 7, null]) {
    assert.throws(() => Pulls.check(bad), isCode("E_BAD_REQUEST"), String(bad));
  }
});

function progress() {
  const events: PullProgress[] = [];
  return { events, emit: (p: PullProgress) => void events.push(p), last: (id: string) => events.filter((e) => e.pullId === id).at(-1) };
}

test("a pull streams progress and ends with one final event that says success", async (t) => {
  const server = await loopbackServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/x-ndjson" });
    res.write(`${JSON.stringify({ status: "pulling manifest" })}\n`);
    res.write(`${JSON.stringify({ status: "pulling 8eeb52dfb3bb", digest: "sha256:8eeb", total: 1000, completed: 250 })}\n`);
    res.write(`${JSON.stringify({ status: "pulling 8eeb52dfb3bb", total: 1000, completed: 1000 })}\n`);
    res.write(`${JSON.stringify({ status: "verifying sha256 digest" })}\n`);
    res.end(`${JSON.stringify({ status: "success" })}\n`);
  });
  t.after(server.close);
  const p = progress();
  const pulls = new Pulls(() => server.port, p.emit, async () => 100 * 1024 ** 3);
  const id = await pulls.start("llama3.2");
  assert.match(id, /^pull_[0-9a-f]{16}$/);
  await waitFor(() => p.last(id)?.done === true);
  assert.equal(p.events[0].status, "starting", "the first event goes out at once");
  const final = p.last(id)!;
  assert.deepEqual(final, { pullId: id, model: "llama3.2", status: "success", completed: 1000, total: 1000, done: true, error: null });
  assert.equal(p.events.filter((e) => e.done).length, 1, "exactly one final event");
  assert.deepEqual(JSON.parse(server.requests[0].body), { model: "llama3.2", stream: true });
  assert.equal(server.requests[0].url, "/api/pull");
  assert.equal(pulls.running, 0);
});

test("pull failures end with a clear final event: Ollama's error, a bad status, an early end, no progress, quitting", async (t) => {
  const server = await loopbackServer((_req, res) => {
    const model = JSON.parse(server.requests.at(-1)?.body ?? "{}").model as string;
    if (model === "status") {
      res.writeHead(500);
      res.end("internal");
      return;
    }
    res.writeHead(200, { "content-type": "application/x-ndjson" });
    if (model === "missing") res.end(`${JSON.stringify({ error: "pull model manifest: file does not exist\n\u001b[2Jtoken=hf_abcdefghijklmnopqrstu" })}\n`);
    else if (model === "early") res.end(`${JSON.stringify({ status: "pulling manifest" })}\n`);
    else res.write(`${JSON.stringify({ status: "pulling manifest" })}\n`);
  });
  t.after(server.close);
  const p = progress();
  const pulls = new Pulls(() => server.port, p.emit, async () => null, 300);
  const run = async (model: string) => {
    const id = await pulls.start(model);
    await waitFor(() => p.last(id)?.done === true, 4000, model);
    return p.last(id)!;
  };
  const missing = await run("missing");
  assert.match(missing.error ?? "", /^pull model manifest: file does not exist/);
  assert.ok(!/[\n\u001b]/.test(missing.error ?? "") && !(missing.error ?? "").includes("hf_abcdefgh"), "Ollama's text is cleaned and redacted");
  assert.equal((await run("status")).error, "Ollama answered with status 500.");
  assert.equal((await run("early")).error, "The download ended before Ollama reported success.");
  assert.equal((await run("stall")).error, "The download stopped: no progress for 1 second.");
  const quitting = await pulls.start("stall");
  await waitFor(() => server.requests.length === 5, 3000, "the download request");
  pulls.cancelAll();
  await waitFor(() => p.last(quitting)?.done === true);
  assert.equal(p.last(quitting)!.error, "The download was cancelled.");
});

test("at most 2 pulls run at once, and a pull needs 2 GB of free disk space", async (t) => {
  const server = await loopbackServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/x-ndjson" });
    res.write(`${JSON.stringify({ status: "pulling manifest" })}\n`);
  });
  t.after(server.close);
  const p = progress();
  let free: number | null = MIN_FREE_BYTES_FOR_PULL - 1;
  const pulls = new Pulls(() => server.port, p.emit, async () => free);
  await assert.rejects(pulls.start("llama3.2"), isCode("E_TOO_LARGE"));
  assert.equal(server.requests.length, 0, "nothing is downloaded without space");
  free = null; // The platform could not tell: allowed, Ollama reports its own disk errors.
  const a = await pulls.start("llama3.2");
  free = MIN_FREE_BYTES_FOR_PULL;
  const b = await pulls.start("qwen2.5:7b");
  await assert.rejects(pulls.start("mistral"), isCode("E_BUSY"));
  pulls.cancelAll();
  await waitFor(() => p.last(a)?.done === true && p.last(b)?.done === true);
  assert.equal(pulls.running, 0);
  assert.equal(p.last(a)!.error, "The download was cancelled.");
});

test("an unreachable Ollama ends the pull with an error instead of hanging", async () => {
  const p = progress();
  const pulls = new Pulls(() => 1, p.emit, async () => null, 2000);
  const id = await pulls.start("llama3.2");
  await waitFor(() => p.last(id)?.done === true);
  assert.match(p.last(id)!.error ?? "", /^Nothing answers at http:\/\/127\.0\.0\.1:1\./);
});
