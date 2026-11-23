/**
 * File: claude-electron/src/main/models.ts
 * Purpose: `models.scan` (find model files in the person's model folders) and `models.pull` (download a model
 *          through the local Ollama daemon with progress events).
 * Inputs: folder paths from the renderer or the config (untrusted, validated here), a model reference to pull
 *         (untrusted, matched against OLLAMA_PULL_REF); directory listings; Ollama's NDJSON progress stream.
 * Outputs: ScanResult rows; PullProgress events.
 * Security:
 *  - Scan roots must be absolute (or `~/…`), at most 16 of 4,096 characters; the walk stops at depth 6, 20,000
 *    entries or 10 s (CWE-22, CWE-400).
 *  - Symbolic links to folders are never followed; a symbolic link to a file is listed only when its real path
 *    stays inside the same root (Hugging Face caches link snapshot files to blobs in the same cache), so a link
 *    cannot reveal files elsewhere (CWE-59, CWE-61).
 *  - Only file names, sizes and dates are read; file contents are never opened.
 *  - A pull needs the person's native confirmation (the bridge layer asks first), a valid reference, enough free
 *    disk space, and at most 2 run at once; Ollama is reached on 127.0.0.1 only (CWE-918, CWE-400).
 * Dependencies: node:fs, node:os, node:path, claude-ui shared/catalog.ts (OLLAMA_PULL_REF), ./http, ./limits.
 */

import { randomBytes } from "node:crypto";
import { promises as fsp } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import type { LocalModel, ModelFormat, PullProgress, ScanResult } from "../../../claude-ui/src/bridge/types.ts";
import { OLLAMA_PULL_REF } from "../../../claude-ui/src/shared/catalog.ts";
import { NdjsonDecoder } from "../../../claude-ui/src/shared/stream.ts";
import { BridgeError, cleanText, fail } from "./errors.ts";
import { openRequest } from "./http.ts";
import { MAX_PULLS, MAX_SCAN_DEPTH, MAX_SCAN_ENTRIES, MAX_SCAN_ROOT_CHARS, MAX_SCAN_ROOTS, MIN_FREE_BYTES_FOR_PULL, PULL_IDLE_TIMEOUT_MS, SCAN_TIMEOUT_MS } from "./limits.ts";

/** Folders searched when the person has not chosen any (common model caches). */
export function defaultModelRoots(home = homedir()): string[] {
  return [join(home, "models"), join(home, ".cache", "nexus", "models"), join(home, ".cache", "huggingface", "hub"), join(home, ".ollama", "models"), join(home, ".lmstudio", "models")];
}

/** Maps a file name to a model format, or null when it is not a model file. */
export function formatOf(name: string): ModelFormat | null {
  const n = name.toLowerCase();
  if (n.endsWith(".gguf")) return "gguf";
  if (n.endsWith(".safetensors")) return "safetensors";
  if (n.endsWith(".nexus")) return "nexus-ternary";
  if (n.endsWith(".nxm")) return "nxm";
  if (n.endsWith(".onnx")) return "onnx";
  if (n.endsWith(".pt") || n.endsWith(".pth") || /^pytorch_model(-\d{5}-of-\d{5})?\.bin$/.test(n)) return "pytorch";
  if (n.endsWith(".npy") || n.endsWith(".npz")) return "numpy";
  return null;
}

/** Expands `~` and checks a root; returns the absolute path or an error text. */
export function normaliseRoot(raw: unknown, home = homedir()): { ok: true; path: string } | { ok: false; error: string } {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_SCAN_ROOT_CHARS || /[\u0000-\u001f]/.test(raw)) return { ok: false, error: "Invalid folder." };
  const expanded = raw === "~" ? home : raw.startsWith("~/") ? join(home, raw.slice(2)) : raw;
  // SECURITY: absolute paths only, so a root never depends on the app's working folder (CWE-22).
  if (!isAbsolute(expanded)) return { ok: false, error: "Folders must be absolute paths." };
  return { ok: true, path: resolve(expanded) };
}

function inside(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel === "" || (!rel.startsWith(`..${sep}`) && rel !== ".." && !isAbsolute(rel));
}

export interface ScanLimits {
  maxDepth: number;
  maxEntries: number;
  timeoutMs: number;
}

/**
 * Walks the roots breadth-first and lists model files.
 * @param rawRoots folders from the renderer, or null/undefined for the config roots plus the defaults.
 * @param configRoots the config's modelRoots (already validated).
 */
export async function scanModels(rawRoots: unknown, configRoots: readonly string[], limits: ScanLimits = { maxDepth: MAX_SCAN_DEPTH, maxEntries: MAX_SCAN_ENTRIES, timeoutMs: SCAN_TIMEOUT_MS }, home = homedir()): Promise<ScanResult> {
  let list: unknown[];
  if (rawRoots === null || rawRoots === undefined) list = [...configRoots, ...defaultModelRoots(home)];
  else if (Array.isArray(rawRoots)) list = rawRoots;
  else fail("E_BAD_REQUEST", "Folders must be a list.");
  if (list.length > MAX_SCAN_ROOTS + 5) fail("E_TOO_LARGE", `At most ${MAX_SCAN_ROOTS} folders can be scanned.`);

  const roots: ScanResult["roots"] = [];
  const models: LocalModel[] = [];
  const seenRoots = new Set<string>();
  const deadline = Date.now() + limits.timeoutMs;
  let entries = 0;
  let truncated = false;

  for (const raw of list.slice(0, MAX_SCAN_ROOTS)) {
    const n = normaliseRoot(raw, home);
    if (!n.ok) {
      roots.push({ path: String(raw).slice(0, 200), exists: false, error: n.error });
      continue;
    }
    if (seenRoots.has(n.path)) continue;
    seenRoots.add(n.path);
    let realRoot: string;
    try {
      const st = await fsp.stat(n.path);
      if (!st.isDirectory()) {
        roots.push({ path: n.path, exists: false, error: "Not a folder." });
        continue;
      }
      realRoot = await fsp.realpath(n.path);
    } catch {
      roots.push({ path: n.path, exists: false, error: null });
      continue;
    }
    roots.push({ path: n.path, exists: true, error: null });
    const queue: [string, number][] = [[n.path, 0]];
    while (queue.length) {
      if (Date.now() > deadline || entries >= limits.maxEntries) {
        truncated = true;
        break;
      }
      const [dir, depth] = queue.shift()!;
      let dirents;
      try {
        dirents = await fsp.readdir(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const d of dirents) {
        if (++entries > limits.maxEntries) {
          truncated = true;
          break;
        }
        const full = join(dir, d.name);
        if (d.isDirectory()) {
          // SECURITY: real folders only; symlinked folders are not entered (CWE-59).
          if (depth + 1 < limits.maxDepth && !d.name.startsWith(".git")) queue.push([full, depth + 1]);
          continue;
        }
        const format = formatOf(d.name);
        if (!format) continue;
        try {
          let st;
          if (d.isSymbolicLink()) {
            // SECURITY: a file link counts only when its target stays inside this root (CWE-59, CWE-61).
            const target = await fsp.realpath(full);
            if (!inside(realRoot, target)) continue;
            st = await fsp.stat(target);
          } else if (d.isFile()) {
            st = await fsp.lstat(full);
          } else continue;
          if (!st.isFile() || st.size < 1024) continue;
          models.push({ name: relative(n.path, full).split(sep).join("/"), path: full, root: n.path, format, sizeBytes: st.size, modifiedAt: Math.round(st.mtimeMs) });
        } catch {
          // Unreadable entries are skipped.
        }
      }
    }
  }
  models.sort((a, b) => (b.modifiedAt ?? 0) - (a.modifiedAt ?? 0));
  return { roots, models, truncated };
}

/** Pull downloads through the local Ollama daemon. */
export class Pulls {
  private active = new Map<string, AbortController>();

  constructor(
    private readonly ollamaPort: () => number,
    private readonly emit: (progress: PullProgress) => void,
    private readonly freeBytes: () => Promise<number | null>,
    private readonly idleMs = PULL_IDLE_TIMEOUT_MS,
  ) {}

  /** Checks a reference before asking the person (the bridge layer confirms in between). */
  static check(model: unknown): string {
    if (typeof model !== "string" || !OLLAMA_PULL_REF.test(model)) fail("E_BAD_REQUEST", "Enter a model name like llama3.2 or qwen2.5-coder:7b.");
    return model;
  }

  /**
   * Starts a pull that was already confirmed.
   * @throws BridgeError E_BUSY (too many pulls) or E_TOO_LARGE (not enough free disk space).
   */
  async start(model: string): Promise<string> {
    if (this.active.size >= MAX_PULLS) fail("E_BUSY", `At most ${MAX_PULLS} downloads can run at once.`);
    const free = await this.freeBytes();
    if (free !== null && free < MIN_FREE_BYTES_FOR_PULL) fail("E_TOO_LARGE", `Less than ${Math.round(MIN_FREE_BYTES_FOR_PULL / 1024 ** 3)} GB of disk space is free; free some space first.`);
    const pullId = `pull_${randomBytes(8).toString("hex")}`;
    const controller = new AbortController();
    this.active.set(pullId, controller);
    setImmediate(() => void this.run(pullId, model, controller));
    return pullId;
  }

  private async run(pullId: string, model: string, controller: AbortController): Promise<void> {
    let last: PullProgress = { pullId, model, status: "starting", completed: null, total: null, done: false, error: null };
    let lastEmit = 0;
    const send = (p: PullProgress, force = false) => {
      last = p;
      const now = Date.now();
      // At most 4 progress events per second; the final one always goes out.
      if (force || now - lastEmit >= 250) {
        lastEmit = now;
        this.emit(p);
      }
    };
    let idle: NodeJS.Timeout | null = null;
    const touch = () => {
      if (idle) clearTimeout(idle);
      // The abort reason tells the person why the download ended: no progress, or the app quitting.
      idle = setTimeout(() => controller.abort(IDLE), this.idleMs);
    };
    try {
      touch();
      send(last, true);
      // The socket timeout sits a little after the idle timer, so a stalled download ends with the idle message.
      const { res } = await openRequest({ port: this.ollamaPort(), method: "POST", path: "/api/pull", body: { model, stream: true }, timeoutMs: this.idleMs + 5_000, signal: controller.signal });
      if ((res.statusCode ?? 0) >= 300) {
        // The error body is not needed; closing the response frees the socket at once.
        res.destroy();
        throw new BridgeError("E_UPSTREAM", `Ollama answered with status ${res.statusCode}.`);
      }
      const decoder = new NdjsonDecoder();
      let failed: string | null = null;
      for await (const chunk of res as AsyncIterable<Buffer>) {
        touch();
        for (const o of decoder.push(chunk.toString("utf8"))) {
          if (typeof o.error === "string") failed = cleanText(o.error);
          const status = cleanText(o.status, 80) || last.status;
          const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);
          send({ ...last, status, completed: n(o.completed) ?? last.completed, total: n(o.total) ?? last.total });
        }
      }
      if (failed) send({ ...last, done: true, error: failed }, true);
      else if (last.status === "success") send({ ...last, done: true, error: null }, true);
      else send({ ...last, done: true, error: "The download ended before Ollama reported success." }, true);
    } catch (error) {
      const message =
        controller.signal.aborted ? (controller.signal.reason === IDLE ? `The download stopped: no progress for ${spokenDuration(this.idleMs)}.` : "The download was cancelled.")
        : error instanceof BridgeError ? error.message
        : "The connection to Ollama was lost. Start Ollama, then try again.";
      send({ ...last, done: true, error: message }, true);
    } finally {
      if (idle) clearTimeout(idle);
      this.active.delete(pullId);
    }
  }

  /** Stops every download (app quit); each one ends with a final "cancelled" progress event. */
  cancelAll(): void {
    for (const c of this.active.values()) c.abort(CANCELLED);
  }

  /** Number of downloads running (diagnostics, tests). */
  get running(): number {
    return this.active.size;
  }
}

/** Abort reasons of a pull. */
const IDLE = "idle";
const CANCELLED = "cancelled";

/** "2 minutes", "45 seconds": a timeout in words for progress messages. */
function spokenDuration(ms: number): string {
  if (ms >= 60_000 && ms % 60_000 === 0) return `${ms / 60_000} minute${ms === 60_000 ? "" : "s"}`;
  const s = Math.max(1, Math.round(ms / 1000));
  return `${s} second${s === 1 ? "" : "s"}`;
}
