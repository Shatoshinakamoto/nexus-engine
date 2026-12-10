/**
 * File: claude-ui/src/shared/setup.ts
 * Purpose: The pure rules of the first-run wizard (plan section 5.5) that both desktop shells and the window apply
 *          the same way: where the NEXUS programs are looked for and in which order, which PATH entries are searched,
 *          how a folder typed by the person is checked, how a `--version` answer is read, how Ollama's model list
 *          is read, and the one model the wizard suggests with its download size. claude-electron's
 *          `src/main/setup.ts` and claude-rust's `core/src/setup.rs` do the file checks and run the programs;
 *          claude-rust mirrors these rules in `core/src/setup.rs`, checked by the parity fixtures.
 * Inputs: a PATH value, a folder name typed by the person, a program's `--version` output and Ollama's `/api/tags`
 *         reply (all untrusted).
 * Outputs: ordered candidate paths, cleaned folders, parsed versions and bounded model lists.
 * Security:
 *  - Only absolute PATH entries are searched; relative entries, ".", empty entries and, on Windows, network (UNC)
 *    paths are skipped, so a program planted in the folder the app was started from, or on a `\\server\share`
 *    path, is never offered (CWE-427 uncontrolled search path element, CWE-426 untrusted search path). A network
 *    folder behind a drive letter or a mount point looks like a local folder and cannot be told apart here.
 *  - A candidate is only a path to show: the shell runs `--version` only after the person confirms that exact path
 *    in a native dialog, and only for a file named exactly like the NEXUS program (CWE-78, CWE-829). A program
 *    path may have at most 200 characters, which is what the dialog and the Activity log show without cutting
 *    (CWE-451).
 *  - A `--version` answer must name the expected program, so a different program at that path is reported instead
 *    of being saved as the proxy (CWE-345 insufficient verification of data authenticity).
 *  - Folders typed by the person must be absolute and free of `..`, control, bidirectional and zero-width
 *    characters, so a path cannot climb out of what is shown or display differently from what is used (CWE-22,
 *    CWE-117, CWE-451). The characters are tested by code point, so this file contains none of them.
 *  - Every list is bounded (64 PATH entries, 500 models, 1,024-character folders, 200-character program paths)
 *    against oversized input (CWE-400).
 * Dependencies: none.
 */

/** The two NEXUS programs the wizard looks for. */
export type SetupService = "proxy" | "runtime";
export const SETUP_SERVICES: readonly SetupService[] = ["proxy", "runtime"];

/** Program names, as the programs print them in `--version` (`#[command(name = ...)]` in their `main.rs`). */
export const PROGRAM_NAMES: Readonly<Record<SetupService, string>> = { proxy: "nexus-proxy", runtime: "nexus-runtime" };

/** Where a candidate was found, in the wizard's search order (plan section 5.5). */
export type CandidateSource = "bundled" | "checkout" | "path";

export interface CandidatePath {
  service: SetupService;
  /** Absolute path of the file to look at. */
  path: string;
  source: CandidateSource;
}

/** Longest folder or file path accepted (characters). */
export const MAX_FOLDER_CHARS = 1024;
/**
 * Longest path of a program the wizard runs to read its version (characters). The confirmation shows a path of this
 * length whole on one line and the Activity log records it whole (both shells cut longer text), so the person
 * always sees and keeps the exact path that ran (CWE-451).
 */
export const MAX_PROGRAM_PATH_CHARS = 200;
/** At most this many PATH entries are searched; the rest are counted as skipped. */
export const MAX_PATH_ENTRIES = 64;
/** At most this many installed models are listed from Ollama's reply. */
export const MAX_OLLAMA_MODELS = 500;
/** Longest `--version` output read (bytes of text). */
export const MAX_VERSION_OUTPUT = 4096;

/** The model the wizard suggests to download: small, quick and able to call tools. */
export const SUGGESTED_MODEL = "llama3.2:1b";

/**
 * Download sizes in bytes of the models the app suggests or opens chats with, summed from the layers of their
 * manifests on registry.ollama.ai (checked 2026-11-23). Shown as "about" because a tag can be published again.
 */
export const MODEL_DOWNLOAD_BYTES: Readonly<Record<string, number>> = {
  "llama3.2:1b": 1_321_098_329,
  "llama3.2": 2_019_393_189,
};

/** Model names accepted from Ollama's list (the same characters as `chat.defaultModel`). */
const MODEL_NAME = /^[A-Za-z0-9._:/@-]{1,256}$/;

/** `<name> <version>`: the first line clap prints for `--version`, for example `nexus-proxy 0.1.0`. */
const VERSION_LINE = /^([a-z][a-z0-9-]{0,63})\s+v?(\d{1,6}\.\d{1,6}\.\d{1,6}(?:-[0-9A-Za-z.]{1,64})?)(?:\s|$)/;

/**
 * True for characters that must not appear in a path shown to the person: C0 and C1 controls, DEL, zero-width and
 * bidirectional formatting characters, line and paragraph separators, word joiners and the byte order mark.
 * @param cp a Unicode code point.
 */
export function isHiddenOrControl(cp: number): boolean {
  return (
    cp < 0x20 ||
    (cp >= 0x7f && cp <= 0x9f) ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x2028 && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x2069) ||
    cp === 0xfeff
  );
}

function hasHiddenOrControl(text: string): boolean {
  for (const ch of text) if (isHiddenOrControl(ch.codePointAt(0) ?? 0)) return true;
  return false;
}

/** File name of a NEXUS program on this platform: `nexus-proxy.exe` on Windows, `nexus-proxy` elsewhere. */
export function programFileName(service: SetupService, windows: boolean): string {
  return PROGRAM_NAMES[service] + (windows ? ".exe" : "");
}

/** Removes trailing separators, keeping a root (`/`, `C:\`) intact. */
function trimSeparators(path: string, windows: boolean): string {
  if (windows) {
    const out = path.replace(/[\\/]+$/, "");
    return /^[A-Za-z]:$/.test(out) ? `${out}\\` : out;
  }
  const out = path.replace(/\/+$/, "");
  return out === "" ? "/" : out;
}

/** The plain-English reasons one kind of path is refused for (a folder, or a program's file). */
interface PathMessages {
  empty: string;
  tooLong: string;
  hidden: string;
  network: string;
  relative: string;
  dotDot: string;
}

function folderMessages(windows: boolean): PathMessages {
  return {
    empty: "Enter a folder.",
    tooLong: `Folder names can be at most ${MAX_FOLDER_CHARS} characters.`,
    hidden: "The folder name contains control or invisible characters.",
    network: "Network folders are not searched. Use a folder on this computer.",
    relative: windows ? "Enter the full folder path, starting with a drive letter (C:\\…)." : "Enter the full folder path, starting with /.",
    dotDot: 'The folder name must not contain "..".',
  };
}

function programMessages(file: string, windows: boolean): PathMessages {
  return {
    empty: `Enter the full path of ${file}.`,
    tooLong: `Paths can be at most ${MAX_FOLDER_CHARS} characters.`,
    hidden: "The path contains control or invisible characters.",
    network: "Programs on network folders are not run. Copy the program to this computer first.",
    relative: windows ? `Enter the full path of ${file}, starting with a drive letter (C:\\…).` : `Enter the full path of ${file}, starting with /.`,
    dotDot: 'The path must not contain "..".',
  };
}

/**
 * The checks every path from the window or a PATH entry passes: text, trimmed, at most 1,024 characters, no hidden
 * characters, not a network (UNC) path on Windows, absolute, no `..` segment. On Windows `/` becomes `\`.
 */
function checkAbsolutePath(raw: unknown, windows: boolean, m: PathMessages): { ok: true; path: string } | { ok: false; error: string } {
  if (typeof raw !== "string") return { ok: false, error: m.empty };
  const value = raw.trim();
  if (value.length === 0) return { ok: false, error: m.empty };
  if (value.length > MAX_FOLDER_CHARS) return { ok: false, error: m.tooLong };
  if (hasHiddenOrControl(value)) return { ok: false, error: m.hidden };
  if (windows && /^(?:\\\\|\/\/)/.test(value)) return { ok: false, error: m.network };
  const absolute = windows ? /^[A-Za-z]:[\\/]/.test(value) : value.startsWith("/");
  if (!absolute) return { ok: false, error: m.relative };
  if (value.split(windows ? /[\\/]/ : /\//).some((part) => part === "..")) return { ok: false, error: m.dotDot };
  // Windows accepts either slash; the cleaned path uses backslashes so it reads the way Explorer shows it.
  return { ok: true, path: windows ? value.replace(/\//g, "\\") : value };
}

/**
 * Checks a folder name typed by the person (or a PATH entry).
 * @param raw untrusted value.
 * @param windows true on Windows: drive-letter paths, either slash, and no network (UNC) folders.
 * @returns the folder without trailing separators, or a plain-English reason.
 * Security: absolute paths only, no `..` segment, no control, bidirectional or zero-width characters, at most
 *           1,024 characters (CWE-22, CWE-427, CWE-451).
 */
export function checkFolder(raw: unknown, windows: boolean): { ok: true; path: string } | { ok: false; error: string } {
  const r = checkAbsolutePath(raw, windows, folderMessages(windows));
  return r.ok ? { ok: true, path: trimSeparators(r.path, windows) } : r;
}

/**
 * Checks the path of a program the window asks the shell to run with `--version` (`setup.checkProgram`).
 * @param raw untrusted value.
 * @param service the program the file must be.
 * @param windows true on Windows.
 * @returns the cleaned path, or a plain-English reason.
 * Security: the same path checks as checkFolder, and the last part must be exactly the NEXUS program's file name,
 *           so the window cannot have any other program run (CWE-78, CWE-427, CWE-829). The cleaned path has at
 *           most MAX_PROGRAM_PATH_CHARS characters, so the confirmation never shows only part of it (CWE-451).
 */
export function checkProgramPath(raw: unknown, service: SetupService, windows: boolean): { ok: true; path: string } | { ok: false; error: string } {
  const file = programFileName(service, windows);
  const r = checkAbsolutePath(raw, windows, programMessages(file, windows));
  if (!r.ok) return r;
  if (!isProgramPath(r.path, service, windows)) return { ok: false, error: `Only a program named ${file} can be checked here.` };
  // SECURITY: a longer path would be cut in the confirmation dialog, and the person would allow a program whose
  // folder they could not read in full (CWE-451 user interface misrepresentation of critical information).
  if (r.path.length > MAX_PROGRAM_PATH_CHARS) {
    return { ok: false, error: `Only paths of up to ${MAX_PROGRAM_PATH_CHARS} characters can be checked here, so that the confirmation shows the whole path. Move ${file} to a shorter path.` };
  }
  return r;
}

/** `dir` + separator + `name`, with the platform's separator. */
export function joinPath(dir: string, name: string, windows: boolean): string {
  const sep = windows ? "\\" : "/";
  const base = trimSeparators(dir, windows);
  return base.endsWith(sep) || (!windows && base === "/") ? `${base}${name}` : `${base}${sep}${name}`;
}

/**
 * The PATH folders that may be searched, in order.
 * @param pathValue the PATH environment variable (untrusted).
 * @param windows true on Windows (`;` separated, entries may be quoted, names compared without case).
 * @returns at most MAX_PATH_ENTRIES absolute folders without duplicates, and how many entries were skipped.
 * Security: relative entries, ".", empty entries (both mean the current folder), network (UNC) paths on Windows
 *           and entries with hidden characters are skipped (CWE-427).
 */
export function searchPathEntries(pathValue: string, windows: boolean): { dirs: string[]; skipped: number } {
  const dirs: string[] = [];
  const seen = new Set<string>();
  let skipped = 0;
  for (const raw of pathValue.split(windows ? ";" : ":")) {
    let entry = raw.trim();
    if (windows && entry.length >= 2 && entry.startsWith('"') && entry.endsWith('"')) entry = entry.slice(1, -1).trim();
    const checked = checkFolder(entry, windows);
    if (!checked.ok) {
      skipped += 1;
      continue;
    }
    const key = windows ? checked.path.toLowerCase() : checked.path;
    if (seen.has(key)) {
      skipped += 1;
      continue;
    }
    if (dirs.length >= MAX_PATH_ENTRIES) {
      skipped += 1;
      continue;
    }
    seen.add(key);
    dirs.push(checked.path);
  }
  return { dirs, skipped };
}

/**
 * Every place the wizard looks for the two programs, in order: the copy bundled with the app, `target/release` of
 * the checkout the person named, then each PATH folder (plan section 5.5).
 * @param input.bundledDir the app's own `bin` folder (from the shell), or null in a development build.
 * @param input.checkout a folder that already passed checkFolder, or null.
 * @param input.pathValue the PATH environment variable.
 * @param input.windows true on Windows.
 * @returns the paths to look at (proxy first, then runtime) and the number of skipped PATH entries.
 */
export function candidatePaths(input: { bundledDir: string | null; checkout: string | null; pathValue: string; windows: boolean }): {
  paths: CandidatePath[];
  skippedPathEntries: number;
} {
  const { dirs, skipped } = searchPathEntries(input.pathValue, input.windows);
  const paths: CandidatePath[] = [];
  const seen = new Set<string>();
  // A folder can appear twice (the checkout's target/release also on PATH): the first, more specific source wins.
  const add = (service: SetupService, path: string, source: CandidateSource) => {
    const key = input.windows ? path.toLowerCase() : path;
    if (seen.has(key)) return;
    seen.add(key);
    paths.push({ service, path, source });
  };
  for (const service of SETUP_SERVICES) {
    const file = programFileName(service, input.windows);
    if (input.bundledDir) add(service, joinPath(input.bundledDir, file, input.windows), "bundled");
    if (input.checkout) {
      const release = joinPath(joinPath(input.checkout, "target", input.windows), "release", input.windows);
      add(service, joinPath(release, file, input.windows), "checkout");
    }
    for (const dir of dirs) add(service, joinPath(dir, file, input.windows), "path");
  }
  return { paths, skippedPathEntries: skipped };
}

/** True when `path` ends in exactly the NEXUS program's file name for `service` (either separator on Windows). */
export function isProgramPath(path: string, service: SetupService, windows: boolean): boolean {
  const name = programFileName(service, windows);
  const last = path.split(windows ? /[\\/]/ : /\//).pop() ?? "";
  return windows ? last.toLowerCase() === name : last === name;
}

/**
 * Reads a NEXUS program's `--version` answer.
 * @param stdout what the program printed (untrusted; only the first 4,096 characters are read).
 * @param service the program that was expected.
 * @returns the version, or a plain-English reason when the answer is missing or names another program.
 */
export function parseVersionOutput(stdout: string, service: SetupService): { ok: true; version: string } | { ok: false; error: string } {
  const line = stdout
    .slice(0, MAX_VERSION_OUTPUT)
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.length > 0);
  const m = line ? VERSION_LINE.exec(line.slice(0, 200)) : null;
  if (!m) return { ok: false, error: "That program did not answer with a version, so it is probably not a NEXUS program." };
  const expected = PROGRAM_NAMES[service];
  if (m[1] !== expected) return { ok: false, error: `That program says it is ${m[1]}, not ${expected}.` };
  return { ok: true, version: m[2] };
}

/** Ollama's version from its `/api/version` reply, or null when it is missing or not a plain version string. */
export function parseOllamaVersion(body: unknown): string | null {
  const v = body && typeof body === "object" && !Array.isArray(body) ? (body as { version?: unknown }).version : null;
  return typeof v === "string" && /^[0-9A-Za-z.+-]{1,32}$/.test(v) ? v : null;
}

/**
 * The installed models in Ollama's `/api/tags` reply.
 * @param body the parsed JSON reply (untrusted).
 * @returns at most 500 models with valid names; sizes that are not whole, non-negative byte counts become null.
 */
export function parseOllamaTags(body: unknown): { name: string; sizeBytes: number | null }[] {
  const models = body && typeof body === "object" && !Array.isArray(body) ? (body as { models?: unknown }).models : null;
  const out: { name: string; sizeBytes: number | null }[] = [];
  if (!Array.isArray(models)) return out;
  for (const m of models) {
    if (out.length >= MAX_OLLAMA_MODELS) break;
    if (!m || typeof m !== "object" || Array.isArray(m)) continue;
    const name = (m as { name?: unknown }).name;
    if (typeof name !== "string" || !MODEL_NAME.test(name)) continue;
    const size = (m as { size?: unknown }).size;
    out.push({ name, sizeBytes: typeof size === "number" && Number.isSafeInteger(size) && size >= 0 ? size : null });
  }
  return out;
}

/** The known download size of a model, or null; `name:latest` counts as `name`. */
export function downloadBytes(model: string): number | null {
  const key = model.endsWith(":latest") ? model.slice(0, -":latest".length) : model;
  return Object.prototype.hasOwnProperty.call(MODEL_DOWNLOAD_BYTES, key) ? MODEL_DOWNLOAD_BYTES[key] : null;
}

/** A byte count as "1.3 GB" or "398 MB" (decimal units, as Ollama shows them). */
export function approxSize(bytes: number): string {
  if (bytes >= 1e9) return `${(Math.round(bytes / 1e8) / 10).toFixed(1)} GB`;
  if (bytes >= 1e6) return `${Math.round(bytes / 1e6)} MB`;
  return `${Math.max(1, Math.round(bytes / 1e3))} kB`;
}

/* ------------------------------------------------------------ hardware check (DR-51) */

export interface HardwareSnapshot {
  ramBytes: number;
  vramBytes: number;
  cpuCores: number;
  freeDiskBytes: number;
  /** Always false for the first-run check: benchmarks never run without explicit consent. */
  benchmarkRan: false;
}

export interface HardwareModelVerdict {
  name: string;
  fit: "gpu-fit" | "ram-fit" | "too-large";
  summary: string;
}

/**
 * `DR-51`: First-run read-only hardware check summarizing RAM, VRAM, CPU, and free disk space
 * and what that means for installed models without running any benchmark.
 */
export function assessHardwareForModels(
  hw: HardwareSnapshot,
  models: readonly { name: string; sizeBytes: number | null }[],
): { headline: string; verdicts: HardwareModelVerdict[] } {
  const headline = `RAM ${approxSize(hw.ramBytes)}, VRAM ${hw.vramBytes > 0 ? approxSize(hw.vramBytes) : "none"}, ${hw.cpuCores} CPU cores, ${approxSize(hw.freeDiskBytes)} free disk (read-only check; no benchmark run).`;
  const verdicts: HardwareModelVerdict[] = models.map((m) => {
    const need = (m.sizeBytes ?? 0) * 1.2;
    if (m.sizeBytes === null) {
      return { name: m.name, fit: "ram-fit", summary: "Size unknown; verify memory before loading." };
    }
    if (hw.vramBytes > 0 && need <= hw.vramBytes) {
      return { name: m.name, fit: "gpu-fit", summary: `Fits in VRAM (${approxSize(m.sizeBytes)}).` };
    }
    if (need <= hw.ramBytes) {
      return { name: m.name, fit: "ram-fit", summary: `Fits in main RAM (${approxSize(m.sizeBytes)}).` };
    }
    return { name: m.name, fit: "too-large", summary: `Exceeds available RAM (${approxSize(m.sizeBytes)}).` };
  });
  return { headline, verdicts };
}

