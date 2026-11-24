/**
 * File: claude-electron/src/main/setup.ts
 * Purpose: The disk and network side of the first-run wizard (plan section 5.5) and of the NEXUS Studio import (plan
 *          section 5.6): finding the two NEXUS programs, checking the engine state file a person keeps from Studio,
 *          reading the settings files the wizard can import, and asking Ollama on its loopback port what it has. The
 *          rules themselves (search order, path checks, parsing, mapping) are the shared pure functions in
 *          claude-ui/src/shared/setup.ts and studio-import.ts; this file adds only what needs the disk or a socket.
 *          The Tauri variant does the same in claude-rust/core/src/setup_host.rs.
 * Inputs: a folder path typed by the person (untrusted), PATH, the Studio and other-variant settings files
 *         (untrusted content), Ollama's replies (bounded).
 * Outputs: plain values for the bridge handlers in ./bridge.ts. Nothing here saves settings or starts a service.
 * Security:
 *  - Only absolute PATH folders are searched, and on Windows no network (UNC) path (shared searchPathEntries,
 *    CWE-427). A file counts as a program only when it is a regular file, executable on Linux and macOS, and named
 *    exactly like the program; running it is the bridge's job, after a native confirmation (./bridge.ts,
 *    ./describe.ts).
 *  - Settings files are read once, size-checked before and after opening, without following a symbolic link
 *    (O_NOFOLLOW), and mapped by allow-list (shared studio-import.ts; CWE-59, CWE-400, CWE-915).
 *  - The engine state file is accepted only when it is a regular SQLite file (header check) that belongs to the
 *    person and that no other user can change. On Linux and macOS its path must be its real path (no symbolic link
 *    on the way), and every folder from its own up to / must belong to the person or to root and be unchangeable by
 *    other users (sticky folders aside), so no other account can swap a folder between the check and the proxy's
 *    own open (the rule OpenSSH's StrictModes applies to authorized_keys). On Windows it must lie inside the
 *    person's own user folder, with junctions and links resolved. The checks run on the same file that was opened
 *    (device and inode compared), and the proxy start repeats them (CWE-73, CWE-59, CWE-732, CWE-367; NIST AC-3).
 *  - Ollama is reached only on 127.0.0.1 at the configured port, with time limits and reply caps (./http;
 *    CWE-918, CWE-400). Its answers are parsed by the shared bounded parsers.
 * Dependencies: node:fs, node:path; claude-ui shared setup.ts, studio-import.ts, config.ts; ./fsutil, ./http,
 *               ./spawn (executable check), ./errors.
 */

import { constants as FS, promises as fsp, type Stats } from "node:fs";
import { posix, win32 } from "node:path";
import type { DesktopConfig, ErrorCode, ImportPreview, OllamaInfo, ProgramCandidate, SetupFindResult } from "../../../claude-ui/src/bridge/types.ts";
import { checkEngineStatePath, MAX_CONFIG_BYTES, parseConfigJson } from "../../../claude-ui/src/shared/config.ts";
import { candidatePaths, checkFolder, parseOllamaTags, parseOllamaVersion } from "../../../claude-ui/src/shared/setup.ts";
import { mapOtherVariant, mapStudioSettings, MAX_STUDIO_SETTINGS_BYTES, parseStudioJson, studioPaths } from "../../../claude-ui/src/shared/studio-import.ts";
import { toBridgeError } from "./errors.ts";
import { readTextCapped } from "./fsutil.ts";
import { replyData, type HttpReply, type HttpRequest } from "./http.ts";
import { isExecutableFile } from "./spawn.ts";

/** The 16-byte header every SQLite 3 database file starts with: "SQLite format 3" and a NUL byte. */
const SQLITE_HEADER = Buffer.concat([Buffer.from("SQLite format 3", "ascii"), Buffer.alloc(1)]);
/** Largest `/api/version` reply read (it is a few dozen bytes). */
const MAX_OLLAMA_VERSION_BYTES = 64 * 1024;
/** Largest `/api/tags` reply read (500 models with their details fit well within this). */
const MAX_OLLAMA_TAGS_BYTES = 2 * 1024 * 1024;
/** Time limits for the two Ollama questions; the wizard waits for both. */
const OLLAMA_VERSION_TIMEOUT_MS = 3_000;
const OLLAMA_TAGS_TIMEOUT_MS = 5_000;

/** Facts about this computer that the wizard's checks depend on; built once in ./main.ts, faked in tests. */
export interface SetupEnv {
  /** True on Windows: `;`-separated PATH, `.exe` names, drive-letter paths, profile-folder rule for engine state. */
  windows: boolean;
  /** The app's PATH environment variable (untrusted: entries are filtered by the shared searchPathEntries). */
  pathValue: string;
  /** The `bin` folder bundled with a packaged app, or null in a development build. */
  bundledDir: string | null;
  /** The person's home folder; on Windows the engine state file must lie inside it. */
  home: string;
  /** NEXUS Studio's settings file (`~/.nexus-studio/studio-settings.json`). */
  studioSettings: string;
  /** The other NEXUS Desktop variant's settings file and that app's name, as the wizard shows it. */
  other: { path: string; app: string };
  /** The app's own user id on Linux and macOS (`process.getuid()`), null on Windows. */
  uid: number | null;
}

/** What the bridge handlers use; ./main.ts builds it with createSetupHost, tests may use a fake. */
export interface SetupHost {
  windows: boolean;
  bundledDir: string | null;
  find(checkout: unknown): Promise<SetupFindResult | { ok: false; error: string; code: ErrorCode }>;
  isProgramFile(path: string): Promise<boolean>;
  runVersion(path: string): Promise<{ ok: true; stdout: string } | { ok: false; error: string }>;
  importPreview(source: unknown, base: DesktopConfig): Promise<ImportPreview>;
  ollama(port: number): Promise<OllamaInfo>;
  engineStateProblem(path: string): Promise<string | null>;
}

/**
 * Builds the wizard's helpers for the bridge.
 * @param env facts about this computer (see SetupEnv).
 * @param http the loopback HTTP client (./http request).
 * @param runVersion runs `<path> --version` without a shell (./spawn versionOutput).
 */
export function createSetupHost(env: SetupEnv, http: (req: HttpRequest) => Promise<HttpReply>, runVersion: SetupHost["runVersion"]): SetupHost {
  return {
    windows: env.windows,
    bundledDir: env.bundledDir,
    find: (checkout) => findSetup(env, checkout),
    isProgramFile: (path) => isExecutableFile(path, env.windows),
    runVersion,
    importPreview: (source, base) => importPreview(env, source, base),
    ollama: (port) => ollamaInfo(port, http),
    engineStateProblem: (path) => engineStateProblem(path, env),
  };
}

/** True when `path` exists and is a folder (links followed: a linked checkout folder is fine to search). */
async function isFolder(path: string): Promise<boolean> {
  try {
    return (await fsp.stat(path)).isDirectory();
  } catch {
    return false;
  }
}

/** True when `path` is a regular file itself, not a link to one (the reader below refuses links too). */
async function isRegularFile(path: string): Promise<boolean> {
  try {
    return (await fsp.lstat(path)).isFile();
  } catch {
    return false;
  }
}

/**
 * Looks for the two programs and for settings to import (bridge method `setup.find`).
 * @param env facts about this computer.
 * @param checkoutRaw the nexus-engine checkout folder the person typed (untrusted), or null/undefined/"" for none.
 * @returns the programs that exist, in the wizard's order, plus the import files that exist; or why the folder was
 *          refused.
 * Security: the folder passes the shared checkFolder (absolute, no "..", no hidden characters, no network (UNC)
 *           path on Windows); only fixed file names inside it are looked at (CWE-22, CWE-427).
 */
export async function findSetup(env: SetupEnv, checkoutRaw: unknown): Promise<SetupFindResult | { ok: false; error: string; code: ErrorCode }> {
  let checkout: string | null = null;
  if (checkoutRaw !== undefined && checkoutRaw !== null && checkoutRaw !== "") {
    const checked = checkFolder(checkoutRaw, env.windows);
    if (!checked.ok) return { ok: false, error: checked.error, code: "E_BAD_REQUEST" };
    checkout = checked.path;
  }
  const checkoutExists = checkout !== null && (await isFolder(checkout));
  const { paths, skippedPathEntries } = candidatePaths({ bundledDir: env.bundledDir, checkout: checkoutExists ? checkout : null, pathValue: env.pathValue, windows: env.windows });
  // At most 2 x (1 + 1 + 64) file checks; they only stat, so they run together.
  const found = await Promise.all(paths.map((c) => isExecutableFile(c.path, env.windows)));
  const programs: ProgramCandidate[] = paths.filter((_, i) => found[i]).map((c) => ({ service: c.service, path: c.path, source: c.source }));
  const [studio, other] = await Promise.all([isRegularFile(env.studioSettings), isRegularFile(env.other.path)]);
  return {
    ok: true,
    programs,
    skippedPathEntries,
    checkout: checkout === null ? null : { path: checkout, exists: checkoutExists },
    imports: { studio: studio ? env.studioSettings : null, other: other ? { path: env.other.path, app: env.other.app } : null },
  };
}

/** A full Windows path on a drive: a letter, a colon and a separator (no network, device or drive-relative path). */
const WINDOWS_DRIVE_PATH = /^[A-Za-z]:[\\/]/;

/** The reason given on Windows when the path is not the file's real path (a junction, link or substituted drive). */
const WINDOWS_LINK_ON_THE_WAY = "The path goes through a junction or link, or is not the file's real path. Use the file's real path.";

/** Lower-case Windows path with backslashes and no trailing separator, for the inside-the-user-folder test. */
function windowsKey(path: string): string {
  return path.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
}

/**
 * Checks a file the proxy would use as its engine state (`--db-path`): Studio's `dbPath`, a saved setting, and the
 * setting again before every proxy start.
 * @param path the file (untrusted text from a settings file or the renderer).
 * @param env windows, home and uid from SetupEnv.
 * @returns null when the file can be used; otherwise a plain-English sentence saying why not (shown in the import
 *          preview, the settings error and the proxy card).
 * Security: refuses links (the file itself, and on Linux and macOS any folder on the way), files of other users,
 *           files others can write to, any folder up to / that belongs to another user or that others can write to
 *           (unless it is sticky), files outside the person's own folder on Windows, and anything that is not a
 *           SQLite database. The header is read from the file that passed the checks (same device and inode), so a
 *           swap between check and read is noticed (CWE-73, CWE-59, CWE-732, CWE-367).
 */
export async function engineStateProblem(path: string, env: Pick<SetupEnv, "windows" | "home" | "uid">): Promise<string | null> {
  const shape = checkEngineStatePath(path);
  if (!shape.ok || shape.path === null) return "Not an absolute path to a .db, .sqlite or .sqlite3 file.";
  // SECURITY: the shape check accepts both `/...` and `C:\...` on every system (settings files move between them).
  // On Linux and macOS a drive-letter path is relative to the current folder, so the file checked here and the file
  // the proxy opens could differ; only `/...` is absolute there (CWE-73).
  // On Windows the matching rule: only a drive-letter path (C:\... or C:/...) is a full local path; a path that
  // starts with \\ or / is a network share, a device path or relative to the current drive, so the file checked here
  // and the file the proxy opens could differ (CWE-73).
  if (!env.windows && !path.startsWith("/")) return "Not an absolute path to a .db, .sqlite or .sqlite3 file.";
  if (env.windows && !WINDOWS_DRIVE_PATH.test(path)) return "Enter the full path, starting with a drive letter (C:\\…).";
  let st: Stats;
  try {
    // SECURITY: lstat, so a symbolic link is seen as a link and never followed to another file (CWE-59).
    st = await fsp.lstat(path);
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? "The file was not found." : "The file could not be read.";
  }
  if (st.isSymbolicLink()) return "The file is a symbolic link. Choose the file it points to instead.";
  if (!st.isFile()) return "That is not a file.";
  if (env.windows) {
    // SECURITY: Windows permissions are lists that this check cannot judge; the person's own user folder is private
    // by default, so the file must lie inside it, after resolving junctions and links in the folders above it.
    let real: string;
    let home: string;
    try {
      real = await fsp.realpath(path);
      home = await fsp.realpath(env.home);
    } catch {
      return "The file could not be read.";
    }
    // SECURITY: the path must already be the file's real path. A junction, a symbolic link or a substituted drive on
    // the way could be re-pointed by whoever controls it between this check and the proxy's own open, so it is
    // refused rather than resolved (CWE-59, CWE-367), like the Linux and macOS rule.
    if (windowsKey(real) !== windowsKey(path)) return WINDOWS_LINK_ON_THE_WAY;
    if (!windowsKey(real).startsWith(`${windowsKey(home)}\\`)) return "The file is outside your user folder. Move it into your user folder first.";
  } else {
    // SECURITY: another user who owns the file, or can write to it or replace it in its folder, could change what
    // the proxy remembers and which tools it offers (CWE-732, NIST AC-3).
    if (env.uid !== null && st.uid !== env.uid) return "The file belongs to another user.";
    if ((st.mode & 0o022) !== 0) return "Other users can change the file. Remove their write access first (chmod go-w).";
    const problem = await posixFolderProblem(path, env.uid);
    if (problem !== null) return problem;
  }
  let handle: fsp.FileHandle;
  try {
    // SECURITY: O_NOFOLLOW where the system has it, so a link put in place after lstat is not opened (CWE-59).
    handle = await fsp.open(path, FS.O_RDONLY | (FS.O_NOFOLLOW ?? 0));
  } catch {
    return "The file could not be opened.";
  }
  try {
    const now = await handle.stat();
    // SECURITY: the opened file must be the one that passed the checks above (CWE-367).
    if (!now.isFile() || now.dev !== st.dev || now.ino !== st.ino) return "The file changed while it was being checked. Try again.";
    const head = Buffer.alloc(SQLITE_HEADER.length);
    const { bytesRead } = await handle.read(head, 0, head.length, 0);
    if (bytesRead < head.length || !head.equals(SQLITE_HEADER)) return "The file is not a SQLite database.";
  } catch {
    return "The file could not be read.";
  } finally {
    await handle.close();
  }
  return null;
}

/** The reason given when a link on the way to the engine state file is found (Linux and macOS). */
const LINK_ON_THE_WAY = "The path goes through a symbolic link. Use the file's real path, without links.";

/**
 * The Linux and macOS folder rules for an engine state file: the path is the file's real path, and every folder
 * from the file's own up to / belongs to the person (or root) and cannot be changed by other users unless it is
 * sticky.
 * @param path the file's absolute path (already checked: a regular file of the person's, not a link).
 * @param uid the app's user id, or null to skip the owner checks (tests).
 * @returns null when every folder passes; otherwise a plain-English sentence naming the folder at fault.
 * Security: a folder that another user can write to (and that is not sticky) lets that user rename the folders
 *           below it and put a file of their own where the proxy will look, between this check and the proxy's own
 *           open; a link on the way could be pointed elsewhere the same way. So every folder is checked, on the real
 *           path, as OpenSSH's StrictModes does for authorized_keys (CWE-367, CWE-59, CWE-732; NIST AC-3).
 */
async function posixFolderProblem(path: string, uid: number | null): Promise<string | null> {
  let real: string;
  try {
    real = await fsp.realpath(path);
  } catch {
    return "The file could not be read.";
  }
  // SECURITY: the proxy opens the path as written, so it must not pass through a link that someone could point
  // elsewhere later; "//" and "/./" are not links, so the comparison is made on the normalized path (CWE-59).
  if (real !== posix.normalize(path)) return LINK_ON_THE_WAY;
  for (let dir = posix.dirname(real), first = true; ; first = false) {
    let st: Stats;
    try {
      st = await fsp.lstat(dir);
    } catch {
      return "The file's folder could not be read.";
    }
    // On the real path every folder is a folder; anything else means it changed since realpath.
    if (st.isSymbolicLink() || !st.isDirectory()) return "The file changed while it was being checked. Try again.";
    if (uid !== null && st.uid !== uid && st.uid !== 0) return first ? "The file's folder belongs to another user." : `The folder ${dir} above the file belongs to another user.`;
    const sticky = (st.mode & 0o1000) !== 0;
    if ((st.mode & 0o022) !== 0 && !sticky) {
      return first
        ? "Other users can change the file's folder. Remove their write access first (chmod go-w)."
        : `Other users can change the folder ${dir} above the file. Remove their write access first (chmod go-w).`;
    }
    const up = posix.dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
}

/**
 * Reads one settings file to import, with messages the wizard can show.
 * @param path a fixed path built by the shell (never from the renderer).
 * @param maxBytes the cap for this kind of file.
 * @param name how the message names the file ("NEXUS Studio's settings").
 */
async function readSettingsFile(path: string, maxBytes: number, name: string): Promise<{ ok: true; text: string } | { ok: false; error: string; code: ErrorCode }> {
  let st: Stats;
  try {
    st = await fsp.lstat(path);
  } catch (error) {
    const missing = (error as NodeJS.ErrnoException).code === "ENOENT";
    return { ok: false, error: missing ? `${name} were not found.` : `${name} could not be read.`, code: "E_UNAVAILABLE" };
  }
  // SECURITY: a link is not followed (CWE-59); the size is checked before reading (CWE-400).
  if (st.isSymbolicLink()) return { ok: false, error: `${name} file is a symbolic link, so it was not read.`, code: "E_NOT_ALLOWED" };
  if (!st.isFile()) return { ok: false, error: `${name} file is not a regular file.`, code: "E_BAD_REQUEST" };
  if (st.size > maxBytes) return { ok: false, error: `${name} file is larger than ${Math.round(maxBytes / 1024)} KiB.`, code: "E_TOO_LARGE" };
  try {
    // readTextCapped opens with O_NOFOLLOW and checks the size again on the opened file (CWE-367).
    const text = await readTextCapped(path, maxBytes);
    if (text === null) return { ok: false, error: `${name} were not found.`, code: "E_UNAVAILABLE" };
    return { ok: true, text };
  } catch {
    return { ok: false, error: `${name} could not be read.`, code: "E_UNAVAILABLE" };
  }
}

/**
 * Shows what importing Studio's or the other variant's settings would change (bridge method `setup.importPreview`).
 * Nothing is saved here: the wizard's last step saves through `config.set` and its confirmation.
 * @param env facts about this computer (the two file paths come from here, never from the renderer).
 * @param source "studio" or "other" (untrusted).
 * @param base the settings the import is applied to (the current ones).
 */
export async function importPreview(env: SetupEnv, source: unknown, base: DesktopConfig): Promise<ImportPreview> {
  if (source !== "studio" && source !== "other") return { ok: false, error: "Choose NEXUS Studio or the other NEXUS Desktop app to import from.", code: "E_BAD_REQUEST" };
  if (source === "studio") {
    const read = await readSettingsFile(env.studioSettings, MAX_STUDIO_SETTINGS_BYTES, "NEXUS Studio's settings");
    if (!read.ok) return read;
    const parsed = parseStudioJson(read.text);
    if (!parsed.ok) return { ok: false, error: parsed.error, code: "E_BAD_REQUEST" };
    // The two paths in the file are checked on disk before the mapping decides what to offer.
    const paths = studioPaths(parsed.value, env.windows);
    const facts = {
      modelsDirIsFolder: paths.modelsDir !== null && (await isFolder(paths.modelsDir)),
      dbPathProblem: paths.dbPath === null ? null : await engineStateProblem(paths.dbPath, env),
    };
    const r = mapStudioSettings(parsed.value, base, facts, env.windows);
    if (!r.ok) return { ok: false, error: r.error, code: "E_BAD_REQUEST" };
    return { ok: true, source, path: env.studioSettings, config: r.config, items: r.items, engineState: r.engineState };
  }
  const read = await readSettingsFile(env.other.path, MAX_CONFIG_BYTES, "The other app's settings");
  if (!read.ok) return read;
  // The other app's engine state file gets the same disk checks before it is carried over.
  const parsed = parseConfigJson(read.text);
  const enginePath = parsed.ok ? parsed.config.engineStatePath : null;
  const problem = enginePath === null ? null : await engineStateProblem(enginePath, env);
  const r = mapOtherVariant(read.text, base, problem);
  if (!r.ok) return { ok: false, error: r.error, code: "E_BAD_REQUEST" };
  return { ok: true, source, path: env.other.path, config: r.config, items: r.items, engineState: r.engineState };
}

/**
 * Asks Ollama on its loopback port for its version and models (bridge method `setup.ollama`).
 * @param port Ollama's port from the validated settings.
 * @param http the loopback HTTP client.
 * @returns what was found; `error` says in plain English what to do when Ollama is missing or answers oddly.
 * Security: 127.0.0.1 only (./http), 3 s and 5 s limits, 64 KiB and 2 MiB reply caps; both answers go through the
 *           shared bounded parsers (CWE-918, CWE-400, CWE-20).
 */
export async function ollamaInfo(port: number, http: (req: HttpRequest) => Promise<HttpReply>): Promise<OllamaInfo> {
  const info: OllamaInfo = { running: false, version: null, port, models: [], error: null };
  let reply: HttpReply;
  try {
    reply = await http({ port, method: "GET", path: "/api/version", timeoutMs: OLLAMA_VERSION_TIMEOUT_MS, maxBytes: MAX_OLLAMA_VERSION_BYTES });
  } catch (error) {
    info.error = toBridgeError(error).code === "E_TIMEOUT" ? `Something on port ${port} did not answer in time. Check the Ollama port in Settings › Services.` : `Ollama is not running on port ${port}. Install it from ollama.com or start it, then check again.`;
    return info;
  }
  let version: string | null = null;
  if (reply.status >= 200 && reply.status < 300) {
    try {
      version = parseOllamaVersion(replyData(reply));
    } catch {
      version = null;
    }
  }
  if (version === null) {
    info.error = `Something answers on port ${port}, but not as Ollama. Check the Ollama port in Settings › Services.`;
    return info;
  }
  info.running = true;
  info.version = version;
  try {
    const tags = await http({ port, method: "GET", path: "/api/tags", timeoutMs: OLLAMA_TAGS_TIMEOUT_MS, maxBytes: MAX_OLLAMA_TAGS_BYTES });
    if (tags.status < 200 || tags.status >= 300) throw new Error(`status ${tags.status}`);
    info.models = parseOllamaTags(replyData(tags));
  } catch {
    info.error = "Ollama is running, but its list of models could not be read.";
  }
  return info;
}

/** The person's paths for the wizard's import files, from the platform's usual folders. */
export interface ImportPaths {
  studioSettings: string;
  other: string;
}

/**
 * Where NEXUS Studio and the Tauri variant keep their settings.
 * @param platform process.platform.
 * @param home the person's home folder (os.homedir()).
 * @param env the app's environment (XDG_DATA_HOME on Linux, APPDATA on Windows).
 * @param otherBundleId the Tauri variant's bundle id (its data folder name).
 * @returns Studio: `<home>/.nexus-studio/studio-settings.json` (packages/nexus-desktop/src/server.ts
 *          resolveDesktopConfig). Tauri: its app_data_dir, which is `$XDG_DATA_HOME` (when absolute) or
 *          `~/.local/share` on Linux, `~/Library/Application Support` on macOS and `%APPDATA%` on Windows, plus
 *          `<bundle id>/claude-desktop.json`.
 * Security: only fixed names are joined to folders from the environment; a relative XDG_DATA_HOME or APPDATA is
 *           ignored, as the XDG and Windows rules say (CWE-427, CWE-73).
 */
export function importPaths(platform: NodeJS.Platform, home: string, env: NodeJS.ProcessEnv, otherBundleId: string): ImportPaths {
  const p = platform === "win32" ? win32 : posix;
  const studioSettings = p.join(home, ".nexus-studio", "studio-settings.json");
  let dataDir: string;
  if (platform === "win32") {
    const appData = env.APPDATA;
    dataDir = appData && win32.isAbsolute(appData) ? appData : win32.join(home, "AppData", "Roaming");
  } else if (platform === "darwin") {
    dataDir = posix.join(home, "Library", "Application Support");
  } else {
    const xdg = env.XDG_DATA_HOME;
    dataDir = xdg && posix.isAbsolute(xdg) ? xdg : posix.join(home, ".local", "share");
  }
  return { studioSettings, other: p.join(dataDir, otherBundleId, "claude-desktop.json") };
}
