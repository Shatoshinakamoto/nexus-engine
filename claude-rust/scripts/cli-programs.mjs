/**
 * File: claude-rust/scripts/cli-programs.mjs
 * Purpose: CLI-9 (docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md): helpers for shipping the terminal programs
 *          `nexus` and `nexus-develop` with the NEXUS Desktop installers (used by package.mjs). NTI-43
 *          (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) adds `fast-anything`, built from the pinned fork in
 *          third_party/fast-anything (MIT OR Apache-2.0, EL4CTEO), so `nexus fast` and the Develop Speed up card work
 *          after install, and `pinnedFastAnything` says which version and upstream commit the installer must carry.
 * Inputs: the entries package.mjs made for the staged programs ({file: "bin/<name>", ...}).
 * Outputs: the Linux deb/rpm `files` map that installs them on PATH as /usr/bin/<name>.
 * Security: only the two fixed program names are accepted, and the targets are fixed paths built from them, never from
 *           input, so a package can never place or replace any other file in /usr/bin (CWE-73, NIST CM-5).
 * Dependencies: Node.js built-ins (node:fs, node:path) for pinnedFastAnything only.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

/** The terminal programs the installers may carry. */
export const CLI_PROGRAMS = ["nexus", "nexus-develop", "fast-anything"];

/**
 * The fast-anything version and upstream commit pinned in this repository (NTI-43).
 * @param {string} repo the repository root.
 * @returns {{version: string, commit: string}} version from third_party/fast-anything/Cargo.toml, commit from
 *          third_party/fast-anything.UPSTREAM.json.
 * @throws {Error} when either cannot be read or looks wrong (fail closed: the installer never carries an unpinned build).
 * Security: SLSA source integrity: the staged program must answer `--version` with exactly this version (NIST SI-7).
 */
export function pinnedFastAnything(repo) {
  const toml = readFileSync(join(repo, "third_party", "fast-anything", "Cargo.toml"), "utf8");
  const pkg = toml.split(/^\[/m).find((sec) => sec.startsWith("package]")) ?? "";
  const version = /^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"/m.exec(pkg)?.[1];
  const commit = JSON.parse(readFileSync(join(repo, "third_party", "fast-anything.UPSTREAM.json"), "utf8")).commit;
  if (!version || typeof commit !== "string" || !/^[0-9a-f]{40}$/.test(commit)) throw new Error("the fast-anything pin could not be read");
  return { version, commit };
}

/**
 * The Linux package file map for the staged terminal programs.
 * @param {{file: string}[]} cli entries from package.mjs (file is "bin/<name>" or "bin/<name>.exe").
 * @returns {Record<string, string>} target path -> source path (relative to src-tauri, like the bundle resources).
 * @throws {Error} for any other program name.
 */
export function cliFiles(cli) {
  const map = {};
  for (const c of cli) {
    const m = /^bin\/([a-z-]+)$/.exec(c.file);
    // SECURITY: allow-list of exact names; anything else stops the packaging (fail closed).
    if (!m || !CLI_PROGRAMS.includes(m[1])) throw new Error(`unexpected terminal program ${c.file}`);
    map[`/usr/bin/${m[1]}`] = `../target/package/${c.file}`;
  }
  return map;
}

/**
 * The ways to start Python 3, in the order to try them, for `platform` (process.platform values).
 * On Windows `python3` is usually the Microsoft Store alias, which only opens the Store and exits 9009, so the
 * `py` launcher comes first, then `python` (found by the Windows installer build, 2026-12-13).
 * @param {string} platform - "win32", "linux", "darwin", ...
 * @returns {Array<[string, string[]]>} [program, leading arguments] pairs; never a shell string (CWE-78).
 */
export function pythonCandidates(platform) {
  return platform === "win32"
    ? [["py", ["-3"]], ["python", []], ["python3", []]]
    : [["python3", []], ["python", []]];
}

