/**
 * File: claude-rust/scripts/cli-programs.mjs
 * Purpose: CLI-9 (docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md): helpers for shipping the terminal programs
 *          `nexus` and `nexus-develop` with the NEXUS Desktop installers (used by package.mjs).
 * Inputs: the entries package.mjs made for the staged programs ({file: "bin/<name>", ...}).
 * Outputs: the Linux deb/rpm `files` map that installs them on PATH as /usr/bin/<name>.
 * Security: only the two fixed program names are accepted, and the targets are fixed paths built from them, never from
 *           input, so a package can never place or replace any other file in /usr/bin (CWE-73, NIST CM-5).
 * Dependencies: none.
 */

/** The terminal programs the installers may carry. */
export const CLI_PROGRAMS = ["nexus", "nexus-develop"];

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
