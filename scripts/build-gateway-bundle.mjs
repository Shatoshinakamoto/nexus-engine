#!/usr/bin/env node
/**
 * File: scripts/build-gateway-bundle.mjs
 * Purpose: Bundles the MCP gateway (`packages/mcp-gateway`, entry `src/host/service.ts`) into one CommonJS file for
 *          the two redesigned desktop apps (plan section 4.9): claude-electron runs it with utilityProcess (Electron's
 *          own Node.js), claude-rust with a system Node.js 22.13 or newer. Beside `gateway.js` it writes `re2.wasm`
 *          (RE2's WebAssembly module, which re2-wasm reads from the script's own folder), `gateway-packages.json`
 *          (the bundled packages with version, licence and the lockfile's integrity hash) and
 *          `THIRD-PARTY-NOTICES.txt` (each bundled package's licence file).
 * Usage: node scripts/build-gateway-bundle.mjs <out-folder>
 *        (claude-electron's `scripts/build.mjs` runs it with `build/gateway`). The folder must not exist yet or be
 *        empty. No other flags. Reads no environment variables itself, and refuses to run when ESBUILD_BINARY_PATH
 *        is set (see Security).
 * Inputs: packages/mcp-gateway/src/**; its dependencies and esbuild from the repository root's node_modules,
 *         installed with `npm ci --ignore-scripts` in the repository root from the root package-lock.json.
 * Outputs: <out>/gateway.js, <out>/re2.wasm, <out>/gateway-packages.json, <out>/THIRD-PARTY-NOTICES.txt; their
 *          SHA-256 on stdout.
 *          Exit code 0 on success, 1 with a message on any failure.
 * Security:
 *  - Every file in the bundle must come from the gateway's own source or from a package the root package-lock.json
 *    records, installed at exactly the recorded version; anything else stops the build. `npm ci` checks each
 *    package against its integrity hash when it installs; this check makes sure the tree is still the locked one
 *    (SLSA build integrity, NIST SP 800-161, NIST SI-7).
 *  - The bundle is made only by the esbuild the lockfile records: ESBUILD_BINARY_PATH, which makes esbuild's
 *    JavaScript API run another program as its compiler, is refused, and the loaded esbuild must report the
 *    locked version (SLSA build integrity, CWE-114).
 *  - Only `node:` built-ins stay external, so the app loads no code from node_modules at run time.
 *  - No source maps (no source paths shipped) and no minification (readable for review); licence comments are kept
 *    at the end of the file (legalComments: "eof").
 *  - The output folder must be new or empty and outside the repository root, packages/, node_modules/ and .git/,
 *    so the script never deletes anything and never writes into its own inputs (CWE-73); re2.wasm is copied
 *    only as a regular file, never through a symbolic link (CWE-59). Argument lists only, no shell (CWE-78).
 * Dependencies: esbuild 0.28.2 (root package-lock.json), node:fs, node:path, node:crypto, node:url.
 */

import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const entry = join(repo, "packages", "mcp-gateway", "src", "host", "service.ts");
const gatewaySrc = "packages/mcp-gateway/src/";

/** Prints a message and stops with exit code 1. */
function fail(message) {
  process.stderr.write(`build-gateway-bundle: ${message}\n`);
  process.exit(1);
}

/** Reads and parses a JSON file; stops the build with a clear message when that fails. */
function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch (error) {
    return fail(`cannot read ${relative(repo, file)}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/**
 * The lockfile key (`node_modules/a`, `node_modules/@s/b`, `node_modules/a/node_modules/b`) of the package a
 * bundled input file belongs to, or null for a file outside node_modules.
 * @param {string} input esbuild metafile input path, relative to the repository root, with `/` separators.
 */
function packageKey(input) {
  if (!input.startsWith("node_modules/")) return null;
  const parts = input.split("/");
  let key = [];
  for (let i = 0; i < parts.length - 1; ) {
    if (parts[i] !== "node_modules") break;
    const scoped = parts[i + 1]?.startsWith("@");
    const name = scoped ? `${parts[i + 1]}/${parts[i + 2]}` : parts[i + 1];
    key = [...key, "node_modules", name];
    i += scoped ? 3 : 2;
  }
  return key.join("/");
}

const outArg = process.argv[2];
if (!outArg || process.argv.length !== 3) fail("usage: node scripts/build-gateway-bundle.mjs <out-folder>");
const out = isAbsolute(outArg) ? outArg : resolve(process.cwd(), outArg);
// SECURITY: never write into the sources the bundle is made from or into Git's folder, and never delete: a new or
// empty folder only.
const inside = (dir) => out === join(repo, dir) || out.startsWith(join(repo, dir) + sep);
if (out === repo || ["packages", "node_modules", ".git"].some(inside)) {
  fail(`refusing to write into ${relative(repo, out) || "the repository root"}`);
}
// SECURITY: esbuild's API runs the program named in ESBUILD_BINARY_PATH instead of the compiler installed from the
// lockfile, and it reads the variable when it is loaded: refuse it before that (SLSA build integrity, CWE-114).
if (process.env.ESBUILD_BINARY_PATH) {
  fail("ESBUILD_BINARY_PATH is set; unset it: the bundle is built only with the esbuild from the root package-lock.json");
}
if (existsSync(out) && (!lstatSync(out).isDirectory() || readdirSync(out).length > 0)) {
  fail(`${outArg} must not exist yet or be an empty folder`);
}

const lock = readJson(join(repo, "package-lock.json"));
const locked = lock.packages ?? {};
if (!existsSync(join(repo, "node_modules", "esbuild", "package.json"))) {
  fail("the repository's dependencies are not installed: run `npm ci --ignore-scripts` in the repository root");
}

let esbuild;
try {
  // A file URL, because an absolute Windows path (C:\...) is not a valid module specifier.
  esbuild = await import(pathToFileURL(join(repo, "node_modules", "esbuild", "lib", "main.js")).href);
} catch (error) {
  fail(`esbuild could not be loaded from the repository root: ${error instanceof Error ? error.message : String(error)}`);
}
// SECURITY: the compiler must be the locked one; esbuild itself checks that its platform binary matches its version.
const lockedEsbuild = locked["node_modules/esbuild"]?.version;
if (!lockedEsbuild || esbuild.version !== lockedEsbuild) {
  fail(`esbuild ${esbuild.version} is installed, the lockfile says ${lockedEsbuild ?? "nothing"}: run \`npm ci --ignore-scripts\` in the repository root`);
}

mkdirSync(out, { recursive: true });
let result;
try {
  result = await esbuild.build({
    absWorkingDir: repo,
    entryPoints: [entry],
    outfile: join(out, "gateway.js"),
    bundle: true,
    platform: "node",
    format: "cjs",
    target: "node22",
    sourcemap: false,
    minify: false,
    legalComments: "eof",
    metafile: true,
    logLevel: "warning",
    // SECURITY: resolve packages only from the repository's own node_modules, never from NODE_PATH.
    nodePaths: [],
  });
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}

// SECURITY: every input must be the gateway's own source or a locked package at its locked version.
const packages = new Map();
for (const input of Object.keys(result.metafile.inputs)) {
  const path = input.split("\\").join("/");
  if (path.startsWith(gatewaySrc)) continue;
  const key = packageKey(path);
  if (!key) fail(`unexpected file in the bundle: ${path}`);
  if (packages.has(key)) continue;
  const lockEntry = locked[key];
  if (!lockEntry || !lockEntry.version) fail(`${key} is not in the root package-lock.json`);
  const installed = readJson(join(repo, key, "package.json"));
  const name = key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
  if (installed.name !== name || installed.version !== lockEntry.version) {
    fail(`${key} is installed as ${installed.name}@${installed.version}, the lockfile says ${name}@${lockEntry.version}: run \`npm ci --ignore-scripts\` in the repository root`);
  }
  packages.set(key, {
    name,
    version: lockEntry.version,
    license: lockEntry.license ?? installed.license ?? "UNKNOWN",
    integrity: lockEntry.integrity ?? null,
    resolved: lockEntry.resolved ?? null,
  });
}
const re2 = [...packages.keys()].find((k) => k.endsWith("node_modules/re2-wasm"));
if (!re2) fail("re2-wasm is not part of the bundle; the gateway's argument validator needs it");

// SECURITY: copy the WebAssembly module only as a regular file (CWE-59).
const wasm = join(repo, re2, "build", "wasm", "re2.wasm");
if (!existsSync(wasm) || !lstatSync(wasm).isFile()) fail(`${relative(repo, wasm)} is missing or not a regular file`);
copyFileSync(wasm, join(out, "re2.wasm"));
// Data, not a program: no execute bit, whatever the package shipped.
chmodSync(join(out, "re2.wasm"), 0o644);

const list = [...packages.values()].sort((a, b) => a.name.localeCompare(b.name));
writeFileSync(
  join(out, "gateway-packages.json"),
  `${JSON.stringify({ entry: relative(repo, entry).split(sep).join("/"), format: "cjs", target: "node22", packages: list }, null, 2)}\n`,
);

// The licences of the bundled packages travel with the bundle (MIT, ISC and BSD ask for their notice in copies;
// Apache-2.0 for its licence text).
const notices = [
  "Third-party software in gateway.js and re2.wasm (the NEXUS MCP gateway bundle).",
  "Each package's own licence file follows, as shipped in the package.",
  "",
];
for (const [key, pkg] of [...packages.entries()].sort((a, b) => a[1].name.localeCompare(b[1].name))) {
  const dir = join(repo, key);
  const file = readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.(md|txt))?$/i.test(f));
  const path = file ? join(dir, file) : null;
  const text = path && lstatSync(path).isFile() ? readFileSync(path, "utf8").trim() : `No licence file in the package; its licence field says ${pkg.license}.`;
  notices.push(`${"=".repeat(78)}`, `${pkg.name} ${pkg.version} (${pkg.license})`, `${"=".repeat(78)}`, text, "");
}
writeFileSync(join(out, "THIRD-PARTY-NOTICES.txt"), `${notices.join("\n")}\n`);

for (const file of ["gateway.js", "re2.wasm", "gateway-packages.json", "THIRD-PARTY-NOTICES.txt"]) {
  const data = readFileSync(join(out, file));
  process.stdout.write(`${createHash("sha256").update(data).digest("hex")}  ${file} (${data.length} bytes)\n`);
}
process.stdout.write(`build-gateway-bundle: ${list.length} packages bundled: ${list.map((p) => `${p.name}@${p.version}`).join(", ")}\n`);
