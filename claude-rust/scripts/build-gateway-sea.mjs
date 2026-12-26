#!/usr/bin/env node
/**
 * File: claude-rust/scripts/build-gateway-sea.mjs
 * Purpose: Turns the MCP gateway bundle (gateway.js from scripts/build-gateway-bundle.mjs) into one program that
 *          carries its own Node.js: a Node.js single executable application (SEA), plan section 11.2 step N1. The
 *          Tauri app ships it as `gateway/nexus-gateway` (`nexus-gateway.exe` on Windows) and starts it instead of
 *          `node gateway.js`, so the computer needs no Node.js of its own. claude-rust/scripts/package.mjs calls it.
 * Usage: node scripts/build-gateway-sea.mjs <gateway folder>
 *          <gateway folder>  the folder holding gateway.js and re2.wasm; the program is written beside them, and
 *                            must not exist there yet.
 * Inputs: <folder>/gateway.js; the Node.js running this script (its own binary becomes the program's runtime);
 *         postject 1.0.0-alpha.6 from claude-rust/package-lock.json.
 * Outputs: <folder>/nexus-gateway[.exe]; one line on stdout with its SHA-256 and the Node.js version inside.
 * Security:
 *  - The runtime is the Node.js running this script, which must be an official Node.js release (process.release
 *    names nodejs.org) of version 22.13 or newer, the version the gateway needs for node:sqlite. In CI that is the
 *    release that actions/setup-node downloaded and checked; its version goes into package-manifest.json.
 *  - The SEA blob is made by Node.js itself (`--experimental-sea-config`) and injected with postject, the tool the
 *    Node.js documentation names; argument lists only, no shell (CWE-78).
 *  - The program reads `re2.wasm` from its own folder (`__dirname` is the program's folder in a SEA), the same
 *    file the plain bundle uses. NODE_OPTIONS still applies to a SEA, so the supervisor's allow-listed child
 *    environment (which never passes NODE_OPTIONS) stays the control (CWE-15).
 *  - Nothing is overwritten: the output must not exist (CWE-73); the temporary blob lives in a new temporary folder
 *    that is removed afterwards.
 *  - On macOS the copied binary's signature is removed before injection and an ad-hoc signature added after, as the
 *    Node.js SEA guide says; real signing is the release workflow's job (plan section 10.4).
 * Dependencies: Node.js 22.13+ built-ins; postject (devDependency of claude-rust).
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, lstatSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// Node.js's fixed fuse string for SEA blobs (Node.js documentation, "Single executable applications").
const FUSE = "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2";

/** Stops with a message. */
function fail(message) {
  process.stderr.write(`build-gateway-sea: ${message}\n`);
  process.exit(1);
}

/** Runs a program with an argument list; stops when it fails. */
function run(cmd, args) {
  const r = spawnSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  if (r.error) fail(`${cmd} could not be started: ${r.error.message}`);
  if (r.status !== 0) fail(`${cmd} ${args.join(" ")} ended with exit code ${r.status}: ${(r.stderr || r.stdout || "").trim().slice(0, 500)}`);
  return r.stdout;
}

/**
 * Builds the single executable gateway in `folder`.
 * @param {string} folder absolute folder with gateway.js. @returns {{file: string, sha256: string, node: string}}
 */
export function buildGatewaySea(folder) {
  const script = join(folder, "gateway.js");
  // SECURITY: the input must be a regular file, not a link (CWE-59).
  if (!existsSync(script) || !lstatSync(script).isFile()) fail(`${script} is missing or not a regular file`);
  // SECURITY: an official Node.js release of a version that can run the gateway (node:sqlite works without a flag from 22.13,
  // 23.4 and 24.0 on; the same rule as `node_runs_gateway` in claude-rust/core/src/supervisor.rs).
  const [major, minor] = process.versions.node.split(".").map(Number);
  if (process.release.name !== "node" || !String(process.release.sourceUrl ?? "").startsWith("https://nodejs.org/")) {
    fail("run this with an official Node.js release from nodejs.org; its binary becomes the gateway's runtime");
  }
  if (major < 22 || (major === 22 && minor < 13) || (major === 23 && minor < 4)) {
    fail(`Node.js ${process.versions.node} cannot run the gateway; 22.13 or newer in the 22 line, or 23.4 or newer, is needed`);
  }

  const name = process.platform === "win32" ? "nexus-gateway.exe" : "nexus-gateway";
  const out = join(folder, name);
  if (existsSync(out)) fail(`${out} exists already`);
  const work = mkdtempSync(join(tmpdir(), "nexus-gateway-sea-"));
  try {
    const blob = join(work, "sea-prep.blob");
    const config = join(work, "sea-config.json");
    // No code cache or snapshot: the blob then holds only the reviewed script, independent of this machine.
    writeFileSync(config, JSON.stringify({ main: script, output: blob, disableExperimentalSEAWarning: true, useSnapshot: false, useCodeCache: false }));
    run(process.execPath, ["--experimental-sea-config", config]);
    copyFileSync(process.execPath, out);
    chmodSync(out, 0o755);
    if (process.platform === "darwin") run("codesign", ["--remove-signature", out]);
    const postject = join(here, "node_modules", "postject", "dist", "cli.js");
    if (!existsSync(postject)) fail("postject is not installed: run npm ci --ignore-scripts in claude-rust");
    const extra = process.platform === "darwin" ? ["--macho-segment-name", "NODE_SEA"] : [];
    run(process.execPath, [postject, out, "NODE_SEA_BLOB", blob, "--sentinel-fuse", FUSE, ...extra]);
    if (process.platform === "darwin") run("codesign", ["--sign", "-", out]);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  const sha256 = createHash("sha256").update(readFileSync(out)).digest("hex");
  return { file: name, sha256, node: process.versions.node };
}

// Command-line use.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) fail("usage: node scripts/build-gateway-sea.mjs <gateway folder>");
  const r = buildGatewaySea(resolve(process.argv[2]));
  process.stdout.write(`${r.sha256}  ${r.file} (Node.js ${r.node} inside)\n`);
}
