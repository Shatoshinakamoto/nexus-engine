#!/usr/bin/env node
/**
 * File: scripts/desktop-sbom.mjs
 * Purpose: Writes a CycloneDX 1.6 JSON software bill of materials (SBOM) for one NEXUS Desktop installer (plan PR 5,
 *          section 10.3): the third-party code that the installer ships, read from the lock files of this checkout.
 *          Both package scripts (claude-electron/scripts/package.mjs, claude-rust/scripts/package.mjs) call it, and it
 *          can be run alone.
 * Usage: node scripts/desktop-sbom.mjs --shell electron|tauri --out <file.cdx.json> [--services] [--gateway <file>]
 *          --shell      which installer: "electron" (Electron runtime + UI + gateway packages) or "tauri" (the Rust
 *                       crates of claude-rust/ + UI + gateway packages).
 *          --out        the SBOM file to write; it must not exist yet.
 *          --services   also list the crates of nexus-proxy and nexus-runtime from the root workspace, for an
 *                       installer that bundles them.
 *          --gateway    the gateway-packages.json of the bundled gateway (default: claude-electron/build/gateway/).
 *          --node       the Node.js version inside the single-executable gateway (tauri), listed as the runtime.
 * Inputs (all local, no network): claude-ui/package-lock.json, claude-electron/node_modules/electron/package.json,
 *         `cargo metadata --locked --offline` and Cargo.lock of claude-rust/ (and of the root workspace with
 *         --services), gateway-packages.json, `git` for the commit and its time.
 * Outputs: the SBOM file (mode 0644; it holds no secrets) and one line on stdout with its SHA-256.
 * Security:
 *  - Supply chain transparency (NIST SP 800-218 PS.3.2, NIST SP 800-161, SLSA provenance, CISA Secure by Design):
 *    every shipped package is listed with its exact version, package URL (purl), licence and the hash its lock file
 *    pins (npm integrity SHA-512, Cargo.lock SHA-256), so a CVE scanner (osv-scanner, grype, trivy) can read it.
 *  - Only shipped code is listed: npm devDependencies and Cargo dev- and build-dependencies are left out, because they
 *    never reach a user's computer; they are still covered by the repository's own dependency scans.
 *  - `cargo metadata` runs with --locked --offline, so making an SBOM can never change Cargo.lock or download code
 *    (CWE-494). Commands run with argument arrays, never a shell (CWE-78).
 *  - The serial number comes from crypto.randomUUID (a CSPRNG); the timestamp is the commit time, so two runs at the
 *    same commit differ only in the serial number.
 *  - The output file is created with the `wx` flag, so an existing file or link is never overwritten (CWE-59).
 * Dependencies: Node.js 22.13+ built-ins only; cargo and git on PATH.
 */

import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** Stops with a message and exit code 2 (bad use or missing input). */
function fail(message) {
  process.stderr.write(`desktop-sbom: ${message}\n`);
  process.exit(2);
}

/** Reads `--name value` from the command line, or the fallback. */
function option(name, fallback) {
  const i = process.argv.indexOf(name);
  if (i === -1) return fallback;
  const v = process.argv[i + 1];
  if (v === undefined || v.startsWith("--")) fail(`${name} needs a value`);
  return v;
}

/**
 * Runs a program with an argument array and returns its stdout.
 * @param {string} cmd program name on PATH. @param {string[]} args arguments. @param {string} cwd working folder.
 */
function run(cmd, args, cwd = repo) {
  // SECURITY: no shell; arguments are passed as an array (CWE-78).
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
  if (r.error) fail(`${cmd} could not be started: ${r.error.message}`);
  if (r.status !== 0) fail(`${cmd} ${args.join(" ")} ended with exit code ${r.status}: ${(r.stderr || "").trim().slice(0, 400)}`);
  return r.stdout;
}

/** Package URL for npm (https://github.com/package-url/purl-spec): scoped names keep the scope as namespace. */
function npmPurl(name, version) {
  const encoded = name.startsWith("@") ? `%40${name.slice(1)}` : name;
  return `pkg:npm/${encoded}@${version}`;
}

/** npm's "sha512-<base64>" integrity as a CycloneDX hash, or none for other forms. */
function npmHash(integrity) {
  const m = /^sha512-([A-Za-z0-9+/=]+)$/.exec(integrity ?? "");
  return m ? [{ alg: "SHA-512", content: Buffer.from(m[1], "base64").toString("hex") }] : [];
}

/** A licence field as CycloneDX: an SPDX expression when there is one. */
function licences(expr) {
  return typeof expr === "string" && expr.trim() ? [{ expression: expr.trim() }] : [];
}

/** npm production packages of a lock file (lockfileVersion 2 or 3): every entry without `dev: true`. */
function npmShipped(lockPath, group) {
  const lock = JSON.parse(readFileSync(lockPath, "utf8"));
  if (!lock.packages) fail(`${lockPath} is not a lockfile version 2 or 3`);
  const out = [];
  for (const [key, v] of Object.entries(lock.packages)) {
    // The root entry ("") is the project itself; links are workspace folders, not downloaded packages.
    if (key === "" || v.dev || v.link) continue;
    const name = v.name ?? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
    out.push({
      type: "library",
      "bom-ref": `${npmPurl(name, v.version)}#${group}`,
      name,
      version: v.version,
      purl: npmPurl(name, v.version),
      licenses: licences(v.license),
      hashes: npmHash(v.integrity),
      properties: [{ name: "nexus:part", value: group }],
    });
  }
  return out;
}

/** SHA-256 checksums of crates.io packages from a Cargo.lock, keyed by "name version". */
function cargoChecksums(lockPath) {
  const sums = new Map();
  let name = null;
  let version = null;
  for (const line of readFileSync(lockPath, "utf8").split("\n")) {
    if (line === "[[package]]") { name = null; version = null; continue; }
    const m = /^(name|version|checksum) = "([^"]*)"$/.exec(line);
    if (!m) continue;
    if (m[1] === "name") name = m[2];
    else if (m[1] === "version") version = m[2];
    else if (name && version) sums.set(`${name} ${version}`, m[2]);
  }
  return sums;
}

/**
 * Rust crates that one or more workspace packages ship: every package reachable through normal (not dev, not build)
 * dependencies on this computer's platform, minus the workspace packages themselves.
 * @param {string} manifest Cargo.toml of the workspace. @param {string[]} roots names of the shipped packages.
 * @param {string} group label for the nexus:part property.
 */
function cargoShipped(manifest, roots, group) {
  const host = /host: (\S+)/.exec(run("rustc", ["-vV"]))?.[1];
  if (!host) fail("could not read the host target from rustc -vV");
  // SECURITY: --locked --offline: the SBOM never updates the lock file or downloads anything (CWE-494).
  const meta = JSON.parse(run("cargo", ["metadata", "--format-version", "1", "--locked", "--offline", "--filter-platform", host, "--manifest-path", manifest]));
  const byId = new Map(meta.packages.map((p) => [p.id, p]));
  const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const members = new Set(meta.workspace_members);
  const start = meta.packages.filter((p) => members.has(p.id) && roots.includes(p.name)).map((p) => p.id);
  if (start.length !== roots.length) fail(`not every package of ${roots.join(", ")} is in ${manifest}`);
  const seen = new Set();
  const queue = [...start];
  while (queue.length) {
    const id = queue.pop();
    if (seen.has(id)) continue;
    seen.add(id);
    for (const dep of nodes.get(id)?.deps ?? []) {
      // Only normal dependencies (kind null) end up in the shipped binary.
      if (dep.dep_kinds.some((k) => k.kind === null)) queue.push(dep.pkg);
    }
  }
  const sums = cargoChecksums(join(dirname(manifest), "Cargo.lock"));
  const out = [];
  for (const id of seen) {
    if (members.has(id)) continue;
    const p = byId.get(id);
    const sum = sums.get(`${p.name} ${p.version}`);
    const purl = `pkg:cargo/${p.name}@${p.version}`;
    out.push({
      type: "library",
      "bom-ref": `${purl}#${group}`,
      name: p.name,
      version: p.version,
      purl,
      licenses: licences(p.license),
      hashes: sum ? [{ alg: "SHA-256", content: sum }] : [],
      properties: [{ name: "nexus:part", value: group }],
    });
  }
  return out;
}

/** Packages bundled into the gateway, from gateway-packages.json (written by scripts/build-gateway-bundle.mjs). */
function gatewayShipped(path) {
  if (!existsSync(path)) fail(`${path} is missing: build the gateway bundle first`);
  const list = JSON.parse(readFileSync(path, "utf8")).packages;
  if (!Array.isArray(list)) fail(`${path} has no packages list`);
  return list.map((p) => ({
    type: "library",
    "bom-ref": `${npmPurl(p.name, p.version)}#gateway`,
    name: p.name,
    version: p.version,
    purl: npmPurl(p.name, p.version),
    licenses: licences(p.license),
    hashes: npmHash(p.integrity),
    properties: [{ name: "nexus:part", value: "gateway" }],
  }));
}

// --- main ---------------------------------------------------------------------------------------------------------
const shell = option("--shell");
const outPath = option("--out");
// SECURITY: allow-list of the two shells (CWE-20).
if (shell !== "electron" && shell !== "tauri") fail("--shell must be electron or tauri");
if (!outPath) fail("--out <file> is required");
const gatewayList = resolve(option("--gateway", join(repo, "claude-electron", "build", "gateway", "gateway-packages.json")));
const withServices = process.argv.includes("--services");

// The installer's own version: [workspace.package] of claude-rust/Cargo.toml (Tauri takes it from there), or the
// Electron app's package.json.
const version = shell === "tauri"
  ? (/^version = "(\d+\.\d+\.\d+)"$/m.exec(readFileSync(join(repo, "claude-rust", "Cargo.toml"), "utf8").split("[workspace.package]")[1] ?? "")?.[1] ?? fail("no [workspace.package] version in claude-rust/Cargo.toml"))
  : JSON.parse(readFileSync(join(repo, "claude-electron", "package.json"), "utf8")).version;
const nodeInside = option("--node");
// SECURITY: allow-list the version form before it goes into the SBOM (CWE-20).
if (nodeInside !== undefined && !/^\d+\.\d+\.\d+$/.test(nodeInside)) fail("--node must be a version like 22.23.5");
const commit = run("git", ["rev-parse", "HEAD"]).trim();
const when = new Date(Number(run("git", ["show", "-s", "--format=%ct", "HEAD"]).trim()) * 1000).toISOString();

let components = [...npmShipped(join(repo, "claude-ui", "package-lock.json"), "ui"), ...gatewayShipped(gatewayList)];
if (shell === "electron") {
  const e = JSON.parse(readFileSync(join(repo, "claude-electron", "node_modules", "electron", "package.json"), "utf8"));
  components.push({
    type: "framework",
    "bom-ref": `${npmPurl("electron", e.version)}#runtime`,
    name: "electron",
    version: e.version,
    purl: npmPurl("electron", e.version),
    licenses: licences(e.license),
    hashes: [],
    // Electron ships its own Chromium and Node.js; their versions come with Electron's release notes.
    properties: [{ name: "nexus:part", value: "runtime" }],
  });
} else {
  components.push(...cargoShipped(join(repo, "claude-rust", "Cargo.toml"), ["claude-rust", "claude-rust-core"], "app"));
  if (nodeInside) {
    // The official Node.js release inside gateway/nexus-gateway (plan section 11.2 step N1).
    components.push({
      type: "framework",
      "bom-ref": `pkg:generic/nodejs@${nodeInside}#runtime`,
      name: "nodejs",
      version: nodeInside,
      purl: `pkg:generic/nodejs@${nodeInside}?download_url=https://nodejs.org/dist/v${nodeInside}/`,
      licenses: [{ expression: "MIT" }],
      properties: [{ name: "nexus:part", value: "runtime" }],
    });
  }
}
if (withServices) components.push(...cargoShipped(join(repo, "Cargo.toml"), ["nexus-proxy", "nexus-runtime"], "services"));
// Drop empty fields and sort, so the file is stable and easy to diff.
components = components
  .map((c) => Object.fromEntries(Object.entries(c).filter(([, v]) => v !== undefined && !(Array.isArray(v) && v.length === 0))))
  .sort((a, b) => a["bom-ref"].localeCompare(b["bom-ref"]));

// The Tauri app is the universal NEXUS Desktop (plan section 11.2, step N2); Electron keeps its frozen name.
const appName = shell === "electron" ? "nexus-desktop-electron" : "nexus-desktop";
const bom = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: `urn:uuid:${randomUUID()}`,
  version: 1,
  metadata: {
    timestamp: when,
    tools: { components: [{ type: "application", name: "nexus-engine scripts/desktop-sbom.mjs", version: "1" }] },
    component: {
      type: "application",
      "bom-ref": `${appName}@${version}`,
      name: appName,
      version,
      licenses: [{ expression: "MIT OR Apache-2.0" }],
      properties: [{ name: "nexus:commit", value: commit }],
    },
  },
  components,
};
const text = `${JSON.stringify(bom, null, 2)}\n`;
// SECURITY: "wx" refuses an existing file or link at the path (CWE-59).
try {
  writeFileSync(resolve(outPath), text, { flag: "wx", mode: 0o644 });
} catch (error) {
  fail(error.code === "EEXIST" ? `${outPath} exists already; choose a new file` : `could not write ${outPath}: ${error.message}`);
}
process.stdout.write(`${createHash("sha256").update(text).digest("hex")}  ${outPath} (${components.length} components)\n`);
