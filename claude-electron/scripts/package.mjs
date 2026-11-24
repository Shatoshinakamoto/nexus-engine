#!/usr/bin/env node
/**
 * File: claude-electron/scripts/package.mjs
 * Purpose: Makes the installers of NEXUS Desktop, Electron variant (plan PR 5, row P52 and section 9.3): checks that
 *          build/ holds a complete build, optionally adds the two service programs (nexus-proxy, nexus-runtime) built
 *          from this repository, and runs electron-builder with the configuration below: the app packed into an
 *          app.asar whose integrity Electron checks, the fuses of plan section 9.3 written into the Electron binary,
 *          and the service programs as resources. The installers, a SHA256SUMS file and package-manifest.json
 *          (commit, tool versions, fuses and the SHA-256 of every packed file) are copied to the output folder.
 * Usage: node scripts/package.mjs --out <new or empty folder> [--targets <list>] [--services <folder>] [--allow-dirty]
 *        after `npm run build:ui` and `npm run build` (see docs/commands/claude-electron-package.md).
 *   --out <folder>       Required. Folder for the results; must not exist yet or be empty.
 *   --targets <list>     Comma-separated installer types for this system. Linux: deb, rpm, AppImage (default deb).
 *                        Windows: nsis (default). macOS: dmg, zip (default dmg).
 *   --services <folder>  Folder holding nexus-proxy and nexus-runtime (.exe on Windows), for example the repository's
 *                        target/release. Without it the installer has no service programs.
 *   --allow-dirty        DEV ONLY: package a working tree with uncommitted changes; the manifest then says so.
 * Inputs: build/ (from scripts/build.mjs, with build/manifest.json), package.json, the Electron binary installed from
 *         package-lock.json (node_modules/electron/dist), the service programs.
 * Outputs: <out>/<installer files>, <out>/SHA256SUMS, <out>/package-manifest.json, <out>/<name>.cdx.json (CycloneDX SBOM); electron-builder's work folder
 *          pkg-work/ (git-ignored, recreated on each run). Exit code 0 on success, 1 with a message on any failure.
 * Security:
 *  - Fuses (plan section 9.3, CWE-94, CWE-15): RunAsNode off (ELECTRON_RUN_AS_NODE cannot turn the app into a
 *    plain Node.js), NODE_OPTIONS and --inspect arguments ignored, cookies encrypted, the file: protocol without
 *    extra privileges, and the app loaded only from app.asar with its embedded integrity hash checked (enforced by
 *    Electron on macOS and Windows), so code cannot be added or changed beside the app without breaking it (NIST
 *    SI-7). The fuse values are read back from the packed binary and written to the manifest.
 *  - The packed files must be exactly build/manifest.json's list with the same SHA-256, so the installer holds the
 *    reviewed build and nothing else; node_modules is never packed (the app bundles its code; SLSA build integrity).
 *  - The Electron binary is the one npm installed from package-lock.json (electronDist), never a download chosen
 *    at packaging time; its version must match package.json.
 *  - The service programs must be regular files (not links) with exactly the expected names, and each must answer
 *    `--version` with its own name before it is bundled (CWE-59, CWE-345).
 *  - A working tree with uncommitted changes is refused unless --allow-dirty is given (SLSA provenance), and
 *    ELECTRON_BUILDER_* configuration variables, CSC_LINK and friends are refused for unsigned builds made here:
 *    signing needs the owner's certificates, which only the release workflow reads (plan section 10.4).
 *  - The output folder must be new or empty (CWE-73). Child processes get argument lists, never a shell (CWE-78).
 * Dependencies: Node.js 22.13+ built-ins; electron-builder 26.18.0 and electron 45.4.1 (package-lock.json in this
 *               folder; minimatch overridden to 11.0.9 there for GHSA-g3hv-75wg-m249); git.
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repo = resolve(here, "..");
const work = join(here, "pkg-work");
const windows = process.platform === "win32";
const require = createRequire(import.meta.url);
/** The app icons are shared with the Tauri variant (one source, claude-rust/src-tauri/icons/icon.svg). */
const icons = join(repo, "claude-rust", "src-tauri", "icons");

/** Installer types electron-builder may make on each system here; anything else is refused before work starts. */
const TARGETS = {
  linux: { allowed: ["deb", "rpm", "AppImage"], default: ["deb"] },
  win32: { allowed: ["nsis"], default: ["nsis"] },
  darwin: { allowed: ["dmg", "zip"], default: ["dmg"] },
};

/** The fuses of plan section 9.3. true turns a feature on, false turns it off. */
const FUSES = {
  runAsNode: false,
  enableCookieEncryption: true,
  enableNodeOptionsEnvironmentVariable: false,
  enableNodeCliInspectArguments: false,
  enableEmbeddedAsarIntegrityValidation: true,
  onlyLoadAppFromAsar: true,
  grantFileProtocolExtraPrivileges: false,
};

/** Prints a message and stops with exit code 1. */
function fail(message) {
  process.stderr.write(`package: ${message}\n`);
  process.exit(1);
}

/** Logs one step. */
function step(message) {
  process.stdout.write(`package: ${message}\n`);
}

/**
 * Parses the command line; only the documented flags are accepted.
 * @param {string[]} argv the arguments after the script name.
 * @returns {{out: string, targets: string[], services: string | null, allowDirty: boolean}}
 */
function parseArgs(argv) {
  const platform = TARGETS[process.platform];
  if (!platform) fail(`packaging is not supported on ${process.platform}`);
  const opts = { out: null, targets: platform.default, services: null, allowDirty: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const value = () => {
      const v = argv[i + 1];
      if (v === undefined || v.startsWith("--")) fail(`${arg} needs a value`);
      i += 1;
      return v;
    };
    if (arg === "--out") opts.out = resolve(value());
    else if (arg === "--services") opts.services = resolve(value());
    else if (arg === "--targets") {
      const list = value().split(",").map((s) => s.trim()).filter(Boolean);
      for (const t of list) if (!platform.allowed.includes(t)) fail(`unknown installer type "${t}" here; use ${platform.allowed.join(", ")}`);
      if (list.length === 0) fail("--targets needs at least one type");
      opts.targets = [...new Set(list)];
    } else if (arg === "--allow-dirty") opts.allowDirty = true;
    else fail(`unknown argument ${arg}`);
  }
  if (!opts.out) fail("--out <folder> is required");
  return opts;
}

/**
 * Runs a program without a shell and returns its standard output, or stops the script when it fails.
 * @param {string} cmd the program. @param {string[]} args its arguments. @param {object} [options] cwd, env.
 */
function run(cmd, args, options = {}) {
  const r = spawnSync(cmd, args, { cwd: options.cwd ?? repo, env: options.env ?? process.env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 16 * 1024 * 1024 });
  if (r.error) fail(`${cmd} could not be started: ${r.error.message}`);
  if (r.status !== 0) fail(`${cmd} ${args.join(" ")} ended with exit code ${r.status}: ${(r.stderr || "").trim().slice(0, 500)}`);
  return r.stdout;
}

/** SHA-256 of a file or buffer, hex. */
function sha256(pathOrBuffer) {
  return createHash("sha256").update(typeof pathOrBuffer === "string" ? readFileSync(pathOrBuffer) : pathOrBuffer).digest("hex");
}

/** Every regular file under a folder, relative and with / separators, sorted; a link stops the script (CWE-59). */
function listFiles(root) {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) fail(`${full} is a link; packed folders hold regular files only`);
      if (st.isDirectory()) walk(full);
      else if (st.isFile()) out.push(relative(root, full).split("\\").join("/"));
    }
  };
  walk(root);
  return out;
}

/** The output folder must be new or empty (CWE-73). */
function prepareOut(out) {
  if (existsSync(out)) {
    const st = lstatSync(out);
    if (!st.isDirectory() || st.isSymbolicLink()) fail(`${out} exists and is not a folder`);
    if (readdirSync(out).length > 0) fail(`${out} is not empty; give a new or empty folder`);
  } else {
    mkdirSync(out, { recursive: true });
  }
}

/**
 * Checks that build/ matches build/manifest.json exactly (same files, same SHA-256).
 * @returns {{path: string, sha256: string}[]} the manifest's files.
 * Security: the installer can only hold the build that scripts/build.mjs wrote and hashed (NIST SI-7).
 */
function checkBuild() {
  const build = join(here, "build");
  const manifestPath = join(build, "manifest.json");
  if (!existsSync(manifestPath)) fail("build/manifest.json is missing; run npm run build:ui and npm run build first");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const listed = new Map(Object.entries(manifest.files ?? {}));
  if (listed.size === 0) fail("build/manifest.json lists no files");
  const present = listFiles(build).filter((f) => f !== "manifest.json");
  for (const f of present) {
    if (!listed.has(f)) fail(`build/${f} is not in build/manifest.json; rebuild`);
    if (listed.get(f) !== sha256(join(build, f))) fail(`build/${f} changed after the build; rebuild`);
  }
  for (const f of listed.keys()) if (!present.includes(f)) fail(`build/${f} is listed in build/manifest.json but missing`);
  if (!listed.has("gateway/gateway.js")) fail("the build has no gateway bundle; run npm run build without --no-gateway");
  return [...listed].map(([path, hash]) => ({ path, sha256: hash }));
}

/**
 * Checks one service program and copies it into the work folder's bin/.
 * Security: exact file name, regular file, not a link; `--version` must name the program (CWE-59, CWE-345).
 */
function addService(folder, name) {
  const file = windows ? `${name}.exe` : name;
  const src = join(folder, file);
  let st;
  try {
    st = lstatSync(src);
  } catch {
    fail(`${src} was not found; build it with cargo build --release -p ${name} in the repository root`);
  }
  if (st.isSymbolicLink() || !st.isFile()) fail(`${src} must be a regular file, not a link`);
  const answer = run(src, ["--version"], { env: { PATH: process.env.PATH ?? "", SystemRoot: process.env.SystemRoot ?? "" } }).trim();
  if (!answer.startsWith(`${name} `)) fail(`${src} answered "${answer.slice(0, 80)}" to --version, not ${name}`);
  const dest = join(work, "bin", file);
  copyFileSync(src, dest);
  return { file: `bin/${file}`, version: answer.slice(name.length + 1), sha256: sha256(dest) };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  // SECURITY: no outside configuration and no signing material in an unsigned local build (see the header).
  for (const name of Object.keys(process.env)) {
    if (name.startsWith("ELECTRON_BUILDER_") || ["CSC_LINK", "CSC_KEY_PASSWORD", "WIN_CSC_LINK", "WIN_CSC_KEY_PASSWORD", "ELECTRON_MIRROR", "ELECTRON_CUSTOM_DIR", "ESBUILD_BINARY_PATH"].includes(name)) {
      fail(`${name} is set; unset it, this script makes unsigned builds from this repository's configuration only`);
    }
  }
  const pkg = JSON.parse(readFileSync(join(here, "package.json"), "utf8"));
  const electronPkg = JSON.parse(readFileSync(join(here, "node_modules", "electron", "package.json"), "utf8"));
  if (electronPkg.version !== pkg.devDependencies.electron) fail(`installed Electron ${electronPkg.version} differs from package.json (${pkg.devDependencies.electron}); run npm ci`);
  const electronDist = join(here, "node_modules", "electron", "dist");
  if (!existsSync(electronDist)) fail("the Electron binary is missing (node_modules/electron/dist); run npm ci");

  const commit = run("git", ["rev-parse", "HEAD"]).trim();
  // HistoryTest/ is left out: it is the test record (never shipped), and recording a run rewrites its index.
  const dirty = run("git", ["status", "--porcelain", "--untracked-files=no", "--", ".", ":(exclude)HistoryTest"]).trim() !== "";
  if (dirty && !opts.allowDirty) fail("the working tree has uncommitted changes; commit them, or pass --allow-dirty for a local test build");
  const packed = checkBuild();
  prepareOut(opts.out);

  // A fresh work folder, always this script's own (inside claude-electron, git-ignored).
  rmSync(work, { recursive: true, force: true });
  mkdirSync(join(work, "bin"), { recursive: true });
  mkdirSync(join(work, "resources"), { recursive: true });
  const services = [];
  if (opts.services) {
    step(`adding the service programs from ${opts.services}`);
    for (const name of ["nexus-proxy", "nexus-runtime"]) services.push(addService(opts.services, name));
  } else {
    step("no --services folder: the installer has no service programs, and the first-run wizard looks for them");
  }

  const config = {
    appId: "dev.nexusengine.claude-electron",
    // The installer file name is fixed, not taken from the scoped npm name (which would add a folder to the path).
    artifactName: "nexus-desktop-electron-${version}-${arch}.${ext}",
    productName: "NEXUS Desktop",
    copyright: "NEXUS Engine contributors. Licensed under MIT or Apache-2.0.",
    directories: { output: join(work, "out"), buildResources: join(work, "resources") },
    electronDist,
    electronVersion: electronPkg.version,
    // Only the build and package.json are packed; node_modules never is (every import is bundled).
    files: ["build/**/*", "package.json", "!node_modules/**/*"],
    asar: true,
    npmRebuild: false,
    nodeGypRebuild: false,
    buildDependenciesFromSource: false,
    includePdb: false,
    electronFuses: FUSES,
    extraResources: services.length > 0 ? [{ from: join(work, "bin"), to: "bin", filter: ["**/*"] }] : [],
    publish: null,
    linux: { icon: join(icons, "icon.png"), category: "Development", maintainer: "NEXUS Engine contributors", target: opts.targets.filter((t) => TARGETS.linux.allowed.includes(t)), executableName: "nexus-desktop-electron", synopsis: "Run and manage the NEXUS Engine on this computer" },
    win: { icon: join(icons, "icon.ico"), target: ["nsis"], signAndEditExecutable: true },
    nsis: { oneClick: false, perMachine: false, allowElevation: false, allowToChangeInstallationDirectory: true },
    mac: { icon: join(icons, "icon.icns"), target: opts.targets.filter((t) => TARGETS.darwin.allowed.includes(t)), category: "public.app-category.developer-tools", identity: null, hardenedRuntime: true },
  };

  step(`running electron-builder (${opts.targets.join(", ")})`);
  const { build, Platform } = require("electron-builder");
  const platform = { linux: Platform.LINUX, win32: Platform.WINDOWS, darwin: Platform.MAC }[process.platform];
  // CSC_IDENTITY_AUTO_DISCOVERY=false: never pick up a signing identity from the keychain on macOS here.
  process.env.CSC_IDENTITY_AUTO_DISCOVERY = "false";
  const artifacts = await build({ targets: platform.createTarget(opts.targets), config, projectDir: here, publish: "never" });

  // Read the fuses back from the packed Electron binary and check each one against FUSES (fail closed).
  const { getCurrentFuseWire } = require("@electron/fuses");
  const exe = process.platform === "darwin" ? null : join(work, "out", process.platform === "win32" ? "win-unpacked" : "linux-unpacked", process.platform === "win32" ? "NEXUS Desktop.exe" : "nexus-desktop-electron");
  let fuses = null;
  if (exe) {
    if (!existsSync(exe)) fail(`the packed app binary was not found at ${exe}`);
    const wire = await getCurrentFuseWire(exe);
    // Fuse positions in Electron's fuse wire (version 1), as @electron/fuses numbers them.
    const positions = { runAsNode: 0, enableCookieEncryption: 1, enableNodeOptionsEnvironmentVariable: 2, enableNodeCliInspectArguments: 3, enableEmbeddedAsarIntegrityValidation: 4, onlyLoadAppFromAsar: 5, grantFileProtocolExtraPrivileges: 7 };
    fuses = {};
    for (const [name, wanted] of Object.entries(FUSES)) {
      // 49 is "1" (on) and 48 is "0" (off) in the wire.
      const value = wire[positions[name]];
      const on = value === 49 ? true : value === 48 ? false : null;
      if (on !== wanted) fail(`fuse ${name} is ${on} in the packed binary, expected ${wanted}`);
      fuses[name] = on;
    }
  }

  const installers = [];
  for (const file of artifacts.sort()) {
    if (file.endsWith(".blockmap") || file.endsWith(".yml")) continue;
    const st = lstatSync(file);
    if (!st.isFile()) continue;
    const name = file.split(/[\\/]/).pop();
    copyFileSync(file, join(opts.out, name));
    installers.push({ file: name, bytes: st.size, sha256: sha256(join(opts.out, name)) });
  }
  if (installers.length === 0) fail("no installer was produced");

  // CycloneDX SBOM of the shipped third-party code (plan section 10.3; NIST SP 800-218 PS.3.2). It lists the
  // service crates too when the installer bundles them.
  step("writing the SBOM");
  const sbomName = `nexus-desktop-electron-${pkg.version}.cdx.json`;
  const sbomArgs = [join(repo, "scripts", "desktop-sbom.mjs"), "--shell", "electron", "--out", join(opts.out, sbomName), "--gateway", join(here, "build", "gateway", "gateway-packages.json")];
  if (services.length) sbomArgs.push("--services");
  run(process.execPath, sbomArgs);
  const sbom = { file: sbomName, sha256: sha256(join(opts.out, sbomName)) };

  const manifest = {
    app: "NEXUS Desktop (Electron variant)",
    identifier: "dev.nexusengine.claude-electron",
    version: pkg.version,
    commit,
    clean: !dirty,
    platform: `${process.platform}-${process.arch}`,
    tools: { node: process.version, electron: electronPkg.version, electronBuilder: require("electron-builder/package.json").version },
    signed: false,
    fuses: fuses ?? { note: "not read on macOS here; the release workflow checks the signed app" },
    installers,
    packed,
    services,
    sbom,
  };
  writeFileSync(join(opts.out, "package-manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  const sums = installers.map((i) => `${i.sha256}  ${i.file}`);
  sums.push(`${sbom.sha256}  ${sbom.file}`);
  sums.push(`${sha256(join(opts.out, "package-manifest.json"))}  package-manifest.json`);
  writeFileSync(join(opts.out, "SHA256SUMS"), `${sums.join("\n")}\n`);
  for (const i of installers) step(`${i.file} ${i.sha256}`);
  step("done: SHA256SUMS and package-manifest.json written");
}

main().catch((error) => fail(error instanceof Error ? error.message : String(error)));
