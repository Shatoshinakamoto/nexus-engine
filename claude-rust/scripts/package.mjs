#!/usr/bin/env node
/**
 * File: claude-rust/scripts/package.mjs
 * Purpose: Makes the installers of NEXUS Desktop, Tauri variant (plan PR 5, rows P52 and section 10.1 step 4):
 *          builds the shared interface, bundles the MCP gateway, optionally adds the engine's programs
 *          (service-programs.mjs) built from this repository, and runs the pinned Tauri CLI with a generated
 *          configuration that turns bundling on and lists those files as resources. The installers, a SHA256SUMS file
 *          and package-manifest.json (commit, tool versions and the SHA-256 of every bundled resource) are copied to
 *          the output folder.
 * Usage: node scripts/package.mjs --out <new or empty folder> [--bundles <list>] [--services <folder>] [--p2p <folder>] [--sign]
 *          [--update-pubkey <file> --update-endpoint <https url>...] [--allow-dirty]
 *        (run from anywhere; `npm run package -- …` in claude-rust does the same). See docs/commands/claude-rust-package.md.
 *   --out <folder>       Required. Absolute or relative folder for the results; must not exist yet or be empty.
 *   --bundles <list>     Comma-separated installer types for this system. Linux: deb, rpm, appimage (default deb,rpm).
 *                        Windows: nsis, msi (default nsis). macOS: app, dmg (default app).
 *   --services <folder>  Folder holding nexus-proxy, nexus-runtime, nexus-s2-converter, nexus-docconv (Linux and
 *                        Windows) and, except on Windows, nexus-browse (with .exe on Windows), for example the repository's target/release after
 *                        `cargo build --release -p nexus-proxy -p nexus-runtime --features nexus-runtime/docconv`.
 *                        Without it the installer has no service programs and the first-run wizard looks for them.
 *   --fast-anything <folder>  Optional (NTI-43, needs --cli): fast-anything built from third_party/fast-anything, e.g.
 *                        target/fast-anything/release after `CARGO_TARGET_DIR=target/fast-anything cargo build --release
 *                        --locked --manifest-path third_party/fast-anything/Cargo.toml`. Must answer --version with the
 *                        pinned version; the pinned tree is verified first; installed next to nexus (and /usr/bin on Linux).
 *   --cli <folder>       Optional terminal programs (CLI-9): nexus and nexus-develop (.exe on Windows), for example
 *                        claude-rust/target/release after `cargo build --release -p claude-rust-core --bin nexus --bin nexus-develop`.
 *                        They go to bin/ beside the services; on Linux the deb and rpm also install them as
 *                        /usr/bin/nexus and /usr/bin/nexus-develop so they are on PATH. Windows and macOS do not change
 *                        PATH (a PATH edit by an installer can truncate it); the docs say how to add the bin folder.
 *   --p2p <folder>       Optional P2P-AI sidecars (p2p porting plan, Phase B): p2p-node and p2p-gateway (Go builds,
 *                        .exe on Windows) go to bin/, deploy/volunteer/options.json to share/p2p/ (p2p-sidecars.mjs).
 *   --sign               Sign the programs and installers (Windows: signtool with a certificate in the Windows store
 *                        or Azure Trusted Signing; macOS: Developer ID and notarisation). The settings come from the
 *                        environment (see signing.mjs) and every signature is checked afterwards. Refused with
 *                        --allow-dirty, and on Linux.
 *   --update-pubkey <file>, --update-endpoint <url>
 *                        Give the app an in-app updater (plan section 10.4; update-signing.mjs): the public key file
 *                        from `tauri signer generate` and the https address of the update feed (repeatable). The
 *                        update packages are then signed with TAURI_SIGNING_PRIVATE_KEY from the environment and
 *                        their .sig files are copied next to the installers. Both or neither; refused with
 *                        --allow-dirty. Without them the app has no updater.
 *   --allow-dirty        DEV ONLY: package a working tree with uncommitted changes; the manifest then says so.
 * Inputs: claude-ui (built here with `npm run build`), packages/mcp-gateway (bundled with
 *         scripts/build-gateway-bundle.mjs; root `npm ci --ignore-scripts` first), src-tauri/, the service programs.
 * Outputs: <out>/<installer files>, <out>/SHA256SUMS, <out>/package-manifest.json, <out>/<name>.cdx.json (CycloneDX SBOM); staging in target/package/.
 *          Exit code 0 on success, 1 with a message on any failure.
 * Security:
 *  - The build configuration comes only from the files in this repository and this script: TAURI_CONFIG, which
 *    makes the Tauri CLI merge extra JSON into the configuration (and could turn the CSP, the capability list or the
 *    asset protocol back on), is refused, and so is ESBUILD_BINARY_PATH (SLSA build integrity, NIST CM-5, CWE-15).
 *  - The service programs must be regular files (not links) with exactly the expected names, and each must answer
 *    `--version` with its own name before it is bundled (CWE-59, CWE-345); their SHA-256 goes into the manifest and
 *    the release notes (P52).
 *  - A working tree with uncommitted changes is refused unless --allow-dirty is given, so a published installer
 *    always matches a commit (SLSA provenance); the manifest records the commit and whether the tree was clean.
 *  - The output folder must be new or empty, so nothing is overwritten or deleted there (CWE-73). The staging
 *    folder target/package/ is this script's own and is recreated on each run.
 *  - Child processes get argument lists, never a shell (CWE-78). npm runs as `node npm-cli.js` from the npm that
 *    ships with the running Node.js, so Windows needs neither npm.cmd nor a shell (Node.js DEP0190, found on the
 *    owner's PC on 2026-11-24). The Tauri CLI runs as `node tauri.js`, without its .cmd wrapper.
 *  - Code signing only with --sign (plan section 10.4, step N4; signing.mjs): the settings come from the environment,
 *    a partial or stray setting stops the script, a dirty tree is never signed, the bundled gateway and service
 *    programs are signed before Tauri packs them, and every signature is verified before the manifest says
 *    "signed": true (NIST SP 800-218 PS.2, CWE-347).
 *  - Update signing only with --update-pubkey and --update-endpoint (update-signing.mjs): the private key stays in
 *    the environment for the Tauri CLI, a stray key without the options stops the script, and the embedded updater
 *    config requires https and signed versions (CWE-494, CWE-757).
 * Dependencies: Node.js 22.13+ built-ins; @tauri-apps/cli 2.12.4 (package-lock.json in this folder); git.
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildGatewaySea } from "./build-gateway-sea.mjs";
import { buildCommand, servicePrograms } from "./service-programs.mjs";
import { signingPlan, signStaged, verifySignatures } from "./signing.mjs";
import { updatePlan } from "./update-signing.mjs";
import { stageP2pSidecars } from "./p2p-sidecars.mjs";
import { cliFiles, pinnedFastAnything, pythonCandidates } from "./cli-programs.mjs";

const here = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repo = resolve(here, "..");
const staging = join(here, "target", "package");
const windows = process.platform === "win32";

/** The installer types Tauri can make on each system; anything else is refused before work starts. */
const BUNDLES = {
  linux: { allowed: ["deb", "rpm", "appimage"], default: ["deb", "rpm"] },
  win32: { allowed: ["nsis", "msi"], default: ["nsis"] },
  darwin: { allowed: ["app", "dmg"], default: ["app"] },
};

/** Where Tauri puts each installer type, under target/release/bundle/, and the file endings to collect. */
const OUTPUTS = {
  deb: ["deb", [".deb"]],
  rpm: ["rpm", [".rpm"]],
  appimage: ["appimage", [".AppImage"]],
  nsis: ["nsis", [".exe"]],
  msi: ["msi", [".msi"]],
  app: ["macos", [".app"]],
  dmg: ["dmg", [".dmg"]],
};

/** Prints a message and stops with exit code 1. */
function fail(message) {
  process.stderr.write(`package: ${message}\n`);
  process.exit(1);
}

/**
 * Copies one update package and its minisign signature (`<package>.sig`, written by the Tauri CLI) to the output.
 * @param {string} src the package Tauri wrote. @param {string} outName its name in the output folder.
 * @param {string} out the output folder. @param {boolean} [copied] true when the package itself is already there.
 * @returns {null | {file: string, sha256: string, signatureFile: string, signatureSha256: string, signature: string}}
 *   null when Tauri made no signed update package for this installer type (Linux deb and rpm).
 * Security: links are refused (CWE-59); the signature text is recorded so the feed is built from exactly it.
 */
function copyUpdatePackage(src, outName, out, copied = false) {
  const sig = `${src}.sig`;
  if (!existsSync(sig) || !existsSync(src)) return null;
  for (const f of [src, sig]) if (lstatSync(f).isSymbolicLink()) fail(`${f} is a link`);
  if (!copied) copyFileSync(src, join(out, outName));
  copyFileSync(sig, join(out, `${outName}.sig`));
  return {
    file: outName,
    sha256: sha256(join(out, outName)),
    signatureFile: `${outName}.sig`,
    signatureSha256: sha256(join(out, `${outName}.sig`)),
    signature: readFileSync(sig, "utf8").trim(),
  };
}

/** Logs one step. */
function step(message) {
  process.stdout.write(`package: ${message}\n`);
}

/**
 * Parses the command line.
 * @param {string[]} argv the arguments after the script name.
 * @returns {{out: string, bundles: string[], services: string | null, sign: boolean, allowDirty: boolean,
 *   updatePubkey: string | null, updateEndpoints: string[]}}
 * Security: only the documented flags are accepted; an unknown one stops the script before anything is touched.
 */
function parseArgs(argv) {
  const platform = BUNDLES[process.platform];
  if (!platform) fail(`packaging is not supported on ${process.platform}`);
  const opts = { out: null, bundles: platform.default, services: null, cli: null, fastAnything: null, p2p: null, sign: false, allowDirty: false, updatePubkey: null, updateEndpoints: [] };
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
    else if (arg === "--p2p") opts.p2p = resolve(value());
    else if (arg === "--cli") opts.cli = resolve(value());
    else if (arg === "--fast-anything") opts.fastAnything = resolve(value());
    else if (arg === "--bundles") {
      const list = value().split(",").map((s) => s.trim()).filter(Boolean);
      for (const b of list) if (!platform.allowed.includes(b)) fail(`unknown installer type "${b}" here; use ${platform.allowed.join(", ")}`);
      if (list.length === 0) fail("--bundles needs at least one type");
      opts.bundles = [...new Set(list)];
    } else if (arg === "--allow-dirty") opts.allowDirty = true;
    else if (arg === "--sign") opts.sign = true;
    else if (arg === "--update-pubkey") opts.updatePubkey = resolve(value());
    else if (arg === "--update-endpoint") opts.updateEndpoints.push(value());
    else fail(`unknown argument ${arg}`);
  }
  if (!opts.out) fail("--out <folder> is required");
  // NTI-43: fast-anything is reached through `nexus fast` and the Develop card, so it ships only with the CLI.
  if (opts.fastAnything && !opts.cli) fail("--fast-anything needs --cli (nexus runs it as `nexus fast`)");
  // SECURITY: a signed installer must match a commit exactly (SLSA provenance), so a dirty tree is never signed.
  if (opts.sign && opts.allowDirty) fail("--sign and --allow-dirty cannot be used together");
  // SECURITY: the same for update packages, which the installed app would accept as genuine.
  if ((opts.updatePubkey || opts.updateEndpoints.length) && opts.allowDirty) fail("--update-pubkey and --allow-dirty cannot be used together");
  return opts;
}

/**
 * Runs a program and returns its standard output, or stops the script when it fails.
 * @param {string} cmd the program. @param {string[]} args its arguments. @param {object} [options] cwd, env, quiet.
 * Security: no shell, ever (CWE-78).
 */
function run(cmd, args, options = {}) {
  const r = spawnSync(cmd, args, {
    cwd: options.cwd ?? repo,
    env: options.env ?? process.env,
    encoding: "utf8",
    stdio: options.quiet ? ["ignore", "pipe", "pipe"] : ["ignore", "inherit", "inherit"],
    shell: false,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (r.error) fail(`${cmd} could not be started: ${r.error.message}`);
  if (r.status !== 0) fail(`${cmd} ${args.join(" ")} ended with exit code ${r.status}${options.quiet ? `: ${(r.stderr || "").trim().slice(0, 500)}` : ""}`);
  return r.stdout ?? "";
}

/**
 * Finds a working Python 3 (see pythonCandidates): each candidate must start and say its major version is 3.
 * The Windows Store alias (exit 9009) and Python 2 are skipped. Fails the build when none works.
 * @returns {[string, string[]]} program and leading arguments for run().
 * Security: argv only, no shell (CWE-78); scripts are then run with -I (isolated mode, no user site or cwd on
 * sys.path, CWE-427).
 */
function findPython() {
  for (const [cmd, pre] of pythonCandidates(process.platform)) {
    const r = spawnSync(cmd, [...pre, "-I", "-c", "import sys; print(sys.version_info[0])"], { encoding: "utf8", shell: false, timeout: 30_000 });
    if (!r.error && r.status === 0 && (r.stdout || "").trim() === "3") return [cmd, pre];
  }
  fail(`no Python 3 found (tried ${pythonCandidates(process.platform).map(([c, p]) => [c, ...p].join(" ")).join(", ")}); install Python 3 (python.org) and run again`);
}

/**
 * The Tauri app's version: tauri.conf.json has none, so Tauri takes the `version` of `[workspace.package]` in
 * claude-rust/Cargo.toml, and so does this.
 */
function tauriAppVersion(cargoToml) {
  const text = readFileSync(cargoToml, "utf8");
  const section = text.slice(text.indexOf("[workspace.package]"));
  const m = /^version = "(\d+\.\d+\.\d+)"$/m.exec(section);
  if (!m) throw new Error(`no [workspace.package] version in ${cargoToml}`);
  return m[1];
}

/**
 * The bundle id in src-tauri/tauri.conf.json (plan section 11.2, step N2: `dev.nexusengine.nexus-desktop`).
 * SECURITY: allow-list check of the reverse-DNS form, so the manifest never records a malformed id (CWE-20).
 */
function tauriIdentifier(confPath) {
  const id = JSON.parse(readFileSync(confPath, "utf8")).identifier;
  if (typeof id !== "string" || !/^[a-z0-9]+(\.[a-z0-9-]+)+$/.test(id)) throw new Error(`no valid identifier in ${confPath}`);
  return id;
}

/** SHA-256 of a file, hex. */
function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/** Every regular file under a folder (links are refused), as paths relative to it, sorted. */
function listFiles(root) {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name);
      const st = lstatSync(full);
      // SECURITY: a link in a bundled folder could pull an outside file into the installer (CWE-59).
      if (st.isSymbolicLink()) fail(`${full} is a link; bundled folders hold regular files only`);
      if (st.isDirectory()) walk(full);
      else if (st.isFile()) out.push(relative(root, full));
    }
  };
  walk(root);
  return out;
}

/** The output folder must be new or empty (CWE-73): nothing there is ever overwritten. */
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
 * Checks one service program and copies it into the staging bin/ folder.
 * @param {string} folder the --services folder. @param {string} name a program of service-programs.mjs.
 * @returns {{file: string, version: string, sha256: string}}
 * Security: exact file name, regular file, not a link; `--version` must name the program (CWE-59, CWE-345).
 */
function addService(folder, name) {
  const file = windows ? `${name}.exe` : name;
  const src = join(folder, file);
  let st;
  try {
    st = lstatSync(src);
  } catch {
    fail(`${src} was not found; build the programs with this command in the repository root: ${buildCommand(process.platform)}`);
  }
  if (st.isSymbolicLink() || !st.isFile()) fail(`${src} must be a regular file, not a link`);
  const answer = run(src, ["--version"], { quiet: true, env: { PATH: process.env.PATH ?? "", SystemRoot: process.env.SystemRoot ?? "" } }).trim();
  if (!answer.startsWith(`${name} `)) fail(`${src} answered "${answer.slice(0, 80)}" to --version, not ${name}`);
  const dest = join(staging, "bin", file);
  copyFileSync(src, dest);
  return { file: `bin/${file}`, version: answer.slice(name.length + 1), sha256: sha256(dest) };
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  // SECURITY: refuse environment variables that change what the build uses (see the file header).
  for (const name of ["TAURI_CONFIG", "ESBUILD_BINARY_PATH"]) {
    if (process.env[name] !== undefined) fail(`${name} is set; unset it, the packaging configuration comes only from this repository`);
  }
  // Signing settings are checked before any work, so a wrong setting costs nothing (fail closed).
  let signing;
  try {
    signing = signingPlan({ sign: opts.sign, platform: process.platform, env: process.env });
  } catch (e) {
    fail(e.message);
  }
  if (signing) step(`signing with ${signing.method}`);
  let updater;
  try {
    updater = updatePlan({ pubkeyFile: opts.updatePubkey, endpoints: opts.updateEndpoints, env: process.env });
  } catch (e) {
    fail(e.message);
  }
  step(updater ? `in-app updater on: ${updater.endpoints.join(", ")}` : "no in-app updater (no --update-pubkey)");
  // The CLI's own entry script, run with this Node.js: no .cmd wrapper and so no shell on Windows (CWE-78).
  const tauriJs = join(here, "node_modules", "@tauri-apps", "cli", "tauri.js");
  if (!existsSync(tauriJs)) fail("the Tauri CLI is missing; run npm ci in claude-rust first");
  const tauri = (args, options = {}) => run(process.execPath, [tauriJs, ...args], { cwd: here, ...options });

  // The commit and whether the tree is clean go into the manifest; a dirty tree is refused by default.
  const commit = run("git", ["rev-parse", "HEAD"], { quiet: true }).trim();
  // HistoryTest/ is left out: it is the test record (never shipped), and recording a run rewrites its index.
  const dirty = run("git", ["status", "--porcelain", "--untracked-files=no", "--", ".", ":(exclude)HistoryTest"], { quiet: true }).trim() !== "";
  if (dirty && !opts.allowDirty) fail("the working tree has uncommitted changes; commit them, or pass --allow-dirty for a local test build");
  prepareOut(opts.out);

  // A fresh staging folder, always this script's own (inside claude-rust/target).
  rmSync(staging, { recursive: true, force: true });
  mkdirSync(join(staging, "bin"), { recursive: true });

  step("building the shared interface (claude-ui)");
  // SECURITY: npm's own entry script, run with this Node.js: no .cmd file and no shell on Windows (CWE-78).
  const npmCli = join(dirname(process.execPath), ...(windows ? [] : ["..", "lib"]), "node_modules", "npm", "bin", "npm-cli.js");
  if (!existsSync(npmCli)) fail(`npm was not found beside this Node.js (${npmCli})`);
  run(process.execPath, [npmCli, "run", "build"], { cwd: join(repo, "claude-ui") });

  step("bundling the MCP gateway");
  run(process.execPath, [join(repo, "scripts", "build-gateway-bundle.mjs"), join(staging, "gateway")]);
  // The gateway as one program with its own Node.js (plan section 11.2 step N1): the installed app needs no Node.js.
  step("making the single-executable gateway (Node.js inside)");
  const gatewaySea = buildGatewaySea(join(staging, "gateway"));
  step(`${gatewaySea.file} ${gatewaySea.sha256} (Node.js ${gatewaySea.node})`);

  const services = [];
  if (opts.services) {
    step(`adding the service programs from ${opts.services}`);
    for (const p of servicePrograms(process.platform)) services.push(addService(opts.services, p.name));
  } else {
    step("no --services folder: the installer has no service programs, and the first-run wizard looks for them");
  }

  // CLI-9: the terminal programs, checked like the services (exact name, regular file, `--version` names it).
  const cli = [];
  if (opts.cli) {
    step(`adding the terminal programs from ${opts.cli}`);
    for (const name of ["nexus", "nexus-develop"]) cli.push(addService(opts.cli, name, "claude-rust-core"));
  }
  // NTI-43: fast-anything from the pinned fork, next to nexus (bin/) and on PATH on Linux (/usr/bin/fast-anything).
  let fastAnything = null;
  if (opts.fastAnything) {
    let pin;
    try {
      pin = pinnedFastAnything(repo);
    } catch (e) {
      fail(e.message);
    }
    // SECURITY: the vendored tree must match its SHA-256 manifest before its build is shipped (SLSA, NIST SI-7).
    step("checking the pinned fast-anything tree");
    const [py, pyPre] = findPython();
    run(py, [...pyPre, "-I", join(repo, "scripts", "vendor", "fast_anything_sync.py"), "verify"], { quiet: true });
    step(`adding fast-anything ${pin.version} (upstream ${pin.commit.slice(0, 12)}) from ${opts.fastAnything}`);
    const entry = addService(opts.fastAnything, "fast-anything");
    // SECURITY: exactly the pinned version, never another build that happens to be on disk (CWE-345).
    if (entry.version !== pin.version) fail(`fast-anything answered version ${entry.version}, the pin is ${pin.version}; build it from third_party/fast-anything`);
    cli.push(entry);
    // MIT OR Apache-2.0: both licence texts travel with the program.
    for (const lic of ["LICENSE-MIT", "LICENSE-APACHE"]) copyFileSync(join(repo, "third_party", "fast-anything", lic), join(staging, "bin", `fast-anything.${lic}`));
    fastAnything = { ...entry, upstreamCommit: pin.commit, licence: "MIT OR Apache-2.0" };
  }

  // Optional P2P-AI sidecars (p2p porting plan, Phase B step 1); every check is in p2p-sidecars.mjs.
  let p2p = null;
  if (opts.p2p) {
    step(`adding the P2P-AI sidecars from ${opts.p2p}`);
    try {
      p2p = stageP2pSidecars({ folder: opts.p2p, staging, repo, windows });
    } catch (e) {
      fail(e.message);
    }
    for (const prog of p2p.programs) step(`${prog.file} ${prog.sha256}`);
  }

  // The programs Tauri packs as resources are signed here, because Tauri signs only the app's own program.
  const stagedSigned = signing ? signStaged(signing, staging) : [];

  // The generated configuration is merged over src-tauri/tauri.conf.json by the CLI. It only turns bundling on and
  // adds the resources and installer metadata; the CSP, capabilities and security settings stay as committed.
  const resources = { "../target/package/gateway/": "gateway/" };
  if (services.length > 0 || p2p || cli.length > 0) resources["../target/package/bin/"] = "bin/";
  if (p2p) resources["../target/package/share/"] = "share/";
  const overlay = {
    bundle: {
      active: true,
      targets: opts.bundles,
      // Signed update packages only when this build has an updater (update-signing.mjs).
      createUpdaterArtifacts: Boolean(updater),
      resources,
      publisher: "NEXUS Engine",
      category: "DeveloperTool",
      shortDescription: "Run and manage the NEXUS Engine on this computer",
      longDescription: "NEXUS Desktop (preview): chat, models, tools and services of the NEXUS Engine, with every sensitive change confirmed first.",
      copyright: "NEXUS Engine contributors. Licensed under MIT or Apache-2.0.",
      license: "MIT OR Apache-2.0",
      // CLI-9: on Linux the terminal programs are also installed on PATH (fixed names in /usr/bin, files from staging).
      // (Only built on Linux: the Windows/macOS staged names end in .exe or differ, and cliFiles refuses them.)
      linux: { deb: { section: "devel", ...(cli.length && !windows && process.platform === "linux" ? { files: cliFiles(cli) } : {}) }, rpm: { release: "1", ...(cli.length && process.platform === "linux" ? { files: cliFiles(cli) } : {}) } },
      windows: { nsis: { installMode: "currentUser", installerHooks: join(here, "src-tauri", "windows", "installer-hooks.nsh") }, allowDowngrades: false,
        // WebView2: the small Microsoft bootstrapper is packed into the installer at build time, so the installer
        // never downloads a program at install time and runs it from %TEMP% (CWE-427, CWE-494). It still fetches
        // the WebView2 runtime itself, signed by Microsoft, only when the computer has none.
        webviewInstallMode: { type: "embedBootstrapper", silent: true },
        // F17: a per-machine MSI must never take its folder from the per-user NSIS value in HKCU (CWE-732).
        // NTI-PC-8: the MSI puts "<install folder>\bin" on the machine PATH (msi-path.wxs), removed on uninstall.
        wix: { fragmentPaths: [join(here, "src-tauri", "windows", "msi-install-dir.wxs"), join(here, "src-tauri", "windows", "msi-path.wxs")], componentRefs: ["NexusMsiInstallDirMarker", "NexusMsiPath"] }, ...(signing?.overlay.windows ?? {}) },
      ...(signing?.overlay.macOS ? { macOS: signing.overlay.macOS } : {}),
    },
    // The updater's public key and feed, embedded in the app; without them the app registers no updater.
    ...(updater ? { plugins: updater.overlay.plugins } : {}),
  };
  const overlayPath = join(staging, "tauri.package.json");
  writeFileSync(overlayPath, `${JSON.stringify(overlay, null, 2)}\n`);

  step(`running the Tauri CLI (${opts.bundles.join(", ")})`);
  const env = { ...process.env, CI: "true" };
  tauri(["build", "--ci", "--config", overlayPath, "--bundles", opts.bundles.join(",")], { env });

  // Collect the installers Tauri wrote for this run's types.
  // Respect CARGO_TARGET_DIR so a shared cargo target directory never picks up a stale installer from claude-rust/target/.
  const targetDir = process.env.CARGO_TARGET_DIR ? resolve(process.env.CARGO_TARGET_DIR) : join(here, "target");
  const bundleRoot = join(targetDir, "release", "bundle");
  const installers = [];
  for (const b of opts.bundles) {
    const [dir, endings] = OUTPUTS[b];
    const folder = join(bundleRoot, dir);
    if (!existsSync(folder)) fail(`Tauri wrote no ${b} folder (${folder})`);
    for (const name of readdirSync(folder).sort()) {
      if (!endings.some((e) => name.endsWith(e))) continue;
      const src = join(folder, name);
      const st = lstatSync(src);
      if (st.isSymbolicLink()) fail(`${src} is a link`);
      if (st.isDirectory()) {
        // A macOS .app is a folder; it is listed with its files' hashes but not copied (zip it for release).
        const entry = { file: name, type: b, folder: true, files: listFiles(src).map((f) => ({ path: f, sha256: sha256(join(src, f)) })) };
        // The macOS update package is the .app as .tar.gz with its own signature.
        if (updater) entry.update = copyUpdatePackage(`${src}.tar.gz`, `${name.replace(/^NEXUS Desktop/, "nexus-desktop").replace(/ /g, "-")}.tar.gz`, opts.out);
        installers.push(entry);
        continue;
      }
      // Tauri names installers after the product ("NEXUS Desktop_0.1.0_amd64.deb"); the copy gets a name without
      // spaces that says which variant it is, so it cannot be mixed up with the Electron installer.
      // The final product name (plan section 11.2, step N2): "NEXUS Desktop…" becomes "nexus-desktop…" (no spaces).
      const outName = name.replace(/^NEXUS Desktop/, "nexus-desktop").replace(/ /g, "-");
      copyFileSync(src, join(opts.out, outName));
      const entry = { file: outName, built: name, type: b, bytes: st.size, sha256: sha256(join(opts.out, outName)) };
      // Windows and AppImage: the installer itself is the update package, signed in <file>.sig.
      if (updater) entry.update = copyUpdatePackage(src, outName, opts.out, true);
      installers.push(entry);
    }
  }
  if (installers.length === 0) fail("no installer was produced");
  if (updater && !installers.some((i) => i.update)) fail("the updater is on, but Tauri signed no update package for these installer types");

  // SECURITY: every signature is read back with the system's verifier before the manifest says "signed" (CWE-347).
  let signatures = [];
  if (signing) {
    step("checking the signatures");
    const checks = [...stagedSigned];
    if (process.platform === "win32") checks.push({ file: "nexus-desktop.exe", path: join(here, "target", "release", "nexus-desktop.exe") });
    for (const i of installers) checks.push({ file: i.file, path: i.folder ? join(bundleRoot, OUTPUTS[i.type][0], i.file) : join(opts.out, i.file) });
    try {
      signatures = verifySignatures(signing, checks);
    } catch (e) {
      fail(`${e.message}; the installers in ${opts.out} must not be published`);
    }
    for (const s of signatures) step(`signed: ${s.file} (${s.subject})`);
  }

  // CycloneDX SBOM of the shipped third-party code (plan section 10.3; NIST SP 800-218 PS.3.2).
  step("writing the SBOM");
  // The app's own version, the one the installers carry.
  const appVersion = tauriAppVersion(join(here, "Cargo.toml"));
  const sbomName = `nexus-desktop-${appVersion}.cdx.json`;
  const sbomArgs = [join(repo, "scripts", "desktop-sbom.mjs"), "--shell", "tauri", "--out", join(opts.out, sbomName), "--gateway", join(staging, "gateway", "gateway-packages.json"), "--node", gatewaySea.node];
  if (services.length) sbomArgs.push("--services");
  run(process.execPath, sbomArgs, { quiet: true });
  const sbom = { file: sbomName, sha256: sha256(join(opts.out, sbomName)) };

  const resourceFiles = listFiles(staging)
    .map((f) => f.split("\\").join("/"))
    .filter((f) => f.startsWith("gateway/") || f.startsWith("bin/") || f.startsWith("share/"))
    .map((f) => ({ path: f, sha256: sha256(join(staging, f)) }));
  const manifest = {
    app: "NEXUS Desktop",
    // The bundle id the installer really carries, read from the committed tauri.conf.json (the overlay never sets it).
    identifier: tauriIdentifier(join(here, "src-tauri", "tauri.conf.json")),
    version: appVersion,
    commit,
    clean: !dirty,
    platform: `${process.platform}-${process.arch}`,
    tools: {
      node: process.version,
      tauriCli: tauri(["--version"], { quiet: true }).trim(),
      rustc: run("rustc", ["--version"], { quiet: true }).trim(),
    },
    signed: signatures.length > 0,
    // SECURITY: says when the signatures come from the owner's own self-signed certificate, which Windows shows as an
    // unknown publisher, so the manifest never presents them as trusted (CWE-345).
    selfSigned: signing?.method === "self-signed",
    // The public key is public; the private key is never recorded.
    updater: updater ? { endpoints: updater.endpoints, pubkeySha256: createHash("sha256").update(updater.pubkey).digest("hex"), requireSignedVersion: true } : null,
    signatures,
    installers,
    resources: resourceFiles,
    services,
    // CLI-9 terminal programs (empty when --cli was not given); fast-anything is one of them with --fast-anything.
    cli,
    // NTI-43: the pinned fast-anything build (null when --fast-anything was not given).
    fastAnything,
    // P2P-AI sidecars (null when --p2p was not given).
    p2p,
    gatewayProgram: gatewaySea,
    sbom,
  };
  writeFileSync(join(opts.out, "package-manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  const sums = installers.filter((i) => !i.folder).map((i) => `${i.sha256}  ${i.file}`);
  for (const i of installers) {
    if (!i.update) continue;
    if (i.update.file !== i.file) sums.push(`${i.update.sha256}  ${i.update.file}`);
    sums.push(`${i.update.signatureSha256}  ${i.update.signatureFile}`);
  }
  sums.push(`${sbom.sha256}  ${sbom.file}`);
  sums.push(`${sha256(join(opts.out, "package-manifest.json"))}  package-manifest.json`);
  writeFileSync(join(opts.out, "SHA256SUMS"), `${sums.join("\n")}\n`);
  for (const i of installers) step(`${i.file}${i.sha256 ? ` ${i.sha256}` : " (folder)"}`);
  step(`done: ${basename(opts.out)}/SHA256SUMS and package-manifest.json written`);
}

main();
