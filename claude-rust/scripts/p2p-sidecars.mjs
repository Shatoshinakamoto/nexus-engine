/**
 * File: claude-rust/scripts/p2p-sidecars.mjs
 * Purpose: Adds the optional P2P-AI sidecar programs to a NEXUS Desktop installer (p2p porting plan, Phase B step 1):
 *          bin/p2p-node (the Go node, ADR-034) and bin/p2p-gateway (the Go gateway, ADR-031), plus
 *          share/p2p/options.json (the volunteer options list, the same file nexus-runtime compiles in). Used by
 *          package.mjs --p2p <folder>; kept apart so the checks can be tested without a Tauri build.
 * Inputs: a folder chosen by the person packaging (untrusted until checked) holding `p2p-node` and `p2p-gateway`
 *         (`.exe` on Windows), built from a P2P-AI checkout:
 *           go build -o <folder>/p2p-node ./cmd/p2pnode          (in P2P-AI-Nodes/Go)
 *           go build -o <folder>/p2p-gateway ./cmd/gateway       (in P2P-AI-Gateways/Go)
 *         and the repository file deploy/volunteer/options.json.
 * Outputs: files under <staging>/bin and <staging>/share/p2p; manifest entries {file, version, sha256}.
 * Security:
 *  - Exact file names, regular files only (no links), so nothing outside the folder is packed (CWE-59, CWE-73).
 *  - Identity: the node must answer `--version` with `p2pnode-go `; the gateway has no version flag, so it is run
 *    with an EMPTY environment and must refuse to start with its own "configuration error: GATEWAY_" message and exit
 *    code 2 (it cannot listen without GATEWAY_ADMIN_KEY). Either check failing stops packaging (CWE-345).
 *  - Children get argument arrays and a fixed minimal environment, never a shell (CWE-78), with a 20 s timeout.
 *  - The options list's SHA-256 must equal the hash recorded in crates/nexus-p2p-core/UPSTREAM.json, so the installer
 *    carries exactly the list the runtime and the shared core were tested with (NIST SI-7, SLSA provenance).
 *  - SHA-256 of each bundled file goes into package-manifest.json (P52).
 * Dependencies: Node.js built-ins only.
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, lstatSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** SHA-256 of a file, lowercase hex. @param {string} path @returns {string} */
export function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/**
 * Checks that `path` is a regular file and not a link.
 * @param {string} path @param {string} what name used in the message
 * @throws Error with a plain message
 */
function regular(path, what) {
  let st;
  try {
    st = lstatSync(path);
  } catch {
    throw new Error(`${what} was not found at ${path}`);
  }
  if (st.isSymbolicLink() || !st.isFile()) throw new Error(`${what} must be a regular file, not a link (${path})`);
}

/**
 * Runs a candidate program with a fixed environment and returns {status, out}.
 * @param {string} file @param {string[]} args @param {Record<string,string>} env
 */
function probe(file, args, env) {
  // SECURITY: no shell, argument array, bounded time and output (CWE-78, CWE-400).
  const r = spawnSync(file, args, { env, encoding: "utf8", timeout: 20_000, maxBuffer: 64 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  return { status: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

/**
 * Checks and stages the P2P-AI sidecars.
 * @param {{folder: string, staging: string, repo: string, windows: boolean}} o
 *   folder: the --p2p folder; staging: package.mjs's staging folder; repo: repository root; windows: target is Windows.
 * @returns {{programs: {file: string, version: string, sha256: string}[], options: {file: string, sha256: string}}}
 * @throws Error when a file is missing, is a link, fails its identity check, or the options list differs from the
 *         recorded copy. Nothing is half-staged on failure that the caller would ship: package.mjs stops.
 */
export function stageP2pSidecars(o) {
  const ext = o.windows ? ".exe" : "";
  // SECURITY: a fixed, minimal environment for the identity probes (no secrets reach them).
  const env = { PATH: process.env.PATH ?? "", SystemRoot: process.env.SystemRoot ?? "" };
  const programs = [];

  const node = join(o.folder, `p2p-node${ext}`);
  regular(node, "p2p-node");
  const nv = probe(node, ["--version"], env);
  if (nv.status !== 0 || !nv.out.startsWith("p2pnode-go ")) {
    throw new Error(`p2p-node answered "${nv.out.trim().slice(0, 80)}" to --version, not p2pnode-go`);
  }
  const gw = join(o.folder, `p2p-gateway${ext}`);
  regular(gw, "p2p-gateway");
  const gv = probe(gw, [], env);
  if (gv.status !== 2 || !gv.out.startsWith("configuration error: GATEWAY_")) {
    throw new Error("p2p-gateway did not refuse to start without its settings; it does not look like the P2P-AI Go gateway");
  }

  mkdirSync(join(o.staging, "bin"), { recursive: true });
  for (const [src, name, version] of [
    [node, `p2p-node${ext}`, nv.out.trim().slice("p2pnode-go ".length)],
    [gw, `p2p-gateway${ext}`, "unversioned"],
  ]) {
    const dest = join(o.staging, "bin", name);
    copyFileSync(src, dest);
    programs.push({ file: `bin/${name}`, version, sha256: sha256File(dest) });
  }

  const optionsSrc = join(o.repo, "deploy", "volunteer", "options.json");
  regular(optionsSrc, "deploy/volunteer/options.json");
  const record = JSON.parse(readFileSync(join(o.repo, "crates", "nexus-p2p-core", "UPSTREAM.json"), "utf8"));
  const expected = record?.upstream_sha256?.["deploy/volunteer/options.json"];
  const actual = sha256File(optionsSrc);
  // SECURITY: the installer carries exactly the recorded list (NIST SI-7).
  if (typeof expected !== "string" || expected !== actual) {
    throw new Error("deploy/volunteer/options.json differs from crates/nexus-p2p-core/UPSTREAM.json; run scripts/sync-p2p-core.py");
  }
  mkdirSync(join(o.staging, "share", "p2p"), { recursive: true });
  const optionsDest = join(o.staging, "share", "p2p", "options.json");
  copyFileSync(optionsSrc, optionsDest);
  return { programs, options: { file: "share/p2p/options.json", sha256: sha256File(optionsDest) } };
}
