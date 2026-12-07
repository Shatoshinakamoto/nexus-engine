/**
 * File: claude-rust/tests/scripts/p2p-sidecars.test.mjs
 * Purpose: Tests the P2P-AI sidecar checks of package.mjs --p2p (scripts/p2p-sidecars.mjs, p2p porting plan Phase B)
 *          without a Tauri build: staged files and hashes, link refusal, identity checks, options-list pin.
 * Security cases: symlinked program refused (CWE-59), wrong program refused (CWE-345), options list that differs
 *          from the recorded copy refused (NIST SI-7). POSIX only (the fakes are shell scripts); Windows runs the
 *          real Go builds in the PC pass.
 * Dependencies: node:test, node:assert, Node.js built-ins.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stageP2pSidecars, sha256File } from "../../scripts/p2p-sidecars.mjs";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const posix = process.platform !== "win32";

function fakes(nodeOut = "p2pnode-go 0.1.0", gwExit = 2) {
  const dir = mkdtempSync(join(tmpdir(), "p2p-sidecars-"));
  writeFileSync(join(dir, "p2p-node"), `#!/bin/sh\necho "${nodeOut}"\n`);
  writeFileSync(join(dir, "p2p-gateway"), `#!/bin/sh\necho "configuration error: GATEWAY_ADMIN_KEY is required" >&2\nexit ${gwExit}\n`);
  chmodSync(join(dir, "p2p-node"), 0o755);
  chmodSync(join(dir, "p2p-gateway"), 0o755);
  return dir;
}

test("stages both programs and the recorded options list with hashes", { skip: !posix }, () => {
  const folder = fakes();
  const staging = mkdtempSync(join(tmpdir(), "p2p-staging-"));
  const r = stageP2pSidecars({ folder, staging, repo, windows: false });
  assert.deepEqual(r.programs.map((p) => p.file), ["bin/p2p-node", "bin/p2p-gateway"]);
  assert.equal(r.programs[0].version, "0.1.0");
  for (const p of r.programs) assert.equal(p.sha256, sha256File(join(staging, p.file)));
  assert.ok(existsSync(join(staging, "share", "p2p", "options.json")));
  const rec = JSON.parse(readFileSync(join(repo, "crates", "nexus-p2p-core", "UPSTREAM.json"), "utf8"));
  assert.equal(r.options.sha256, rec.upstream_sha256["deploy/volunteer/options.json"]);
});

test("a symlinked program is refused", { skip: !posix }, () => {
  const folder = fakes();
  const other = fakes();
  const linked = mkdtempSync(join(tmpdir(), "p2p-linked-"));
  symlinkSync(join(other, "p2p-node"), join(linked, "p2p-node"));
  cpSync(join(folder, "p2p-gateway"), join(linked, "p2p-gateway"));
  assert.throws(() => stageP2pSidecars({ folder: linked, staging: mkdtempSync(join(tmpdir(), "s-")), repo, windows: false }), /not a link/);
});

test("a program that is not the P2P-AI node or gateway is refused", { skip: !posix }, () => {
  assert.throws(() => stageP2pSidecars({ folder: fakes("something-else 1.0"), staging: mkdtempSync(join(tmpdir(), "s-")), repo, windows: false }), /not p2pnode-go/);
  assert.throws(() => stageP2pSidecars({ folder: fakes(undefined, 0), staging: mkdtempSync(join(tmpdir(), "s-")), repo, windows: false }), /does not look like/);
});

test("an options list that differs from the recorded copy is refused", { skip: !posix }, () => {
  const fakeRepo = mkdtempSync(join(tmpdir(), "p2p-repo-"));
  mkdirSync(join(fakeRepo, "deploy", "volunteer"), { recursive: true });
  mkdirSync(join(fakeRepo, "crates", "nexus-p2p-core"), { recursive: true });
  writeFileSync(join(fakeRepo, "deploy", "volunteer", "options.json"), "{}\n");
  cpSync(join(repo, "crates", "nexus-p2p-core", "UPSTREAM.json"), join(fakeRepo, "crates", "nexus-p2p-core", "UPSTREAM.json"));
  assert.throws(() => stageP2pSidecars({ folder: fakes(), staging: mkdtempSync(join(tmpdir(), "s-")), repo: fakeRepo, windows: false }), /differs from/);
});
