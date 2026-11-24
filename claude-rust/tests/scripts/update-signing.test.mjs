/**
 * File: claude-rust/tests/scripts/update-signing.test.mjs
 * Purpose: Unit tests of claude-rust/scripts/update-signing.mjs (plan section 10.4, update feed): when a build gets
 *          an in-app updater, and that every half, stray or malformed setting is refused before a build starts.
 * Run: node --test claude-rust/tests/scripts/ (Node.js built-in test runner; no dependencies).
 * Security: negative tests for the fail-closed rules (CWE-494, CWE-757, CWE-319, CWE-59, CWE-20). The keys here are
 *           made-up bytes in the minisign layout, not real keys.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { readPubkey, updatePlan } from "../../scripts/update-signing.mjs";

const dir = mkdtempSync(join(tmpdir(), "update-signing-test-"));
after(() => rmSync(dir, { recursive: true, force: true }));

/** A public key file in the layout `tauri signer generate` writes, around made-up key bytes. */
function keyText(bytes) {
  const inner = `untrusted comment: minisign public key: 0000000000000000\n${Buffer.from(bytes).toString("base64")}\n`;
  return Buffer.from(inner).toString("base64");
}
const good = join(dir, "good.key.pub");
writeFileSync(good, `${keyText([0x45, 0x64, ...new Array(40).fill(7)])}\n`);
const wrongAlg = join(dir, "wrong.key.pub");
writeFileSync(wrongAlg, keyText([0x45, 0x44, ...new Array(40).fill(7)]));
const short = join(dir, "short.key.pub");
writeFileSync(short, keyText([0x45, 0x64, 1, 2, 3]));
const notBase64 = join(dir, "text.key.pub");
writeFileSync(notBase64, "hello world");
const link = join(dir, "link.key.pub");
symlinkSync(good, link);
const FEED = "https://updates.example.test/nexus-desktop/{{target}}/{{arch}}/{{current_version}}";
const ENV = { TAURI_SIGNING_PRIVATE_KEY: "/keys/update.key" };

test("no options and no key: no updater", () => {
  assert.equal(updatePlan({ pubkeyFile: null, endpoints: [], env: {} }), null);
  assert.equal(updatePlan({ pubkeyFile: null, endpoints: [], env: { TAURI_SIGNING_PRIVATE_KEY: "" } }), null, "empty counts as unset");
});

test("a private key without the options is refused", () => {
  for (const v of ["TAURI_SIGNING_PRIVATE_KEY", "TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "TAURI_SIGNING_PRIVATE_KEY_PATH"]) {
    assert.throws(() => updatePlan({ pubkeyFile: null, endpoints: [], env: { [v]: "x" } }), /were not given/, v);
  }
});

test("both options with the private key: the overlay turns signed update packages and signed versions on", () => {
  const p = updatePlan({ pubkeyFile: good, endpoints: [FEED, FEED], env: ENV });
  assert.deepEqual(p.endpoints, [FEED], "duplicates are dropped");
  assert.equal(p.overlay.bundle.createUpdaterArtifacts, true);
  assert.deepEqual(p.overlay.plugins.updater, { pubkey: p.pubkey, endpoints: [FEED], requireSignedVersion: true });
  assert.ok(!JSON.stringify(p).includes("/keys/update.key"), "the private key never reaches the plan");
  for (const k of ["dangerousInsecureTransportProtocol", "dangerousAcceptInvalidCerts", "dangerousAcceptInvalidHostnames", "allowDowngrades"]) {
    assert.equal(p.overlay.plugins.updater[k], undefined, k);
  }
});

test("half settings are refused", () => {
  assert.throws(() => updatePlan({ pubkeyFile: good, endpoints: [], env: ENV }), /at least one --update-endpoint/);
  assert.throws(() => updatePlan({ pubkeyFile: null, endpoints: [FEED], env: ENV }), /needs --update-pubkey/);
  assert.throws(() => updatePlan({ pubkeyFile: good, endpoints: [FEED], env: {} }), /TAURI_SIGNING_PRIVATE_KEY .* must be set/);
});

test("feed addresses must be https without credentials", () => {
  for (const url of ["http://updates.example.test/latest.json", "https://u:p@updates.example.test/latest.json", "updates.example.test", "file:///etc/passwd", `https://x.test/${"a".repeat(2100)}`]) {
    assert.throws(() => updatePlan({ pubkeyFile: good, endpoints: [url], env: ENV }), /--update-endpoint/, url.slice(0, 40));
  }
});

test("public key files are checked", () => {
  assert.equal(readPubkey(good).length > 0, true);
  assert.throws(() => readPubkey("good.key.pub"), /absolute path/);
  assert.throws(() => readPubkey(join(dir, "missing.pub")), /does not exist/);
  assert.throws(() => readPubkey(dir), /regular file/);
  assert.throws(() => readPubkey(link), /not a link/, "CWE-59");
  assert.throws(() => readPubkey(notBase64), /base64 text expected/);
  assert.throws(() => readPubkey(wrongAlg), /minisign Ed25519/);
  assert.throws(() => readPubkey(short), /minisign Ed25519/);
  const big = join(dir, "big.pub");
  writeFileSync(big, "A".repeat(5000));
  assert.throws(() => readPubkey(big), /too large/);
});
