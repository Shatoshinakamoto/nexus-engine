/**
 * File: claude-rust/tests/scripts/signing.test.mjs
 * Purpose: Unit tests of claude-rust/scripts/signing.mjs (plan section 10.4, step N4): which signing settings are
 *          accepted, and that every missing, partial, stray or malformed one is refused before a build starts.
 *          Real signatures need the owner's certificate and are checked on the signing machine (verifySignatures).
 * Run: node --test claude-rust/tests/scripts/ (Node.js built-in test runner; no dependencies).
 * Security: these are the negative tests for the fail-closed rules (CWE-347, CWE-59, CWE-319, CWE-20, CWE-78).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { signingPlan } from "../../scripts/signing.mjs";

const dir = mkdtempSync(join(tmpdir(), "signing-test-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const signtool = join(dir, "signtool.exe");
const dlib = join(dir, "Azure.CodeSigning.Dlib.dll");
const dmdf = join(dir, "metadata.json");
const key = join(dir, "AuthKey.p8");
for (const f of [signtool, dlib, dmdf, key]) writeFileSync(f, "x");
const link = join(dir, "link.exe");
symlinkSync(signtool, link);
const THUMB = "0123456789ABCDEF0123456789ABCDEF01234567";
const TS = "https://timestamp.example.test/rfc3161";
const win = (env) => signingPlan({ sign: true, platform: "win32", env });
const mac = (env) => signingPlan({ sign: true, platform: "darwin", env });

test("without --sign nothing is signed, and a stray signing setting is refused", () => {
  assert.equal(signingPlan({ sign: false, platform: "win32", env: {} }), null);
  assert.equal(signingPlan({ sign: false, platform: "linux", env: { NEXUS_SIGN_CERT_SHA1: "" } }), null, "an empty value counts as unset");
  for (const v of ["NEXUS_SIGNTOOL", "NEXUS_SIGN_CERT_SHA1", "APPLE_SIGNING_IDENTITY", "TAURI_SIGNING_PRIVATE_KEY"]) {
    assert.throws(() => signingPlan({ sign: false, platform: "darwin", env: { [v]: "x" } }), /--sign was not given/, v);
  }
});

test("Windows with a certificate in the store: SHA-256, timestamp, thumbprint, argument list", () => {
  const p = win({ NEXUS_SIGNTOOL: signtool, NEXUS_SIGN_TIMESTAMP_URL: TS, NEXUS_SIGN_CERT_SHA1: THUMB.toLowerCase() });
  assert.equal(p.method, "certificate");
  assert.equal(p.thumbprint, THUMB);
  assert.deepEqual(p.overlay.windows.signCommand, { cmd: signtool, args: ["sign", "/fd", "sha256", "/tr", TS, "/td", "sha256", "/sha1", THUMB, "/v", "%1"] });
});

test("Windows with Azure Trusted Signing", () => {
  const p = win({ NEXUS_SIGNTOOL: signtool, NEXUS_SIGN_TIMESTAMP_URL: TS, NEXUS_SIGN_DLIB: dlib, NEXUS_SIGN_DMDF: dmdf });
  assert.equal(p.method, "trusted-signing");
  assert.deepEqual(p.args, ["sign", "/fd", "sha256", "/tr", TS, "/td", "sha256", "/dlib", dlib, "/dmdf", dmdf, "/v", "%1"]);
});

test("Windows settings that are missing, partial, mixed or malformed are refused", () => {
  const base = { NEXUS_SIGNTOOL: signtool, NEXUS_SIGN_TIMESTAMP_URL: TS };
  assert.throws(() => win({ ...base }), /either NEXUS_SIGN_CERT_SHA1/);
  assert.throws(() => win({ ...base, NEXUS_SIGN_CERT_SHA1: THUMB, NEXUS_SIGN_DLIB: dlib, NEXUS_SIGN_DMDF: dmdf }), /not both/);
  assert.throws(() => win({ ...base, NEXUS_SIGN_DLIB: dlib }), /NEXUS_SIGN_DMDF must be an absolute path/);
  assert.throws(() => win({ ...base, NEXUS_SIGN_CERT_SHA1: "abc" }), /40 hexadecimal/);
  assert.throws(() => win({ ...base, NEXUS_SIGN_CERT_SHA1: `${THUMB} /a` }), /40 hexadecimal/, "no extra signtool options through the thumbprint");
  assert.throws(() => win({ NEXUS_SIGN_TIMESTAMP_URL: TS, NEXUS_SIGN_CERT_SHA1: THUMB }), /NEXUS_SIGNTOOL must be an absolute path/);
  assert.throws(() => win({ ...base, NEXUS_SIGNTOOL: "signtool.exe", NEXUS_SIGN_CERT_SHA1: THUMB }), /absolute path/, "no PATH search (CWE-426)");
  assert.throws(() => win({ ...base, NEXUS_SIGNTOOL: link, NEXUS_SIGN_CERT_SHA1: THUMB }), /not a link/, "CWE-59");
  assert.throws(() => win({ ...base, NEXUS_SIGNTOOL: join(dir, "missing.exe"), NEXUS_SIGN_CERT_SHA1: THUMB }), /does not exist/);
  assert.throws(() => win({ ...base, NEXUS_SIGNTOOL: dir, NEXUS_SIGN_CERT_SHA1: THUMB }), /regular file/);
  for (const url of ["http://timestamp.example.test", "https://user:pw@timestamp.example.test", "timestamp.example.test", undefined]) {
    assert.throws(() => win({ NEXUS_SIGNTOOL: signtool, NEXUS_SIGN_TIMESTAMP_URL: url, NEXUS_SIGN_CERT_SHA1: THUMB }), /https URL/, String(url));
  }
  assert.throws(() => win({ ...base, NEXUS_SIGN_CERT_SHA1: THUMB, APPLE_SIGNING_IDENTITY: "Developer ID Application: X" }), /macOS setting/);
  assert.throws(() => win({ ...base, NEXUS_SIGN_CERT_SHA1: THUMB, TAURI_SIGNING_PRIVATE_KEY: "k" }), /update signing is not part/);
});

test("macOS needs a Developer ID identity and notarisation credentials", () => {
  const id = "Developer ID Application: NEXUS Engine (TEAMID1234)";
  const api = { APPLE_API_ISSUER: "issuer", APPLE_API_KEY: "KEYID", APPLE_API_KEY_PATH: key };
  const p = mac({ APPLE_SIGNING_IDENTITY: id, ...api });
  assert.equal(p.method, "developer-id");
  assert.deepEqual(p.overlay.macOS, { signingIdentity: id, hardenedRuntime: true });
  assert.ok(mac({ APPLE_SIGNING_IDENTITY: id, APPLE_ID: "a", APPLE_PASSWORD: "b", APPLE_TEAM_ID: "c" }));
  assert.throws(() => mac({ APPLE_SIGNING_IDENTITY: "-", ...api }), /Developer ID Application/, "no ad hoc signature");
  assert.throws(() => mac({ APPLE_SIGNING_IDENTITY: "Apple Development: me", ...api }), /Developer ID Application/);
  assert.throws(() => mac({ APPLE_SIGNING_IDENTITY: id }), /notarisation needs/);
  assert.throws(() => mac({ APPLE_SIGNING_IDENTITY: id, APPLE_API_ISSUER: "i", APPLE_API_KEY: "k" }), /notarisation needs/);
  assert.throws(() => mac({ APPLE_SIGNING_IDENTITY: id, ...api, APPLE_API_KEY_PATH: link }), /not a link/);
  assert.throws(() => mac({ APPLE_SIGNING_IDENTITY: id, ...api, NEXUS_SIGN_CERT_SHA1: THUMB }), /Windows setting/);
});

test("Linux: --sign is refused, because Tauri does not sign deb or rpm packages", () => {
  assert.throws(() => signingPlan({ sign: true, platform: "linux", env: {} }), /not available on this system/);
});
