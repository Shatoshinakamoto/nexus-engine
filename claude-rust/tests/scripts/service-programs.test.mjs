/**
 * File: claude-rust/tests/scripts/service-programs.test.mjs
 * Purpose: Checks which engine programs the installers carry: the browser agent's program is in the Linux and macOS
 *          ones (until 2026-12-22 no installer had it, so Tools › Browser agent could never start), and package.mjs
 *          takes its list from here.
 * Security: the signed Windows MSI must hold exactly the programs whose signatures are checked (CWE-345).
 * Dependencies: node:test.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { MUST_BE_SIGNED } from "../../scripts/external-signing.mjs";
import { buildCommand, servicePrograms } from "../../scripts/service-programs.mjs";
import { servicesToSign } from "../../scripts/signing.mjs";

const names = (platform) => servicePrograms(platform).map((p) => p.name);

test("the browser agent's program ships where it can run", () => {
  const always = ["nexus-proxy", "nexus-runtime", "nexus-s2-converter"];
  assert.deepEqual(names("linux"), [...always, "nexus-docconv", "nexus-browse"]);
  assert.deepEqual(names("darwin"), [...always, "nexus-browse"]);
  assert.deepEqual(names("win32"), [...always, "nexus-docconv"]);
});

test("every Windows program is on the list of files that must be signed", () => {
  for (const n of names("win32")) assert.ok(MUST_BE_SIGNED.includes(`bin/${n}.exe`), n);
});

test("a signed build signs every service program it bundles, and nothing else in the folder", () => {
  for (const platform of ["win32", "darwin"]) {
    const files = names(platform).map((n) => n + (platform === "win32" ? ".exe" : ""));
    assert.deepEqual(servicesToSign(platform, ["other", ...files, "nexus"]), [...files].sort());
  }
});

test("package.mjs bundles this list, and the documented build command builds all of it", () => {
  const script = readFileSync(new URL("../../scripts/package.mjs", import.meta.url), "utf8");
  assert.match(script, /for \(const p of servicePrograms\(process\.platform\)\) services\.push\(addService\(opts\.services, p\.name\)\);/);
  for (const p of servicePrograms("linux")) assert.ok(["nexus-proxy", "nexus-runtime"].includes(p.pkg), p.pkg);
});

test("NTI-159: every build that makes an installer also builds the document helper", () => {
  const command = "cargo build --release --locked -p nexus-proxy -p nexus-runtime --features nexus-runtime/docconv";
  assert.equal(buildCommand("linux"), command);
  assert.equal(buildCommand("win32"), command);
  // macOS has no helper, so its command needs no feature.
  assert.equal(buildCommand("darwin"), "cargo build --release --locked -p nexus-proxy -p nexus-runtime");
  // The workflow must build what the packager refuses to do without, in each of its three installer jobs.
  const workflow = readFileSync(new URL("../../../.github/workflows/claude-desktop.yml", import.meta.url), "utf8");
  assert.equal(workflow.split(`run: ${command}`).length - 1, 3);
  const all = readFileSync(new URL("../../../scripts/build-all.py", import.meta.url), "utf8");
  assert.match(all, /"nexus-runtime", "--features", "nexus-runtime\/docconv"\]/);
});
