/**
 * File: claude-electron/test/build-script.test.ts
 * Purpose: Tests of the refusals in scripts/build.mjs, the Electron shell's build: an unknown argument and a set
 *          ESBUILD_BINARY_PATH must stop the build before esbuild loads and before build/ is touched. The full build
 *          itself is run by `npm run build` and archived in HistoryTest; these tests never build.
 * Inputs: the script, run in a child process with an argument list (no shell, CWE-78).
 * Security: checks that the build cannot be pointed at another compiler through ESBUILD_BINARY_PATH (CWE-114, SLSA
 *           build integrity) and that unexpected flags fail closed instead of being ignored.
 * Dependencies: node:test, node:assert, node:child_process, node:fs, node:path.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const script = join(root, "scripts", "build.mjs");
const manifest = join(root, "build", "manifest.json");

/** The build folder's manifest time, or null when there is no build: it must be the same after a refused run. */
const buildStamp = (): number | null => (existsSync(manifest) ? statSync(manifest).mtimeMs : null);

function runBuild(args: string[], env: Record<string, string> = {}) {
  const r = spawnSync(process.execPath, [script, ...args], { cwd: root, env: { ...process.env, ...env }, encoding: "utf8", shell: false, timeout: 60_000 });
  return { code: r.status, stderr: r.stderr ?? "" };
}

test("an unknown argument stops the build before anything is touched", () => {
  const before = buildStamp();
  const r = runBuild(["--with-sourcemaps"]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /unknown argument --with-sourcemaps; the only flag is --no-gateway/);
  assert.equal(buildStamp(), before, "build/ is unchanged");
});

test("ESBUILD_BINARY_PATH stops the build before esbuild loads and before build/ is touched", () => {
  const before = buildStamp();
  // SECURITY: the variable names a program that is not a compiler; the build must refuse it rather than run it.
  const r = runBuild(["--no-gateway"], { ESBUILD_BINARY_PATH: process.execPath });
  assert.equal(r.code, 1, r.stderr);
  assert.match(r.stderr, /ESBUILD_BINARY_PATH is set/);
  assert.equal(buildStamp(), before, "build/ is unchanged");
});
