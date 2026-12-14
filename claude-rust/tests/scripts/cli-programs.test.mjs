/**
 * File: claude-rust/tests/scripts/cli-programs.test.mjs
 * Purpose: CLI-9: the Linux package file map installs exactly nexus and nexus-develop in /usr/bin and refuses any
 *          other name (CWE-73).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { cliFiles } from "../../scripts/cli-programs.mjs";

test("the terminal programs map to fixed /usr/bin names", () => {
  assert.deepEqual(cliFiles([{ file: "bin/nexus" }, { file: "bin/nexus-develop" }]), {
    "/usr/bin/nexus": "../target/package/bin/nexus",
    "/usr/bin/nexus-develop": "../target/package/bin/nexus-develop",
  });
});

test("any other program or path is refused", () => {
  for (const file of ["bin/sh", "bin/../nexus", "bin/nexus.exe", "nexus", "bin/nexus-proxy"]) {
    assert.throws(() => cliFiles([{ file }]), /unexpected terminal program/);
  }
});

test("NTI-43: fast-anything installs as /usr/bin/fast-anything", () => {
  assert.deepEqual(cliFiles([{ file: "bin/nexus" }, { file: "bin/fast-anything" }]), {
    "/usr/bin/nexus": "../target/package/bin/nexus",
    "/usr/bin/fast-anything": "../target/package/bin/fast-anything",
  });
});

test("NTI-43: the pinned fast-anything version and commit are read from the repository", async () => {
  const { pinnedFastAnything } = await import("../../scripts/cli-programs.mjs");
  const { fileURLToPath } = await import("node:url");
  const repo = fileURLToPath(new URL("../../../", import.meta.url));
  const pin = pinnedFastAnything(repo);
  assert.match(pin.version, /^\d+\.\d+\.\d+$/);
  assert.match(pin.commit, /^[0-9a-f]{40}$/);
  assert.throws(() => pinnedFastAnything("/nonexistent"), /ENOENT|pin/);
});

test("Windows: Python is found through the py launcher before the Store alias python3", async () => {
  const { pythonCandidates } = await import("../../scripts/cli-programs.mjs");
  assert.deepEqual(pythonCandidates("win32")[0], ["py", ["-3"]]);
  assert.equal(pythonCandidates("win32").at(-1)[0], "python3", "the Store alias is tried last");
  assert.deepEqual(pythonCandidates("linux")[0], ["python3", []]);
  for (const p of ["win32", "linux", "darwin"]) {
    for (const [cmd, pre] of pythonCandidates(p)) {
      assert.match(cmd, /^[a-z0-9]+$/, "a bare program name, never a shell string");
      assert.ok(Array.isArray(pre));
    }
  }
});
