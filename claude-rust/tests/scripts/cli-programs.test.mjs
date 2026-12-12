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
