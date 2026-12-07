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
