/**
 * File: claude-ui/tests/roles.test.ts
 *
 * Purpose: tests of the roles file text and its commands (UIX-21, src/shared/roles.ts). A name must not be able to leave
 * the quotes of a command that an administrator pastes into a terminal (CWE-78).
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { ROLE_AREAS, installCommands, managerNames, policyText } from "../src/shared/roles";

test("UIX-21: names of accounts are split, and hostile ones are refused", () => {
  assert.deepEqual(managerNames(" alice, bob;alice\nPC\\Zoë M "), { ok: true, names: ["alice", "bob", "PC\\Zoë M"] });
  for (const bad of ["", " , ", "a'b", 'a"b', "$(id)", "a`b", "-rf", "EOF$", "a\u202eb", "x".repeat(300)]) assert.equal(managerNames(bad).ok, false, bad);
});

test("UIX-21: the areas are the same words as in the shell", () => {
  const rust = readFileSync(new URL("../../claude-rust/core/src/computer_policy.rs", import.meta.url), "utf8");
  for (const a of ROLE_AREAS) assert.ok(rust.includes(`=> "${a.id}",`), a.id);
});

test("UIX-21: the commands write exactly the file, and only an administrator can change it", () => {
  const text = policyText(["alice", "PC\\Zoë M"], ["models"]);
  const linux = installCommands("/etc/nexus/policy.json", text);
  // Run the middle command with `cat` in place of `sudo tee`: what comes out is the file.
  const here = linux.slice(linux.indexOf("sudo tee"), linux.lastIndexOf("\nsudo chmod")).replace("sudo tee '/etc/nexus/policy.json' > /dev/null", "cat");
  assert.deepEqual(JSON.parse(execFileSync("sh", ["-c", here], { encoding: "utf8" })), { version: 1, managers: ["alice", "PC\\Zoë M"], membersMay: ["models"] });
  assert.match(linux, /install -d -o 0 -g 0 -m 755 '\/etc\/nexus'/);
  const windows = installCommands("C:\\ProgramData\\NEXUS\\policy.json", text);
  assert.match(windows, /icacls 'C:\\ProgramData\\NEXUS' \/inheritance:r/);
  assert.ok(windows.includes(text));
});
