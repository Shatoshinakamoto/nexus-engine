/**
 * File: claude-ui/tests/fast-card.test.ts
 * Purpose: NTI-41 Develop › Quality › Speed up: the app command splits into an argument list without a shell, the
 *          pipeline (scan → rank → port → verify → enable) is worked out from status, and the preview bridge keeps
 *          the shell's rules (model reads status only; enable refused before verify; folder required).
 * Security: CWE-78 (no shell, quotes kept as data), NIST AC-6 (model actor), the enable-after-verify rule.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { fastSteps, splitCommand } from "../src/components/develop/DevelopFast";
import { mockDevelopAct } from "../src/bridge/mockDevelop";

test("splitCommand keeps quoted spaces and shell characters as plain data", () => {
  assert.deepEqual(splitCommand("python3 app.py"), ["python3", "app.py"]);
  assert.deepEqual(splitCommand('  node "my app.js"  --fast '), ["node", "my app.js", "--fast"]);
  assert.deepEqual(splitCommand("echo 'a;b|c' $(x)"), ["echo", "a;b|c", "$(x)"]);
  assert.deepEqual(splitCommand('run ""'), ["run", ""]);
  assert.equal(splitCommand('python3 "open'), null);
  assert.deepEqual(splitCommand("   "), []);
});

test("fastSteps follows scan, port, verify and enable", () => {
  assert.deepEqual(fastSteps(null, null).map((s) => s.state), ["todo", "todo", "todo", "todo", "todo"]);
  const scanned = { scanned: true, command: ["python3", "app.py"], ports: [] };
  assert.deepEqual(fastSteps(scanned, null).map((s) => s.state), ["done", "done", "waiting", "todo", "todo"]);
  const port = { id: "a.f", lang: "python", recorded: 1, enabled: false, verified: false, built: true, total: 3, speedup: null };
  assert.deepEqual(fastSteps({ ...scanned, ports: [port] }, null).map((s) => s.state), ["done", "done", "done", "waiting", "todo"]);
  const ok = { ...port, verified: true };
  assert.deepEqual(fastSteps({ ...scanned, ports: [ok] }, null).map((s) => s.state), ["done", "done", "done", "done", "waiting"]);
  assert.deepEqual(fastSteps({ ...scanned, ports: [{ ...ok, enabled: true }] }, null).map((s) => s.state), ["done", "done", "done", "done", "done"]);
});

test("the preview bridge keeps the shell's rules for the card", () => {
  const ws = { workspaceId: "ws_0123456789abcdef" };
  assert.equal(mockDevelopAct("fastStatus", {}).ok, false, "folder required");
  for (const a of ["fastScan", "fastPort", "fastVerify", "fastEnable", "fastDisable"] as const) {
    assert.equal(mockDevelopAct(a, { ...ws, id: "x.y", command: ["python3"] }, "model").ok, false, `${a} is person only`);
  }
  assert.equal(mockDevelopAct("fastStatus", ws, "model").ok, true, "the model may read status");
  assert.equal(mockDevelopAct("fastEnable", { ...ws, id: "never.ported" }).ok, false, "enable needs a verified port");
  assert.equal(mockDevelopAct("fastScan", { ...ws, command: ["python3", "app.py"] }).ok, true);
  assert.equal(mockDevelopAct("fastPort", { ...ws, id: "fuzzy.find_duplicates", model: "m" }).ok, true);
  assert.equal(mockDevelopAct("fastEnable", { ...ws, id: "fuzzy.find_duplicates" }).ok, true);
});
