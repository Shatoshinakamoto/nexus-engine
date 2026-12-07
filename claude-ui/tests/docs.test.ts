/**
 * File: claude-ui/tests/docs.test.ts
 * Purpose: the browser-preview documenter bridge (plan DOC-10) keeps the core's person-facing rules: only the
 *          attached folder, writes refused until the documenter is on, bad folder names and revisions refused.
 * Security: covers the opt-in gate (NIST CM-7) and input allow-lists (CWE-22, CWE-88) in the preview stand-in.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mockDocsAct, mockDocsGet } from "../src/bridge/mockDocs";

const WS = "ws_0123456789abcdef";
const PJ = "pj_00000000000000aa";

test("docs preview: unknown folder refused, summary shown, writes gated by the opt-in", () => {
  assert.equal(mockDocsGet("ws_ffffffffffffffff").ok, false);
  const v = mockDocsGet(WS, PJ);
  assert.ok(v.ok);
  if (!v.ok) return;
  assert.equal(v.settings.enabled, false);
  assert.ok(v.roadmap.goals.length > 0);
  assert.equal(mockDocsAct(WS, PJ, "scaffold", {}).ok, false);
  assert.equal(mockDocsAct(WS, PJ, "settingsSet", { docsDir: "../../etc" }).ok, false);
  assert.equal(mockDocsAct(WS, PJ, "settingsSet", { enabled: true }).ok, true);
  assert.equal(mockDocsAct(WS, PJ, "scaffold", {}).ok, true);
  assert.equal(mockDocsAct(WS, PJ, "changesPreview", { base: "--output=/tmp/x" }).ok, false);
  assert.equal(mockDocsAct(WS, PJ, "changesPreview", { base: "a..b" }).ok, false);
  assert.equal(mockDocsAct(WS, PJ, "changesPreview", { base: "HEAD~3" }).ok, true);
  const after = mockDocsGet(WS, PJ);
  assert.ok(after.ok && !after.findings.some((f) => f.id === "DK-C01"));
});
