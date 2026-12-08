/**
 * Tests of claude-ui/src/lib/publishPreview.ts (CAP-215 publish-preview tab): answer shape checks, control-character
 * replacement (CWE-150), the typed digest confirmation (default deny) and base64 encoding.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { CONFIRM_CHARS, confirmMatches, kindCounts, parseApproval, parsePreview, safeText, toBase64 } from "../src/lib/publishPreview";

const id = "a".repeat(64);
const dg = "0123456789abcdef".repeat(4);

test("parsePreview accepts the documented shape only", () => {
  const p = parsePreview({ capsule_id: id, digest: dg, lines: [{ kind: "meta", text: "x" }, { kind: "claim", text: "a\u001b[2Jb‮" }] });
  assert.ok(p);
  assert.equal(p.lines[1].text, "a?[2Jb?");
  assert.equal(parsePreview({ capsule_id: "zz", digest: dg, lines: [] }), null);
  assert.equal(parsePreview({ capsule_id: id, digest: dg, lines: [{ kind: "script", text: "x" }] }), null);
  assert.equal(parsePreview(null), null);
  assert.deepEqual(kindCounts(p.lines), [["meta", 1], ["claim", 1]]);
});

test("approval must match the preview on screen", () => {
  const p = parsePreview({ capsule_id: id, digest: dg, lines: [] });
  assert.ok(p);
  const good = { approval: { capsule_id: id, digest: dg, approver: "b".repeat(64), sig: "c".repeat(128) } };
  assert.ok(parseApproval(good, p));
  assert.equal(parseApproval({ ...good.approval, digest: "f".repeat(64) }, p), null);
  assert.equal(parseApproval({ ...good.approval, sig: "x" }, p), null);
});

test("confirmation needs the digest's first characters", () => {
  assert.ok(confirmMatches(` ${dg.slice(0, CONFIRM_CHARS).toUpperCase()} `, dg));
  assert.ok(!confirmMatches(dg.slice(0, CONFIRM_CHARS - 1), dg));
  assert.ok(!confirmMatches("", dg));
  assert.equal(safeText("ok"), "ok");
});

test("toBase64 encodes large buffers", () => {
  const b = new Uint8Array(100_000).map((_, i) => i % 251);
  assert.equal(toBase64(b), Buffer.from(b).toString("base64"));
});
