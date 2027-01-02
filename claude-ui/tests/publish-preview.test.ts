/**
 * Tests of claude-ui/src/lib/publishPreview.ts (CAP-215 publish-preview tab): answer shape checks, control-character
 * replacement (CWE-150), the typed digest confirmation (default deny) and base64 encoding.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { CONFIRM_CHARS, MAX_CAPSULE_BYTES, confirmMatches, fromBase64, isEmptySkill, keptSkill, kindCounts, madeCapsule, meshRefusal, parseApproval, parseMesh, parsePreview, safeText, skillBody, skillProblem, toBase64 } from "../src/lib/publishPreview";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";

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

test("UIX-23 the mesh settings are read by shape", () => {
  assert.deepEqual(parseMesh({ configured: false, enabled: false }), { state: "missing", sources: [] });
  const on = parseMesh({ configured: true, enabled: true, namespaces: [{ name: "team", allow_export: true }, { name: "own", allow_export: "yes" }, { name: "../x", allow_export: true }, null] });
  assert.deepEqual(on, { state: "on", sources: [{ name: "team", allowed: true }, { name: "own", allowed: false }] });
  assert.equal(parseMesh({ configured: true, enabled: 1 })?.state, "off");
  assert.equal(parseMesh([]), null);
  assert.equal(parseMesh({}), null);
});

test("UIX-23 a skill is only made from a complete form", () => {
  const f = { source: "team", name: "sql-helper", version: "1.0", tags: "sql, rust,,sql", rows: true, claims: false };
  assert.equal(skillProblem(f), null);
  assert.deepEqual(skillBody(f), { namespace: "team", name: "sql-helper", version: "1.0", tags: ["sql", "rust"], include_rows: true, include_claims: false });
  for (const bad of [{ source: "" }, { name: "SQL" }, { name: "-a" }, { name: "../a" }, { version: "1 0" }, { version: "" }, { tags: "a;b" }, { rows: false }]) {
    assert.ok(skillProblem({ ...f, ...bad }), JSON.stringify(bad));
  }
  // The request has the documented keys only, so nobody can pass a measurement that lets a skill out of quarantine.
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "meshSkillImport", { capsule_b64: "AAAA", bench: { heldout_delta: 9 } }), { method: "POST", path: "/v1/nexus/skills/import", body: { capsule_b64: "AAAA" } });
  assert.deepEqual(Object.keys((resolveEndpoint(RUNTIME_ENDPOINTS, "meshSkillExport", { ...skillBody(f), rows: [{}], cells_b64: ["x"] }) as { body: object }).body), ["namespace", "name", "version", "tags", "include_rows", "include_claims"]);
});

test("UIX-23 answers of making and keeping are checked, refusals are plain", () => {
  assert.equal(madeCapsule({ capsule_b64: "AAAA" }), "AAAA");
  for (const bad of [null, {}, { capsule_b64: "" }, { capsule_b64: "a b" }, { capsule_b64: 5 }]) assert.equal(madeCapsule(bad), null);
  assert.deepEqual([...fromBase64(toBase64(new Uint8Array([0, 255, 7])))], [0, 255, 7]);
  assert.equal(keptSkill({ verdict: { capsule_id: id, mounted: false, reason: "not_measured" } })?.used, false);
  assert.equal(keptSkill({ verdict: { capsule_id: id, mounted: true } })?.used, true);
  assert.equal(keptSkill({ verdict: { capsule_id: "x", mounted: true } }), null);
  assert.match(meshRefusal("HTTP 403: peer_not_allowed"), /not on the list/);
  assert.match(meshRefusal("frame_digest"), /changed after it was signed/);
  assert.equal(isEmptySkill({ capsule_id: id, digest: dg, lines: [{ kind: "meta", text: "x" }, { kind: "tag", text: "sql" }] }), true);
  assert.equal(isEmptySkill({ capsule_id: id, digest: dg, lines: [{ kind: "claim", text: "a | b | c" }] }), false);
  assert.match(meshRefusal("mesh_disabled"), /turned off/);
  assert.equal(meshRefusal("odd\u0007 thing"), "odd? thing");
  // A file of the largest size fits into what the runtime takes, 4 MiB with the envelope.
  assert.ok(Math.ceil(MAX_CAPSULE_BYTES / 3) * 4 + 200 < 4 * 1024 * 1024);
});
