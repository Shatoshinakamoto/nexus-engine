/**
 * File: claude-ui/tests/network-training.test.ts
 * Purpose: Tests for the NT-09 desktop cards (Network training, Adapter generations): the helpers in
 *          lib/networkTraining.ts and the four bridge actions `networkTrainingGet`, `networkTrainingSet`,
 *          `generationsGet`, `generationsSet`.
 * Security: hostile model names (traversal, separators, drive colons, leading dots, oversize), malformed update ids,
 *           refused generation actions ("add" with a path, the read-only "chain", prototype names) and extra keys must
 *           be refused or dropped (CWE-20, CWE-22, CWE-915); both changes must be sensitive actions (native
 *           confirmation + audit, NIST AC-3 / AU-2); lineage walking must stop on loops (CWE-835).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  dpLabel,
  fmtWhen,
  generationBody,
  generationLineage,
  isUpdateId,
  liveErrorText,
  loraDpFields,
  modelNameProblem,
  networkBlockers,
  networkToggleBody,
  refusalRows,
  shortId,
  shortenIds,
  type GenerationRow,
  type NetModelView,
  type NetTrainingView,
} from "../src/lib/networkTraining";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

const ID_A = "a".repeat(64);
const ID_B = "b".repeat(64);
const ID_C = "c".repeat(64);

test("model names follow the runtime's rule", () => {
  for (const ok of ["tiny", "support-assistant", "qwen2.5_7b", "tiny.nexus", "m.nxm"]) assert.equal(modelNameProblem(ok), null, ok);
  for (const bad of ["", "   ", "../etc", "a/b", "a\\b", "C:x", ".hidden", "a..b", "a b", "x".repeat(129), "a\0b", ".nexus", "<script>"]) {
    assert.notEqual(modelNameProblem(bad), null, JSON.stringify(bad));
  }
});

test("update ids must be 64 lowercase hex", () => {
  assert.ok(isUpdateId(ID_A));
  for (const bad of [ID_A.toUpperCase(), ID_A.slice(1), `${ID_A}0`, "../x", 42, null, undefined]) assert.equal(isUpdateId(bad), false);
});

test("network toggle bodies carry only the three keys and never share while off", () => {
  assert.deepEqual(networkToggleBody(" tiny ", true, true), { model: "tiny", enabled: true, publish: true });
  assert.deepEqual(networkToggleBody("tiny", false, true), { model: "tiny", enabled: false, publish: false });
  assert.equal(networkToggleBody("../tiny", true, false), null);
});

test("generation bodies need a valid id for enable and delete, none for disable", () => {
  assert.deepEqual(generationBody("tiny", "enable", ID_A), { model: "tiny", action: "enable", update_id: ID_A });
  assert.deepEqual(generationBody("tiny", "delete", ID_A), { model: "tiny", action: "delete", update_id: ID_A });
  assert.deepEqual(generationBody("tiny", "disable"), { model: "tiny", action: "disable" });
  assert.equal(generationBody("tiny", "enable", "nope"), null);
  assert.equal(generationBody("tiny", "delete"), null);
  assert.equal(generationBody("a/b", "disable"), null);
});

test("the four actions exist and the two changes are sensitive", () => {
  for (const a of ["networkTrainingGet", "networkTrainingSet", "generationsGet", "generationsSet"]) assert.ok((RUNTIME_ACTIONS as readonly string[]).includes(a), a);
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("networkTrainingSet"));
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("generationsSet"));
  assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes("networkTrainingGet"));
  assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes("generationsGet"));
});

test("endpoints forward documented keys only and refuse other generation actions", () => {
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "networkTrainingGet", null), { method: "GET", path: "/v1/nexus/network/training" });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "networkTrainingSet", { model: "tiny", enabled: true, publish: false, require_dp: false, extra: 1 }), {
    method: "POST",
    path: "/v1/nexus/network/training",
    body: { model: "tiny", enabled: true, publish: false },
  });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "generationsGet", {}), { method: "GET", path: "/v1/nexus/adapters/generations" });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "generationsSet", { model: "tiny", action: "delete", update_id: ID_A, path: "/etc/passwd", job_id: "job_x" }), {
    method: "POST",
    path: "/v1/nexus/adapters/generations",
    body: { model: "tiny", action: "delete", update_id: ID_A },
  });
  for (const action of ["add", "chain", "ENABLE", "__proto__", "", undefined, ["enable"], 1]) {
    assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "generationsSet", { model: "tiny", action, path: "/tmp/x.nxu" }), /Invalid generation action/, String(action));
  }
});

const view = (over: Partial<NetTrainingView> = {}): NetTrainingView => ({ ok: true, loop_enabled: true, tick_seconds: 30, swarm_running: true, models: [], ...over });
const model = (over: Partial<NetModelView> = {}): NetModelView => ({ model: "tiny", enabled: true, publish: false, live: { subscribed: true, base_sha256: null, last_error: null }, ...over });

test("blockers explain, in order, why nothing flows", () => {
  assert.deepEqual(networkBlockers(view(), model(), true), []);
  assert.deepEqual(networkBlockers(view(), model({ enabled: false }), true), ["Network training is off for this model."]);
  const off = networkBlockers(view({ swarm_running: false, loop_enabled: false }), model(), null);
  assert.equal(off.length, 2);
  assert.match(off[0], /loop is turned off/);
  assert.match(off[1], /peer swarm is off/);
  assert.match(networkBlockers(view(), model(), false)[0], /does not share model updates/);
  // The loop's own swarm codes are not repeated; other codes are explained.
  assert.deepEqual(networkBlockers(view(), model({ live: { subscribed: false, base_sha256: null, last_error: "swarm_not_running" } }), true), []);
  assert.match(networkBlockers(view(), model({ live: { subscribed: false, base_sha256: null, last_error: "not_a_nexus_model" } }), true)[0], /\.nexus/);
  assert.match(liveErrorText("x".repeat(500)), /^Last problem: x{120}$/);
  assert.match(liveErrorText("new_signer_limit"), /established signers still get in/);
  assert.match(liveErrorText("drive_full"), /too little free space.*waiting updates are kept/);
});

test("refusal rows: largest first, bounded, junk dropped", () => {
  assert.deepEqual(refusalRows({ dp_required: 3, bad_signature: 5, expired: 3, junk: Number.NaN, neg: -1, str: "7" as unknown as number }), [
    ["bad_signature", 5],
    ["dp_required", 3],
    ["expired", 3],
  ]);
  assert.equal(refusalRows(Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`c${i}`, i + 1])), 8).length, 8);
  assert.deepEqual(refusalRows(null), []);
});

const row = (id: string, parent: string | null): GenerationRow => ({
  generation: { update_id: id, file: `gen-${id.slice(0, 16)}.nxu`, parent, signer: ID_C, rank: 8, targets: 4, dp_epsilon_milli: 8000, issued_at: 1, expires_at: 2, added_at: 1, bytes: 10, source: "network" },
  parent_present: parent ? true : null,
  enabled: false,
});

test("lineage follows parents, stops at missing parents and loops", () => {
  assert.deepEqual(generationLineage([row(ID_A, null), row(ID_B, ID_A)], ID_B), [ID_B, ID_A]);
  assert.deepEqual(generationLineage([row(ID_B, ID_C)], ID_B), [ID_B]);
  assert.deepEqual(generationLineage([row(ID_A, ID_B), row(ID_B, ID_A)], ID_A), [ID_A, ID_B]);
  assert.deepEqual(generationLineage([], ID_A), []);
});

test("display helpers", () => {
  assert.equal(shortId(ID_A), `${"a".repeat(12)}…`);
  assert.equal(shortId(null), "");
  assert.equal(dpLabel(8000), "ε ≤ 8.00");
  assert.equal(dpLabel(null), "no DP claim");
  assert.equal(fmtWhen(null), "—");
  assert.equal(fmtWhen(-5), "—");
  assert.match(fmtWhen(1764660000), /2025/);
  assert.equal(shortenIds(`applied ${ID_A}`), `applied ${"a".repeat(12)}…`);
  assert.equal(shortenIds("x".repeat(1000)).length, 200);
});

test("LoRA DP fields: off sends nothing; on checks the runtime's ranges", () => {
  assert.deepEqual(loraDpFields(false, "junk", "", ""), { fields: {}, problem: null });
  assert.deepEqual(loraDpFields(true, "1.0", "1", "1e-5"), { fields: { dp_noise: 1, dp_clip: 1, dp_delta: 1e-5, dp_max_epsilon: 8 }, problem: null });
  assert.equal(loraDpFields(true, "1", "1", "1e-5", "100").fields?.dp_max_epsilon, 100);
  for (const b of ["0", "0.05", "101", "x", ""]) assert.equal(loraDpFields(true, "1", "1", "1e-5", b).fields, null, b);
  assert.deepEqual(loraDpFields(true, " 0.3 ", "100", "0.001").fields, { dp_noise: 0.3, dp_clip: 100, dp_delta: 0.001, dp_max_epsilon: 8 });
  for (const [n, c, d] of [["0.2", "1", "1e-5"], ["21", "1", "1e-5"], ["", "1", "1e-5"], ["0x1", "1", "1e-5"], ["1", "0", "1e-5"], ["1", "101", "1e-5"], ["1", "-1", "1e-5"], ["1", "1", "0"], ["1", "1", "0.01"], ["1", "1", "NaN"], ["Infinity", "1", "1e-5"]]) {
    const r = loraDpFields(true, n, c, d);
    assert.equal(r.fields, null, `${n} ${c} ${d}`);
    assert.match(r.problem ?? "", /^DP /);
  }
});

test("loraTrain forwards the DP keys and nothing else", () => {
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "loraTrain", { model: "m", data: "/d.jsonl", output_name: "o", dp_noise: 1, dp_clip: 1, dp_delta: 1e-5, dp_max_epsilon: 8, dp_seed: 3, confirmed: true }), {
    method: "POST",
    path: "/v1/nexus/jobs/lora-train",
    body: { model: "m", data: "/d.jsonl", output_name: "o", dp_noise: 1, dp_clip: 1, dp_delta: 1e-5, dp_max_epsilon: 8, confirmed: true },
  });
});
