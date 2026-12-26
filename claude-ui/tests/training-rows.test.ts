/**
 * File: claude-ui/tests/training-rows.test.ts
 * Purpose: UIX-16 without a screen: the page of training rows, the kind a file name suggests, and the check of a file.
 * Security: hostile answers and names: wrong types, inherited words, oversize lists, paths that leave the models folder
 *           and a removal without a source (CWE-20, CWE-22, CWE-400, CWE-1321).
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";
import { DATA_FORMATS, dataPathProblem, fileReport, guessFormat, readTrainingPage } from "../src/lib/trainingRows.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";

const row = { row_id: "nxds_1", domain_tags: ["code", 5], verified_solution_dpo_positive: "a", spdx_license: "MIT", origin_trust: "DETERMINISTIC_TOOL", merkle_lineage_hash: "ab", origin_peer_pubkey: "peer" };

test("rows are read with care: wrong shapes drop out and only a usable source can be removed", () => {
  const p = readTrainingPage({ rows: [row, { ...row, merkle_lineage_hash: "" }, { ...row, merkle_lineage_hash: "", origin_peer_pubkey: "" }, { ...row, origin_trust: "constructor" }, null, 4, {}], total_rows: 9, matching_rows: -1, next_offset: 50 });
  assert.deepEqual(p.rows.map((r) => r.source), ["ab", "peer", "", "ab"]);
  assert.deepEqual([p.rows[0].tags, p.rows[0].origin, p.rows[3].origin], [["code"], "Checked by a tool", "Not known"]);
  assert.deepEqual([p.total, p.matching, p.more], [9, 0, true]);
  assert.equal(readTrainingPage({ rows: Array.from({ length: 999 }, () => row) }).rows.length, 50);
  assert.deepEqual(readTrainingPage("x"), { rows: [], total: 0, matching: 0, more: false });
});

test("a removal names one source, asks first, and nothing else reaches the runtime", () => {
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("trainingRowsRemove"));
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "trainingRowsRemove", { lineage_or_peer: "ab", all: true }).body, { lineage_or_peer: "ab" });
  for (const bad of ["", " ", "a b", "a\n", ["ab"], undefined, "x".repeat(257)]) assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "trainingRowsRemove", { lineage_or_peer: bad }), /Invalid source key/);
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "trainingRows", { license: "MIT", page: 2, limit: 9999 }).path, "/v1/nexus/datasets/ledger?license=MIT&offset=50&limit=50");
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "trainingRows", { domain: "a&limit=9" }).path, "/v1/nexus/datasets/ledger?domain=a%26limit%3D9&offset=0&limit=50");
});

test("a file name suggests its kind, and must stay in the models folder", () => {
  const kinds = DATA_FORMATS.map((f) => f.value);
  for (const [name, kind] of [["a/train.csv", "csv"], ["x.PARQUET", "parquet"], ["voices\\metadata.csv", "piper_csv"], ["pics/metadata.jsonl", "diffusers_metadata"], ["b.jsonl", "preference_jsonl"], ["my-sharegpt.json", "sharegpt_json"], ["c.json", "alpaca_json"], ["d.exe", ""], ["constructor", ""]] as const) {
    assert.equal(guessFormat(name), kind, name);
    assert.ok(kind === "" || kinds.includes(kind));
  }
  for (const bad of ["", "/etc/passwd", "C:\\x.csv", "../x.csv", "a/../../x.csv", "a\\..\\x.csv", "~/x.csv", "x".repeat(513)]) assert.ok(dataPathProblem(bad), bad);
  assert.equal(dataPathProblem("data/a..b.csv"), null);
});

test("a file report is one sentence, its columns and its problems", () => {
  assert.deepEqual(fileReport({ report: { rows: 3, columns: ["a", 4], refusals: [{ reason: "pii", member: "row 2" }, null] } }), { rows: 3, columns: ["a"], problems: ["pii: row 2"] });
  for (const bad of [null, {}, { report: null }, { report: { rows: "3" } }]) assert.equal(fileReport(bad), null);
});
