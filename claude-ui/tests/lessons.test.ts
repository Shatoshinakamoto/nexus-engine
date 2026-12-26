/**
 * File: claude-ui/tests/lessons.test.ts
 * Purpose: Tests for the DST-7 card "Lessons between your models": the helpers in lib/lessons.ts and the two bridge
 *          actions `lessonsGet` and `lessonsSet`.
 * Security: only a known level or `run` crosses the route; paths, limits and prototype names are refused or dropped
 *           (CWE-20, CWE-22, CWE-915); a change is a sensitive action (NIST AC-3, AU-2).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { levelBody, missingRuns, outcomeText, reasonText, runningText, sharingText, type LessonsView } from "../src/lib/lessons.ts";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";

test("only a known level becomes a body", () => {
  assert.deepEqual(levelBody("local"), { level: "local" });
  for (const bad of ["", "network", "LOCAL", "__proto__", "constructor"]) assert.equal(levelBody(bad), null, bad);
});

test("reading is free, changing asks first, and nothing but level and run is forwarded", () => {
  assert.ok((RUNTIME_ACTIONS as readonly string[]).includes("lessonsGet"));
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("lessonsSet"));
  assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes("lessonsGet"));
  const path = "/v1/nexus/training/lessons";
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "lessonsGet", { path: "/x" }), { method: "GET", path });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "lessonsSet", { level: "local", ledger: "/etc", max_minutes_per_day: 1440 }), { method: "POST", path, body: { level: "local" } });
});

test("a kept lesson is not called better unless the answers prove it", () => {
  const o = { at: 1, state: "kept", teacher: "Big", student: "Small", skill: "math", lead_micro: 210_000, loss_micro: [800_000, 720_000] as [number, number], generation: { model: "small", update_id: "ab" } };
  assert.equal(outcomeText(o), "Big teaches Small (math, 21.0 points ahead): kept. The error on unseen examples changed by -10.0 %. Better answers are not shown yet. Stored for small, off until you enable it below.");
  assert.match(outcomeText({ ...o, answers: "no_clear_difference" }), /Better answers are not shown yet/);
  assert.match(outcomeText({ ...o, answers: "better" }), /clearly more than chance/);
  assert.match(outcomeText({ ...o, generation: undefined, not_stored: "not_served" }), /adapters folder/);
});

test("every other outcome has words, unknown codes stay short", () => {
  assert.match(outcomeText({ at: 1, state: "on_battery" }), /battery/);
  assert.match(outcomeText({ at: 1, state: "nothing_to_do", demand_file: "unusable" }), /needs a lesson\. The file .* has no usable numbers/);
  assert.doesNotMatch(outcomeText({ at: 1, state: "nothing_to_do", demand_file: "used" }), /The file/);
  assert.match(outcomeText({ at: 1, state: "dropped", reason: "answers_got_worse" }), /not kept, because its answers got worse/);
  assert.equal(outcomeText({ at: 1, state: "failed", reason: "lesson_failed" }), "Stopped: the lesson failed; the runtime's log says why.");
  for (const code of ["__proto__", "constructor", "toString"]) assert.equal(typeof outcomeText({ at: 1, state: code }), "string");
  assert.equal(reasonText("x_".repeat(500)).length, 160);
});

test("a running lesson says where it is and why it waits", () => {
  assert.equal(runningText({ phase: "train", step: 3, of: 40, waiting: false }), "Training step 3 of 40");
  assert.match(runningText({ phase: "", step: 0, of: 0, waiting: true }), /^Choosing a pair and checking files \(waiting/);
});

test("missing runs use names, once each, at most eight", () => {
  const miss = (model: string, benchmark: string) => ({ model, benchmark, reason: "no_run" });
  const v = { models: [{ cid: "c1", name: "Small" }], recent: [{ at: 2, state: "off" }, { at: 1, state: "nothing_to_do", missing: [miss("c1", "gsm8k"), miss("c1", "gsm8k"), ...Array.from({ length: 20 }, (_, i) => miss("bafkreiabcdefghijklmnop", `b${i}`))] }] } as unknown as LessonsView;
  const runs = missingRuns(v);
  assert.equal(runs.length, 8);
  assert.equal(runs[0], "Small: gsm8k");
  assert.equal(runs[1], "bafkreiabcdefghi: b0");
});

test("shared training records: numbers, a waiting lesson, and records that are not genuine", () => {
  const round = { peers: 2, quiet: 0, bad: 0, added: 3, skipped: 0, dropped: 0 };
  const moved = { offered: 1, taken: 3, refused: 0 };
  assert.equal(
    sharingText({ records: 4, signers: 1, last: null }),
    "Training records are shared with other computers: 4 held, from 1 signer you believe or are. The first round starts within a minute.",
  );
  const at = 1_797_930_060;
  assert.match(sharingText({ records: 7, signers: 2, last: { at, round, moved } }), /2 reached, 3 new for this computer, 1 newly offered\.$/);
  assert.match(sharingText({ records: 7, signers: 2, last: { at, round, moved, waiting: "ledger_in_use" } }), /A lesson is using the lessons folder/);
  assert.match(sharingText({ records: 7, signers: 2, last: { at, round: { ...round, peers: 0 }, moved, waiting: "store_full" } }), /No other computer was reached.*Not finished: store full\.$/);
  assert.match(sharingText({ records: 7, signers: 2, last: { at, round: { ...round, bad: 1 }, moved } }), /Of these, 1 sent records that are not genuine/);
});
