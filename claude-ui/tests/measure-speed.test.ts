/**
 * File: claude-ui/tests/measure-speed.test.ts
 * Purpose: UIX-17 "Measure a model" (lib/measureSpeed.ts): the request, and the runtime's answer in plain words.
 *          The trials have the fields a real nexus-runtime answered on 2026-12-26.
 * Security: malformed answers and wrong speeds are refused (CWE-20).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { measureBody, parseMeasured } from "../src/lib/measureSpeed";

const trial = (speculation: string, speed: number, eligible: boolean, note = "") => ({
  config: { matvec_threads: 4, speculation, prefill_chunk: 64 },
  median_tok_per_sec: speed,
  ttft_ms: 120,
  quality: eligible ? 1 : 0.4,
  eligible,
  note,
});

test("UIX-17: the fastest setting that keeps the answer is the best one", () => {
  const m = parseMeasured({ feasible: true, trials: [trial("off", 30, true), trial("early_exit", 50, false), trial("prompt_lookup", 37, true)], evidence: { bandwidth_bound_tok_per_sec: null } })!;
  assert.equal(m.best?.speed, 37);
  assert.equal(m.trials[0].why, "Changes the answer");
  assert.equal(m.limit, null, "no limit is shown when the runtime names none");
  assert.equal(m.reached, true);
  assert.equal(parseMeasured({ feasible: false, trials: [trial("off", 3, true)], evidence: { bandwidth_bound_tok_per_sec: 4.5 } })?.limit, 4.5);
  for (const bad of [null, {}, { trials: [] }, { trials: "x" }, { trials: [{ config: { speculation: "constructor" } }] }, { trials: new Array(65).fill(trial("off", 1, true)) }]) assert.equal(parseMeasured(bad), null);
});

test("UIX-17: a wrong speed or no model is said in words", () => {
  assert.deepEqual(measureBody("a.nxm", "12"), { model: "a.nxm", target_tok_per_sec: 12, max_tokens: 16, repeats: 2 });
  for (const bad of ["", "0", "-1", "x", "1e9"]) assert.equal(typeof measureBody("a.nxm", bad), "string");
  assert.equal(typeof measureBody("", "12"), "string");
});
