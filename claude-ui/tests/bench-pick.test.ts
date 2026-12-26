/**
 * File: claude-ui/tests/bench-pick.test.ts
 * Purpose: NBS-47 desktop "Score on this computer" card helpers: form checks, the bridge path, answer shape checks,
 *          reason and refusal sentences.
 * Security exercised: CWE-20 (form allow-lists, no exponent numbers in the path), CWE-74 (only listed query keys,
 *          encoded), CWE-150 (control and direction-override characters removed), CWE-400 (list and text caps).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parsePick, pickRefusal, pickRequest, PICK_BENCHMARKS, BENCH_ID, reasonText } from "../src/lib/benchPick";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

describe("score on this computer", () => {
  it("checks the form with the runtime's limits", () => {
    const ok = pickRequest({ benchmark: "gsm8k", percent: " 51 ", minItems: "100", confident: false });
    assert.deepEqual(ok, { ok: true, request: { benchmark: "gsm8k", min: "0.510000", min_items: 100, confident: false } });
    const tiny = pickRequest({ benchmark: "gsm8k", percent: "0.0001", minItems: "1", confident: true });
    assert.equal(tiny.ok && tiny.request.min, "0.000001"); // fixed-point, never 1e-6
    for (const percent of ["", "101", "-1", "1e2", "50%", "5,5", "1.23456", "abc"]) {
      assert.equal(pickRequest({ benchmark: "gsm8k", percent, minItems: "100", confident: false }).ok, false, percent);
    }
    for (const minItems of ["", "0", "10000001", "1.5", "-3", "ten"]) {
      assert.equal(pickRequest({ benchmark: "gsm8k", percent: "50", minItems, confident: false }).ok, false, minItems);
    }
    for (const benchmark of ["", "GSM8K", "a b", "../x", "x".repeat(65), "gsm8k&min=0"]) {
      assert.equal(pickRequest({ benchmark, percent: "50", minItems: "100", confident: false }).ok, false, benchmark);
    }
    for (const b of PICK_BENCHMARKS) assert.match(b.value, BENCH_ID);
  });

  it("builds only the listed query keys", () => {
    const call = resolveEndpoint(RUNTIME_ENDPOINTS, "benchPick", {
      benchmark: "gsm8k",
      min: "0.510000",
      min_items: 100,
      confident: true,
      key: "ignored",
      hardware: "ignored",
    });
    assert.deepEqual(call, { method: "GET", path: "/v1/nexus/bench/pick?benchmark=gsm8k&min=0.510000&min_items=100&confident=true" });
    const hostile = resolveEndpoint(RUNTIME_ENDPOINTS, "benchPick", { benchmark: "a&b=c#/../x", min: "1 2", confident: "true" });
    assert.equal(hostile?.path, "/v1/nexus/bench/pick?benchmark=a%26b%3Dc%23%2F..%2Fx&min=1+2");
    // Read-only: listed as a runtime action, not as a sensitive one.
    assert.equal((RUNTIME_ACTIONS as readonly string[]).includes("benchPick"), true);
    assert.equal((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("benchPick"), false);
  });

  it("checks the answer and cleans its text", () => {
    assert.equal(parsePick(null), null);
    assert.equal(parsePick({ ok: false, error: "not_configured" }), null);
    const a = parsePick({
      ok: true,
      benchmark: "gsm8k",
      pick: {
        name: "qwen\u202e2.5",
        model_cid: "bafybeigftn",
        bytes: 491400032,
        met: { result_cid: "bafk", value_micro: 510000, n_items: 100, hardware: "cpu-provider\u0007", confirmed_by: 0 },
      },
      refused: [{ name: "big", reason: "below_minimum" }, { name: "odd", reason: "new_code\u202e" }, { name: 7, reason: "x" }, "junk"],
      models: 3,
      hashed: 3,
      skipped_files: 2,
    })!;
    assert.deepEqual(a.pick, { name: "qwen2.5", modelCid: "bafybeigftn", bytes: 491400032, percent: "51.0", items: 100, hardware: "cpu-provider" });
    assert.deepEqual(a.refused, [
      { name: "big", reason: "its score here is below the minimum" },
      { name: "odd", reason: "new_code" },
    ]);
    assert.equal(a.models, 3);
    assert.equal(a.skippedFiles, 2);
    const none = parsePick({ ok: true, benchmark: "gsm8k", pick: null, refused: Array.from({ length: 1500 }, (_, i) => ({ name: `m${i}`, reason: "no_result" })), models: -4 })!;
    assert.equal(none.pick, null);
    assert.equal(none.refused.length, 1000);
    assert.equal(none.models, 0);
    // A pick whose score is not a whole number is not shown as a pick.
    assert.equal(parsePick({ ok: true, benchmark: "gsm8k", pick: { name: "x", met: { value_micro: "510000" } } })!.pick, null);
  });

  it("explains refusals in plain words", () => {
    // The desktop never passes on NEXUS_ variables, so the sentence names the place in Settings.
    assert.match(pickRefusal("not_configured"), /Settings › Services › NEXUS Runtime/);
    for (const code of ["not_configured", "half_configured", "bad_key", "bad_results_dir"]) assert.doesNotMatch(pickRefusal(code), /NEXUS_/, code);
    assert.match(pickRefusal("bad_results_dir"), /not a full path/);
    assert.match(pickRefusal("HTTP 409: half_configured"), /Set both/);
    assert.match(pickRefusal("unknown_benchmark"), /does not know/);
    assert.equal(pickRefusal("something\u202e else"), "something else");
    assert.equal(pickRefusal(undefined), "Unknown reason");
    assert.equal(reasonText("no_result"), "no result from this computer for this benchmark");
    assert.equal(reasonText(""), "not accepted");
  });
});
