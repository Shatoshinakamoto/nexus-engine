/**
 * File: claude-ui/tests/sessions.test.ts
 * Purpose: Unit tests for the Runtime → Sessions tab (RCR-13): parsing the runtime's `/api/ps` serving counters,
 *          Ollama-mode replies without counters, and hostile or broken replies.
 * Security: checks that non-numbers, negatives, NaN and huge lists are neutralised (CWE-20, CWE-400) and that
 *           unknown keys are ignored (CWE-915).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_SESSION_ROWS, parseServing, share } from "../src/lib/sessions";

const runtimeReply = {
  models: [
    {
      name: "qwen",
      nexus_serving: {
        batching: {
          running: 3, max_running: 8, peak_running: 5, finished: 12, preempted: 1, refused: 0, injected: 4,
          injections_replayed: 1, kv_pages_used: 20, kv_pages_peak: 40, kv_pages_total: 4096, kv_tokens_held: 300,
          kv_fragmentation_avg_permille: 143, admitted: 15,
        },
        kv_page_tokens: 16,
        matvec_threads: 4,
      },
    },
    { name: "plain", nexus_serving: { batching: null, kv_page_tokens: 16, matvec_threads: 4 } },
  ],
};

test("runtime serving counters become rows", () => {
  const rows = parseServing(runtimeReply);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].model, "qwen");
  assert.equal(rows[0].batching, true);
  assert.equal(rows[0].running, 3);
  assert.equal(rows[0].maxRunning, 8);
  assert.equal(rows[0].kvPagesTotal, 4096);
  assert.ok(Math.abs(rows[0].kvFragmentation - 0.143) < 1e-9);
  assert.equal(rows[1].batching, false);
  assert.equal(rows[1].running, 0);
});

test("Ollama-mode and broken replies give no rows", () => {
  assert.deepEqual(parseServing({ models: [{ name: "llama3.2:latest", size: 1 }], nexus_execution_mode: "mock" }), []);
  assert.deepEqual(parseServing(null), []);
  assert.deepEqual(parseServing("x"), []);
  assert.deepEqual(parseServing({ models: "nope" }), []);
  assert.deepEqual(parseServing({ models: [{ nexus_serving: {} }] }), [], "a model without a name is skipped");
});

test("hostile values are neutralised", () => {
  const rows = parseServing({
    models: [
      {
        name: "m",
        nexus_serving: {
          batching: { running: -5, max_running: "8", kv_pages_used: Number.NaN, kv_fragmentation_avg_permille: 99999, __proto__x: 1 },
          matvec_threads: Infinity,
        },
      },
    ],
  });
  assert.equal(rows[0].running, 0);
  assert.equal(rows[0].maxRunning, 0);
  assert.equal(rows[0].kvPagesUsed, 0);
  assert.equal(rows[0].kvFragmentation, 1);
  assert.equal(rows[0].matvecThreads, 0);
  const many = { models: Array.from({ length: 500 }, (_, i) => ({ name: `m${i}`, nexus_serving: { batching: {} } })) };
  assert.equal(parseServing(many).length, MAX_SESSION_ROWS);
  assert.equal(parseServing({ models: [{ name: "x".repeat(1000), nexus_serving: {} }] })[0].model.length, 200);
});

test("share is bounded", () => {
  assert.equal(share(5, 0), 0);
  assert.equal(share(5, 10), 0.5);
  assert.equal(share(50, 10), 1);
});

// A real reply captured on 2026-12-01 from `nexus-runtime serve` with NEXUS_BATCHING=1 while four streamed
// requests ran on Qwen2.5 0.5B q8 (see HistoryTest run for RCR-13). Keeps the parser honest about the real shape.
test("a captured real /api/ps reply parses", async () => {
  const { readFile } = await import("node:fs/promises");
  const real = JSON.parse(await readFile(new URL("./fixtures/runtime-ps-real.json", import.meta.url), "utf8"));
  const rows = parseServing(real);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].batching, true);
  assert.equal(rows[0].running, 4);
  assert.equal(rows[0].maxRunning, 8);
  assert.ok(rows[0].kvPagesUsed > 0 && rows[0].kvPagesUsed <= rows[0].kvPagesTotal);
  assert.ok(rows[0].kvFragmentation >= 0 && rows[0].kvFragmentation <= 1);
});
