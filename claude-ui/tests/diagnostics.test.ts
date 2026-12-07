/**
 * File: claude-ui/tests/diagnostics.test.ts
 * Purpose: Unit tests for Runtime → Diagnostics (DIAG-5): record shape checks, summaries, export file name, endpoint
 *          allow-lists, the sensitive-action list and the honest preview.
 * Security: checks that malformed or hostile records are dropped (CWE-20), no request body is forwarded (CWE-915),
 *           the file name holds only fixed text and digits (CWE-22) and deleting needs native confirmation (NIST AC-3).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { exportFileName, isDiagRecord, publicNoteText, readDiagnostics, readPublicShare, summarize } from "../src/lib/diagnostics";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { createMockBridge } from "../src/bridge/mock";

const rec = (over: Record<string, unknown> = {}) => ({
  schema: 1,
  ts: 1_765_000_000,
  model: "0123456789abcdef",
  prompt_tokens: 10,
  generated_tokens: 20,
  ttft_ms: 300,
  total_ms: 1300,
  tokens_per_sec: 20,
  active_param_ratio: 1,
  kv_cache_bytes: 4096,
  ssm_state_bytes: 0,
  peak_process_bytes: 1 << 30,
  finish: "stop",
  ...over,
});

test("records are shape-checked and hostile ones dropped", () => {
  assert.ok(isDiagRecord(rec()));
  for (const bad of [
    rec({ schema: 2 }),
    rec({ model: "C:/Users/x/model.nexus" }),
    rec({ model: "<img src=x>" }),
    rec({ finish: "stop<script>" }),
    rec({ ttft_ms: -1 }),
    rec({ tokens_per_sec: Number.NaN }),
    rec({ generated_tokens: "20" }),
    null,
    "x",
  ]) {
    assert.ok(!isDiagRecord(bad), JSON.stringify(bad));
  }
  const st = readDiagnostics({ enabled: true, max_records: 2000, records: [rec({ ts: 1 }), rec({ model: "bad" }), rec({ ts: 2 })] });
  assert.equal(st.enabled, true);
  assert.deepEqual(st.records.map((r) => r.ts), [2, 1], "newest first, bad dropped");
  assert.equal(readDiagnostics(undefined).enabled, false);
  assert.equal(readDiagnostics({ records: Array.from({ length: 80 }, (_, i) => rec({ ts: i })) }).records.length, 50);
});

test("summary and file name", () => {
  const s = summarize([rec({ ttft_ms: 100, tokens_per_sec: 10 }), rec({ ttft_ms: 300, tokens_per_sec: 30 }), rec({ ttft_ms: 200, tokens_per_sec: 20 })]);
  assert.deepEqual(s, { count: 3, medianTtftMs: 200, medianTokensPerSec: 20, tokensOut: 60 });
  assert.deepEqual(summarize([]), { count: 0, medianTtftMs: 0, medianTokensPerSec: 0, tokensOut: 0 });
  assert.equal(exportFileName(new Date("2026-12-07T08:00:00Z")), "nexus-diagnostics-2026-12-07.json");
});

test("endpoints forward no body; deleting is sensitive", () => {
  for (const a of ["diagnosticsGet", "diagnosticsExport", "diagnosticsDelete"]) {
    assert.ok((RUNTIME_ACTIONS as readonly string[]).includes(a), a);
  }
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "diagnosticsGet", { evil: 1 }), { method: "GET", path: "/v1/nexus/diagnostics" });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "diagnosticsExport", { path: "/etc/passwd" }), { method: "POST", path: "/v1/nexus/diagnostics/export", body: {} });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "diagnosticsDelete", { all: true }), { method: "POST", path: "/v1/nexus/diagnostics/delete", body: {} });
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("diagnosticsDelete"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("diagnosticsGet"));
});

test("preview is honest: off and empty, export and delete need the runtime", async () => {
  const b = createMockBridge();
  await b.services.start("runtime");
  const got = await b.runtime.call("diagnosticsGet");
  assert.ok(got.ok);
  assert.deepEqual(readDiagnostics(got.ok ? got.data : null).records, []);
  for (const a of ["diagnosticsExport", "diagnosticsDelete"] as const) {
    const r = await b.runtime.call(a);
    assert.equal(r.ok, false, a);
  }
});

test("DIAG-6 public share: status and preview are shape-checked; notes are fixed text", () => {
  const ps = readPublicShare({
    public_share: {
      status: { switch_on: true, sharing: true, shared_day: "2026-12-07", note: null },
      preview: { schema: "nexus-public-diag/1", models: [] },
      min_runs: 5,
    },
  });
  assert.equal(ps.switchOn, true);
  assert.equal(ps.sharing, true);
  assert.equal(ps.sharedDay, "2026-12-07");
  assert.match(ps.preview ?? "", /nexus-public-diag\/1/);
  // Hostile or missing values fall back to safe defaults.
  const bad = readPublicShare({ public_share: { status: { switch_on: "yes", shared_day: "<b>", note: "<script>" }, preview: "text", min_runs: "x" } });
  assert.deepEqual(bad, { switchOn: false, sharing: false, sharedDay: null, note: null, preview: null, minRuns: 5 });
  assert.deepEqual(readPublicShare(null).switchOn, false);
  assert.equal(publicNoteText("too_few_runs"), "Nothing is shared yet: a model needs at least 5 recorded runs.");
  assert.equal(publicNoteText("anything_else"), "Nothing is shared right now.");
  assert.equal(publicNoteText(null), null);
  // The switch is a swarm setting the endpoint forwards, and changing it is confirmed natively.
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "swarmSettingsSet", { share_diag: true, evil: 1 }), {
    method: "POST",
    path: "/v1/nexus/swarm/settings",
    body: { share_diag: true },
  });
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("swarmSettingsSet"));
});
