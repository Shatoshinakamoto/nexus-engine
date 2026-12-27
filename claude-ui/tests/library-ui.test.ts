/**
 * File: claude-ui/tests/library-ui.test.ts
 * Purpose: KNOW-21 — the desktop Library card's helpers: licence summaries, pacing lines, the https-only link check,
 *          the checked "find and train" rule body, and the libraryOp / libraryConfigSet allow-lists (hostile keys
 *          such as an `item` with a better licence or a private `url` are dropped; unknown operations are refused).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { buildAutoRule, libraryErrorText, paceLine, safeLink, usesLine, usesTone, type LibraryUses } from "../src/lib/library";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";

const uses = (over: Partial<LibraryUses>): LibraryUses => ({
  licence: { id: "CC-BY-4.0", known: true },
  read: true,
  download: true,
  keep: true,
  share: true,
  train: true,
  attribution: true,
  reasons: [],
  ...over,
});

test("licence summary and tone follow what the licence allows", () => {
  assert.equal(usesLine(uses({})), "CC-BY-4.0 · download yes · share yes · teach yes");
  assert.equal(usesTone(uses({})), "ok");
  assert.equal(usesTone(uses({ train: false })), "warn");
  assert.equal(usesTone(uses({ train: false, download: false })), "danger");
  assert.match(usesLine(uses({ licence: { id: "unknown", known: false }, download: false })), /^licence unknown/);
});

test("pacing line and https-only links", () => {
  const t = { id: "arxiv", title: "arXiv", access: "api", automated: true, terms_url: "", checked: "2026-12-26", rate: { min_interval_ms: 3000, per_minute: 20 }, rate_source: "published", notes: "" };
  assert.equal(paceLine(t), "one call each 3 s, at most 20 a minute (the source's limit)");
  assert.ok(safeLink("https://zenodo.org/records/1"));
  for (const bad of ["http://zenodo.org/", "javascript:alert(1)", "https://u:p@zenodo.org/", "not a link"]) assert.ok(!safeLink(bad), bad);
});

test("find-and-train rule is checked before it is sent", () => {
  const ok = buildAutoRule("water-notes", " reservoir ", ["zenodo", "zenodo", "europe-pmc"], "train", 5);
  assert.ok("rule" in ok);
  if ("rule" in ok) {
    assert.deepEqual(ok.rule.sources, ["zenodo", "europe-pmc"]);
    assert.equal(ok.rule.query, "reservoir");
    assert.equal(ok.rule.need, "train");
  }
  assert.ok("problem" in buildAutoRule("Bad Name", "x", ["zenodo"], "train", 5));
  assert.ok("problem" in buildAutoRule("ok", "  ", ["zenodo"], "train", 5));
  assert.ok("problem" in buildAutoRule("ok", "x", [], "train", 5));
  assert.ok("problem" in buildAutoRule("ok", "x", ["zenodo"], "train", 500));
  assert.match(libraryErrorText("licence_forbids_download"), /does not allow downloading/);
  assert.equal(libraryErrorText("some_new_code"), "some_new_code");
});

test("libraryOp passes documented keys only and refuses unknown operations", () => {
  const call = resolveEndpoint(RUNTIME_ENDPOINTS as never, "libraryOp", {
    op: "get",
    source: "zenodo",
    id: "7081411",
    item: { licence_raw: "CC0-1.0" },
    url: "http://10.0.0.1/",
  }) as { path: string; body: Record<string, unknown> };
  assert.equal(call.path, "/v1/nexus/library/op");
  assert.deepEqual(call.body, { op: "get", source: "zenodo", id: "7081411" });
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS as never, "libraryOp", { op: "download_anything" }));
  const cfg = resolveEndpoint(RUNTIME_ENDPOINTS as never, "libraryConfigSet", { enabled: true, allow_private_hosts: ["10.0.0.1"] }) as {
    body: Record<string, unknown>;
  };
  assert.deepEqual(cfg.body, { enabled: true });
});
