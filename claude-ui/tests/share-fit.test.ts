/**
 * File: claude-ui/tests/share-fit.test.ts
 * Purpose: CSH-44 / CSH-45 logic of the desktop Community card: the search request built from the filter form, the
 *          reader of the runtime's fit answer, the plain summary sentences, and the bridge's allow-listed paths.
 * Security exercised: CWE-20 (filter values and grade names are allow-listed; malformed rows are dropped), CWE-345
 *          (an answer cannot turn an unproven grade into one click), CWE-74 (query values are encoded, only listed
 *          keys pass), CWE-79 (control characters never reach shown text), CWE-915 (unknown body keys dropped).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  NO_FILTERS, activeFilterCount, baseLine, fitSummary, parseFit, parseFitOne, parseFitRow, replaceRow, rowDetail, searchArgs,
  type FitAnswer, type SearchFilters,
} from "../src/lib/shareFit";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { createMockBridge } from "../src/bridge/mock";

const CID = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
const f = (o: Partial<SearchFilters>): SearchFilters => ({ ...NO_FILTERS, ...o });

describe("search filters", () => {
  it("sends nothing extra for an empty form", () => {
    assert.deepEqual(searchArgs(NO_FILTERS), { ok: true, args: { q: "" } });
    assert.equal(activeFilterCount(NO_FILTERS), 0);
  });

  it("builds every filter and counts them", () => {
    const form = f({ words: "sql", kind: "lora", fitsMine: true, licence: " MIT OR Apache-2.0 ", maxBytes: 4 * (1 << 30), minScore: "700", sort: "smallest", pqOnly: true, withProof: true, olderVersions: true });
    assert.deepEqual(searchArgs(form), {
      ok: true,
      args: { q: "sql", fits: "mine", kind: "lora", licence: "MIT OR Apache-2.0", max_bytes: 4294967296, min_score: 700, sort: "smallest", pq: true, with_proof: true, latest: false },
    });
    assert.equal(activeFilterCount(form), 8);
  });

  it("explains a bad form instead of sending it", () => {
    for (const bad of [
      f({ fitsMine: true, kind: "model" }),
      f({ licence: "MIT; DROP TABLE items" }),
      f({ licence: "x".repeat(65) }),
      f({ minScore: "0" }),
      f({ minScore: "1001" }),
      f({ minScore: "7e2" }),
      f({ minScore: "-5" }),
    ]) {
      const r = searchArgs(bad);
      assert.equal(r.ok, false, JSON.stringify(bad));
      if (!r.ok) assert.match(r.problem, /\.$/);
    }
    // "Fits my models" with no kind is fine: the runtime sets the kind to lora.
    assert.equal(searchArgs(f({ fitsMine: true })).ok, true);
    // CSH-36: a skill of the menu, for packs only.
    assert.deepEqual(searchArgs(f({ skill: "can-print", kind: "nxdb-pack" })), { ok: true, args: { q: "", kind: "nxdb-pack", tag: "can-print" } });
    assert.equal(activeFilterCount(f({ skill: "can-print" })), 1);
    for (const bad of [f({ skill: "can-pay" }), f({ skill: "can-print", kind: "lora" })]) assert.equal(searchArgs(bad).ok, false);
    // Words are capped, never refused.
    const long = searchArgs(f({ words: "w".repeat(500) }));
    assert.equal(long.ok && String(long.args.q).length, 200);
  });
});

const answer = {
  ok: true,
  adapter: { format: "nxu", rank: 16, targets: 48, base: { name: "demo-small", family: "qwen2", architecture: "qwen2", sha256: "12".repeat(32) } },
  models: [
    { name: "a-q4", file: "a-q4.gguf", bytes: 1048576, format: "gguf", family: "qwen2", grade: "compatible_variant", reason: "every changed layer exists", one_click: true, hashed: false, hash_helps: true },
    { name: "b", file: "b.gguf", bytes: 2097152, format: "gguf", family: "qwen2", grade: "incompatible", reason: "layer x is 2x2", one_click: false, hashed: false, hash_helps: false },
    { name: "c", file: "c.nexus", bytes: 5, format: "unknown", family: null, grade: "same_family_untested", reason: "same family", one_click: false, hashed: false, hash_helps: true },
  ],
  more: false,
};

describe("fit answer", () => {
  it("reads rows, the adapter and the summary", () => {
    const a = parseFit(answer) as FitAnswer;
    assert.equal(a.rows.length, 3);
    assert.deepEqual(a.adapter, { format: "nxu", rank: 16, baseName: "demo-small", baseFamily: "qwen2", namesBaseFile: true });
    assert.equal(a.rows[0].oneClick, true);
    assert.equal(a.rows[0].hashHelps, true);
    assert.equal(fitSummary(a), "Fits 1 of 3 models on this computer.");
    assert.equal(baseLine(a.adapter), "Made for: demo-small, family qwen2 (names the exact base file)");
    assert.equal(rowDetail(a.rows[0]), "1.0 MiB · gguf · qwen2");
    assert.equal(rowDetail(a.rows[2]), "5 B");
  });

  it("drops malformed rows and never trusts one_click alone", () => {
    assert.equal(parseFitRow({ name: "x", file: "x.gguf", grade: "perfect" }), null, "unknown grade");
    assert.equal(parseFitRow({ name: "", file: "x.gguf", grade: "exact" }), null, "no name");
    assert.equal(parseFitRow({ name: "x", grade: "exact" }), null, "no file");
    assert.equal(parseFitRow("exact"), null);
    // SECURITY: a hostile or broken answer cannot make an unproven grade a one-click apply (CWE-345).
    const lie = parseFitRow({ name: "x", file: "x.gguf", grade: "same_family_untested", one_click: true });
    assert.equal(lie?.oneClick, false);
    const unknown = parseFitRow({ name: "x", file: "x.gguf", grade: "unknown", one_click: true });
    assert.equal(unknown?.oneClick, false);
    // Control characters and bidi overrides never reach the screen (CWE-79, CWE-150).
    const dirty = parseFitRow({ name: "a\u202eb\u0007", file: "f.gguf", grade: "exact", reason: "ok\u0000\u001b[31m", one_click: true, bytes: -5 });
    assert.equal(dirty?.name, "ab");
    assert.equal(dirty?.reason.includes("\u001b"), false);
    // An older runtime sends no `shown`; a newer one says what the person calls the model.
    assert.equal(dirty?.shown, "ab");
    assert.equal(parseFitRow({ name: "ollama--qwen2.5--0.5b", shown: "qwen2.5:0.5b\u202e (Ollama)", file: "ollama--qwen2.5--0.5b", grade: "exact" })?.shown, "qwen2.5:0.5b (Ollama)");
    assert.equal(dirty?.bytes, 0);
    assert.equal(parseFit({ ok: false, models: [] }), null);
    assert.equal(parseFit({ ok: true }), null);
    assert.equal(parseFit(null), null);
    // More rows than the cap are cut (CWE-400).
    const many = parseFit({ ok: true, models: Array.from({ length: 500 }, (_, i) => ({ name: `m${i}`, file: `m${i}.gguf`, grade: "unknown" })) });
    assert.equal(many?.rows.length, 200);
  });

  it("says plainly when nothing fits, nothing is installed or the list was cut", () => {
    const a = parseFit(answer) as FitAnswer;
    assert.match(fitSummary({ ...a, rows: [] }), /^No models are installed/);
    assert.equal(fitSummary({ ...a, rows: [a.rows[1]] }), "It fits none of the models on this computer.");
    assert.equal(fitSummary({ ...a, rows: [a.rows[1], a.rows[2]] }), "No proven fit on this computer. 1 model is a possible match.");
    assert.match(fitSummary({ ...a, more: true }), /Only the 3 smallest models were compared\.$/);
    assert.equal(baseLine({ ...a.adapter, baseName: null, baseFamily: null, namesBaseFile: false }), "Made for: not stated");
  });

  it("puts a re-graded model in place", () => {
    const a = parseFit(answer) as FitAnswer;
    const one = parseFitOne({ ok: true, model: { ...answer.models[0], grade: "exact", reason: "trained on this exact file", hashed: true, hash_helps: false } });
    assert.ok(one);
    const b = replaceRow(a, one);
    assert.equal(b.rows[0].grade, "exact");
    assert.equal(b.rows[0].hashHelps, false);
    assert.equal(b.rows.length, 3);
    assert.equal(parseFitOne({ ok: false, error: "busy" }), null);
  });
});

describe("bridge table", () => {
  it("builds the fit calls with an encoded CID and allow-listed body keys", () => {
    const get = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareFit", { cid: CID, extra: "x" });
    assert.deepEqual(get, { method: "GET", path: `/v1/nexus/swarm/share/fit?cid=${CID}` });
    const hostile = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareFit", { cid: "a&model=../../etc/passwd#" });
    assert.equal(hostile.path, "/v1/nexus/swarm/share/fit?cid=a%26model%3D..%2F..%2Fetc%2Fpasswd%23");
    const post = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareFitHash", { cid: CID, model: "a.gguf", path: "/etc/passwd" });
    assert.deepEqual(post, { method: "POST", path: "/v1/nexus/swarm/share/fit", body: { cid: CID, model: "a.gguf" } });
    for (const a of ["shareFit", "shareFitHash"]) {
      assert.equal((RUNTIME_ACTIONS as readonly string[]).includes(a), true, a);
      // Reading a local model file changes nothing a person must confirm.
      assert.equal((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a), false, a);
    }
  });

  it("passes the search filters as encoded query values", () => {
    const s = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareSearch", {
      q: "sql", fits: "mine", licence: "MIT OR Apache-2.0", max_bytes: 4294967296, min_score: 700, sort: "smallest", pq: true, latest: false,
      bench_verified: true, publisher: "ab".repeat(32), score_type: "t2t", min_type_score: 5000, unknown: "x",
    });
    assert.equal(
      s.path,
      `/v1/nexus/swarm/share/search?q=sql&limit=50&licence=MIT+OR+Apache-2.0&publisher=${"ab".repeat(32)}&score_type=t2t&sort=smallest&fits=mine&max_bytes=4294967296&min_score=700&min_type_score=1000&pq=true&bench_verified=true&latest=false`,
    );
    // Flags only count as the real booleans; a plain search stays as it was.
    const plain = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareSearch", { q: "x", pq: "true", latest: true, sort: "a&b=c" });
    assert.equal(plain.path, "/v1/nexus/swarm/share/search?q=x&limit=50&sort=a%26b%3Dc");
  });
});

describe("demo bridge", () => {
  it("shows an adapter, grades it and improves the grade after the exact-match check", async () => {
    const bridge = createMockBridge();
    await bridge.services.start("runtime");
    const mine = await bridge.runtime.call<{ listings: { kind: string; cid: string }[] }>("shareSearch", { fits: "mine" });
    assert.ok(mine.ok);
    assert.deepEqual(mine.data.listings.map((l) => l.kind), ["lora"]);
    const all = await bridge.runtime.call<{ listings: unknown[] }>("shareSearch", {});
    assert.equal(all.ok && all.data.listings.length, 3);
    const before = await bridge.runtime.call<unknown>("shareFit", { cid: mine.data.listings[0].cid });
    const a = before.ok ? parseFit(before.data) : null;
    assert.equal(a?.rows[0].grade, "compatible_variant");
    assert.equal(a?.rows[0].hashHelps, true);
    const hashed = await bridge.runtime.call<unknown>("shareFitHash", { cid: mine.data.listings[0].cid, model: "demo-small-0.5b-q4.gguf" });
    const row = hashed.ok ? parseFitOne(hashed.data) : null;
    assert.equal(row?.grade, "exact");
    assert.equal(row?.hashHelps, false);
  });
});
