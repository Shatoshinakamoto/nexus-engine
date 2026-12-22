/**
 * File: claude-ui/tests/community-share.test.ts
 * Purpose: CSH-10 desktop Community card helpers: status shape checks, seed-name allow-list, search/listing parsing,
 *          bridge paths for search, manifest and list, manifest summary
 *          (size cap, non-JSON, wrong format, control characters stripped, labels and signer shown).
 * Security exercised: CWE-20/CWE-22 (names), CWE-400 (manifest cap), CWE-150 (control characters), CWE-95 (JSON only).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { manifestSummary, MAX_MANIFEST_CHARS, parseDetail, parseSearch, parseShareStatus, plainName, seedProblem } from "../src/lib/communityShare";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";

describe("community share helpers", () => {
  it("allows plain folder names only", () => {
    for (const ok of ["pkg", "my-lora_1.0", "A.b-C"]) assert.equal(plainName(ok), true);
    for (const bad of ["", ".hidden", "..", "a/b", "a\\b", "c:x", "x y", "a".repeat(101)]) assert.equal(plainName(bad), false);
    assert.match(seedProblem("") ?? "", /Pick/);
    assert.match(seedProblem("../etc") ?? "", /plain folder/);
    assert.equal(seedProblem("good"), null);
  });

  it("checks the status answer and drops bad entries", () => {
    assert.equal(parseShareStatus(null), null);
    const s = parseShareStatus({
      running: true,
      store_bytes: 1024,
      store_cap: 20_000_000_000,
      packages: ["a", "../b", 7],
      installed: ["bafy1"],
      last: { state: "failed", manifest_cid: "bafk", error: "no_peers\u202e" },
    })!;
    assert.equal(s.running, true);
    assert.deepEqual(s.packages, ["a"]);
    assert.deepEqual(s.last, { state: "failed", manifestCid: "bafk", error: "no_peers" });
    const bad = parseShareStatus({ running: "yes", store_bytes: -1 })!;
    assert.equal(bad.running, false);
    assert.equal(bad.storeBytes, 0);
  });

  it("summarises a manifest without trusting it", () => {
    const big = manifestSummary("x".repeat(MAX_MANIFEST_CHARS + 1));
    assert.ok(!big.ok && /256 KiB/.test(big.error));
    assert.equal(manifestSummary("not json").ok, false);
    assert.equal(manifestSummary(JSON.stringify({ format: "other" })).ok, false);
    const m = {
      format: "nexus-share-v1",
      kind: "lora",
      name: "py-lora",
      version: "1.0.0",
      title: "Python\u0007 LoRA",
      summary: "Helps.",
      licence: "Apache-2.0",
      files: [{ path: "a", bytes: 10 }, { path: "b", bytes: 5 }],
      labels: { contains_scripts: true, mature: false },
      sig: { public_key: "a".repeat(64), signature: "x", pq_signature: "y" },
    };
    const r = manifestSummary(JSON.stringify(m));
    assert.equal(r.ok, true);
    if (r.ok) {
      const { title, files, bytes, containsScripts, signed, hybrid } = r.summary;
      assert.deepEqual({ title, files, bytes, containsScripts, signed, hybrid }, { title: "Python LoRA", files: 2, bytes: 15, containsScripts: true, signed: true, hybrid: true });
    }
    const unsigned = manifestSummary(JSON.stringify({ ...m, sig: undefined }));
    assert.equal(unsigned.ok && unsigned.summary.signed, false);
  });
});

describe("community search and listing detail", () => {
  const listing = {
    cid: "bafkreifcf7j3ayrohui6g62ge63t2yoj4jvjoiofsjeqr7f5c27pmauxmq",
    publisher: "70c17ed24e9bc27005675cfc460a1ec08d38acc035f95e0802abaf808d896a4c",
    pq: false,
    name: "sql-persona",
    version: "1.0.0",
    kind: "prompt",
    title: "SQL persona",
    summary: "Writes careful SQL.",
    licence: "Apache-2.0",
    bytes: 77,
    family: null,
    mature: false,
    contains_scripts: false,
    pointer_only: false,
    root_cid: "bafybeiabd344ibyz7m5zmmj2jbxlzwbj6nhfuwze5irnonuobccnot7dbu",
    created_at: "2026-12-21T06:33:13Z",
    categories: ["prompts/coding"],
    tags: ["sql"],
  };

  it("keeps only listings that pass the listing checks", () => {
    assert.deepEqual(parseSearch(null), []);
    assert.deepEqual(parseSearch({ listings: "x" }), []);
    const r = parseSearch({ listings: [listing, { ...listing, cid: "../x" }, 5] });
    assert.equal(r.length, 1);
    assert.equal(r[0].title, "SQL persona");
  });

  it("reads a listing's manifest and README preview, capped", () => {
    assert.equal(parseDetail({ manifest: 5 }), null);
    assert.equal(parseDetail({ manifest: "x".repeat(MAX_MANIFEST_CHARS + 1) }), null);
    const d = parseDetail({ manifest: "{}", preview: { markdown: "# Hi", generated: true, truncated: false } })!;
    assert.equal(d.manifest, "{}");
    assert.equal(d.readme?.generated, true);
  });

  it("builds only allow-listed, encoded search and manifest paths", () => {
    const s = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareSearch", {
      q: "sql & drop",
      kind: "lora",
      mature: "yes",
      limit: 9999,
      extra: "x",
    }) as { method: string; path: string };
    assert.equal(s.method, "GET");
    assert.equal(s.path, "/v1/nexus/swarm/share/search?q=sql+%26+drop&kind=lora&limit=100");
    const m = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareManifest", { cid: "a/../b?x=1" }) as { path: string };
    assert.equal(m.path, "/v1/nexus/swarm/share/manifest?cid=a%2F..%2Fb%3Fx%3D1");
    const l = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareList", { manifest: "{}", path: "/etc" }) as { body: unknown };
    assert.deepEqual(l.body, { manifest: "{}" });
  });
});
