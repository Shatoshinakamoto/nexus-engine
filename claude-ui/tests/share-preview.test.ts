/**
 * File: claude-ui/tests/share-preview.test.ts
 * Purpose: Checks the community-hub preview helpers (src/lib/sharePreview.ts, plan row CSH-9): listings from the
 *          `nexus-share` CLI are accepted only in shape, hostile text is cleaned, images never load, and fit grades map
 *          to the plan's labels and one-click rules.
 * Security: CWE-20 shape allow-lists, CWE-150 control/bidi stripping, CWE-400 caps, CSH-D10 remote images off.
 * Dependencies: node:test, node:assert (run with tsx, see package.json "test").
 */
import test from "node:test";
import assert from "node:assert/strict";
import { formatBytes, gradeLabel, GRADES, MAX_README_CHARS, parseListing, parsePreview, prepareReadme, scoreBadges } from "../src/lib/sharePreview";

const good = {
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

test("a CLI listing is accepted and mapped", () => {
  const l = parseListing(good);
  assert.ok(l);
  assert.equal(l.kind, "prompt");
  assert.equal(l.containsScripts, false);
  assert.deepEqual(l.categories, ["prompts/coding"]);
});

test("out-of-shape listings are refused", () => {
  for (const [k, v] of [
    ["cid", "Qm123"],
    ["publisher", "zz"],
    ["kind", "pickle"],
    ["version", "1.0"],
    ["bytes", -1],
    ["tags", ["a b"]],
    ["categories", ["../etc"]],
    ["created_at", "today"],
  ] as const) {
    assert.equal(parseListing({ ...good, [k]: v }), null, k);
  }
  assert.equal(parseListing(null), null);
  assert.equal(parseListing({ ...good, tags: Array(17).fill("a") }), null);
});

test("control and bidi characters are stripped from titles", () => {
  const l = parseListing({ ...good, title: "Safe\u202Eexe.txt\u0007", summary: "x".repeat(900) });
  assert.ok(l);
  assert.equal(l.title, "Safeexe.txt");
  assert.equal(l.summary.length, 500);
});

test("README images become links and text is capped", () => {
  const r = prepareReadme("# T\n![logo](https://tracker.example/p.png)\n![](https://x.example/a.png)\n\tcode\u001b[31m");
  assert.ok(r);
  assert.ok(r.text.includes("[image: logo](https://tracker.example/p.png)"));
  assert.ok(r.text.includes("[image: untitled](https://x.example/a.png)"));
  assert.ok(!r.text.includes("!["));
  assert.ok(!r.text.includes("\u001b"));
  assert.ok(r.text.includes("\tcode"));
  const big = prepareReadme("a".repeat(MAX_README_CHARS + 10));
  assert.ok(big && big.truncated && big.text.length === MAX_README_CHARS);
  assert.equal(prepareReadme(42), null);
  const p = parsePreview({ markdown: "<script>x</script>", generated: true, truncated: false });
  assert.deepEqual(p, { text: "<script>x</script>", generated: true, truncated: false, pending: false });
});

test("every grade has a label and only the top three are one click", () => {
  const one = GRADES.filter((g) => gradeLabel(g)?.oneClick);
  assert.deepEqual(one, ["exact", "same_weights", "compatible_variant"]);
  for (const g of GRADES) assert.ok(gradeLabel(g));
  assert.equal(gradeLabel("bogus"), null);
  assert.equal(formatBytes(77), "77 B");
  assert.equal(formatBytes(3 * 1024 * 1024), "3.0 MiB");
});

test("benchmark scores are range-checked and shown as plain badges (NBS-26)", () => {
  assert.equal(parseListing(good)?.scores, null);
  const scored = parseListing({
    ...good,
    scores: { universal: 640, universal_network: 600, best_type: "t2t", best_type_score: 700, imported_milli: 250, score_per_gib: 812.5 },
  });
  assert.deepEqual(scoreBadges(scored?.scores ?? null).map((b) => b.text), [
    "NEXUS score 640",
    "Best type T2T 700",
    "Benchmarked by the network",
    "25 % imported from cited sources",
  ]);
  const noU = parseListing({ ...good, scores: { best_type: "t2t", best_type_score: 92, imported_milli: 0 } });
  assert.deepEqual(scoreBadges(noU?.scores ?? null).map((b) => b.text), ["NEXUS score: not enough evidence yet", "Best type T2T 92"]);
  // Malformed scores drop to "unscored"; the listing itself still shows.
  for (const bad of [
    { imported_milli: 0, universal: 1001 },
    { imported_milli: 0, best_type: "<img src=x>" },
    { imported_milli: -1 },
    { imported_milli: 0, score_per_gib: Number.NaN },
    "640",
  ]) {
    const l = parseListing({ ...good, scores: bad });
    assert.ok(l);
    assert.equal(l.scores, null, JSON.stringify(bad));
  }
});
