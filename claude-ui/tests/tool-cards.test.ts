/**
 * File: claude-ui/tests/tool-cards.test.ts
 * Purpose: Unit tests for the graphical MCP tool cards (src/shared/tool-cards.ts, src/components/ToolCards.tsx), fourth
 *          mode CAP-292 and the desktop-card profile rows CAP-1330/1338/1346/1354/1362. The Rust FM-V test
 *          `cap292_...` in crates/nexus-proxy/tests/fourth_mode_mcp_nx_more_caps.rs runs this file and, through
 *          NEXUS_CARD_FRAMES_DIR, hands it frames encoded by the Rust `frame::encode` (cross-language check); it reads
 *          back `actions.json` to apply the card's overlay action with the Rust `Overlay`.
 * Inputs: hand-built tool results with known answers, hostile strings, tampered frames.
 * Security: XSS (CWE-79) via rendered markup checks, action allow-listing (NIST AC-3), caps (CWE-400), frame integrity
 *           (CWE-345).
 * Dependencies: node:test, node:assert, node:crypto, react, react-dom/server.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ToolResultCard } from "../src/components/ToolCards.tsx";
import {
  MAX_COLS, MAX_DAG_NODES, MAX_ROWS, cardFor, cardFromFrame, checkAction, dagLayout, decodeFrame, encodeFrame, flameFrames, mergeLive, parseFolded,
  sideBySide, sortTable, unwrapExecuteResult, type ToolCardModel,
} from "../src/shared/tool-cards.ts";

const html = (card: ToolCardModel) => renderToStaticMarkup(createElement(ToolResultCard, { card }));
const enc = new TextEncoder();
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

test("CAP-292 diff card: side-by-side rows with line numbers, changed/added/removed kinds", () => {
  const before = "fn a() {}\nfn b() {\n  1\n}\nfn c() {}";
  const after = "fn a() {}\nfn b() {\n  2\n}\nfn c() {}\nfn d() {}";
  const card = cardFor("fs:edit_file", { path: "src/lib.rs", before, after, overlay_id: "ov1" });
  assert.equal(card.type, "diff");
  if (card.type !== "diff") return;
  assert.deepEqual(card.rows.map((r) => r.kind), ["same", "same", "chg", "same", "same", "add"]);
  assert.deepEqual(card.rows[2], { left: 3, leftText: "  1", right: 3, rightText: "  2", kind: "chg" });
  assert.deepEqual(card.rows[5], { left: null, leftText: "", right: 6, rightText: "fn d() {}", kind: "add" });
  assert.equal(card.added, 2);
  assert.equal(card.removed, 1);
  const m = html(card);
  assert.match(m, /data-card="diff"/);
  assert.match(m, /Apply changes/);
  assert.equal((m.match(/data-kind="chg"/g) ?? []).length, 1);
  const d = sideBySide("a\nb\nc", "a\nc");
  assert.deepEqual(d.rows.map((r) => [r.kind, r.left, r.right]), [["same", 1, 1], ["del", 2, null], ["same", 3, 2]]);
});

test("CAP-292 table card: SQLite rows, numeric-aware stable sort by clicked column", () => {
  const card = cardFor("sqlite:query", { columns: ["name", "size"], rows: [["b", 10], ["a", 9], ["c", 100], ["d", null]] });
  assert.equal(card.type, "table");
  if (card.type !== "table") return;
  assert.deepEqual(card.numeric, [false, true]);
  assert.deepEqual(sortTable(card, 1, "asc").map((r) => r[0]), ["a", "b", "c", "d"], "numbers not strings; empty last");
  assert.deepEqual(sortTable(card, 1, "desc").map((r) => r[0]), ["c", "b", "a", "d"]);
  assert.deepEqual(sortTable(card, 0, "asc").map((r) => r[0]), ["a", "b", "c", "d"]);
  assert.throws(() => sortTable(card, 5, "asc"));
  const objs = cardFor("db:list", [{ id: 1, who: "x" }, { id: 2, extra: true }]);
  assert.equal(objs.type, "table");
  if (objs.type === "table") assert.deepEqual(objs.columns, ["id", "who", "extra"]);
  assert.match(html(card), /<th aria-sort="none"><button type="button" class="th-sort">name<\/button>/);
});

test("CAP-292 flamegraph card: folded stacks to frames with exact fractions; live merge", () => {
  const counts = parseFolded("main;parse;lex 30\nmain;parse 10\nmain;eval 60\nbad line\n");
  const f = flameFrames(counts);
  assert.equal(f.total, 100);
  const by = (n: string) => f.frames.find((x) => x.name === n)!;
  assert.deepEqual([by("all").width, by("main").width, by("parse").width, by("lex").width, by("eval").width], [1, 1, 0.4, 0.3, 0.6]);
  assert.equal(by("eval").start, 0, "children are laid out in name order: eval before parse");
  assert.equal(by("parse").start, 0.6);
  assert.equal(by("lex").depth, 3);
  const live = mergeLive(counts, "main;eval 100");
  assert.equal(live.total, 200);
  assert.equal(live.frames.find((x) => x.name === "eval")!.width, 0.8);
  const card = cardFor("bench:profile", { folded: "a;b 5\na 5" });
  assert.match(html(card), /<svg class="flame"/);
});

test("CAP-292 DAG card: layered layout, cycle detection, clickable nodes", () => {
  const d = dagLayout(
    [{ id: "plan" }, { id: "code", status: "done" }, { id: "test", status: "failed" }, { id: "ship" }, { id: "x" }, { id: "y" }],
    [{ from: "plan", to: "code" }, { from: "code", to: "test" }, { from: "plan", to: "test" }, { from: "test", to: "ship" }, { from: "x", to: "y" }, { from: "y", to: "x" }, { from: "ghost", to: "plan" }],
  );
  const L = Object.fromEntries(d.nodes.map((n) => [n.id, n.layer]));
  assert.deepEqual([L.plan, L.code, L.test, L.ship], [0, 1, 2, 3], "longest path");
  assert.deepEqual(d.cyclic, ["x", "y"]);
  assert.equal(d.edges.length, 6, "edges to unknown nodes dropped");
  const card = cardFor("tasks:graph", { nodes: [{ id: "plan" }, { id: "code" }], edges: [{ from: "plan", to: "code" }] });
  assert.match(html(card), /data-node="code"/);
});

test("CAP-1338 card gate: actions are allow-listed and checked against the card; hostile text stays text", () => {
  const evil = '<img src=x onerror="alert(1)">';
  const t = cardFor("db:q", { columns: [evil], rows: [[evil]] });
  const m = html(t);
  assert.ok(!m.includes("<img"), "escaped");
  assert.ok(m.includes("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"));
  assert.deepEqual(checkAction(t, { type: "sort", column: 0, dir: "asc" }), { type: "sort", column: 0, dir: "asc" });
  assert.throws(() => checkAction(t, { type: "sort", column: 3, dir: "asc" }));
  assert.throws(() => checkAction(t, { type: "open_task", id: "plan" }));
  assert.throws(() => checkAction(t, { type: "rm -rf" } as never));
  const dag = cardFor("t:g", { nodes: [{ id: "a" }], edges: [] });
  assert.ok(checkAction(dag, { type: "open_task", id: "a" }));
  assert.throws(() => checkAction(dag, { type: "open_task", id: "b" }));
  const diff = cardFor("fs:e", { before: "a", after: "b", overlay_id: "ov1" });
  assert.ok(checkAction(diff, { type: "discard_overlay", overlayId: "ov1" }));
  assert.throws(() => checkAction(diff, { type: "commit_overlay", overlayId: "ov2" }), "other overlay");
  const evilDag = cardFor("t:g", { nodes: [{ id: "n", label: "<script>alert(1)</script>" }], edges: [] });
  assert.ok(!html(evilDag).includes("<script>"));
});

test("CAP-1354 bounded cards: row/column/node caps with honest counts, bounded render time", () => {
  const rows = Array.from({ length: 100_000 }, (_, i) => [i, `r${i}`, ...Array.from({ length: 40 }, () => "v")]);
  const cols = Array.from({ length: 42 }, (_, i) => `c${i}`);
  const t0 = performance.now();
  const card = cardFor("db:big", { columns: cols, rows });
  const m = html(card);
  const ms = performance.now() - t0;
  assert.equal(card.type, "table");
  if (card.type !== "table") return;
  assert.equal(card.rows.length, MAX_ROWS);
  assert.equal(card.columns.length, MAX_COLS);
  assert.equal(card.hiddenRows, 100_000 - MAX_ROWS);
  assert.equal(card.hiddenCols, 42 - MAX_COLS);
  assert.match(m, /99500 more not shown/);
  assert.ok(ms < 3000, `render ${ms} ms`);
  const big = cardFor("x:y", { columns: ["a"], rows: [["z".repeat(10_000)]] });
  if (big.type === "table") assert.ok(big.rows[0][0].length <= 2001);
  const many = dagLayout(Array.from({ length: 2000 }, (_, i) => ({ id: `n${i}` })), []);
  assert.equal(many.nodes.length, MAX_DAG_NODES);
  assert.equal(many.hiddenNodes, 2000 - MAX_DAG_NODES);
  const longDiff = sideBySide("x\n".repeat(9000), "y\n".repeat(9000));
  assert.ok(longDiff.truncated && longDiff.rows.length <= 5001);
});

test("CAP-1330 CAP-1346 frames: zero-copy decode, digest and art_<hash12> provenance; tamper refused", async () => {
  const payload = enc.encode(JSON.stringify({ columns: ["k"], rows: [["v"]] }));
  const handle = `art_${sha(payload).slice(0, 12)}`;
  const f = await encodeFrame(1, { tool: "db:q", handle }, payload, true);
  const v = await decodeFrame(f);
  assert.equal(v.kind, "artifact");
  assert.ok(v.untrusted);
  assert.equal(v.payload.buffer, f.buffer, "payload is a view into the input buffer");
  const card = await cardFromFrame(f);
  assert.deepEqual(card.provenance, { sha256: sha(payload), handle, verified: true });
  assert.match(html(card), /data-verified="yes"/);
  const wrongHandle = await cardFromFrame(await encodeFrame(1, { tool: "db:q", handle: "art_000000000000" }, payload, false));
  assert.equal(wrongHandle.provenance?.verified, false);
  assert.match(html(wrongHandle), /Unverified/);
  for (const pos of [5, 6, 7, 30, f.length - 1]) {
    const t = f.slice();
    t[pos] ^= 1;
    await assert.rejects(decodeFrame(t), undefined, `flip at ${pos}`);
  }
  await assert.rejects(decodeFrame(f.subarray(0, f.length - 1)));
  const diff = await cardFromFrame(await encodeFrame(1, { tool: "fs:e", handle: "art_000000000000" }, enc.encode(JSON.stringify({ before: "a", after: "b", overlay_id: "ov" })), false));
  assert.throws(() => checkAction(diff, { type: "commit_overlay", overlayId: "ov" }), /unverified/);
  assert.ok(checkAction(diff, { type: "discard_overlay", overlayId: "ov" }), "discard is always allowed");
});

test("unwrapExecuteResult picks the tool's own output", () => {
  assert.deepEqual(unwrapExecuteResult({ summary: "x", extracted_facts: [{ columns: [], rows: [] }] }), { columns: [], rows: [] });
  assert.deepEqual(unwrapExecuteResult({ summary: '{"folded":"a 1"}', extracted_facts: [] }), { folded: "a 1" });
  const plain = { summary: "done", extracted_facts: [] };
  assert.equal(unwrapExecuteResult(plain), plain);
});

/* Cross-language part: frames written by the Rust FM-V test (crates/nexus-proxy). */
const dir = process.env.NEXUS_CARD_FRAMES_DIR;
test("CAP-1330 CAP-1362 Rust-encoded frames render; the diff card's discard action goes back to Rust", { skip: !dir }, async () => {
  const files = readdirSync(dir!).filter((n) => n.endsWith(".nxb")).sort();
  assert.ok(files.length >= 4, files.join(","));
  const kinds: string[] = [];
  const actions: unknown[] = [];
  for (const name of files) {
    const card = await cardFromFrame(new Uint8Array(readFileSync(join(dir!, name))));
    kinds.push(card.type);
    assert.equal(card.provenance?.verified, true, name);
    if (card.type === "diff" && card.overlayId) actions.push(checkAction(card, { type: "discard_overlay", overlayId: card.overlayId }));
    assert.ok(html(card).length > 0);
  }
  assert.deepEqual([...new Set(kinds)].sort(), ["dag", "diff", "flame", "table"]);
  const tampered = join(dir!, "tampered.bin");
  if (existsSync(tampered)) await assert.rejects(cardFromFrame(new Uint8Array(readFileSync(tampered))));
  writeFileSync(join(dir!, "actions.json"), JSON.stringify(actions));
});
