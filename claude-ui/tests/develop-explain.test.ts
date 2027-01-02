/**
 * File: claude-ui/tests/develop-explain.test.ts
 * Purpose: Tests for the Develop board's "Explain the changes" card (NTI-108): the summary and mark words, test
 *          references and snippet helpers (src/lib/develop.ts), the outline rendering (DevelopExplain.tsx), the
 *          Bypass rule for a model's explain in a reply, the browser preview's explain (src/bridge/mockDevelop.ts), and
 *          "prove the marks": its path parsing, summary, report rendering and the person-only rule; NTI-135: the
 *          change itself (hunks per symbol, line kinds) and the plain-English summaries (rendered as text, person only).
 * Security: checks that names and paths render as plain text (a planted <script> name is escaped, CWE-79), that
 *           snippets are cut (CWE-400), that a model's explain needs an open Bypass window (NIST AC-6), and that a
 *           range that looks like an option is refused (CWE-88).
 * Dependencies: node:test, node:assert, react and react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { ExplainChanges, ExplainOutline, ExplainSummary, ExplainSymbol, ProveReport } from "../src/bridge/develop-types";
import { mockDevelopAct, mockDevelopGet } from "../src/bridge/mockDevelop";
import {
  BYPASS_ACTIONS,
  changeWord,
  diffLineKind,
  hunksIn,
  EXPLAIN_MARKS,
  EXPLAIN_SNIPPET_LINES,
  explainCounts,
  explainSummary,
  parseDevelopBlocks,
  parseProvePaths,
  proveSummary,
  snippet,
  testLine,
  testRef,
  withAnswers,
  withWindowContext,
} from "../src/lib/develop";
import { ExplainResult, MergeRiskNote, ProveResult } from "../src/components/develop/DevelopExplain";

function sym(name: string, mark: ExplainSymbol["mark"], extra: Partial<ExplainSymbol> = {}): ExplainSymbol {
  return { handle: `shop/src/lib.rs:${name}`, path: "shop/src/lib.rs", name, kind: "fn", start: 1, end: 3, lines: 2, mark, tests: [], uses: [], explained: false, ...extra };
}

/** The shape `nexus explain --json` prints (claude-rust core explain_diff.rs), trimmed. */
function outline(extra: Partial<ExplainOutline> = {}): ExplainOutline {
  return {
    symbols: [
      sym("add_tax", "checked", { tests: ["shop/tests/tax.rs:adds_tax"], uses: ["shop/src/lib.rs:round_cents"] }),
      sym("round_cents", "reached", { start: 6, end: 8, lines: 3 }),
      sym("documented_alone", "assumed", { explained: true }),
      sym("lonely_helper", "unexplained"),
    ],
    order: ["shop/src/lib.rs"],
    other_files: [{ path: "README.md", kind: "docs", lines: 1 }],
    tests_changed: 1,
    cut: 0,
    ...extra,
  };
}

const read = async () => ({ ok: true as const, text: "" });

describe("explain words", () => {
  it("counts symbols and changed lines per mark and sums up in one line", () => {
    const c = explainCounts(outline());
    assert.deepEqual(c.checked, { symbols: 1, lines: 2 });
    assert.deepEqual(c.reached, { symbols: 1, lines: 3 });
    assert.equal(explainSummary(outline()), "4 changed symbols: 1 checked, 1 reached, 1 assumed, 1 unexplained; 1 test changed");
    assert.equal(explainSummary(outline({ symbols: [sym("x", "checked")], tests_changed: 0 })), "1 changed symbol: 1 checked, 0 reached, 0 assumed, 0 unexplained");
  });
  it("names the four marks in reading order", () => {
    assert.deepEqual(
      EXPLAIN_MARKS.map((m) => m.mark),
      ["checked", "reached", "assumed", "unexplained"],
    );
  });
  it("splits test references at the first single colon", () => {
    assert.deepEqual(testRef("shop/tests/tax.rs:adds_tax"), { path: "shop/tests/tax.rs", name: "adds_tax" });
    assert.deepEqual(testRef("crates/a/src/lib.rs:tests::works#2"), { path: "crates/a/src/lib.rs", name: "works" });
    assert.deepEqual(testRef("crates/a/tests/all.rs"), { path: "crates/a/tests/all.rs", name: null });
  });
  it("finds a test's line by plain search and cuts snippets", () => {
    const text = "use x;\n\n#[test]\nfn adds_tax() {\n    assert!(true);\n}\n";
    assert.equal(testLine(text, "adds_tax"), 4);
    assert.equal(testLine("def test_x():\n  pass\n", "test_x"), 1);
    assert.equal(testLine(text, "(.*)+$"), 1, "no pattern is built from the name");
    const s = snippet(text, 4, 6);
    assert.equal(s.text, "4  fn adds_tax() {\n5      assert!(true);\n6  }");
    const big = Array.from({ length: 500 }, (_, i) => `line ${i + 1}`).join("\n");
    const cut = snippet(big, 1, 500);
    assert.equal(cut.text.split("\n").length, EXPLAIN_SNIPPET_LINES);
    assert.equal(cut.cut, true);
  });
});

describe("explain outline card", () => {
  it("shows the legend, one table per file with marks and tests, and other files", () => {
    const html = renderToStaticMarkup(createElement(ExplainResult, { outline: outline(), untracked: true, wsId: "ws_1", read }));
    assert.ok(html.includes("4 changed symbols"));
    for (const w of ["Checked 1", "Reached 1", "Assumed 1", "Unexplained 1", "review these first"]) assert.ok(html.includes(w), w);
    assert.ok(html.includes('aria-label="Changes in shop/src/lib.rs"'));
    assert.ok(html.includes("adds_tax") && html.includes("round_cents"));
    assert.ok(html.includes("Other changed files (1)"));
    assert.ok(html.includes("git add -N FILE"));
  });
  it("renders names and paths as plain text", () => {
    const evil = outline({ symbols: [sym("<script>alert(1)</script>", "unexplained", { handle: "a.rs:<img src=x onerror=1>", path: "a.rs" })], order: ["a.rs"] });
    const html = renderToStaticMarkup(createElement(ExplainResult, { outline: evil, untracked: false, wsId: "ws_1", read }));
    assert.ok(!html.includes("<script>") && !html.includes("<img"), html);
    assert.ok(html.includes("&lt;img src=x"));
  });
  it("says when the shell's limits cut the outline", () => {
    const html = renderToStaticMarkup(createElement(ExplainResult, { outline: outline({ cut: 3 }), untracked: false, wsId: "ws_1", read }));
    assert.ok(html.includes("Outline cut: 3"));
  });
});

describe("explain from a reply and in the preview", () => {
  it("a model may ask for explain only in Bypass; the window fills in the folder and project", () => {
    assert.ok(BYPASS_ACTIONS.includes("explain"));
    const reply = '```nexus-develop\n[{"action":"explain","payload":{"range":"main..HEAD"}}]\n```';
    assert.equal(parseDevelopBlocks(reply).actions.length, 0, "refused outside Bypass");
    const p = parseDevelopBlocks(reply, true);
    assert.equal(p.actions.length, 1);
    assert.deepEqual(withWindowContext(p.actions[0], { workspaceId: "ws_1", projectId: "pj_1" }).payload, { range: "main..HEAD", workspaceId: "ws_1", projectId: "pj_1" });
  });
  it("the preview needs a folder, refuses option-like ranges and a model outside Bypass", () => {
    const g = mockDevelopGet();
    if (!g.ok) throw new Error("board");
    const pj = g.board.projects[0].id;
    assert.equal(mockDevelopAct("explain", { projectId: pj }, "person").ok, false);
    for (const bad of ["--output=/tmp/x", "a...b", "-x..HEAD", 7]) {
      assert.equal(mockDevelopAct("explain", { projectId: pj, workspaceId: "ws_1", range: bad }, "person").ok, false, String(bad));
    }
    assert.equal(mockDevelopAct("explain", { projectId: pj, workspaceId: "ws_1" }, "model").ok, false);
    const r = mockDevelopAct("explain", { projectId: pj, workspaceId: "ws_1", range: "main..HEAD" }, "person");
    assert.ok(r.ok && r.explain, JSON.stringify(r));
    assert.equal(r.explain.symbols[0].mark, "unexplained");
    assert.equal(r.untrackedHint, false);
  });
});

describe("prove the marks", () => {
  const report: ProveReport = {
    mutants: [
      { handle: "shop/src/lib.rs:add_tax", mark: "checked", result: "caught", seconds: 1.2 },
      { handle: "shop/src/lib.rs:round_cents", mark: "reached", result: "survived", seconds: 1.1 },
      { handle: "shop/src/lib.rs:<script>x</script>", mark: "unexplained", result: "no-build", seconds: 0.4 },
    ],
    by_mark: [
      { mark: "checked", run: 1, caught: 1 },
      { mark: "reached", run: 1, caught: 0 },
    ],
    checked_and_reached_caught_pct: 50,
  };
  it("sums up caught of run for checked and reached, and counts runs with no verdict", () => {
    assert.equal(proveSummary(report), "Tests caught 1 of 2 checked or reached functions (50%); 1 gave no verdict (did not build, timed out or had no body)");
    assert.equal(proveSummary({ mutants: [], by_mark: [], checked_and_reached_caught_pct: null }), "No checked or reached function ran");
  });
  it("splits folders and refuses absolute, upward, backslash and too many paths", () => {
    assert.deepEqual(parseProvePaths(" crates/a/, crates/b\nclaude-rust "), ["crates/a", "crates/b", "claude-rust"]);
    assert.deepEqual(parseProvePaths(""), []);
    for (const bad of ["/etc", "crates/../..", "a\\b", Array.from({ length: 9 }, (_, i) => `d${i}`).join(","), "x".repeat(301)]) {
      assert.equal(parseProvePaths(bad), null, bad);
    }
  });
  it("lists what no test caught, as plain text", () => {
    const html = renderToStaticMarkup(createElement(ProveResult, { report }));
    assert.ok(html.includes("Not caught (2)"));
    assert.ok(html.includes("1 of 1 caught") && html.includes("0 of 1 caught"));
    assert.ok(!html.includes("<script>") && html.includes("&lt;script&gt;"));
  });
  it("only the person can prove; the preview checks the payload and runs nothing", () => {
    assert.ok(!BYPASS_ACTIONS.includes("explainProve"));
    const reply = '```nexus-develop\n[{"action":"explainProve","payload":{"range":"main..HEAD","test":"true"}}]\n```';
    assert.equal(parseDevelopBlocks(reply, true).actions.length, 0, "refused even in Bypass");
    const ok = { workspaceId: "ws_1", range: "main..HEAD", test: "cargo test" };
    assert.equal(mockDevelopAct("explainProve", ok, "model").ok, false);
    for (const bad of [{ ...ok, range: "" }, { ...ok, test: "" }, { ...ok, test: "-x" }, { ...ok, sample: 21 }, { ...ok, paths: Array(9).fill("a") }]) {
      assert.equal(mockDevelopAct("explainProve", bad, "person").ok, false, JSON.stringify(bad));
    }
    const r = mockDevelopAct("explainProve", ok, "person");
    assert.ok(!r.ok && r.error.includes("desktop app"), JSON.stringify(r));
  });
});

describe("the change itself and plain-English summaries (NTI-135)", () => {
  const diff = "@@ -1,3 +1,4 @@\n pub fn add_tax(x: u32) -> u32 {\n-    x\n+    round_cents(x)\n+        + 1\n }\n@@ -10,2 +11,0 @@\n-fn gone() {}\n";
  it("picks the hunks touching a symbol's lines, like the shell", () => {
    assert.ok(hunksIn(diff, 1, 4).startsWith("@@ -1,3 +1,4 @@") && !hunksIn(diff, 1, 4).includes("gone"));
    assert.ok(hunksIn(diff, 11, 12).includes("fn gone"));
    assert.equal(hunksIn(diff, 40, 50), "");
    assert.deepEqual(["@@ -1 +1 @@", "+a", "-b", " c"].map(diffLineKind), ["hunk", "add", "del", "ctx"]);
    assert.equal(changeWord({ start: 1, end: 3, lines: 3 }), "new");
    assert.equal(changeWord({ start: 1, end: 9, lines: 2 }), "changed");
  });
  it("shows summaries and the diff as plain text next to the marks", () => {
    const changes: ExplainChanges = { files: [{ path: "shop/src/lib.rs", status: "changed", added: 2, removed: 1, text: diff.replace("+        + 1", "+<script>alert(1)</script>"), cut: false }], files_cut: 0 };
    const summary: ExplainSummary = {
      generated: "model qwen",
      overall: "Tax is rounded <b>now</b>.",
      files: [{ path: "shop/src/lib.rs", text: "Rounds tax before adding a cent.", symbols: [{ handle: "shop/src/lib.rs:add_tax", text: "Now calls round_cents." }], cut: false }],
      not_summarized: [["logo.png", "binary"]],
      dropped: 2,
      dropped_text: ["It also calls send_email().", "See NTI-999."],
      calls: 2,
      failed_calls: 0,
    };
    const html = renderToStaticMarkup(createElement(ExplainResult, { outline: outline(), untracked: false, wsId: "ws_1", read, changes, summary }));
    for (const t of ["What changed", "Written by model qwen", "Rounds tax before adding a cent.", "Now calls round_cents.", "2 sentence(s) were left out", "See NTI-999.", "logo.png (binary)", "Show the change (changed, +2 −1)"]) {
      assert.ok(html.includes(t), t);
    }
    assert.ok(!html.includes("<b>now</b>") && !html.includes("<script>"), "model and diff text are escaped");
    assert.ok(html.includes("dev-diff-add") && html.includes("dev-diff-del"));
  });
  it("summaries are the person's choice only; the preview checks the payload and returns an example", () => {
    assert.ok(!BYPASS_ACTIONS.includes("explainSummarize"));
    assert.equal(mockDevelopAct("explainSummarize", { workspaceId: "ws_1", model: "m" }, "model").ok, false);
    assert.equal(mockDevelopAct("explainSummarize", { workspaceId: "ws_1" }, "person").ok, false);
    assert.equal(mockDevelopAct("explainSummarize", { workspaceId: "ws_1", model: "a b" }, "person").ok, false);
    const r = mockDevelopAct("explainSummarize", { workspaceId: "ws_1", model: "qwen2.5:1.5b" }, "person");
    assert.ok(r.ok && r.summary?.generated.includes("preview"), JSON.stringify(r));
    const g = mockDevelopGet();
    if (!g.ok) throw new Error("board");
    const ex = mockDevelopAct("explain", { projectId: g.board.projects[0].id, workspaceId: "ws_1" }, "person");
    assert.ok(ex.ok && ex.changes?.files[0].text.startsWith("@@"), JSON.stringify(ex));
  });
});

describe("merge risk and plan questions (NTI-165)", () => {
  it("names the level, the reasons and the places as plain text", () => {
    const html = renderToStaticMarkup(
      createElement(MergeRiskNote, { risk: { level: "high", signals: [{ rule: "tests-removed", level: "high", why: "Tests were taken away.", places: ["tests/<b>x</b>\u202e.rs:4"], more: 2 }] } }),
    );
    assert.ok(html.includes("Tests were taken away.") && html.includes("and 2 more") && html.includes("high"));
    assert.ok(html.includes("tests/&lt;b&gt;x") && !html.includes("<b>x") && !html.includes("\u202e"));
  });
  it("says that low is no proof", () => {
    assert.ok(renderToStaticMarkup(createElement(MergeRiskNote, { risk: { level: "low", signals: [] } })).includes("not a proof"));
  });
  it("adds only answered questions to the plan", () => {
    assert.equal(withAnswers("As CSV.\n", ["Who?", "When?"], ["Admins ", " "]), "As CSV.\n\nDecided before the work started:\nQ: Who?\nA: Admins");
    assert.equal(withAnswers("", ["Who?"], ["Me"]), "Decided before the work started:\nQ: Who?\nA: Me");
    assert.equal(withAnswers("As CSV.\n", ["Who?"], [""]), "As CSV.\n");
  });
  it("a model cannot question a plan; the preview checks the card and the model name", () => {
    const g = mockDevelopGet();
    if (!g.ok) throw new Error("board");
    const item = g.board.items[0]!;
    assert.equal((mockDevelopAct("planQuestions", { id: item.id, model: "m" }, "model")).ok, false);
    assert.equal((mockDevelopAct("planQuestions", { id: "it_none", model: "m" })).ok, false);
    assert.equal((mockDevelopAct("planQuestions", { id: item.id, model: "a b" })).ok, false);
    assert.equal((mockDevelopAct("planQuestions", { id: item.id, model: "m" })).ok, true);
  });
});
