/**
 * File: claude-ui/tests/develop-converge.test.ts
 * Purpose: Tests for the Develop board's "Converge with the code" card (NTI-82): the summary and change-size words
 *          (src/lib/develop.ts), the report rendering (DevelopConverge.tsx), the Bypass rules for a model's converge
 *          in a reply, and the browser preview's converge (src/bridge/mockDevelop.ts).
 * Security: checks that report text renders as plain text (a planted <script> title is escaped, CWE-79), that a
 *           model's converge needs an open Bypass window (NIST AC-6) and that non-boolean options are refused (CWE-20).
 * Dependencies: node:test, node:assert, react and react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { ConvergeReport } from "../src/bridge/develop-types";
import { mockDevelopAct, mockDevelopGet } from "../src/bridge/mockDevelop";
import { ACCEPTANCE_HELP, BYPASS_ACTIONS, convergeSummary, laneLabel, parseDevelopBlocks, withWindowContext } from "../src/lib/develop";
import { ConvergeResult } from "../src/components/develop/DevelopConverge";

/** The gate fixture's report shape (claude-rust core tests/nti82_converge.rs), trimmed. */
function report(extra: Partial<ConvergeReport> = {}): ConvergeReport {
  return {
    projectId: "pj_0123456789abcdef",
    checked: 12,
    built: ["Cart", "Add items", "Discounts", "Checkout", "Retries", "Usage guide", "CI"].map((t, i) => ({ id: `it_${i}`, title: t, state: "done", lines: 1, openLeft: null })),
    left: [
      { id: "it_r", title: "Refunds", state: "done", missing: [{ line: "file: src/refunds.rs", why: "file not found" }], added: "it_n1", alreadyListed: null },
      { id: "it_c", title: "Coupons", state: "queued", missing: [{ line: "test: applies_coupon", why: "no test with this name" }], added: null, alreadyListed: "it_o" },
    ],
    unchecked: [
      { id: "it_p", title: "Polish the look", state: "triage" },
      { id: "it_q", title: "Outside", state: "queued" },
    ],
    added: 1,
    lane: "full",
    size: { items: 2, files: 1 },
    filesRead: 7,
    codeNotRead: 0,
    truncated: false,
    dryRun: false,
    ...extra,
  };
}

describe("converge words", () => {
  it("sums up a report in one line", () => {
    assert.equal(convergeSummary(report()), "12 checked: 7 built, 2 left (1 added), 2 without acceptance lines");
    assert.equal(convergeSummary(report({ dryRun: true, unchecked: [] })), "12 checked: 7 built, 2 left (dry run, nothing added)");
  });
  it("names the change size in plain words", () => {
    assert.equal(laneLabel("none"), "Nothing left to build");
    assert.match(laneLabel("fast"), /^Small change/);
    assert.match(laneLabel("full"), /^Larger change/);
  });
  it("shows the same grammar the shell reads", () => {
    assert.deepEqual(
      ACCEPTANCE_HELP.map((l) => l.split(":")[0]),
      ["file", "symbol", "test", "text", "check"],
    );
  });
});

describe("converge report card", () => {
  it("lists left items with their missing lines, and built and unchecked items", () => {
    const html = renderToStaticMarkup(createElement(ConvergeResult, { report: report() }));
    assert.ok(html.includes("Left to build (2)"));
    assert.ok(html.includes("file: src/refunds.rs") && html.includes("(file not found)"));
    assert.ok(html.includes("added to Triage") && html.includes("already listed"));
    assert.ok(html.includes("Built (7)") && html.includes("Without acceptance lines (2)"));
    assert.ok(html.includes("Larger change"));
  });
  it("renders titles and lines as plain text", () => {
    const evil = report({ left: [{ id: "it_x", title: "<script>alert(1)</script>", state: "now", missing: [{ line: "file: <img src=x onerror=1>", why: "file not found" }], added: null, alreadyListed: null }] });
    const html = renderToStaticMarkup(createElement(ConvergeResult, { report: evil }));
    assert.ok(!html.includes("<script>") && !html.includes("<img"), html);
    assert.ok(html.includes("&lt;script&gt;"));
  });
  it("says when the folder was too large to read in full", () => {
    const html = renderToStaticMarkup(createElement(ConvergeResult, { report: report({ truncated: true, codeNotRead: 2 }) }));
    assert.ok(html.includes("only part was read"));
    assert.ok(html.includes("2 code file(s) over 1 MiB or not text were not read"));
  });
});

describe("converge from a reply and in the preview", () => {
  it("a model may ask for converge only in Bypass; the window fills in the folder and project", () => {
    assert.ok(BYPASS_ACTIONS.includes("converge"));
    const reply = '```nexus-develop\n[{"action":"converge","payload":{"dryRun":true}}]\n```';
    assert.equal(parseDevelopBlocks(reply).actions.length, 0, "refused outside Bypass");
    const p = parseDevelopBlocks(reply, true);
    assert.equal(p.actions.length, 1);
    assert.deepEqual(withWindowContext(p.actions[0], { workspaceId: "ws_1", projectId: "pj_1" }).payload, { dryRun: true, workspaceId: "ws_1", projectId: "pj_1" });
  });
  it("the preview needs a folder, refuses non-boolean options and a model outside Bypass, and adds nothing", () => {
    const g = mockDevelopGet();
    if (!g.ok) throw new Error("board");
    const pj = g.board.projects[0].id;
    const before = g.board.items.length;
    assert.equal(mockDevelopAct("converge", { projectId: pj }, "person").ok, false);
    assert.equal(mockDevelopAct("converge", { projectId: pj, workspaceId: "ws_1", dryRun: "yes" }, "person").ok, false);
    assert.equal(mockDevelopAct("converge", { projectId: pj, workspaceId: "ws_1" }, "model").ok, false);
    const r = mockDevelopAct("converge", { projectId: pj, workspaceId: "ws_1" }, "person");
    assert.ok(r.ok && r.converge, JSON.stringify(r));
    assert.equal(r.converge.added, 0);
    assert.equal(r.converge.checked, r.converge.built.length + r.converge.unchecked.length);
    assert.equal(mockDevelopGet().board.items.length, before);
  });
});
