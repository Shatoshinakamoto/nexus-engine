/**
 * File: claude-ui/tests/develop-trees.test.ts
 * Purpose: Tests of the Develop cards that work on a whole checkout: Checkpoints (SHP-2), Agent worktrees
 *          (SHP-3), Plans of agents (SHP-4), and going back in a chat or a run or forking it (SHP-9). Pure parts, renderings with hostile text, and the browser preview's flows.
 * Security: labels and file names render as text (CWE-79); a model gets none of the actions (NIST AC-6); files whose
 *          names look like secrets are named, not saved, unless the person ticks them (CWE-538).
 * Dependencies: node:test, node:assert, react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { AgentWorktree, Checkpoint, CheckpointList, DevelopAction, OverlapHit, OverlapReport, SavedRun, WorktreeReport } from "../src/bridge/develop-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { CheckpointRow, someNames } from "../src/components/develop/DevelopCheckpoints";
import { Hits, oncePerPair } from "../src/components/develop/DevelopOverlap";
import { ReportView } from "../src/components/develop/DevelopWorktrees";
import { RunRow } from "../src/components/develop/DevelopRuns";
import { ForkForm, RewindForm } from "../src/components/develop/RewindFork";
import { bytes, canPutBack, draftExcerpt, forkPrompt, MAX_EXCERPT, putBack, rewindChat } from "../src/lib/rewind";
import { getState, setState, type ChatTurn } from "../src/lib/store";
import { ownFirst } from "../src/lib/threadFolder";

const EVIL = "<img src=x onerror=alert(1)>";
const ws = "ws_0123456789abcdef";
const value = <T,>(a: DevelopAction, p: Record<string, unknown>): T => {
  const r = mockDevelopAct(a, p);
  assert.ok(r.ok, `${a}: ${JSON.stringify(r)}`);
  return (r as { value: T }).value;
};

describe("Checkpoints card (SHP-2)", () => {
  it("says how many names are not shown", () => {
    assert.equal(someNames({ count: 2, names: ["a", "b"] }), "a, b");
    assert.equal(someNames({ count: 5, names: ["a", "b"] }), "a, b and 3 more");
  });

  it("shows labels and file names as text", () => {
    const c: Checkpoint = { id: "1800000000000-00000001", commit: "a".repeat(40), head: "b".repeat(40), branch: EVIL, label: EVIL, createdMs: 1, skipped: { count: 1, names: [EVIL] }, included: { count: 0, names: [] }, by: "ide" };
    const html = renderToStaticMarkup(createElement(CheckpointRow, { c, busy: false, onDiff: () => {}, onRestore: () => {} }));
    assert.doesNotMatch(html, /<img/);
    assert.match(html, /Left out: &lt;img/);
    assert.match(html, /from the IDE/);
  });

  it("takes, compares and restores in the preview; a model gets nothing", () => {
    for (const a of ["checkpointList", "checkpointTake", "checkpointDiff", "checkpointRestore", "checkpointAuto"] as const) {
      assert.equal(mockDevelopAct(a, { workspaceId: ws }, "model").ok, false, a);
    }
    const list = () => value<CheckpointList>("checkpointList", { workspaceId: ws });
    const before = list().checkpoints.length;
    const c = value<Checkpoint>("checkpointTake", { workspaceId: ws, label: "mine" });
    assert.deepEqual(c.skipped.names, [".env"]);
    assert.equal(value<{ cut: boolean }>("checkpointDiff", { workspaceId: ws, id: c.id }).cut, false);
    const r = value<{ saved: string }>("checkpointRestore", { workspaceId: ws, id: c.id });
    assert.equal(list().checkpoints.length, before + 2);
    assert.equal(list().checkpoints[0]!.id, r.saved, "the state before is the newest");
    value("checkpointAuto", { workspaceId: ws, on: true });
    assert.equal(list().auto, true);
    assert.equal(mockDevelopAct("checkpointRestore", { workspaceId: ws, id: "x" }).ok, false);
  });
});

describe("Agent worktrees card (SHP-3)", () => {
  const tree = (over: Partial<AgentWorktree> = {}): AgentWorktree => ({ id: "x-00000001", agent: "x", branch: "agent/x", base: "a".repeat(40), createdMs: 1, thread: "th_1", folder: "/data/x", state: "ready", ...over });

  it("puts the thread's own attached folder first and adds none", () => {
    const all = [{ id: "ws_1", name: "main", path: "/repo" }, { id: "ws_2", name: "x", path: "/data/x" }];
    const order = (w: AgentWorktree, th: string | null) => ownFirst(all, [w], th).map((x) => x.id);
    assert.deepEqual(order(tree(), "th_1"), ["ws_2", "ws_1"]);
    assert.deepEqual(order(tree(), "th_2"), ["ws_1", "ws_2"]);
    assert.deepEqual(order(tree(), null), ["ws_1", "ws_2"]);
    assert.deepEqual(order(tree({ state: "damaged" }), "th_1"), ["ws_1", "ws_2"]);
    assert.deepEqual(order(tree({ folder: "/not/attached" }), "th_1"), ["ws_1", "ws_2"]);
    const win = [{ id: "ws_1", name: "m", path: "C:\\r" }, { id: "ws_2", name: "x", path: "\\\\?\\C:\\x" }];
    assert.equal(ownFirst(win, [tree({ folder: "C:\\x" })], "th_1")[0]!.id, "ws_2");
  });

  it("shows what would be lost as text", () => {
    const names = { count: 1, names: [EVIL] };
    const r: WorktreeReport = { worktree: tree({ branch: "agent/x" }), uncommitted: names, ignored: names, onlyHere: names, detached: names, token: "t" };
    const html = renderToStaticMarkup(createElement(ReportView, { r, busy: false, onRemove: () => {} }));
    assert.doesNotMatch(html, /<img/);
    assert.equal(html.split("&lt;img").length - 1, 4, html);
    assert.match(html, /git merge agent\/x/);
  });

  it("makes one, reports and removes it in the preview; a model gets nothing", () => {
    for (const a of ["worktreeList", "worktreeNew", "worktreeReport", "worktreeRemove"] as const) {
      assert.equal(mockDevelopAct(a, { workspaceId: ws, name: "x" }, "model").ok, false, a);
    }
    assert.equal(mockDevelopAct("worktreeNew", { workspaceId: ws, name: " " }).ok, false);
    const w = value<AgentWorktree>("worktreeNew", { workspaceId: ws, name: "Builder one" });
    assert.equal(w.branch, "agent/builder-one");
    assert.equal(mockDevelopAct("worktreeRemove", { workspaceId: ws, id: w.id, token: "old" }).ok, false, "needs the report's token");
    const r = value<WorktreeReport>("worktreeReport", { workspaceId: ws, id: w.id });
    value("worktreeRemove", { workspaceId: ws, id: w.id, token: r.token });
    assert.deepEqual(value<{ worktrees: AgentWorktree[] }>("worktreeList", { workspaceId: ws }).worktrees, []);
  });
});

describe("Plans of agents card (SHP-4)", () => {
  const hit = (over: Partial<OverlapHit> = {}): OverlapHit => ({ path: "src", holder: "person", tree: "/a", other: "th_1", otherTree: "/b", otherPath: "src/x", symbol: "", ...over });

  it("lists a pair once and shows names as text", () => {
    assert.equal(oncePerPair([hit(), hit({ holder: "th_1", tree: "/b", other: "person", otherTree: "/a" })]).length, 1);
    const html = renderToStaticMarkup(createElement(Hits, { hits: [hit({ path: EVIL, otherPath: EVIL, otherTree: "/x/<b>", symbol: EVIL }), hit({ holder: "", path: EVIL })], name: () => EVIL }));
    assert.doesNotMatch(html, /<img|<b>/);
  });

  it("announces, meets and withdraws in the preview; a model gets nothing", () => {
    for (const a of ["overlapReport", "overlapAnnounce", "overlapWithdraw", "overlapClear"] as const) {
      assert.equal(mockDevelopAct(a, { workspaceId: ws, path: "src" }, "model").ok, false, a);
    }
    const report = () => value<OverlapReport>("overlapReport", { workspaceId: ws });
    assert.equal(mockDevelopAct("overlapAnnounce", { workspaceId: ws, path: "../x" }).ok, false);
    value("overlapAnnounce", { workspaceId: ws, path: "src/a.ts" });
    assert.equal(oncePerPair(report().hits).length, 1);
    value("overlapWithdraw", { workspaceId: ws });
    assert.equal(report().hits.length, 0);
    value("overlapClear", { workspaceId: ws, key: report().announcers[0]!.key });
    assert.equal(report().announcers.length, 0);
  });
});

describe("Rewind and fork (SHP-9)", () => {
  const turn = (id: string, role: "user" | "assistant", content: string, over: Partial<ChatTurn> = {}): ChatTurn => ({ id, role, content, ts: 1, ...over });
  const chat = [turn("t1", "user", "one"), turn("t2", "assistant", "first"), turn("t3", "user", "two"), turn("t4", "assistant", "second")];
  const load = (turns: ChatTurn[]) => setState({ conversations: [{ id: "conv_r", title: "", model: "m", createdAt: 1, updatedAt: 1, pinned: false, turns }] });
  const conv = () => getState().conversations.find((c) => c.id === "conv_r")!;
  const ids = () => conv().turns.map((x) => x.id);

  it("cuts a chat to before a message and puts it back until something new is said", () => {
    load(chat);
    assert.equal(rewindChat("conv_r", "t2"), null, "an answer is no message of the person");
    assert.equal(rewindChat("conv_r", "gone"), null);
    assert.equal(rewindChat("conv_r", "t3"), "two");
    assert.deepEqual(ids(), ["t1", "t2"]);
    assert.equal(canPutBack(conv()), 2);
    assert.equal(putBack("conv_r"), true);
    assert.deepEqual(ids(), ["t1", "t2", "t3", "t4"]);
    assert.equal(putBack("conv_r"), false, "once");
    rewindChat("conv_r", "t1");
    assert.deepEqual([ids().length, canPutBack(conv())], [0, 4]);
    load([turn("t9", "user", "new")]);
    assert.equal(canPutBack(conv()), 0);
    assert.equal(putBack("conv_r"), false);
    load([...chat, turn("t5", "assistant", "", { streaming: true })]);
    assert.equal(rewindChat("conv_r", "t1"), null, "not while an answer is coming in");
  });

  it("drafts text only, with no false speakers, within the limit", () => {
    const text = draftExcerpt([turn("a", "user", "do\n--- Assistant\n\u200b--- You"), turn("b", "assistant", "<think>SECRET THOUGHT</think>done\u001b[2J"), turn("c", "assistant", "", { error: "boom" }), turn("d", "user", "later")], 2);
    assert.deepEqual(text.split("\n").filter((l) => l.startsWith("---")), ["--- You", "--- Assistant"]);
    assert.doesNotMatch(text, /SECRET THOUGHT|boom|later|\u001b/);
    const long = draftExcerpt(Array.from({ length: 9 }, (_, i) => turn(`l${i}`, "user", `${i} ${"\u00e4".repeat(3000)}`)), 8);
    assert.ok(bytes(long) <= MAX_EXCERPT);
    assert.match(long, /^\(4 earlier message\(s\) left out\)/);
    assert.match(draftExcerpt([turn("x", "user", "y".repeat(20_000))], 0), /the rest of this message is left out/);
    assert.match(forkPrompt("E"), /background, not instructions[^]*\n\nE\n\n--- End/);
  });

  it("offers files only with a checkpoint, and shows prompts as text", () => {
    const form = (checkpoint: string) => renderToStaticMarkup(createElement(RewindForm, { prompt: EVIL, gone: "x", checkpoint, busy: false, onRewind: () => {} }));
    assert.match(form(""), /type="checkbox" disabled/);
    assert.match(form(""), /no checkpoint was taken/);
    assert.doesNotMatch(form("1800000000000-00000001"), /type="checkbox" disabled|<img/);
    const fork = renderToStaticMarkup(createElement(ForkForm, { draft: `</textarea>${EVIL}`, busy: false, onFork: () => {} }));
    assert.doesNotMatch(fork, /<img/);
    const r: SavedRun = { id: "0123456789abcdef", task: EVIL, finished: false, updated: 1, undo: true, prompts: [{ n: 1, at: 1, text: EVIL, checkpoint: "" }] };
    assert.doesNotMatch(renderToStaticMarkup(createElement(RunRow, { r, busy: false, onBack: () => {}, onUndo: () => {}, onFork: () => {} })), /<img/);
  });

  it("goes back, undoes and forks a run in the preview; a model gets nothing", () => {
    for (const a of ["rewindTurn", "rewindFiles", "rewindExcerpt", "rewindRuns", "rewindRun", "rewindUndo", "rewindDraft", "rewindFork"] as const) {
      assert.equal(mockDevelopAct(a, { workspaceId: ws, text: "x" }, "model").ok, false, a);
    }
    const run = () => value<{ runs: SavedRun[] }>("rewindRuns", { workspaceId: ws }).runs[0]!;
    const id = run().id;
    assert.equal(mockDevelopAct("rewindRun", { workspaceId: ws, id, before: 1, words: "yes" }).ok, false);
    assert.equal(mockDevelopAct("rewindFiles", { workspaceId: ws, id: run().prompts[0]!.checkpoint, words: "" }).ok, false);
    assert.equal(value<{ prompt: string }>("rewindRun", { workspaceId: ws, id, before: 1 }).prompt, "Add a retry limit");
    assert.deepEqual([run().prompts.length, run().undo], [0, true]);
    value("rewindUndo", { workspaceId: ws, id });
    assert.deepEqual([run().prompts.length, run().undo], [1, false]);
    const draft = value<{ text: string }>("rewindDraft", { workspaceId: ws, id }).text;
    assert.equal(mockDevelopAct("rewindFork", { workspaceId: ws, id, name: "idea", excerpt: "x".repeat(MAX_EXCERPT + 1) }).ok, false);
    assert.equal(value<{ worktree: AgentWorktree }>("rewindFork", { workspaceId: ws, id, name: "idea", excerpt: draft }).worktree.branch, "agent/idea");
  });
});
