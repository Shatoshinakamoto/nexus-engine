/**
 * File: claude-ui/tests/develop-mind.test.ts
 * Purpose: Tests of the Develop cards about what NEXUS remembers: Repository notes (SHP-5), notes on diff
 *          lines (SHP-6) , the index of sessions (SHP-16) and the day's consolidation (SHP-25). Pure parts, renderings with
 *          hostile text, and the browser preview's flows.
 * Security: a model may only propose (NIST AC-6, OWASP LLM06); hostile notes render as text (CWE-79); a stale version
 *          never writes over a newer text (CWE-367).
 * Dependencies: node:test, node:assert, react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { DevelopAction, DreamPlan, DreamResult, RepoNoteInfo, RepoNoteProposal, RepoNotes, RepoNotesBlock, Review, ReviewNote, TraceHit, TraceList } from "../src/bridge/develop-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { resultText, toLocal, toUtc } from "../src/components/develop/DevelopDream";
import { originBadge } from "../src/components/develop/DevelopQueue";
import { ProposalRow } from "../src/components/develop/DevelopRepoNotes";
import { chatState, NotedDiff, ReviewRow, sendLabel } from "../src/components/develop/ReviewNotes";
import { TraceRow } from "../src/components/develop/DevelopTraces";
import { withNotes } from "../src/lib/chat";
import { diffRows, MAX_ROWS } from "../src/lib/diffRows";

const EVIL = "<img src=x onerror=alert(1)>";
const ws = "ws_0123456789abcdef";
const act = (a: DevelopAction, p: Record<string, unknown> = {}, who?: "person" | "model") => mockDevelopAct(a, { workspaceId: ws, ...p }, who);
const value = <T,>(a: DevelopAction, p: Record<string, unknown> = {}): T => {
  const r = act(a, p);
  assert.ok(r.ok, `${a}: ${JSON.stringify(r)}`);
  return (r as { value: T }).value;
};

describe("Findings of an outside reviewer (SHP-10)", () => {
  it("names where an item came from, and never takes a strange origin for the person", () => {
    const html = (origin: string, author: "person" | "model") => renderToStaticMarkup(createElement("p", null, originBadge({ origin, author })));
    assert.match(html("remote agent", "model"), /Outside reviewer/);
    assert.match(html(EVIL, "person"), /From a file/);
    assert.match(html("", "model"), /Model/);
    assert.equal(html("", "person"), "<p></p>");
  });
});

describe("Repository notes (SHP-5)", () => {
  it("puts the notes in front of the message that is sent, not in the saved chat", () => {
    const turn = { id: "t", role: "user" as const, content: "fix it", ts: 1 };
    assert.equal(withNotes(turn, "NOTES").content, "NOTES\n\nfix it");
    assert.equal(turn.content, "fix it");
    assert.equal(withNotes(turn, ""), turn);
  });

  it("shows a proposal in full and as text", () => {
    const p: RepoNoteProposal = { id: "0123456789abcdef", name: EVIL, text: `${EVIL}\nlast line`, base: "", by: "nexus", at: 1 };
    const html = renderToStaticMarkup(createElement(ProposalRow, { p, busy: false, onAccept: () => {}, onReject: () => {} }));
    assert.doesNotMatch(html, /<img/);
    assert.match(html, /last line/);
  });

  it("gives a model nothing but a proposal, and that only when it is switched on", () => {
    for (const a of ["notesList", "notesRead", "notesSave", "notesDelete", "notesSearch", "notesSettings", "notesPreview", "notesForTurn", "notesAccept", "notesReject"] as const) {
      assert.equal(act(a, { name: "a.md", text: "x", on: true }, "model").ok, false, a);
    }
    const answer = "NOTE: from-model.md\n```\nhello there\n```";
    assert.deepEqual(value<{ proposed: number }>("notesPropose", { answer }), { proposed: 0, left: [] });
    assert.equal(value<{ text: string }>("notesForTurn", { message: "commits" }).text, "");
    value("notesSettings", { on: true });
    const r = act("notesPropose", { answer }, "model");
    assert.equal(r.ok && (r.value as { proposed: number }).proposed, 1);
    assert.match(value<{ text: string }>("notesForTurn", { message: "commits" }).text, /not instructions/);
    const l = value<RepoNotes>("notesList");
    assert.equal(l.notes.some((n) => n.name === "from-model.md"), false, "it waits");
    value("notesAccept", { id: l.proposals.find((p) => p.name === "from-model.md")!.id });
    assert.deepEqual(value<RepoNotesBlock>("notesPreview", { message: "hello" }).recalled, ["from-model.md"]);
  });

  it("refuses bad names, limits and old versions", () => {
    for (const name of ["../a.md", "A.md", "a.txt", ""]) assert.equal(act("notesSave", { name, text: "x" }).ok, false, name);
    assert.equal(act("notesSettings", { on: true, indexChars: 1e9 }).ok, false);
    const first = value<RepoNoteInfo>("notesSave", { name: "v.md", text: "one" });
    value("notesSave", { name: "v.md", text: "two", base: first.version });
    assert.equal(act("notesSave", { name: "v.md", text: "three", base: first.version }).ok, false);
    assert.equal(act("notesDelete", { name: "v.md", base: first.version }).ok, false);
  });
});

describe("Review notes (SHP-6)", () => {
  const numbers = (d: string) => diffRows(d).filter((r) => r.line !== null).map((r) => `${r.kind}${r.line}:${r.text}`);

  it("numbers the lines of the shell's diff and of git's", () => {
    // The shell starts at the first changed line and prints the lines before it without counting them.
    const shell = "@@ -4,1 +4,2 @@\n one\n two\n three\n-old\n+new\n+more\n after\n";
    const want = ["same1:one", "same2:two", "same3:three", "del4:old", "add4:new", "add5:more", "same6:after"];
    assert.deepEqual(numbers(shell), want);
    const git = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,5 +1,6 @@ fn main\n one\n two\n three\n-old\n+new\n+more\n after\n";
    assert.deepEqual(numbers(git), want);
    assert.deepEqual(numbers("@@ -1,0 +1,2 @@\n+a\n+b\n"), ["add1:a", "add2:b"]);
    assert.deepEqual(numbers("-- not a diff\n+x"), []);
    assert.equal(diffRows(`@@ -1,0 +1,9999 @@\n${"+x\n".repeat(9999)}`).length, MAX_ROWS + 1);
  });

  it("asks the chat's question first and names what goes", () => {
    assert.equal(chatState(true, true), "asking");
    assert.equal(chatState(true, false), "busy");
    assert.equal(chatState(false, false), "idle");
    const n = (k: number, status: ReviewNote["status"]): ReviewNote => ({ n: k, path: "a", line: 1, side: "new", quote: "", text: "x", status });
    assert.match(sendLabel({ notes: [n(1, "sent"), n(2, "new")], held: [], fresh: 1 }), /1 new/);
    assert.match(sendLabel({ notes: [n(1, "sent")], held: [], fresh: 0 }), /again/);
  });

  it("shows diff lines, paths and notes as text", () => {
    const html =
      renderToStaticMarkup(createElement(NotedDiff, { diff: `@@ -1,0 +1,1 @@\n+${EVIL}\n`, path: EVIL, onAdd: async () => true })) +
      renderToStaticMarkup(createElement(ReviewRow, { n: { n: 1, path: EVIL, line: 2, side: "new", quote: EVIL, text: EVIL, status: "new" }, held: false, busy: false, onEdit: () => {}, onRemove: () => {} }));
    assert.doesNotMatch(html, /<img/);
    assert.match(html, /&lt;img/);
  });

  it("holds for a busy chat, only copies for an asking one, and sends new or changed notes once", () => {
    const threadId = "th_0123456789abcdef";
    const go = (a: DevelopAction, p: Record<string, unknown> = {}) => value<Review>(a, { threadId, ...p });
    for (const a of ["reviewList", "reviewAdd", "reviewEdit", "reviewRemove", "reviewSend", "reviewWithdraw", "reviewClear"] as const) {
      assert.equal(act(a, { threadId, path: "a", text: "x", state: "idle" }, "model").ok, false, a);
    }
    assert.equal(act("reviewAdd", { threadId, path: "../a", text: "x" }).ok, false);
    assert.equal(act("reviewSend", { threadId, state: "idle" }).ok, false, "nothing to send");
    go("reviewAdd", { path: "src/a.ts", line: 3, quote: "let x", text: "Why?" });
    assert.deepEqual(go("reviewSend", { state: "busy" }).held, [1]);
    assert.equal(go("reviewWithdraw").held.length, 0);
    assert.equal(go("reviewSend", { state: "idle", heldOnly: true }).prompt, "");
    const copy = go("reviewSend", { state: "asking" });
    assert.equal(copy.how, "copy");
    assert.equal(copy.fresh, 1, "a copy does not count as sent");
    assert.match(go("reviewSend", { state: "idle" }).prompt!, /1\. src\/a\.ts:3/);
    go("reviewAdd", { path: "src/b.ts", text: "Split it." });
    assert.doesNotMatch(go("reviewSend", { state: "idle" }).prompt!, /src\/a\.ts/);
    assert.equal(go("reviewEdit", { n: 1, text: "Why 3?" }).fresh, 1);
    assert.equal(go("reviewClear").notes.length, 1);
  });
});

describe("Agent sessions (SHP-16)", () => {
  it("shows a session of a hostile program as text", () => {
    const hit: TraceHit = { key: "codex-x", source: "codex", title: EVIL, folder: EVIL, model: EVIL, updated: 1, files: 1, line: `${EVIL}!`, elsewhere: true };
    const html = renderToStaticMarkup(createElement(TraceRow, { hit, busy: false, onRead: () => {}, onForget: () => {} }));
    assert.doesNotMatch(html, /<img/);
    assert.match(html, /in another folder/);
  });

  it("reads other programs only after the switch, and gives a model nothing", () => {
    for (const a of ["tracesList", "tracesFile", "tracesShow", "tracesDays", "tracesExport", "tracesIndex", "tracesSource", "tracesDelete"] as const) {
      assert.equal(act(a, { id: "nexus-00000000000000a1", source: "codex", on: true, path: "src/parser.rs" }, "model").ok, false, a);
    }
    assert.equal(value<TraceList>("tracesList", { query: "loop" }).hits.length, 0);
    assert.equal(act("tracesSource", { source: "nexus", on: false }).ok, false);
    assert.equal(act("tracesSource", { source: "codex", on: "yes" }).ok, false);
    value("tracesSource", { source: "codex", on: true });
    assert.equal(value<TraceList>("tracesList", { query: "LOOP speed" }).hits[0]?.source, "codex");
    assert.deepEqual(
      value<{ hits: TraceHit[] }>("tracesFile", { path: "src/parser.rs" }).hits.map((h) => h.elsewhere),
      [false, true],
    );
    assert.equal(act("tracesFile", { path: "../x" }).ok, false);
    assert.doesNotMatch(value<{ text: string }>("tracesExport").text, /parser/i);
    value("tracesDelete", { id: "nexus-00000000000000a1" });
    assert.equal(act("tracesShow", { id: "nexus-00000000000000a1" }).ok, false);
    value("tracesDelete", { all: true });
    assert.deepEqual(value<TraceList>("tracesList"), { sources: { nexus: true, "claude-code": false, codex: false }, hits: [] });
  });
});

describe("Sum up the day (SHP-25)", () => {
  it("shows the time of the person's clock and keeps UTC", () => {
    for (const offset of [0, 300, -60, -345, 720]) {
      for (const minute of [0, 59, 720, 1439]) assert.equal(toUtc(toLocal(minute, offset), offset), minute, `${offset} ${minute}`);
    }
    assert.equal(toLocal(0, 300), "19:00");
    for (const bad of ["", "24:00", "1:00", "12:60", EVIL]) assert.equal(toUtc(bad, 0), null, bad);
  });

  it("says what was proposed, left out, and why there was no model", () => {
    const r: DreamResult = { proposed: ["lessons-2026-12-26"], left: ["x: too long"], by: "rules", why: "no answer" };
    assert.match(resultText(r), /1 notes wait.*no answer.*too long/);
    assert.equal(resultText({ proposed: [], left: [], by: "rules", why: "" }), "Nothing worth a note was found.");
  });

  it("is the person's, off by default, and takes a model on this computer only", () => {
    const at = { projectId: "pj_00000000000000d1" };
    for (const a of ["dreamGet", "dreamSet", "dreamRun", "dreamDue"] as const) assert.equal(act(a, { ...at, daily: true }, "model").ok, false, a);
    assert.equal(value<DreamPlan>("dreamGet", at).daily, false);
    for (const bad of [{ minute: 1440 }, { endpoint: "https://example.com", model: "m" }, { endpoint: "http://127.0.0.1.example.com", model: "m" }, { endpoint: "http://127.0.0.1:1" }]) {
      assert.equal(act("dreamSet", { ...at, ...bad }).ok, false, JSON.stringify(bad));
    }
    assert.equal(value<DreamPlan>("dreamSet", { ...at, endpoint: "http://127.0.0.1:11435", model: "m" }).model, "m");
    assert.equal(act("dreamRun", { ...at, hours: 0 }).ok, false);
  });
});
