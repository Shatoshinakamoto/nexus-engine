/**
 * File: claude-ui/tests/develop-mind.test.ts
 * Purpose: Tests of the Develop cards about what NEXUS remembers: Repository notes (SHP-5). Pure parts, renderings with
 *          hostile text, and the browser preview's flows.
 * Security: a model may only propose (NIST AC-6, OWASP LLM06); hostile notes render as text (CWE-79); a stale version
 *          never writes over a newer text (CWE-367).
 * Dependencies: node:test, node:assert, react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { DevelopAction, RepoNoteInfo, RepoNoteProposal, RepoNotes, RepoNotesBlock } from "../src/bridge/develop-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { ProposalRow } from "../src/components/develop/DevelopRepoNotes";
import { withNotes } from "../src/lib/chat";

const EVIL = "<img src=x onerror=alert(1)>";
const ws = "ws_0123456789abcdef";
const act = (a: DevelopAction, p: Record<string, unknown> = {}, who?: "person" | "model") => mockDevelopAct(a, { workspaceId: ws, ...p }, who);
const value = <T,>(a: DevelopAction, p: Record<string, unknown> = {}): T => {
  const r = act(a, p);
  assert.ok(r.ok, `${a}: ${JSON.stringify(r)}`);
  return (r as { value: T }).value;
};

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
