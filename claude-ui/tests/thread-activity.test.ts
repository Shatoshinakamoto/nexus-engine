/**
 * File: claude-ui/tests/thread-activity.test.ts
 * Purpose: Tests for NTI-38 (Bionic-style project view): the Develop rail's running spinner and unread dot
 *          (src/lib/thread-activity.ts, ActivityMark and DevelopRail) and the chat footer's role words.
 * Security: the marks read only ids and flags; a planted script title in the rail renders as text (CWE-79).
 * Dependencies: node:test, node:assert, react and react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { mockDevelopGet } from "../src/bridge/mockDevelop";
import { setState, type Conversation } from "../src/lib/store";
import { footerRole, lastAnswerId, markLabel, threadMarks, type ActivityConversation } from "../src/lib/thread-activity";
import DevelopRail, { ActivityMark } from "../src/components/develop/DevelopRail";

const conv = (id: string, turns: ActivityConversation["turns"]): ActivityConversation => ({ id, turns });
const threads = [
  { id: "th_a", conversationId: "c_a" },
  { id: "th_b", conversationId: "c_b" },
  { id: "th_c", conversationId: null },
];

describe("threadMarks", () => {
  it("counts what is there at first sight as read", () => {
    const convs = [conv("c_a", [{ id: "u1", role: "user" }, { id: "a1", role: "assistant" }]), conv("c_b", [])];
    const r = threadMarks(threads, convs, new Map(), null);
    assert.deepEqual(r.marks.get("th_a"), { running: false, unread: false });
    assert.deepEqual(r.marks.get("th_b"), { running: false, unread: false });
    assert.equal(r.marks.has("th_c"), false, "no conversation, no mark");
    assert.equal(r.seen.get("th_a"), "a1");
  });

  it("shows a spinner while answering and a dot once a background answer is done", () => {
    const first = threadMarks(threads, [conv("c_a", [{ id: "a1", role: "assistant" }])], new Map(), "th_b");
    const running = threadMarks(threads, [conv("c_a", [{ id: "a1", role: "assistant" }, { id: "a2", role: "assistant", streaming: true }])], first.seen, "th_b");
    assert.deepEqual(running.marks.get("th_a"), { running: true, unread: false });
    assert.equal(markLabel(running.marks.get("th_a")), "Answering");
    const done = threadMarks(threads, [conv("c_a", [{ id: "a1", role: "assistant" }, { id: "a2", role: "assistant" }])], running.seen, "th_b");
    assert.deepEqual(done.marks.get("th_a"), { running: false, unread: true });
    assert.equal(markLabel(done.marks.get("th_a")), "New answer");
    // Opening the thread reads it; it stays read after leaving it again.
    const opened = threadMarks(threads, [conv("c_a", [{ id: "a1", role: "assistant" }, { id: "a2", role: "assistant" }])], done.seen, "th_a");
    assert.equal(opened.marks.get("th_a")?.unread, false);
    const left = threadMarks(threads, [conv("c_a", [{ id: "a1", role: "assistant" }, { id: "a2", role: "assistant" }])], opened.seen, "th_b");
    assert.equal(left.marks.get("th_a")?.unread, false);
  });

  it("marks a chat whose answer waits for the person, also while it is open", () => {
    const convs = [conv("c_a", [{ id: "a1", role: "assistant" }]), conv("c_b", [])];
    const r = threadMarks(threads, convs, new Map(), "th_a", new Set(["th_a"]));
    assert.equal(markLabel(r.marks.get("th_a")), "Waits for your decision");
    assert.match(renderToStaticMarkup(createElement(ActivityMark, { mark: r.marks.get("th_a") })), /aria-label="Waits for your decision"/);
    assert.equal(r.marks.get("th_b")?.waiting, undefined);
    assert.equal(markLabel({ running: true, unread: false, waiting: true }), "Answering", "a running answer comes first");
  });

  it("does not count an error as a new answer, and never changes the map it was given", () => {
    const seen = new Map([["th_a", "a1"]]);
    const r = threadMarks(threads, [conv("c_a", [{ id: "a1", role: "assistant" }, { id: "a2", role: "assistant", error: "boom" }])], seen, null);
    assert.equal(r.marks.get("th_a")?.unread, false);
    assert.equal(lastAnswerId(conv("x", [{ id: "e", role: "assistant", error: "x" }])), null);
    assert.deepEqual([...seen], [["th_a", "a1"]]);
  });
});

describe("footer role and marks", () => {
  it("adds the coordinator role to the thread kind", () => {
    assert.equal(footerRole("Chat", null), "Chat");
    assert.equal(footerRole("Planning", "coordinator"), "Planning · coordinator");
    assert.equal(footerRole("Subagent", "worker"), "Subagent · worker");
    assert.equal(footerRole("Chat", "<img>"), "Chat", "unknown roles are not shown");
  });

  it("renders a spinner, a dot, or nothing", () => {
    assert.ok(renderToStaticMarkup(createElement(ActivityMark, { mark: { running: true, unread: false } })).includes('aria-label="Answering"'));
    assert.ok(renderToStaticMarkup(createElement(ActivityMark, { mark: { running: false, unread: true } })).includes('aria-label="New answer"'));
    assert.equal(renderToStaticMarkup(createElement(ActivityMark, { mark: { running: false, unread: false } })), "");
  });

  it("the rail shows a spinner for a chat whose model is answering", () => {
    const g = mockDevelopGet();
    if (!g.ok) throw new Error("board");
    const board = structuredClone(g.board);
    const pj = board.projects[0].id;
    const t = board.threads.find((x) => x.projectId === pj && x.status !== "archived");
    if (!t) throw new Error("no thread");
    t.conversationId = "conv_nti38";
    t.title = "<script>alert(1)</script>";
    const c = { id: "conv_nti38", title: "x", model: "m", createdAt: 1, updatedAt: 1, turns: [{ id: "a1", role: "assistant", content: "", ts: 1, streaming: true }] } as unknown as Conversation;
    setState({ conversations: [c] });
    const html = renderToStaticMarkup(
      createElement(DevelopRail, {
        board,
        projectId: pj,
        section: "chats",
        selectedThread: null,
        openProject: () => {},
        openThread: () => {},
        openSection: () => {},
        newChat: () => {},
        star: () => {},
      }),
    );
    setState({ conversations: [] });
    assert.ok(html.includes('aria-label="Answering"'), html);
    assert.ok(!html.includes("<script>") && html.includes("&lt;script&gt;"));
  });
});
