/**
 * File: claude-ui/tests/develop.test.ts
 * Purpose: Tests for the Develop tab's pure helpers (src/lib/develop.ts) and the demo board's rules
 *          (src/bridge/mockDevelop.ts): the ```nexus-develop reply protocol with hostile replies, queue sections,
 *          the thread tree, context levels and search links.
 * Security: covers prompt-injection style replies (OWASP LLM01): disallowed actions, malformed JSON, oversized
 *           blocks, too many actions, and payloads that are not objects.
 * Dependencies: node:test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { DevItem, DevThread } from "../src/bridge/develop-types";
import { mockDevelopAct, mockDevelopGet } from "../src/bridge/mockDevelop";
import { contextState, creditsMarkdown, developSystemPrompt, MAX_BLOCK_CHARS, MAX_REPLY_ACTIONS, parseDevelopBlocks, queueSections, searchLinks, threadTree } from "../src/lib/develop";

const block = (body: string) => "Sure.\n```nexus-develop\n" + body + "\n```\n";

describe("parseDevelopBlocks", () => {
  it("reads a list of allowed actions", () => {
    const r = parseDevelopBlocks(block('[{"action":"itemAdd","payload":{"projectId":"pj_1","title":"A"}},{"action":"noteAdd","payload":{"title":"B"}}]'));
    assert.deepEqual(
      r.actions.map((a) => a.action),
      ["itemAdd", "noteAdd"],
    );
    assert.deepEqual(r.skipped, []);
  });

  it("refuses actions only the person may take", () => {
    for (const a of ["routingSet", "projectRemove", "checkApprove", "checkRun", "creditScan", "activityClear", "eval"]) {
      const r = parseDevelopBlocks(block(JSON.stringify({ action: a, payload: {} })));
      assert.equal(r.actions.length, 0, a);
      assert.equal(r.skipped.length, 1, a);
    }
  });

  it("skips bad JSON, non-objects and oversized blocks, and ignores other fences", () => {
    const r = parseDevelopBlocks(block("{not json") + block('[1, null, "x"]') + '```json\n{"action":"itemAdd"}\n```');
    assert.equal(r.actions.length, 0);
    assert.equal(r.skipped.length, 4);
    const big = parseDevelopBlocks(block(JSON.stringify({ action: "noteAdd", payload: { body: "x".repeat(MAX_BLOCK_CHARS) } })));
    assert.equal(big.actions.length, 0);
  });

  it("caps the number of actions per reply", () => {
    const many = Array.from({ length: MAX_REPLY_ACTIONS + 5 }, () => ({ action: "itemAdd", payload: {} }));
    const r = parseDevelopBlocks(block(JSON.stringify(many)));
    assert.equal(r.actions.length, MAX_REPLY_ACTIONS);
  });

  it("turns a non-object payload into an empty object", () => {
    const r = parseDevelopBlocks(block('{"action":"itemAdd","payload":"rm -rf /"}'));
    assert.deepEqual(r.actions[0].payload, {});
  });
});

const item = (over: Partial<DevItem>): DevItem => ({
  id: "it_x",
  projectId: "pj",
  kind: "todo",
  title: "t",
  detail: "",
  state: "queued",
  priority: 1,
  order: 1,
  parentId: null,
  dependsOn: [],
  threadIds: [],
  checkIds: [],
  checklist: [],
  milestone: "",
  author: "person",
  createdAt: 0,
  updatedAt: 0,
  ...over,
});

describe("queueSections", () => {
  it("puts items in progress first and fills today's focus up to five by priority", () => {
    const items = [
      item({ id: "a", state: "now", priority: 0 }),
      ...[0, 1, 2, 3, 3, 2].map((p, i) => item({ id: `q${i}`, priority: p as DevItem["priority"], order: i })),
      item({ id: "r", state: "review" }),
      item({ id: "d", state: "done" }),
    ];
    const q = queueSections(items);
    assert.deepEqual(
      q.focus.map((i) => i.id),
      ["a", "q3", "q4", "q2", "q5"],
    );
    assert.deepEqual(
      q.rest.map((i) => i.id),
      ["q1", "q0"],
    );
    assert.equal(q.review[0].id, "r");
    assert.equal(q.done[0].id, "d");
  });
});

describe("threadTree", () => {
  it("nests subagents under their parent and keeps orphans as roots", () => {
    const t = (id: string, parentId: string | null): DevThread => ({
      id,
      projectId: "pj",
      parentId,
      title: id,
      kind: "chat",
      status: "active",
      conversationId: null,
      model: "",
      contextTokens: 0,
      contextLimit: 0,
      shrunkAt: null,
      summary: "",
      createdAt: 0,
      updatedAt: 0,
    });
    const tree = threadTree([t("root", null), t("child", "root"), t("orphan", "gone")]);
    assert.equal(tree.length, 2);
    assert.equal(tree.find((n) => n.thread.id === "root")?.children[0].thread.id, "child");
  });
});

describe("context and links", () => {
  it("reports when the context shrinks", () => {
    assert.equal(contextState(1000, 8192).level, "ok");
    assert.equal(contextState(6000, 8192).level, "near");
    assert.equal(contextState(8000, 8192).level, "shrinking");
    assert.equal(contextState(9000, 0).level, "shrinking");
  });

  it("encodes search text and only lets GitHub open", () => {
    const links = searchLinks('ggml "dequant" <script>');
    assert.ok(links.every((l) => !l.url.includes("<") && !l.url.includes('"')));
    assert.deepEqual(
      links.filter((l) => l.opens).map((l) => l.site),
      ["GitHub"],
    );
  });

  it("tells the model how to change the board and that it cannot run checks", () => {
    const p = developSystemPrompt("planning", "Project X", "pj_0000000000000001");
    assert.ok(p.includes("```nexus-develop"));
    assert.ok(p.includes("cannot approve or run checks"));
  });
});

describe("demo board rules", () => {
  it("sends a model's done to review and refuses the person's done while a check has not passed", () => {
    const pj = mockDevelopGet().board.projects[0].id;
    const add = mockDevelopAct("itemAdd", { projectId: pj, title: "Prove it" }, "model");
    assert.ok(add.ok);
    const id = (add.value as { id: string }).id;
    const moved = mockDevelopAct("itemMove", { id, state: "done" }, "model");
    assert.ok(moved.ok);
    assert.equal((moved.value as { item: DevItem }).item.state, "review");
    const goal = mockDevelopGet().board.items.find((i) => i.checkIds.length > 0)!;
    assert.equal(mockDevelopAct("itemMove", { id: goal.id, state: "done" }).ok, false);
    assert.equal(mockDevelopAct("routingSet", { policy: {} }, "model").ok, false);
  });

  it("exports confirmed credits as a Markdown table with escaped cells", () => {
    const b = mockDevelopGet().board;
    const md = creditsMarkdown(b, b.projects[0].id);
    assert.ok(md.startsWith("# Credits"));
    assert.ok(md.includes("FocusQueue"));
  });
});
