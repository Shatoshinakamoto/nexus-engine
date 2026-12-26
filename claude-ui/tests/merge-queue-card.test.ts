/**
 * File: claude-ui/tests/merge-queue-card.test.ts
 * Purpose: Tests of the Develop "Merge queue" card (SHP-24) and of the live refresh it uses (SHP-13): the card's pure
 *          parts, a rendering with hostile text, the browser preview's flow, and the follower of `eventsWait`.
 * Security: offered titles and output render as text (CWE-79), no sandbox is promised where there is none (CWE-451), a
 *          model gets none of the actions (NIST AC-6), a shell that answers at once cannot make the page spin (CWE-834).
 * Dependencies: node:test, node:assert, react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { DevelopActResult, DevEvent, MergeQueue, MergeQueues, QueueOffer } from "../src/bridge/develop-types";
import { mockDevelopAct, mockDevelopGet } from "../src/bridge/mockDevelop";
import { guardText, Offer, queueState } from "../src/components/develop/DevelopMergeQueue";
import { followEvents, needsBoard } from "../src/lib/developEvents";

const offer = (id: string, state: QueueOffer["state"], target = "main"): QueueOffer => ({ id, threadId: "", title: id, commit: "a".repeat(40), target, state, reason: "", files: [], tail: "", at: 1, updatedAt: 1 });
const ev = (store: DevEvent["store"]): DevEvent => ({ seq: 1, store, action: "x", project: "", who: "person", ids: [] });

describe("Merge queue card (SHP-24)", () => {
  it("sorts offers and offers a run per branch", () => {
    const q = { offers: [offer("c", "ready", "dev"), offer("b", "returned"), offer("a", "waiting")] } as unknown as MergeQueue;
    const s = queueState(q);
    assert.deepEqual(s.open.map((o) => o.id), ["a", "c"], "oldest first");
    assert.deepEqual(s.closed.map((o) => o.id), ["b"]);
    assert.deepEqual(s.targets, ["main", "dev"], "a ready group can be tested again after its branch moved");
    assert.equal(s.testing, false);
    assert.equal(queueState({ offers: [offer("a", "testing")] } as unknown as MergeQueue).testing, true);
  });

  it("shows offered text as text", () => {
    const evil = "<img src=x onerror=alert(1)>";
    const o = { ...offer("a", "returned"), title: evil, files: [evil], tail: evil };
    const html = renderToStaticMarkup(createElement(Offer, { o, name: evil, busy: false }));
    assert.doesNotMatch(html, /<img/);
    assert.equal(html.split("&lt;img").length - 1 >= 4, true, html);
    assert.doesNotMatch(html, /Withdraw/, "a finished offer has no button");
  });

  it("never promises a sandbox that is not there", () => {
    assert.match(guardText(false, false), /No sandbox.*use the network/);
    assert.match(guardText(true, false), /without network/);
    assert.doesNotMatch(guardText(true, true), /without network/);
  });

  it("runs, returns the breaker and lands in the preview; a model gets nothing", () => {
    const got = mockDevelopGet();
    assert.ok(got.ok);
    const board = got.ok ? got.board : null;
    const pj = board!.projects[0]!.id;
    for (const a of ["eventsWait", "mergeQueueList", "mergeQueueRun", "mergeQueueLand", "mergeQueueWithdraw"] as const) {
      assert.equal(mockDevelopAct(a, { projectId: pj }, "model").ok, false, a);
    }
    const list = () => (mockDevelopAct("mergeQueueList", { projectId: pj }) as { value: MergeQueues }).value.queues[0]!;
    const key = list().key;
    const add = mockDevelopAct("checkAdd", { projectId: pj, name: "unit", argv: ["true"] }) as { value: { id: string } };
    assert.equal(mockDevelopAct("mergeQueueRun", { key, checkId: add.value.id }).ok, false, "not approved");
    assert.equal(mockDevelopAct("checkApprove", { id: add.value.id }).ok, true);
    assert.equal(mockDevelopAct("mergeQueueLand", { key, target: "main" }).ok, false, "nothing tested");
    assert.equal(mockDevelopAct("mergeQueueRun", { key, checkId: add.value.id }).ok, true);
    assert.deepEqual(list().offers.map((o) => o.state), ["returned", "ready"]);
    const landed = mockDevelopAct("mergeQueueLand", { key, target: "main" }) as { value: { push: string } };
    assert.match(landed.value.push, /push origin/);
    assert.equal(list().futures.length, 0);
  });
});

describe("Live refresh (SHP-13)", () => {
  const answer = (cursor: string, events: DevEvent[], reset = false): DevelopActResult => ({ ok: true, value: { cursor, reset, more: false, events } });

  it("passes the cursor on, reports changes and stops", async () => {
    const asked: (string | undefined)[] = [];
    const seen: number[] = [];
    let stop = () => {};
    await new Promise<void>((done) => {
      stop = followEvents(
        async (p) => {
          asked.push(p.after);
          if (asked.length === 1) return answer("i:1", [ev("board")]);
          if (asked.length === 2) return answer("j:0", [], true);
          done();
          return new Promise<DevelopActResult>(() => {});
        },
        (e) => void seen.push(e.length),
      );
    });
    stop();
    assert.deepEqual(asked, [undefined, "i:1", "j:0"]);
    assert.deepEqual(seen, [1, 0], "a reset asks for a full read");
    assert.deepEqual([needsBoard([]), needsBoard([ev("coord")]), needsBoard([ev("coord"), ev("board")])], [true, false, true]);
  });

  it("pauses when the shell answers at once or fails, longer each time", async () => {
    const slept: number[] = [];
    let calls = 0;
    await new Promise<void>((done) => {
      const stop = followEvents(
        async () => {
          calls += 1;
          if (calls === 1) return answer("i:1", []);
          if (calls === 2) throw new Error("gone");
          return { ok: false, error: "x", code: "E_BAD_REQUEST" } as DevelopActResult;
        },
        () => {
          throw new Error("a failing refresh must not end the loop");
        },
        async (ms) => {
          slept.push(ms);
          if (slept.length === 7) {
            stop();
            done();
          }
        },
      );
    });
    assert.deepEqual(slept, [1_000, 5_000, 10_000, 20_000, 40_000, 60_000, 60_000]);
  });
});
