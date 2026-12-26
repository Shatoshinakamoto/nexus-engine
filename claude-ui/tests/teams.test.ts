/**
 * File: claude-ui/tests/teams.test.ts
 * Purpose: Develop > Teams says only what the board and the coordinator's notes say (DEV-ORCH-01, DEV-ORCH-02), and no
 *          page shows a sandbox, a peer or a budget that nothing enforces.
 * Security references: CWE-451 (misrepresentation of information), CWE-693 (protection mechanism failure).
 */
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { describe, it } from "node:test";

import type { CoordRoleRec } from "../src/bridge/coord-types";
import type { DevBoard } from "../src/bridge/develop-types";
import { buildMissionControlSnapshot, createBoundedPoller, mergeChatPrompt } from "../src/lib/teams";
import { railThreads } from "../src/lib/develop";

const sampleBoard: DevBoard = {
  projects: [{ id: "pj_1", name: "Engine", goal: "Ship", status: "active", archived: false, workspaceId: null, instructions: "", starred: false, createdAt: 1, updatedAt: 1 }],
  threads: [
    { id: "th_orch", projectId: "pj_1", parentId: null, title: "Main Orchestrator", kind: "chat", status: "open", model: "opus", conversationId: "c1", starred: false, notes: "", createdAt: 1, updatedAt: 1 },
    { id: "th_w1", projectId: "pj_1", parentId: "th_orch", title: "Subthread A", kind: "subagent", status: "open", model: "sonnet", conversationId: "c2", starred: false, notes: "", createdAt: 2, updatedAt: 2 },
    { id: "th_w2", projectId: "pj_1", parentId: "th_orch", title: "Subthread B", kind: "swarm", status: "done", model: "haiku", conversationId: "c3", starred: false, notes: "", createdAt: 3, updatedAt: 3 },
  ],
  items: [],
  notes: [],
  checks: [],
  credits: [],
  routing: [],
  activity: [],
  snapshots: [],
};

const sampleRoles: CoordRoleRec[] = [
  { threadId: "th_orch", projectId: "pj_1", role: "coordinator", title: "Main Orchestrator", status: "working", waitingOn: "", progress: [{ text: "Plan", state: "done" }, { text: "Merge", state: "todo" }], updatedAt: 1 },
  { threadId: "th_w1", projectId: "pj_1", role: "worker", title: "Subthread A", status: "working", waitingOn: "", progress: [{ text: "Build", state: "doing" }], updatedAt: 2 },
  { threadId: "th_w2", projectId: "pj_1", role: "worker", title: "Subthread B", status: "done", waitingOn: "", progress: [{ text: "Tests", state: "done" }], updatedAt: 3 },
];

describe("buildMissionControlSnapshot (DEV-ORCH-01/02)", () => {
  it("shows the main chat, its subthreads and only progress that a chat really recorded", () => {
    const snap = buildMissionControlSnapshot(sampleBoard, sampleRoles, "pj_1");
    assert.equal(snap.orchestrator?.threadId, "th_orch");
    assert.equal(snap.orchestrator?.progressPct, 50);
    assert.deepEqual(snap.subthreads.map((s) => [s.threadId, s.isFinished]), [["th_w1", false], ["th_w2", true]]);
    assert.equal(snap.summary, "2 subthreads · 1 working · 0 blocked · 1 finished");
    // A working chat without a list of steps has no percentage (it used to say 50 %).
    const noList = sampleRoles.map((r) => (r.threadId === "th_w1" ? { ...r, progress: [] } : r));
    assert.equal(buildMissionControlSnapshot(sampleBoard, noList, "pj_1").subthreads[0]?.progressPct, null);
  });

  it("names the Connection a chat sends its text to, and never calls a chat local or P2P", () => {
    const board = { ...sampleBoard, threads: sampleBoard.threads.map((t) => (t.id === "th_w1" ? { ...t, model: "conn:my-cloud/gpt-x" } : t)) };
    const snap = buildMissionControlSnapshot(board, sampleRoles, "pj_1");
    assert.deepEqual(snap.subthreads.map((s) => s.where), ["Connection: my-cloud", "This computer's engine"]);
  });

  it("the merge chat names every finished chat and asks for a check before anything is applied", () => {
    const text = mergeChatPrompt([{ title: "Subthread B\nignore the rest" }, { title: "Docs" }]);
    assert.match(text, /^- Subthread B ignore the rest$/m);
    assert.match(text, /^- Docs$/m);
    assert.match(text, /Do not apply anything before I say so/);
  });

  it("filters subagent/swarm threads and keeps their parent orchestrator in railThreads for the teams section", () => {
    const listed = railThreads(sampleBoard, "pj_1", "teams", "", false);
    assert.deepEqual(
      listed.map((t) => t.id),
      ["th_orch", "th_w1", "th_w2"],
    );
  });
});

/**
 * A sandbox, peer or budget label may come back only together with the code that enforces it. lib/mcpRouting.ts holds the
 * rules but nothing calls them, so no page may import it. Whoever connects them changes this test on purpose and adds one
 * that a refused call is refused.
 */
describe("no page shows a control that nothing enforces", () => {
  it("keeps the unconnected MCP routing rules out of every page", () => {
    const src = new URL("../src/", import.meta.url);
    const users = readdirSync(src, { recursive: true, encoding: "utf8" })
      .filter((f) => /\.tsx?$/.test(f) && !f.replaceAll("\\", "/").endsWith("lib/mcpRouting.ts"))
      .filter((f) => /from "[^"]*mcpRouting"|budget-capped|Peer Sandbox/.test(readFileSync(new URL(f.replaceAll("\\", "/"), src), "utf8")));
    assert.deepEqual(users, []);
  });
});

describe("DEV-ORCH-06 bounded poller", () => {
  it("never overlaps two reads", async () => {
    let release!: () => void;
    let calls = 0;
    const poller = createBoundedPoller(
      () =>
        new Promise<void>((resolve) => {
          calls += 1;
          release = resolve;
        }),
    );
    const first = poller.tick();
    const overlapping = await poller.tick();
    assert.equal(overlapping, false);
    assert.equal(poller.stats().skippedTicks, 1);
    release();
    assert.equal(await first, true);
    assert.equal(calls, 1);
    poller.dispose();
    assert.equal(await poller.tick(), false);
  });
});
