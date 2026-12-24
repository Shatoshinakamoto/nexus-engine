/**
 * File: claude-ui/tests/teams.test.ts
 * Purpose: Unit tests for Develop Teams / Mission Control helpers (DEV-ORCH-01, DEV-ORCH-02, DEV-ORCH-04).
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { CoordRoleRec } from "../src/bridge/coord-types";
import type { DevBoard } from "../src/bridge/develop-types";
import {
  applyPeerDropEvents,
  buildMissionControlSnapshot,
  buildSyncMergeStage,
  createBoundedPoller,
  MAX_DYNAMIC_PEER_CAP,
} from "../src/lib/teams";
import {
  dynamicPeerScalingEnabled,
  dynamicPeerTier,
  setDynamicPeerScalingEnabled,
  setDynamicPeerTier,
} from "../src/lib/layoutPrefs";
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

describe("buildMissionControlSnapshot (DEV-ORCH-01/02/04)", () => {
  it("projects orchestrator + subthreads with default sequential mode and dynamic scaling off", () => {
    const snap = buildMissionControlSnapshot(sampleBoard, sampleRoles, "pj_1");
    assert.equal(snap.orchestrator?.threadId, "th_orch");
    assert.equal(snap.orchestrator?.role, "orchestrator");
    assert.equal(snap.subthreads.length, 2);
    assert.equal(snap.activeCount, 1);
    assert.equal(snap.mergeReadyCount, 1);
    assert.equal(snap.mode, "sequential");
    assert.equal(snap.pendingSync, false);
    assert.equal(snap.allowDynamicPeerScale, false);
    assert.equal(snap.subthreads[0]?.peerLabel, "Local");
  });

  it("marks pendingSync in parallel and sync-merge modes when subthreads are ready", () => {
    const parallel = buildMissionControlSnapshot(sampleBoard, sampleRoles, "pj_1", {
      mode: "parallel",
      allowDynamicPeerScale: true,
      peerTier: "paid",
      peerCap: 99,
    });
    assert.equal(parallel.pendingSync, true);
    assert.equal(parallel.peerCap, MAX_DYNAMIC_PEER_CAP);
    assert.equal(parallel.subthreads[0]?.peerLabel, "P2P · paid");

    const syncMerge = buildMissionControlSnapshot(sampleBoard, sampleRoles, "pj_1", { mode: "sync-merge" });
    assert.equal(syncMerge.pendingSync, true);
    assert.match(syncMerge.modeSummary, /Sync & Merge finalizer/);
  });

  it("filters subagent/swarm threads and keeps their parent orchestrator in railThreads for the teams section", () => {
    const listed = railThreads(sampleBoard, "pj_1", "teams", "", false);
    assert.deepEqual(
      listed.map((t) => t.id),
      ["th_orch", "th_w1", "th_w2"],
    );
  });
});

describe("buildSyncMergeStage (DEV-ORCH-03)", () => {
  it("blocks apply when unapproved or conflicting, and allows apply only when clean and approved", () => {
    const unapproved = buildSyncMergeStage([
      { subthreadId: "s1", title: "Sub 1", patch: "diff --git a/a.ts b/a.ts", approved: false },
      { subthreadId: "s2", title: "Sub 2", patch: "diff --git a/b.ts b/b.ts", approved: true },
    ]);
    assert.equal(unapproved.canApply, false);

    const conflicting = buildSyncMergeStage([
      { subthreadId: "s1", title: "Sub 1", patch: "diff --git a/shared.ts b/shared.ts", approved: true },
      { subthreadId: "s2", title: "Sub 2", patch: "diff --git a/shared.ts b/shared.ts", approved: true },
    ]);
    assert.equal(conflicting.canApply, false);
    assert.equal(conflicting.conflicts.length, 1);
    assert.equal(conflicting.conflicts[0]?.path, "shared.ts");

    const ready = buildSyncMergeStage([
      { subthreadId: "s1", title: "Sub 1", patch: "diff --git a/a.ts b/a.ts", approved: true },
      { subthreadId: "s2", title: "Sub 2", patch: "diff --git a/b.ts b/b.ts", approved: true },
    ]);
    assert.equal(ready.canApply, true);
    assert.equal(ready.conflicts.length, 0);
  });

  it("persists DEV-ORCH-04 dynamic peer scaling off by default and tier free by default", () => {
    assert.equal(dynamicPeerScalingEnabled(), false);
    assert.equal(dynamicPeerTier(), "free");
    const store = new Map<string, string>();
    const prevWindow = (globalThis as Record<string, unknown>).window;
    (globalThis as Record<string, unknown>).window = {
      localStorage: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => store.set(k, v),
      },
    };
    try {
      assert.equal(dynamicPeerScalingEnabled(), false);
      assert.equal(dynamicPeerTier(), "free");
      setDynamicPeerScalingEnabled(true);
      setDynamicPeerTier("auto");
      assert.equal(dynamicPeerScalingEnabled(), true);
      assert.equal(dynamicPeerTier(), "auto");
      setDynamicPeerScalingEnabled(false);
      setDynamicPeerTier("free");
      assert.equal(dynamicPeerScalingEnabled(), false);
      assert.equal(dynamicPeerTier(), "free");
    } finally {
      if (prevWindow === undefined) {
        delete (globalThis as Record<string, unknown>).window;
      } else {
        (globalThis as Record<string, unknown>).window = prevWindow;
      }
    }
  });
});

describe("DEV-ORCH-06 non-blocking peer drop and bounded poller", () => {
  it("marks dropped-peer subthreads blocked and enforces bounded poll backpressure", async () => {
    const snap = buildMissionControlSnapshot(sampleBoard, sampleRoles, "pj_1", {
      allowDynamicPeerScale: true,
      peerTier: "paid",
    });
    const afterDrop = applyPeerDropEvents(snap, new Set(["th_w1"]));
    assert.equal(afterDrop.blockedCount, 1);
    assert.equal(afterDrop.activeCount, 0);
    assert.match(afterDrop.subthreads[0]?.waitingOn ?? "", /Peer dropped/);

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
