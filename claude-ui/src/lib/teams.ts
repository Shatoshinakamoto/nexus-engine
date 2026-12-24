/**
 * File: claude-ui/src/lib/teams.ts
 * Purpose: Pure Mission Control / Teams projection helpers for Develop tab (DEV-ORCH-01, DEV-ORCH-02, DEV-ORCH-04).
 *          Projects local + P2P-dispatched subthreads, execution modes (Sequential / Parallel Rapid-Fire / Sync-Merge),
 *          and opt-in dynamic peer scaling (CCR-2, CCR-3).
 */

import type { CoordRoleRec, CoordStatus } from "../bridge/coord-types";
import type { DevBoard, DevThread } from "../bridge/develop-types";

export type ExecutionMode = "sequential" | "parallel" | "sync-merge";
export type PeerTier = "free" | "paid" | "auto";

export const EXECUTION_MODE_LABEL: Record<ExecutionMode, string> = {
  sequential: "Sequential (in-order)",
  parallel: "Parallel Rapid-Fire (out-of-order)",
  "sync-merge": "Sync & Merge (finalizer)",
};

export const EXECUTION_MODE_HINT: Record<ExecutionMode, string> = {
  sequential: "Subthreads run one after another in dependency order.",
  parallel: "Subthreads run concurrently across peers; completed diffs stage for final sync.",
  "sync-merge": "Dedicated finalizer thread reconciles all staged subthread diffs before workspace apply.",
};

export const PEER_TIER_LABEL: Record<PeerTier, string> = {
  free: "Free volunteer peers",
  paid: "Paid peers (budget-capped)",
  auto: "Auto (free first, paid within cap)",
};

export const MAX_DYNAMIC_PEER_CAP = 32;

export interface TeamSubthreadCard {
  threadId: string;
  title: string;
  role: "orchestrator" | "worker" | "sync";
  status: CoordStatus;
  model: string;
  peerLabel: string;
  tier: PeerTier | "local";
  waitingOn: string;
  progressPct: number;
  isMergeReady: boolean;
}

export interface MissionControlOptions {
  mode?: ExecutionMode;
  allowDynamicPeerScale?: boolean;
  peerTier?: PeerTier;
  peerCap?: number;
  manualPeerId?: string;
}

export interface MissionControlSnapshot {
  projectId: string;
  mode: ExecutionMode;
  allowDynamicPeerScale: boolean;
  peerTier: PeerTier;
  peerCap: number;
  orchestrator: TeamSubthreadCard | null;
  subthreads: TeamSubthreadCard[];
  activeCount: number;
  blockedCount: number;
  mergeReadyCount: number;
  pendingSync: boolean;
  modeSummary: string;
}

function clampPeerCap(raw: number | undefined): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return 4;
  return Math.max(1, Math.min(MAX_DYNAMIC_PEER_CAP, Math.trunc(raw)));
}

function progressFor(roleRec: CoordRoleRec | undefined, thread: DevThread): number {
  if (roleRec && roleRec.progress.length > 0) {
    const done = roleRec.progress.filter((p) => p.state === "done").length;
    return Math.round((done / roleRec.progress.length) * 100);
  }
  if (roleRec?.status === "done") return 100;
  if (thread.status === "done") return 100;
  return roleRec?.status === "working" ? 50 : 0;
}

function statusFor(roleRec: CoordRoleRec | undefined, thread: DevThread): CoordStatus {
  if (roleRec) return roleRec.status;
  return thread.status === "done" ? "done" : "waiting";
}

function toCard(
  thread: DevThread,
  roleRec: CoordRoleRec | undefined,
  roleKind: "orchestrator" | "worker" | "sync",
  opts: { allowDynamicPeerScale: boolean; peerTier: PeerTier; manualPeerId: string },
): TeamSubthreadCard {
  const status = statusFor(roleRec, thread);
  const progressPct = progressFor(roleRec, thread);
  const isRemotePeer = opts.allowDynamicPeerScale && roleKind === "worker";
  const peerLabel = opts.manualPeerId
    ? `Peer · ${opts.manualPeerId}`
    : isRemotePeer
      ? `P2P · ${opts.peerTier}`
      : "Local";
  return {
    threadId: thread.id,
    title: roleRec?.title || thread.title,
    role: roleKind,
    status,
    model: thread.model || "default",
    peerLabel,
    tier: isRemotePeer ? opts.peerTier : "local",
    waitingOn: roleRec?.waitingOn ?? "",
    progressPct,
    isMergeReady: roleKind !== "orchestrator" && (status === "done" || status === "review"),
  };
}

/**
 * Builds the Mission Control snapshot for one project from the Develop board and Coordinator roles.
 */
export function buildMissionControlSnapshot(
  board: DevBoard,
  roles: readonly CoordRoleRec[],
  projectId: string,
  opts: MissionControlOptions = {},
): MissionControlSnapshot {
  const mode: ExecutionMode = opts.mode ?? "sequential";
  const allowDynamicPeerScale = Boolean(opts.allowDynamicPeerScale);
  const peerTier: PeerTier = opts.peerTier ?? "free";
  const peerCap = clampPeerCap(opts.peerCap);
  const manualPeerId = (opts.manualPeerId ?? "").trim();

  const projectThreads = board.threads.filter((t) => t.projectId === projectId && t.status !== "archived");
  const roleByThread = new Map(roles.filter((r) => r.projectId === projectId).map((r) => [r.threadId, r]));

  const coordRole = roles.find((r) => r.projectId === projectId && r.role === "coordinator");
  const orchestratorThread =
    (coordRole ? projectThreads.find((t) => t.id === coordRole.threadId) : undefined) ??
    projectThreads.find((t) => !t.parentId && t.kind === "chat") ??
    null;

  const peerOpts = { allowDynamicPeerScale, peerTier, manualPeerId };
  const orchestrator = orchestratorThread
    ? toCard(orchestratorThread, roleByThread.get(orchestratorThread.id), "orchestrator", peerOpts)
    : null;

  const subthreads: TeamSubthreadCard[] = [];
  for (const t of projectThreads) {
    if (orchestratorThread && t.id === orchestratorThread.id) continue;
    const roleRec = roleByThread.get(t.id);
    const isSubthread = t.kind === "subagent" || t.kind === "swarm" || Boolean(t.parentId) || Boolean(roleRec);
    if (!isSubthread) continue;
    const isSync = /\b(sync|merge)\b/i.test(t.title) && roleRec?.role !== "coordinator";
    subthreads.push(toCard(t, roleRec, isSync ? "sync" : "worker", peerOpts));
  }

  const activeCount = subthreads.filter((s) => s.status === "working").length;
  const blockedCount = subthreads.filter((s) => s.status === "blocked").length;
  const mergeReadyCount = subthreads.filter((s) => s.isMergeReady).length;
  const pendingSync = mode !== "sequential" && mergeReadyCount > 0;

  const modeSummary =
    mode === "sequential"
      ? `${subthreads.length} subthread(s) · sequential execution`
      : mode === "parallel"
        ? `${activeCount} active · ${mergeReadyCount} ready for Sync & Merge`
        : `${mergeReadyCount}/${subthreads.length} staged for Sync & Merge finalizer`;

  return {
    projectId,
    mode,
    allowDynamicPeerScale,
    peerTier,
    peerCap,
    orchestrator,
    subthreads,
    activeCount,
    blockedCount,
    mergeReadyCount,
    pendingSync,
    modeSummary,
  };
}

export interface StagedSubthreadDiff {
  subthreadId: string;
  title: string;
  files?: string[];
  patch: string;
  approved: boolean;
}

export interface SyncConflictEntry {
  path: string;
  subthreadIds: string[];
}

export interface SyncMergeStage {
  staged: (StagedSubthreadDiff & { files: string[] })[];
  conflicts: SyncConflictEntry[];
  canApply: boolean;
  summary: string;
}

export function extractPatchFiles(patch: string): string[] {
  const seen = new Set<string>();
  for (const rawLine of patch.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith("diff --git ")) {
      const parts = line.split(/\s+/);
      const p = (parts[2] ?? "").replace(/^a\//, "");
      if (p) seen.add(p);
    } else if (line.startsWith("+++ b/")) {
      const p = line.slice("+++ b/".length).trim();
      if (p && p !== "/dev/null") seen.add(p);
    }
  }
  return Array.from(seen).sort();
}

/**
 * Stages parallel subthread diffs for Sync & Merge review. Nothing can be applied until
 * all staged diffs are conflict-free and explicitly approved by the user (DEV-ORCH-03).
 */
export function buildSyncMergeStage(diffs: readonly StagedSubthreadDiff[]): SyncMergeStage {
  const staged = diffs.map((d) => ({
    ...d,
    files: d.files && d.files.length > 0 ? Array.from(new Set(d.files)).sort() : extractPatchFiles(d.patch),
  }));

  const byFile = new Map<string, string[]>();
  for (const d of staged) {
    for (const f of d.files) {
      const list = byFile.get(f) ?? [];
      list.push(d.subthreadId);
      byFile.set(f, list);
    }
  }

  const conflicts: SyncConflictEntry[] = [];
  for (const [path, ids] of byFile.entries()) {
    const unique = Array.from(new Set(ids)).sort();
    if (unique.length > 1) {
      conflicts.push({ path, subthreadIds: unique });
    }
  }
  conflicts.sort((a, b) => a.path.localeCompare(b.path));

  const allApproved = staged.length > 0 && staged.every((s) => s.approved);
  const canApply = conflicts.length === 0 && allApproved;
  const summary =
    staged.length === 0
      ? "No staged subthread diffs yet."
      : conflicts.length > 0
        ? `${conflicts.length} file conflict(s) must be resolved before apply.`
        : allApproved
          ? `${staged.length} staged diff(s) approved and ready to apply.`
          : `${staged.filter((s) => s.approved).length}/${staged.length} staged diff(s) approved; approval required before apply.`;

  return { staged, conflicts, canApply, summary };
}

/**
 * DEV-ORCH-06: Non-blocking peer-drop handler. Marks subthreads assigned to dropped peers
 * as blocked so the UI updates deterministically without freezing.
 */
export function applyPeerDropEvents(
  snapshot: MissionControlSnapshot,
  droppedPeerIds: ReadonlySet<string>,
): MissionControlSnapshot {
  if (droppedPeerIds.size === 0) return snapshot;
  const subthreads = snapshot.subthreads.map((card) => {
    const peerKey = card.peerLabel.replace(/^Peer · /, "");
    if (!droppedPeerIds.has(card.peerLabel) && !droppedPeerIds.has(peerKey) && !droppedPeerIds.has(card.threadId)) {
      return card;
    }
    return {
      ...card,
      status: "blocked" as const,
      waitingOn: "Peer dropped — ready for reassign",
      isMergeReady: false,
    };
  });
  const activeCount = subthreads.filter((s) => s.status === "working").length;
  const blockedCount = subthreads.filter((s) => s.status === "blocked").length;
  const mergeReadyCount = subthreads.filter((s) => s.isMergeReady).length;
  return {
    ...snapshot,
    subthreads,
    activeCount,
    blockedCount,
    mergeReadyCount,
    pendingSync: snapshot.mode !== "sequential" && mergeReadyCount > 0,
  };
}

/**
 * DEV-ORCH-06: Bounded-backpressure async poller (never overlaps in-flight polls; safe on rejection).
 */
export function createBoundedPoller(fn: () => Promise<void>) {
  let inFlight = false;
  let disposed = false;
  let skippedTicks = 0;

  return {
    async tick(): Promise<boolean> {
      if (disposed || inFlight) {
        if (!disposed && inFlight) skippedTicks += 1;
        return false;
      }
      inFlight = true;
      try {
        await fn();
      } catch {
        // Non-blocking: UI stays responsive on transient peer/gateway errors.
      } finally {
        inFlight = false;
      }
      return true;
    },
    stats() {
      return { inFlight, disposed, skippedTicks };
    },
    dispose() {
      disposed = true;
    },
  };
}
