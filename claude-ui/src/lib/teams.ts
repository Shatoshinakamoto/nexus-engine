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
