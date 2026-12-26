/**
 * File: claude-ui/src/lib/teams.ts
 * Purpose: Reads one Develop project's board and coordinator notes as an overview for Develop > Teams: the main chat,
 *          its subthreads, who works, waits or is blocked, and which are finished (DEV-ORCH-01, DEV-ORCH-02).
 * Inputs / outputs: board and coordinator records in, plain objects for the page out. Nothing is started or sent here.
 * Security: every label states only what the records say. A subthread is a chat in this app; it is shown as sent to
 *           another service only when its model is on a saved Connection (CWE-451 misrepresentation of information).
 *           Peers, budgets and file conflicts are not shown, because nothing in the app knows them yet.
 * Dependencies: bridge record types, `parseRemoteModel` (lib/develop.ts).
 */

import type { CoordRoleRec, CoordStatus } from "../bridge/coord-types";
import type { DevBoard, DevThread } from "../bridge/develop-types";
import { parseRemoteModel } from "./develop";

export interface TeamSubthreadCard {
  threadId: string;
  title: string;
  role: "orchestrator" | "worker" | "sync";
  status: CoordStatus;
  model: string;
  /** What answers the chat: the engine on this computer, or a saved Connection by its id. */
  where: string;
  waitingOn: string;
  /** Finished steps in percent, or null when the chat keeps no list of steps. */
  progressPct: number | null;
  /** Marked done or ready for review. It says nothing about files the chat changed. */
  isFinished: boolean;
}

export interface MissionControlSnapshot {
  projectId: string;
  orchestrator: TeamSubthreadCard | null;
  subthreads: TeamSubthreadCard[];
  activeCount: number;
  blockedCount: number;
  finishedCount: number;
  summary: string;
}

/**
 * SECURITY: names the saved Connection that gets the chat's text (CWE-451). Any other model runs through the engine on
 * this computer; the label does not say "local", because an engine such as Ollama can also offer cloud models.
 */
function whereFor(model: string): string {
  const remote = parseRemoteModel(model);
  return remote ? `Connection: ${remote.connectionId}` : "This computer's engine";
}

/** Finished steps of the chat's own list in percent; null when it keeps no list (a guess would look measured). */
function progressFor(roleRec: CoordRoleRec | undefined, thread: DevThread): number | null {
  if (roleRec && roleRec.progress.length > 0) {
    const done = roleRec.progress.filter((p) => p.state === "done").length;
    return Math.round((done / roleRec.progress.length) * 100);
  }
  if (roleRec?.status === "done") return 100;
  if (thread.status === "done") return 100;
  return null;
}

function statusFor(roleRec: CoordRoleRec | undefined, thread: DevThread): CoordStatus {
  if (roleRec) return roleRec.status;
  return thread.status === "done" ? "done" : "waiting";
}

function toCard(
  thread: DevThread,
  roleRec: CoordRoleRec | undefined,
  roleKind: "orchestrator" | "worker" | "sync",
): TeamSubthreadCard {
  const status = statusFor(roleRec, thread);
  const progressPct = progressFor(roleRec, thread);
  return {
    threadId: thread.id,
    title: roleRec?.title || thread.title,
    role: roleKind,
    status,
    model: thread.model || "default",
    where: whereFor(thread.model || ""),
    waitingOn: roleRec?.waitingOn ?? "",
    progressPct,
    isFinished: roleKind !== "orchestrator" && (status === "done" || status === "review"),
  };
}

/**
 * Builds the Mission Control snapshot for one project from the Develop board and Coordinator roles.
 */
export function buildMissionControlSnapshot(
  board: DevBoard,
  roles: readonly CoordRoleRec[],
  projectId: string,
): MissionControlSnapshot {
  const projectThreads = board.threads.filter((t) => t.projectId === projectId && t.status !== "archived");
  const roleByThread = new Map(roles.filter((r) => r.projectId === projectId).map((r) => [r.threadId, r]));

  const coordRole = roles.find((r) => r.projectId === projectId && r.role === "coordinator");
  const orchestratorThread =
    (coordRole ? projectThreads.find((t) => t.id === coordRole.threadId) : undefined) ??
    projectThreads.find((t) => !t.parentId && t.kind === "chat") ??
    null;

  const orchestrator = orchestratorThread
    ? toCard(orchestratorThread, roleByThread.get(orchestratorThread.id), "orchestrator")
    : null;

  const subthreads: TeamSubthreadCard[] = [];
  for (const t of projectThreads) {
    if (orchestratorThread && t.id === orchestratorThread.id) continue;
    const roleRec = roleByThread.get(t.id);
    const isSubthread = t.kind === "subagent" || t.kind === "swarm" || Boolean(t.parentId) || Boolean(roleRec);
    if (!isSubthread) continue;
    const isSync = /\b(sync|merge)\b/i.test(t.title) && roleRec?.role !== "coordinator";
    subthreads.push(toCard(t, roleRec, isSync ? "sync" : "worker"));
  }

  const activeCount = subthreads.filter((s) => s.status === "working").length;
  const blockedCount = subthreads.filter((s) => s.status === "blocked").length;
  const finishedCount = subthreads.filter((s) => s.isFinished).length;

  return {
    projectId,
    orchestrator,
    subthreads,
    activeCount,
    blockedCount,
    finishedCount,
    summary: `${subthreads.length} subthread${subthreads.length === 1 ? "" : "s"} · ${activeCount} working · ${blockedCount} blocked · ${finishedCount} finished`,
  };
}

/** The words put in the message box of a new merge chat: names the finished chats, so nothing is left to guess. */
export function mergeChatPrompt(finished: readonly Pick<TeamSubthreadCard, "title">[]): string {
  const names = finished.map((s) => `- ${s.title.replace(/\s+/g, " ").slice(0, 200)}`).join("\n");
  return `These subthreads are finished:\n${names}\n\nCompare the files each one changed, name every file that more than one of them changed, and propose one combined change for me to check. Do not apply anything before I say so.`;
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
