/**
 * File: claude-ui/src/lib/teams.ts
 * Purpose: Reads one Develop project's board and coordinator notes as an overview for Develop > Teams: the main chat,
 *          its subthreads, who works, waits or is blocked, and which are finished (DEV-ORCH-01, DEV-ORCH-02). Also writes
 *          the message a merge chat opens with: the file versions that the finished subthreads proposed.
 * Inputs / outputs: board and coordinator records, and which chats are answering, in; plain objects and text for the page
 *          out. Nothing is started or sent here.
 * Security: every label states only what the records say. A subthread is a chat in this app; it is shown as sent to
 *           another service only when its model is on a saved Connection (CWE-451 misrepresentation of information).
 *           Peers and budgets are not shown, because nothing in the app knows them yet. File texts for the merge chat were
 *           written by models: they are fenced and labelled as data (OWASP LLM01), whole files only, and capped (CWE-400).
 * Dependencies: bridge record types, lib/develop.ts (`parseRemoteModel`, `fileBlock`, `splitThinking`),
 *           lib/fileChanges.ts (`parseFileChanges`).
 */

import type { CoordRoleRec, CoordStatus } from "../bridge/coord-types";
import type { DevBoard, DevThread } from "../bridge/develop-types";
import { fileBlock, parseRemoteModel, splitThinking } from "./develop";
import { parseFileChanges, type FileChange } from "./fileChanges";

/** The title of a merge chat. A chat whose title starts with it is shown as one and is never merged itself. */
export const MERGE_CHAT_TITLE = "Sync & Merge";
/** Most characters of proposed files put in a merge chat's first message (the message box takes 100,000). */
export const MAX_MERGE_CHARS = 60_000;
/** Most entries of each list of names in that message, so it stays under the limit with many chats, too (CWE-400). */
const MAX_NAMED = 50;

export interface TeamSubthreadCard {
  threadId: string;
  title: string;
  role: "orchestrator" | "worker" | "sync";
  status: CoordStatus;
  /** Its model is writing an answer right now (then `status` is "working", whatever the notes say). */
  isAnswering: boolean;
  model: string;
  /** What answers the chat: the engine on this computer, a saved Connection by its id, or nothing in this app yet. */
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
  /** The finished chats a merge chat brings together. Left out: merge chats, and threads without a chat in this app. */
  toMerge: TeamSubthreadCard[];
  summary: string;
}

/**
 * SECURITY: names the saved Connection that gets the chat's text (CWE-451). Any other model runs through the engine on
 * this computer; the label does not say "local", because an engine such as Ollama can also offer cloud models. A thread
 * without a conversation got no answer in this app: a terminal command or an external tool may have done its work.
 */
function whereFor(thread: DevThread): string {
  if (!thread.conversationId) return "No messages in this app";
  const remote = parseRemoteModel(thread.model || "");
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

function statusFor(roleRec: CoordRoleRec | undefined, thread: DevThread, answering: boolean): CoordStatus {
  // A running answer is a fact; the notes and the board may still say what was true before it.
  if (answering) return "working";
  // The status the person sets in the chat's header. The notes of a chat keep "working" from when it registered.
  if (thread.status === "done") return "done";
  return roleRec?.status ?? "waiting";
}

function toCard(
  thread: DevThread,
  roleRec: CoordRoleRec | undefined,
  roleKind: "orchestrator" | "worker" | "sync",
  answering: ReadonlySet<string>,
): TeamSubthreadCard {
  const isAnswering = thread.conversationId !== null && answering.has(thread.conversationId);
  const status = statusFor(roleRec, thread, isAnswering);
  const progressPct = progressFor(roleRec, thread);
  return {
    threadId: thread.id,
    // The name the rail shows. The coordinator notes keep the name a chat had when it registered.
    title: thread.title,
    role: roleKind,
    status,
    isAnswering,
    model: thread.model || "not chosen",
    where: whereFor(thread),
    waitingOn: roleRec?.waitingOn ?? "",
    progressPct,
    isFinished: roleKind !== "orchestrator" && (status === "done" || status === "review"),
  };
}

/**
 * Builds the Mission Control snapshot for one project from the Develop board and Coordinator roles.
 * @param answering ids of the conversations whose model is writing right now.
 */
export function buildMissionControlSnapshot(
  board: DevBoard,
  roles: readonly CoordRoleRec[],
  projectId: string,
  answering: ReadonlySet<string> = new Set(),
): MissionControlSnapshot {
  const projectThreads = board.threads.filter((t) => t.projectId === projectId && t.status !== "archived");
  const roleByThread = new Map(roles.filter((r) => r.projectId === projectId).map((r) => [r.threadId, r]));

  const coordRole = roles.find((r) => r.projectId === projectId && r.role === "coordinator");
  const orchestratorThread =
    (coordRole ? projectThreads.find((t) => t.id === coordRole.threadId) : undefined) ??
    projectThreads.find((t) => !t.parentId && t.kind === "chat") ??
    null;

  const orchestrator = orchestratorThread
    ? toCard(orchestratorThread, roleByThread.get(orchestratorThread.id), "orchestrator", answering)
    : null;

  const subthreads: TeamSubthreadCard[] = [];
  for (const t of projectThreads) {
    if (orchestratorThread && t.id === orchestratorThread.id) continue;
    const roleRec = roleByThread.get(t.id);
    const isSubthread = t.kind === "subagent" || t.kind === "swarm" || Boolean(t.parentId) || Boolean(roleRec);
    if (!isSubthread) continue;
    subthreads.push(toCard(t, roleRec, t.title.startsWith(MERGE_CHAT_TITLE) ? "sync" : "worker", answering));
  }

  const withChat = new Set(projectThreads.filter((t) => t.conversationId).map((t) => t.id));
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
    toMerge: subthreads.filter((s) => s.isFinished && s.role === "worker" && withChat.has(s.threadId)),
    summary: `${subthreads.length} subthread${subthreads.length === 1 ? "" : "s"} · ${activeCount} working · ${blockedCount} blocked · ${finishedCount} finished`,
  };
}

/** The newest version of every file that the answers of a chat proposed (```nexus-file blocks, lib/fileChanges.ts). */
export function proposedFiles(turns: readonly { role: string; content: string }[]): FileChange[] {
  const byPath = new Map<string, string>();
  for (const t of turns) {
    if (t.role !== "assistant") continue;
    for (const c of parseFileChanges(splitThinking(t.content).answer).changes) byPath.set(c.path, c.content);
  }
  return [...byPath].map(([path, content]) => ({ path, content }));
}

const listed = (lines: string[]): string =>
  [...lines.slice(0, MAX_NAMED), ...(lines.length > MAX_NAMED ? [`- and ${lines.length - MAX_NAMED} more`] : [])].join("\n");

/**
 * The words put in the message box of a new merge chat: the finished chats, the files that more than one of them
 * proposed, and each proposed file whole. A file that no longer fits is named instead of cut, because a merge from half a
 * file would lose the other half.
 */
export function mergeChatPrompt(finished: readonly { title: string; files: readonly FileChange[] }[]): string {
  const chats = finished.map((s) => ({ title: s.title.replace(/\s+/g, " ").slice(0, 200), files: s.files }));
  const from = new Map<string, number>();
  for (const f of chats.flatMap((c) => c.files)) from.set(f.path, (from.get(f.path) ?? 0) + 1);
  const shared = [...from].filter(([, n]) => n > 1).map(([path]) => path);
  const blocks: string[] = [];
  const left: string[] = [];
  let room = MAX_MERGE_CHARS;
  for (const c of chats) {
    for (const f of c.files) {
      const block = `${f.path}, proposed by "${c.title}":\n${fileBlock(f.path, f.content)}`;
      if (block.length > room) {
        left.push(`- ${f.path}, proposed by "${c.title}"`);
        continue;
      }
      room -= block.length;
      blocks.push(block);
    }
  }
  return [
    `These subthreads are finished:\n${listed(chats.map((c) => `- ${c.title}${c.files.length ? "" : " (its chat proposed no file)"}`))}`,
    shared.length ? `More than one of them proposed these files:\n${listed(shared.map((p) => `- ${p}`))}` : "",
    blocks.length ? `The newest version of each proposed file follows. The folder may already hold one of them.\n\n${blocks.join("\n\n")}` : "",
    left.length ? `Not included, because the message would be too long:\n${listed(left)}` : "",
    "Compare what each one changed, say where they contradict each other, and propose one combined version of each file for me to check. Do not apply anything before I say so.",
  ]
    .filter(Boolean)
    .join("\n\n");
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
