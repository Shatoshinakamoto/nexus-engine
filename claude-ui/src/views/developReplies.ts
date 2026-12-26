/**
 * File: claude-ui/src/views/developReplies.ts
 * Purpose: Follows every answer a Develop chat asked for until it ends, whether or not that chat is open, and does what
 *          has to happen then: board changes (```nexus-develop blocks), a finished Compact, the context meter and the
 *          tool calls the answer asks for. This used to live in the open chat (DevelopThreads.tsx), so an answer that
 *          ended while another page was open lost all of it without a word.
 *          - Auto: the changes are applied, as they are in an open chat. Plan: they wait in the chat until the person
 *            applies them. Ask: they are ignored.
 *          - Tool calls need the person's yes for each call. In a closed chat they wait, the chat is marked, and the
 *            person is asked when the chat is opened again.
 *          Everything here lives as long as the window: what still waits is gone after NEXUS Desktop is closed (the
 *          answer itself stays in the chat).
 * Inputs: the running answer's conversation in the app store, the Develop board from the shell, the chat's mode.
 * Outputs: board actions through `bridge.develop.act`, notices per chat for the views, toasts for closed chats.
 * Trust boundary: an answer is untrusted text (OWASP LLM01).
 * Security:
 *  - Only allow-listed actions of a reply are used, always as the model actor, also after the person pressed Apply; the
 *    shell checks each one again (NIST AC-6). A Bypass window is read from the board when the answer ends.
 *  - An answer is taken off the list before anything is awaited, so its changes cannot be applied twice (CWE-362).
 *  - Changes aimed at another project than the chat's are skipped (CWE-863), also when another project is open by then.
 *  - Fail closed: when the board cannot be read, or the chat was cleared or deleted, nothing is applied and the person
 *    is told.
 * Dependencies: React (useSyncExternalStore), lib/develop, lib/store, lib/chat (persist).
 */

import { useSyncExternalStore } from "react";
import type { DevBoard, DevProject, DevThread } from "../bridge/develop-types";
import type { Bridge } from "../bridge/types";
import { persist } from "../lib/chat";
import {
  bypassLeft,
  contextBreakdown,
  estimateTokens,
  MAX_TOOL_ROUNDS,
  parseDevelopBlocks,
  parseToolBlocks,
  targetsOtherProject,
  withWindowContext,
  type ChatMode,
  type ConnectorTools,
  type ContextBreakdown,
  type ParsedAction,
} from "../lib/develop";
import { getState, setState, subscribe, toast, type ChatTurn } from "../lib/store";
import { t } from "../strings/en";
import { ensureConversation } from "./developConversation";

/** Sizes of the system prompt's parts, for the context meter (lib/develop chatSystemPrompt). */
export interface PromptSizes {
  rulesChars: number;
  boardChars: number;
  summaryChars: number;
}

/** What is known about an answer when it is asked for; none of it changes when another chat or project is opened. */
export interface ReplyContext {
  threadId: string;
  projectId: string;
  convId: string;
  /** "compact" asks for a summary; its text is never read for actions. */
  kind: "reply" | "compact";
  /** The model of the chat, for the fresh conversation after a Compact. */
  model: string;
  /** The first attached folder (the model cannot know its id). */
  workspaceId?: string;
  /** The connectors that were switched on for the chat. */
  connectors: ConnectorTools[];
  sizes: PromptSizes;
}

/** What a chat shows, or waits for, after its answers. */
export interface ChatNotices {
  compacting: boolean;
  /** What answers changed on the board since the person's last message, and what was skipped and why. */
  applied: { applied: string[]; skipped: string[] } | null;
  /** Board changes that wait for the person. `note` says why when it is not Plan mode. */
  proposals: { actions: ParsedAction[]; workspaceId?: string; note: string } | null;
  /** An answer whose tool calls wait for the person, with the calls in words. */
  tools: { reply: string; wanted: string[]; skipped: string[] } | null;
}

/** Most board changes that wait in one chat, and most lines of the "applied" notice (CWE-400). */
const MAX_WAITING = 96;
const MAX_LINES = 48;

const EMPTY: ChatNotices = { compacting: false, applied: null, proposals: null, tools: null };

/** A followed answer: `turn` is the assistant turn it started in. */
type Job = ReplyContext & { turn: string; bridge: Bridge };

const jobs = new Set<Job>();
let notices: ReadonlyMap<string, ChatNotices> = new Map();
const watchers = new Set<() => void>();
const boardWatchers = new Set<() => void>();
/** Open chats, each with the function that runs the tool calls of an answer (it asks the person before each call). */
const openChats = new Map<string, (reply: string) => void>();
const modeOf = new Map<string, ChatMode>();
const toolRounds = new Map<string, number>();

/* ------------------------------------------------------------------ per-chat state */

/** The chat's mode; Auto until the person picks another one (kept for the session). */
export function chatMode(threadId: string): ChatMode {
  return modeOf.get(threadId) ?? "auto";
}

export function setChatMode(threadId: string, mode: ChatMode): void {
  modeOf.set(threadId, mode);
}

/** Counts one round of tool results; false when the chat has used all of them since the person's last message. */
export function takeToolRound(threadId: string): boolean {
  const n = toolRounds.get(threadId) ?? 0;
  // SECURITY: a model cannot loop on tools (CWE-400). Opening another chat no longer starts a new budget.
  if (n >= MAX_TOOL_ROUNDS) return false;
  toolRounds.set(threadId, n + 1);
  return true;
}

function patch(threadId: string, change: Partial<ChatNotices>): void {
  const next = new Map(notices);
  const now = { ...(notices.get(threadId) ?? EMPTY), ...change };
  if (now.compacting || now.applied || now.proposals || now.tools) next.set(threadId, now);
  else next.delete(threadId);
  notices = next;
  for (const w of [...watchers]) w();
}

export function noticesOf(threadId: string): ChatNotices {
  return notices.get(threadId) ?? EMPTY;
}

const watch = (w: () => void): (() => void) => {
  watchers.add(w);
  return () => watchers.delete(w);
};

/** The notices of every chat, for views; re-renders when one changes. */
export function useNotices(): ReadonlyMap<string, ChatNotices> {
  return useSyncExternalStore(
    watch,
    () => notices,
    () => notices,
  );
}

/** True when the chat waits for the person: board changes to apply or dismiss, or tool calls to allow. */
export function waitsForPerson(n: ChatNotices | undefined): boolean {
  return Boolean(n?.proposals || n?.tools);
}

/** Calls `fn` after an answer changed the board, so an open Develop page reads it again. Returns the remover. */
export function onBoardChanged(fn: () => void): () => void {
  boardWatchers.add(fn);
  return () => boardWatchers.delete(fn);
}

function boardChanged(): void {
  for (const fn of [...boardWatchers]) fn();
}

/**
 * Says that a chat is on screen. While it is, tool calls of its answers go straight to `runTools`, which asks the person
 * before each one. Returns the function that says the chat was left; it also drops the "applied" notice, which was seen.
 */
export function openChat(threadId: string, runTools: (reply: string) => void): () => void {
  openChats.set(threadId, runTools);
  return () => {
    if (openChats.get(threadId) !== runTools) return;
    openChats.delete(threadId);
    if (notices.has(threadId)) patch(threadId, { applied: null });
  };
}

/** The person sent a new message (or cleared the chat): older notices no longer matter, and tool rounds start again. */
export function resetNotices(threadId: string): void {
  toolRounds.delete(threadId);
  if (notices.has(threadId)) patch(threadId, { applied: null, proposals: null, tools: null });
}

/** Takes waiting board changes off the list: all of them, or the one at `index`. A second call gets nothing. */
export function takeProposals(threadId: string, index?: number): ParsedAction[] {
  const p = noticesOf(threadId).proposals;
  if (!p) return [];
  const taken = index === undefined ? p.actions : p.actions.slice(index, index + 1);
  const left = index === undefined ? [] : p.actions.filter((_, i) => i !== index);
  patch(threadId, { proposals: left.length ? { ...p, actions: left } : null });
  return taken;
}

/** Takes the answer whose tool calls wait, or null. A second call gets nothing. */
export function takeTools(threadId: string): string | null {
  const t = noticesOf(threadId).tools;
  if (t) patch(threadId, { tools: null });
  return t?.reply ?? null;
}

function hold(threadId: string, actions: ParsedAction[], workspaceId: string | undefined, note: string): void {
  const before = noticesOf(threadId).proposals;
  const all = [...(before?.actions ?? []), ...actions];
  patch(threadId, { proposals: { actions: all.slice(0, MAX_WAITING), workspaceId, note } });
  if (all.length > MAX_WAITING) report(threadId, [], [`${all.length - MAX_WAITING} more changes: at most ${MAX_WAITING} wait in one chat.`]);
}

function report(threadId: string, applied: string[], skipped: string[]): void {
  if (!applied.length && !skipped.length) return;
  const before = noticesOf(threadId).applied;
  patch(threadId, {
    applied: { applied: [...(before?.applied ?? []), ...applied].slice(-MAX_LINES), skipped: [...(before?.skipped ?? []), ...skipped].slice(-MAX_LINES) },
  });
}

/* ------------------------------------------------------------------ board changes */

async function readBoard(bridge: Bridge): Promise<{ board: DevBoard } | { error: string }> {
  try {
    const r = await bridge.develop.get();
    return r.ok ? { board: r.board } : { error: r.error };
  } catch {
    return { error: "The Develop board did not answer." };
  }
}

/** Applies parsed actions one by one as the model actor and reports what happened in the chat. */
async function applyAll(bridge: Bridge, to: { threadId: string; projectId: string; workspaceId?: string }, board: DevBoard, actions: ParsedAction[], skippedBefore: string[]): Promise<{ applied: number; skipped: number }> {
  const applied: string[] = [];
  const skipped = [...skippedBefore];
  for (const raw of actions) {
    if (targetsOtherProject(board, to.projectId, raw)) {
      skipped.push(`${raw.action}: it is aimed at another project than this chat's.`);
      continue;
    }
    // Window-power actions need the attached folder and the project, which the model cannot know.
    const a = withWindowContext(raw, to);
    try {
      // SECURITY: always the model actor, also when the person pressed Apply; the shell checks the action again (and,
      // for checkApprove and checkRun, that the project's Bypass window is open right now).
      const r = await bridge.develop.act(a.action, a.payload, "model");
      if (r.ok) {
        const note = (r.value as { note?: string } | undefined)?.note;
        applied.push(note ? `${a.action}: ${note}` : a.action);
      } else skipped.push(`${a.action}: ${r.error}`);
    } catch {
      // The app cannot know whether the shell still did it, so it says so and does not try again.
      skipped.push(`${a.action}: no answer from the app. Check the board before you repeat it.`);
    }
  }
  report(to.threadId, applied, skipped);
  return { applied: applied.length, skipped: skipped.length };
}

/** Applies changes the person accepted (taken with {@link takeProposals}). They wait again when the board cannot be read. */
export async function applyAccepted(bridge: Bridge, to: { threadId: string; projectId: string; workspaceId?: string }, actions: ParsedAction[]): Promise<void> {
  if (!actions.length) return;
  const r = await readBoard(bridge);
  if ("error" in r) {
    hold(to.threadId, actions, to.workspaceId, "They could not be applied because the board could not be read.");
    toast("danger", "Board changes not applied", r.error);
    return;
  }
  await applyAll(bridge, to, r.board, actions, []);
  boardChanged();
}

/** What fills the chat's context window, from the prompt's part sizes and the messages. */
export function chatBreakdown(thread: DevThread, project: DevProject | null | undefined, sizes: PromptSizes, turns: readonly ChatTurn[]): ContextBreakdown {
  const lastStats = [...turns].reverse().find((t) => t.role === "assistant" && t.stats?.promptTokens)?.stats;
  return contextBreakdown({
    ...sizes,
    instructions: project?.instructions ?? "",
    knowledge: project?.knowledge ?? [],
    messages: turns.filter((t) => !t.error && t.content),
    limit: thread.contextLimit,
    measuredPrompt: lastStats ? (lastStats.promptTokens ?? 0) + (lastStats.completionTokens ?? 0) : null,
  });
}

/* ------------------------------------------------------------------ following answers */

let unwatch: (() => void) | null = null;
let queued = false;

/**
 * Follows the answer that was just asked for. Call it right after `sendMessage` or `sendRemote` was started (they add the
 * empty answer to the conversation before they wait for anything).
 */
export function trackReply(bridge: Bridge, ctx: ReplyContext): void {
  const turns = getState().conversations.find((c) => c.id === ctx.convId)?.turns ?? [];
  const last = turns[turns.length - 1];
  if (last?.role !== "assistant") return;
  jobs.add({ ...ctx, bridge, turn: last.id });
  if (ctx.kind === "compact") patch(ctx.threadId, { compacting: true });
  unwatch ??= subscribe(schedule);
  schedule();
}

/**
 * Looks at the answers once the current change is complete: adding a message to a running answer closes one part and opens
 * the next in two steps, and between them the answer looks finished.
 */
function schedule(): void {
  if (queued) return;
  queued = true;
  queueMicrotask(() => {
    queued = false;
    lookForEnded();
  });
}

function lookForEnded(): void {
  const all = [...jobs];
  for (const job of all) {
    const turns = getState().conversations.find((c) => c.id === job.convId)?.turns ?? [];
    const from = turns.findIndex((t) => t.id === job.turn);
    // The answer's own parts: up to the next followed answer of the same conversation.
    const next = turns.findIndex((t, i) => i > from && all.some((j) => j !== job && j.turn === t.id));
    const parts = from < 0 ? [] : turns.slice(from, next < 0 ? undefined : next).filter((t) => t.role === "assistant");
    if (parts.some((t) => t.streaming)) continue;
    // SECURITY: off the list before the first await, so no later look can handle the same answer again (CWE-362).
    jobs.delete(job);
    const done = parts.length ? finish(job, parts, turns) : Promise.resolve();
    // No parts: the person deleted the conversation or sent an edited message in its place, so the answer is gone.
    void done
      .catch(() => toast("danger", "Develop", "What an answer asked for could not be done. Open the chat to see the answer."))
      .finally(() => {
        if (job.kind === "compact") patch(job.threadId, { compacting: false });
      });
  }
  if (!jobs.size && unwatch) {
    unwatch();
    unwatch = null;
  }
}

const count = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** Does what an ended answer needs. `parts` are its assistant turns (more than one when messages were added to it). */
async function finish(job: Job, parts: ChatTurn[], turns: ChatTurn[]): Promise<void> {
  const { bridge, threadId, projectId } = job;
  const last = parts[parts.length - 1];
  const r = await readBoard(bridge);
  const board = "board" in r ? r.board : null;
  const thread = board?.threads.find((t) => t.id === threadId);
  const project = board?.projects.find((p) => p.id === projectId);
  // The chat was deleted, or it went on in a fresh conversation (/clear): the answer belongs to nothing any more.
  const orphan = board !== null && (thread?.projectId !== projectId || thread.conversationId !== job.convId);

  if (job.kind === "compact") {
    const problem = last.error || (!last.content.trim() ? "The model returned no summary." : orphan ? "The chat was cleared or deleted meanwhile." : "error" in r ? r.error : "");
    if (problem || !thread) toast("danger", "Compact did not finish", problem);
    else await keepSummary(job, thread, last.content);
    return;
  }

  const mode = chatMode(threadId);
  // SECURITY: the Bypass window counts as it is on the board now; without a board there is none (NIST AC-6).
  const parsed = parseDevelopBlocks(last.content, mode === "bypass" && bypassLeft(project, Date.now()) > 0);
  if (orphan) {
    if (mode !== "ask" && parsed.actions.length) toast("info", "Board changes not applied", `The chat was cleared or deleted before its answer ended, so ${count(parsed.actions.length, "board change")} in it did not happen.`);
    return;
  }
  let applied = 0;
  let skipped = 0;
  let waiting = 0;
  if (mode !== "ask") {
    // A message added to a running answer often corrects it, so what the answer asked for before it is not applied.
    const early = parts.slice(0, -1).reduce((n, t) => n + parseDevelopBlocks(t.content).actions.length, 0);
    const notes = early ? [`${count(early, "board change")} from before your added message`] : [];
    if (mode === "plan" || !board) {
      waiting = parsed.actions.length;
      if (waiting) hold(threadId, parsed.actions, job.workspaceId, board ? "" : "They could not be applied because the board could not be read.");
      report(threadId, [], notes);
    } else {
      const done = await applyAll(bridge, job, board, parsed.actions, [...notes, ...parsed.skipped]);
      applied = done.applied;
      skipped = done.skipped;
    }
  }
  if (board && thread) {
    const shrinking = chatBreakdown(thread, project, job.sizes, turns).level === "shrinking";
    const meter = await bridge.develop.act("threadUpdate", { id: threadId, contextTokens: estimateTokens(turns.map((t) => t.content).join("\n")), ...(shrinking && !thread.shrunkAt ? { shrunk: true } : {}) });
    if (!meter.ok) toast("danger", "Develop", meter.error);
    boardChanged();
  }

  // SHP-5: NOTE blocks go on the person's list. SECURITY: as the model, so nothing more is possible (NIST AC-6).
  if (!last.error && job.workspaceId && /^\s*NOTE:/m.test(last.content)) {
    const r = await bridge.develop.act("notesPropose", { workspaceId: job.workspaceId, threadId, answer: last.content }, "model");
    const n = r.ok ? (r.value as { proposed: number }).proposed : 0;
    if (n) toast("info", t("repoNotes.title"), t("repoNotes.proposed", { n }));
  }

  let calls = 0;
  if (!last.error && job.connectors.length) {
    const tp = parseToolBlocks(last.content, job.connectors);
    calls = tp.calls.length;
    if (tp.calls.length || tp.skipped.length) {
      const run = openChats.get(threadId);
      if (run) {
        run(last.content);
        return;
      }
      // Nobody looks at the chat, so nobody can judge the calls: they wait until it is opened.
      const wanted = tp.calls.map((c) => `${job.connectors.find((x) => x.id === c.connector)?.name ?? c.connector}: ${c.tool}`);
      patch(threadId, { tools: { reply: last.content, wanted, skipped: tp.skipped } });
    }
  }
  if (openChats.has(threadId)) return;
  // The person does not see the chat, so they are told what its answer did or needs.
  const title = thread?.title.slice(0, 80) || "Develop chat";
  const said = [
    applied || skipped ? `The answer changed the board: ${applied} applied, ${skipped} skipped.` : "",
    waiting ? `${count(waiting, "board change")} ${waiting === 1 ? "waits" : "wait"} for you.` : "",
    calls ? `${count(calls, "tool call")} ${calls === 1 ? "waits" : "wait"} for your yes.` : "",
    waiting || calls ? "Open the chat to decide." : "",
  ].filter(Boolean);
  if (said.length) toast(waiting || calls || skipped ? "info" : "ok", title, said.join(" "));
}

/** A finished Compact: keeps the summary and lets the chat go on in a fresh conversation (the old one stays in Chat). */
async function keepSummary(job: Job, thread: DevThread, text: string): Promise<void> {
  const model = getState().conversations.find((c) => c.id === job.convId)?.model || job.model;
  const summary = [thread.summary ? `Earlier: ${thread.summary.slice(0, 800)}` : "", text.trim()].filter(Boolean).join("\n\n").slice(0, 16000);
  const fresh = ensureConversation(model);
  const r = await job.bridge.develop.act("threadUpdate", { id: thread.id, summary, conversationId: fresh, contextTokens: estimateTokens(summary) });
  if (!r.ok) {
    setState((s) => ({ conversations: s.conversations.filter((c) => c.id !== fresh) }));
    toast("danger", "Compact did not finish", r.error);
    return;
  }
  persist(job.bridge);
  boardChanged();
  toast("ok", openChats.has(thread.id) ? "Context compacted" : `Context compacted: ${thread.title.slice(0, 80)}`, "The chat continues from a summary; the full history stays in Chat.");
}
