/**
 * File: claude-ui/src/lib/chat.ts
 * Purpose: Chat controller: creates conversations, sends a turn through bridge.chat.start, applies streamed
 *          events to the right conversation even when the Chat view is not on screen, records token savings, and
 *          persists conversations through the encrypted vault.
 * Inputs: user text (untrusted, length-capped), chat events from the shell.
 * Outputs: state updates in the store.
 * Security:
 *  - Input capped at MAX_PROMPT_CHARS before it leaves the renderer (CWE-400); the shell caps it again.
 *  - Model output is stored as plain text and only ever rendered as text/Markdown nodes (CWE-79).
 *  - Persistence goes to the shell's AES-256-GCM vault, never localStorage (CWE-312).
 */

import type { Bridge, ChatEvent, ChatMessage } from "../bridge/types";
import { parseReceipt } from "../shared/stream";
import { fitHistory } from "./chat-history";
import { getState, newId, recordSavings, setState, toast, type ChatTurn, type Conversation } from "./store";

export const MAX_PROMPT_CHARS = 100_000;
const MAX_CONVERSATIONS = 200;
/** Conversations already told that old messages are left out of requests (once each, so a long chat is not nagged). */
const trimNotified = new Set<string>();
/**
 * One part of a streamed reply. A reply starts as one part; each added message (MPI-12) closes the current part and
 * opens a new assistant turn after the added user turn. `start` is how many characters (Unicode code points, as the
 * runtime counts them) of the whole stream came before this part, so a rollback can be mapped back onto the turns.
 */
interface Part {
  turn: string;
  /** The added user turn in front of this part (none for the first part). */
  user?: string;
  /** The added message's text, offered back to the composer when it is undone. */
  text?: string;
  start: number;
}

/** streamId → { conversation id, assistant turn receiving text, parts of the reply, characters received } */
const live = new Map<string, { conv: string; turn: string; parts: Part[]; received: number }>();

/** Length in Unicode code points (the runtime's `keep_chars` unit), not UTF-16 units. */
const codePoints = (s: string): number => {
  let n = 0;
  for (const _ of s) n++;
  return n;
};

/**
 * Events that arrived before `chat.start` returned their stream id. Tauri delivers command replies and events on
 * separate channels, so the first `meta` event can overtake the reply. They are kept briefly and replayed in order.
 * SECURITY: bounded by stream count, events per stream and age, so stray events cannot grow memory (CWE-400).
 */
const early = new Map<string, { at: number; events: ChatEvent[] }>();
const EARLY_STREAMS = 16;
const EARLY_EVENTS = 512;
const EARLY_MS = 10_000;

function keepEarly(event: ChatEvent): void {
  const now = Date.now();
  for (const [id, v] of early) if (now - v.at > EARLY_MS) early.delete(id);
  let slot = early.get(event.streamId);
  if (!slot) {
    if (early.size >= EARLY_STREAMS) early.delete(early.keys().next().value as string);
    slot = { at: now, events: [] };
    early.set(event.streamId, slot);
  }
  if (slot.events.length < EARLY_EVENTS) slot.events.push(event);
}

function update(convId: string, fn: (c: Conversation) => Conversation) {
  setState((s) => ({ conversations: s.conversations.map((c) => (c.id === convId ? fn(c) : c)) }));
}

function patchTurn(convId: string, turnId: string, patch: Partial<ChatTurn> | ((t: ChatTurn) => Partial<ChatTurn>)) {
  update(convId, (c) => ({
    ...c,
    updatedAt: Date.now(),
    turns: c.turns.map((t) => (t.id === turnId ? { ...t, ...(typeof patch === "function" ? patch(t) : patch) } : t)),
  }));
}

let saveTimer: ReturnType<typeof setTimeout> | null = null;
/** Debounced save of all conversations (skips streaming partials). */
export function persist(bridge: Bridge): void {
  if (saveTimer) clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const { conversations, config } = getState();
    // Privacy: with "Keep chat history" off nothing is written; conversations live in memory only.
    if (config?.chat.keepHistory === false) return;
    const value = conversations.slice(0, MAX_CONVERSATIONS).map((c) => ({ ...c, turns: c.turns.map((t) => ({ ...t, streaming: false })) }));
    void bridge.vault.write("conversations", value).then((r) => {
      if (!r.ok) setState({ vaultAvailable: false });
    });
  }, 600);
}

export function newConversation(model: string): string {
  const id = newId("conv");
  const now = Date.now();
  const conv: Conversation = { id, title: "New chat", model, createdAt: now, updatedAt: now, pinned: false, turns: [] };
  setState((s) => ({ conversations: [conv, ...s.conversations], activeConversation: id, view: "chat" }));
  return id;
}

export function deleteConversation(bridge: Bridge, id: string): void {
  setState((s) => {
    const conversations = s.conversations.filter((c) => c.id !== id);
    return { conversations, activeConversation: s.activeConversation === id ? (conversations[0]?.id ?? null) : s.activeConversation };
  });
  persist(bridge);
}

export function renameConversation(bridge: Bridge, id: string, title: string): void {
  update(id, (c) => ({ ...c, title: title.trim().slice(0, 120) || c.title }));
  persist(bridge);
}

export function setConversationModel(id: string, model: string): void {
  update(id, (c) => ({ ...c, model }));
}

/** Sends `text` in conversation `convId`; returns the stream id or null when the shell refused. */
export async function sendMessage(
  bridge: Bridge,
  convId: string,
  text: string,
  options: { temperature?: number; top_p?: number; systemPrompt?: string; images?: string[] } = {},
): Promise<string | null> {
  const conv = getState().conversations.find((c) => c.id === convId);
  if (!conv) return null;
  const content = text.slice(0, MAX_PROMPT_CHARS);
  const userTurn: ChatTurn = { id: newId("turn"), role: "user", content, ts: Date.now() };
  const assistantTurn: ChatTurn = { id: newId("turn"), role: "assistant", content: "", ts: Date.now(), model: conv.model, streaming: true, receipt: null };
  update(convId, (c) => ({
    ...c,
    title: c.turns.length === 0 ? content.replace(/\s+/g, " ").slice(0, 60) || "New chat" : c.title,
    updatedAt: Date.now(),
    turns: [...c.turns, userTurn, assistantTurn],
  }));
  const sys = options.systemPrompt?.trim();
  const full: ChatMessage[] = [
    ...(sys ? [{ role: "system" as const, content: sys.slice(0, 8000) }] : []),
    ...[...conv.turns.filter((t) => !t.error && t.content), userTurn].map((t) => ({ role: t.role, content: t.content })),
  ];
  // SECURITY: the shell's message-count and size caps stay (CWE-400); a long chat sends its newest messages instead of
  // being refused (friction F2 of the W6 desktop run).
  const { messages: fitted, dropped } = fitHistory(full);
  // Pictures go with this message only; earlier turns keep just their text, so a long chat does not resend them.
  const history = options.images?.length && fitted.length
    ? [...fitted.slice(0, -1), { ...fitted[fitted.length - 1], images: options.images }]
    : fitted;
  if (dropped > 0 && !trimNotified.has(convId)) {
    trimNotified.add(convId);
    toast("info", "Long chat", `The ${dropped} oldest messages were left out of this request so it fits what the app sends at once.`);
  }
  const reqOpts: { temperature?: number; top_p?: number } = {};
  if (options.temperature !== undefined) reqOpts.temperature = options.temperature;
  if (options.top_p !== undefined) reqOpts.top_p = options.top_p;
  // MPI-12: every reply is opened for mid-prompt injection; it costs nothing unless a message is added.
  const r = await bridge.chat.start({ model: conv.model, messages: history, options: Object.keys(reqOpts).length ? reqOpts : undefined, inject: true });
  if (!r.ok) {
    patchTurn(convId, assistantTurn.id, { streaming: false, error: r.error });
    return null;
  }
  live.set(r.streamId, { conv: convId, turn: assistantTurn.id, parts: [{ turn: assistantTurn.id, start: 0 }], received: 0 });
  const buffered = early.get(r.streamId);
  early.delete(r.streamId);
  for (const event of buffered?.events ?? []) handleChatEvent(bridge, event);
  return r.streamId;
}

/** Retries the last user message of a conversation (drops the failed assistant turn). */
export async function retryLast(bridge: Bridge, convId: string): Promise<void> {
  const conv = getState().conversations.find((c) => c.id === convId);
  if (!conv) return;
  const lastUser = [...conv.turns].reverse().find((t) => t.role === "user");
  if (!lastUser) return;
  const idx = conv.turns.lastIndexOf(lastUser);
  update(convId, (c) => ({ ...c, turns: c.turns.slice(0, idx) }));
  await sendMessage(bridge, convId, lastUser.content);
}

export function activeStream(convId: string): string | null {
  for (const [streamId, v] of live) if (v.conv === convId) return streamId;
  return null;
}

/**
 * Adds `text` to the reply that is streaming in `convId` (MPI-12). On success the current reply is closed, the text is
 * recorded as a user turn, and the rest of the stream goes into a new assistant turn, so the history shows the order
 * the model saw. Returns an error message, or null on success.
 */
export async function injectMessage(bridge: Bridge, convId: string, text: string): Promise<string | null> {
  const streamId = activeStream(convId);
  const content = text.trim().slice(0, 32 * 1024);
  if (!streamId || !content) return "There is no reply to add to.";
  const target = live.get(streamId);
  const r = await bridge.chat.inject(streamId, content);
  if (!r.ok) return r.error;
  const conv = getState().conversations.find((c) => c.id === convId);
  const still = live.get(streamId);
  if (!conv || !target || !still) return null; // the reply ended meanwhile; nothing to split
  const userTurn: ChatTurn = { id: newId("turn"), role: "user", content, ts: Date.now() };
  const next: ChatTurn = { id: newId("turn"), role: "assistant", content: "", ts: Date.now(), model: conv.model, streaming: true, receipt: null, injectMode: r.mode };
  patchTurn(convId, still.turn, { streaming: false, injectMode: null });
  update(convId, (c) => ({ ...c, updatedAt: Date.now(), turns: [...c.turns, userTurn, next] }));
  live.set(streamId, { ...still, turn: next.id, parts: [...still.parts, { turn: next.id, user: userTurn.id, text: content, start: still.received }] });
  return null;
}

/** True when the reply streaming in `convId` has an added message that can still be taken back (native only). */
export function canUndo(convId: string): boolean {
  const streamId = activeStream(convId);
  const l = streamId ? live.get(streamId) : undefined;
  return !!l && l.parts.length > 1;
}

/**
 * Folds the last added message's part back into the part before it: the user turn goes, and the text that came
 * after it joins the previous assistant turn, which receives the rest of the stream. Returns the message's text.
 */
function foldLastPart(streamId: string): string | null {
  const l = live.get(streamId);
  if (!l || l.parts.length < 2) return null;
  const last = l.parts[l.parts.length - 1];
  const prev = l.parts[l.parts.length - 2];
  update(l.conv, (c) => {
    const tail = c.turns.find((t) => t.id === last.turn);
    const mode = tail?.injectMode ?? null;
    return {
      ...c,
      updatedAt: Date.now(),
      turns: c.turns
        .filter((t) => t.id !== last.turn && t.id !== last.user)
        .map((t) => (t.id === prev.turn ? { ...t, content: (t.content + (tail?.content ?? "")).slice(0, 1_000_000), streaming: true, injectMode: mode } : t)),
    };
  });
  live.set(streamId, { ...l, turn: prev.turn, parts: l.parts.slice(0, -1) });
  return last.text ?? null;
}

/**
 * Takes back the last message added to the reply streaming in `convId` (RCR-6 follow-up). On success the added user
 * turn is removed and the reply continues in the turn before it; if the runtime rolls the answer back, a `rollback`
 * event trims it. Returns `{ok, text}` with the message's text (to offer back in the composer) or `{ok: false, error}`.
 */
export async function undoLastMessage(bridge: Bridge, convId: string): Promise<{ ok: true; text: string | null } | { ok: false; error: string }> {
  const streamId = activeStream(convId);
  const l = streamId ? live.get(streamId) : undefined;
  if (!streamId || !l || l.parts.length < 2) return { ok: false, error: "There is no added message to take back." };
  const target = l.parts[l.parts.length - 1];
  const r = await bridge.chat.undo(streamId);
  if (!r.ok) return r;
  // A rollback may already have removed the part (it can arrive before this answer); fold only if it is still there.
  const now = live.get(streamId);
  if (now && now.parts[now.parts.length - 1]?.turn === target.turn) foldLastPart(streamId);
  return { ok: true, text: target.text ?? null };
}

/**
 * Applies a rollback: the stream keeps only its first `keepChars` characters. Parts that start at or after that point
 * are removed with their added user turns; the last remaining part is cut to fit and receives the rest of the stream.
 */
function applyRollback(streamId: string, keepChars: number): void {
  const l = live.get(streamId);
  if (!l) return;
  const keep = Math.max(0, Math.min(keepChars, l.received));
  let parts = l.parts;
  while (parts.length > 1 && parts[parts.length - 1].start >= keep) {
    const gone = parts[parts.length - 1];
    update(l.conv, (c) => ({ ...c, turns: c.turns.filter((t) => t.id !== gone.turn && t.id !== gone.user) }));
    parts = parts.slice(0, -1);
  }
  const last = parts[parts.length - 1];
  const room = keep - last.start;
  patchTurn(l.conv, last.turn, (t) => ({ content: Array.from(t.content).slice(0, room).join(""), streaming: true }));
  live.set(streamId, { ...l, turn: last.turn, parts, received: keep });
}

/** Applies one streamed chat event from the shell. */
export function handleChatEvent(bridge: Bridge, event: ChatEvent): void {
  const target = live.get(event.streamId);
  if (!target) {
    keepEarly(event);
    return;
  }
  switch (event.type) {
    case "meta": {
      const receipt = parseReceipt(event.headers);
      patchTurn(target.conv, target.turn, { headers: event.headers, receipt });
      recordSavings(receipt, bridge);
      break;
    }
    case "delta":
      patchTurn(target.conv, target.turn, (t) => ({ content: (t.content + event.content).slice(0, 1_000_000) }));
      target.received += codePoints(event.content);
      break;
    case "rollback":
      applyRollback(event.streamId, event.keepChars);
      break;
    case "inject-ready":
      patchTurn(target.conv, target.turn, { injectMode: event.mode });
      break;
    case "injected":
      break;
    case "done":
      patchTurn(target.conv, target.turn, { streaming: false, stats: event.stats, injectMode: null });
      live.delete(event.streamId);
      persist(bridge);
      break;
    case "error":
      patchTurn(target.conv, target.turn, { streaming: false, error: event.error, injectMode: null });
      live.delete(event.streamId);
      toast("danger", "The reply stopped", event.error);
      persist(bridge);
      break;
  }
}

/** Exports one conversation as Markdown (idea 44); receipts included, nothing else. */
export function conversationMarkdown(c: Conversation): string {
  const lines = [`# ${c.title}`, "", `Model: ${c.model} · ${new Date(c.createdAt).toLocaleString()}`, ""];
  for (const t of c.turns) {
    lines.push(`## ${t.role === "user" ? "You" : "Assistant"}`, "", t.content || (t.error ? `_Error: ${t.error}_` : ""), "");
    if (t.receipt && t.receipt.originalTokens !== null) {
      lines.push(`> Context: ${t.receipt.originalTokens} → ${t.receipt.packedTokens} tokens`, "");
    }
  }
  return lines.join("\n");
}
