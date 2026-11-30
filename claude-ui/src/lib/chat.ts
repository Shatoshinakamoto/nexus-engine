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
/** streamId → { conversation id, assistant turn id } */
const live = new Map<string, { conv: string; turn: string }>();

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
  const r = await bridge.chat.start({ model: conv.model, messages: history, options: Object.keys(reqOpts).length ? reqOpts : undefined });
  if (!r.ok) {
    patchTurn(convId, assistantTurn.id, { streaming: false, error: r.error });
    return null;
  }
  live.set(r.streamId, { conv: convId, turn: assistantTurn.id });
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
      break;
    case "done":
      patchTurn(target.conv, target.turn, { streaming: false, stats: event.stats });
      live.delete(event.streamId);
      persist(bridge);
      break;
    case "error":
      patchTurn(target.conv, target.turn, { streaming: false, error: event.error });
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
