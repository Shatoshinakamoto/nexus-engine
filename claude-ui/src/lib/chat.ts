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

import type { Bridge, ChatEvent, ChatMessage, InjectMode } from "../bridge/types";
import { cleanSpan, mergeSpans, spansByTurn, trimSpans, type EpiSpan } from "./confidence";
import { parseReceipt } from "../shared/stream";
import { fitHistory } from "./chat-history";
import { getState, newId, recordSavings, setState, setStateDeferred, subscribe, toast, type ChatTurn, type Conversation, type NxdbSources } from "./store";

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

/**
 * streamId → { conversation id, assistant turn receiving text, parts of the reply, characters received, follow-ups
 * queued for after the answer (MPX-5, in order), and a follow-up split that waits for text not received yet }.
 */
interface Live {
  conv: string;
  turn: string;
  parts: Part[];
  received: number;
  queued?: string[];
  pendingSplit?: { at: number; text: string };
}
const live = new Map<string, Live>();

/** MPX-5: at most this many follow-ups wait per reply (the proxy and runtime hold 8; this keeps the UI in step). */
export const MAX_QUEUED_FOLLOW_UPS = 8;

/** MPX-5 / MPX-6: how the composer adds a message to a streaming reply. */
export type AddKind = "now" | "boundary" | "context" | "after";

/** MPX-5: default budget extension offered by the "Keep going" button (capped at 8192 by shell & runtime). */
export const KEEP_GOING_TOKENS = 256;
export const KEEP_GOING_PROMPT = "Continue with more detail from where you left off.";

/** The label shown on the user turn of a context update, matching the frame the runtime puts around it. */
export const CONTEXT_LABEL = "Context update: ";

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

/** {@link patchTurn} with the view update batched per frame (`setStateDeferred`); same state change. */
function patchTurnDeferred(convId: string, turnId: string, patch: (t: ChatTurn) => Partial<ChatTurn>) {
  setStateDeferred((s) => ({
    conversations: s.conversations.map((c) =>
      c.id === convId
        ? { ...c, updatedAt: Date.now(), turns: c.turns.map((t) => (t.id === turnId ? { ...t, ...patch(t) } : t)) }
        : c,
    ),
  }));
}

/** Models already asked to load in this app run (LC-43); bounded by the number of models the user picks. */
const warmed = new Set<string>();
/** Upper bound on remembered names, so a long session cannot grow the set without limit (CWE-400). */
const MAX_WARMED = 64;

/**
 * LC-43 (latency list): asks the proxy to load `model` (no prompt, nothing generated) the first time it is the
 * chat's model in this app run, so the first message does not wait for the load. On a K-quant model (transcoded at
 * load) the first token came after 7.2 s cold and 0.5 s after this. Fire and forget: a failure only means the
 * first message loads the model as before, so it is not shown.
 *
 * Security: sends only the model name the user picked, through the shell's allow-listed `modelWarm` action.
 */
export function warmModel(bridge: Bridge, model: string): void {
  const name = model.trim();
  if (!name || warmed.has(name)) return;
  if (warmed.size >= MAX_WARMED) warmed.clear();
  warmed.add(name);
  void bridge.proxy.call("modelWarm", { model: name }).then(
    (r) => {
      // Let a later visit try again when the proxy was not ready.
      if (!r.ok) warmed.delete(name);
    },
    () => warmed.delete(name),
  );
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

/** Opens an empty chat. @param projectId the chat project it belongs to (UIX-19). */
export function newConversation(model: string, projectId?: string): string {
  const id = newId("conv");
  const now = Date.now();
  const conv: Conversation = { id, title: "New chat", model, createdAt: now, updatedAt: now, pinned: false, turns: [], ...(projectId ? { projectId } : {}) };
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

/**
 * Longest reply the app asks for (`num_predict`, 2026-12-07). Without it the native runtime used its server default of
 * 32 tokens, so Develop and Chat answers were cut short (found by the DEV-2 real-window run). Ollama's own default is
 * unlimited; 2,048 keeps a runaway answer bounded (CWE-400). The person can still press Stop.
 */
export const DEFAULT_REPLY_TOKENS = 2048;

/** DEV-18: least thinking tokens when Think is on for a NEXUS runtime model (MPX-7; the runtime caps it at 16,384). */
export const THINK_BUDGET_TOKENS = 1024;

/** One entry of the proxy's model list (only the fields read here). */
export type TagModel = { name?: string; details?: { format?: string; nexus_direct_label?: string } };

/**
 * DEV-18: true for a model the NEXUS runtime serves (direct loads carry `nexus_direct_label`; `.nexus` and gguf-direct
 * formats), the only models that take a runtime thinking budget. Ollama models get the Think prompt only.
 */
export function isRuntimeModel(m: TagModel): boolean {
  const f = m.details?.format ?? "";
  return Boolean(m.details?.nexus_direct_label) || f.startsWith("gguf-direct") || f.startsWith("nexus");
}

/**
 * SWP-C7 "Answer from a document": adds the question and a finished sweep answer to a conversation as one user
 * turn and one assistant turn (no model call here; the sweep already ran in the runtime).
 * @param convId conversation to add to (a missing id does nothing).
 * @param question the person's question (capped like any message).
 * @param answer text built by `documentAnswerText` (lib/documentAnswer.ts): answer + verbatim evidence + slice id.
 * @param model runtime model that ran the sweep (shown on the turn).
 * Security: plain text only; rendering goes through lib/markdown.tsx as React nodes (CWE-79).
 */
export function appendDocumentAnswer(bridge: Bridge, convId: string, question: string, answer: string, model: string): void {
  const now = Date.now();
  const q = question.slice(0, MAX_PROMPT_CHARS);
  const userTurn: ChatTurn = { id: newId("turn"), role: "user", content: q, ts: now };
  const reply: ChatTurn = { id: newId("turn"), role: "assistant", content: answer.slice(0, MAX_PROMPT_CHARS), ts: now, model, receipt: null };
  update(convId, (c) => ({
    ...c,
    title: c.turns.length === 0 ? q.replace(/\s+/g, " ").slice(0, 60) || "New chat" : c.title,
    updatedAt: now,
    turns: [...c.turns, userTurn, reply],
  }));
  persist(bridge);
}

/** What a message is sent with. `projectText` is the material of the chat's project (UIX-19, lib/chatProjects.ts). */
export interface SendOptions {
  temperature?: number;
  top_p?: number;
  systemPrompt?: string;
  projectText?: string;
  images?: string[];
  thinkTokens?: number;
  confidence?: boolean;
  nxdbStore?: string;
  adapter?: string;
}

/** Sends `text` in conversation `convId`; returns the stream id or null when the shell refused. */
export async function sendMessage(
  bridge: Bridge,
  convId: string,
  text: string,
  options: SendOptions = {},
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
  // One system message, because only the first one is kept when a long chat is shortened (lib/chat-history.ts). The
  // project's caps (8,000 characters and 64 KiB) keep both parts below the shell's limit for one message (CWE-400).
  const sys = [options.projectText?.trim(), options.systemPrompt?.trim().slice(0, 8000)].filter(Boolean).join("\n\n");
  const full: ChatMessage[] = [
    ...(sys ? [{ role: "system" as const, content: sys }] : []),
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
  const reqOpts: { temperature?: number; top_p?: number; num_predict?: number } = { num_predict: DEFAULT_REPLY_TOKENS };
  if (options.temperature !== undefined) reqOpts.temperature = options.temperature;
  if (options.top_p !== undefined) reqOpts.top_p = options.top_p;
  // MPI-12: every reply is opened for mid-prompt injection; it costs nothing unless a message is added.
  const r = await bridge.chat.start({
    model: conv.model,
    messages: history,
    options: Object.keys(reqOpts).length ? reqOpts : undefined,
    inject: true,
    // DEV-18: Think's runtime thinking budget, only when the caller says the model is a NEXUS runtime model.
    ...(options.thinkTokens ? { thinkTokens: options.thinkTokens } : {}),
    // CAP-358: confidence colours, only when the caller says the model is a NEXUS runtime model.
    ...(options.confidence ? { confidence: true } : {}),
    // NXDB-PC-20: the NXDB store picked for this chat (the shell checks the name; the runtime adds its context).
    ...(options.nxdbStore ? { nxdbStore: options.nxdbStore } : {}),
    // UIX-23: the add-on picked for this chat (the shell checks its id, the runtime its library).
    ...(options.adapter ? { adapter: options.adapter } : {}),
  });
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

/** Added to a spoken question, because an answer that is heard has to be short and without tables or code. */
export const SPOKEN_STYLE = "The person is speaking and will hear your answer read aloud. Answer in a few short sentences of plain text, unless they ask for more.";

/**
 * Sends `text` like {@link sendMessage} and waits until the answer is complete (UIX-39, spoken conversation).
 * @param signal ends the waiting, not the answer: it goes on in the chat, where Stop ends it.
 * @returns the answer, or "" when the waiting ended early.
 * @throws with a sentence for the person when the model gave no answer.
 */
export async function askAndWait(bridge: Bridge, convId: string, text: string, options: SendOptions, signal: AbortSignal): Promise<string> {
  const before = getState().conversations.find((c) => c.id === convId)?.turns.length ?? 0;
  await sendMessage(bridge, convId, text, { ...options, systemPrompt: [options.systemPrompt?.trim(), SPOKEN_STYLE].filter(Boolean).join("\n\n") });
  const answer = () => getState().conversations.find((c) => c.id === convId)?.turns.slice(before).find((t) => t.role === "assistant");
  return new Promise((resolve, reject) => {
    const look = () => {
      const t = answer();
      if (t?.streaming && !signal.aborted) return;
      off();
      signal.removeEventListener("abort", look);
      if (signal.aborted) resolve("");
      else if (!t) reject(new Error("The chat was deleted."));
      else if (t.error) reject(new Error(t.error));
      else resolve(t.content);
    };
    const off = subscribe(look);
    signal.addEventListener("abort", look);
    look();
  });
}

/**
 * Sends `text` to a model on a saved Connection (Develop, plan DEV-27) and fills in the reply when it arrives (one
 * answer, not streamed). The shell asks once per connection per run before anything leaves the computer, refuses
 * pictures and keeps the key; this side only builds the history the same way as local chat.
 * @returns true when an answer arrived.
 */
export async function sendRemote(
  bridge: Bridge,
  convId: string,
  text: string,
  remote: { connectionId: string; model: string },
  options: { temperature?: number; systemPrompt?: string } = {},
): Promise<boolean> {
  const conv = getState().conversations.find((c) => c.id === convId);
  if (!conv) return false;
  const content = text.slice(0, MAX_PROMPT_CHARS);
  const userTurn: ChatTurn = { id: newId("turn"), role: "user", content, ts: Date.now() };
  const assistantTurn: ChatTurn = { id: newId("turn"), role: "assistant", content: "", ts: Date.now(), model: `${remote.model} (${remote.connectionId})`, streaming: true, receipt: null };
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
  const { messages } = fitHistory(full);
  const started = Date.now();
  const r = await bridge.connections.complete(
    remote.connectionId,
    remote.model,
    messages.map((m) => ({ role: m.role as "system" | "user" | "assistant", content: m.content })),
    options.temperature !== undefined ? { temperature: options.temperature } : undefined,
  );
  if (!r.ok) {
    patchTurn(convId, assistantTurn.id, { streaming: false, error: (r as { declined?: boolean }).declined ? "Not sent: you declined sending this chat to the connection." : r.error });
    return false;
  }
  patchTurn(convId, assistantTurn.id, {
    streaming: false,
    content: r.content,
    stats: { promptTokens: r.usage.promptTokens, completionTokens: r.usage.completionTokens, totalMs: Date.now() - started },
  });
  return true;
}

/** Retries the last user message of a conversation (drops the failed assistant turn). `options` are the settings of the
 *  chat window, the same as for a new message: without them a retry forgot the system prompt and the temperature. */
export async function retryLast(bridge: Bridge, convId: string, options: Parameters<typeof sendMessage>[3] = {}): Promise<void> {
  const conv = getState().conversations.find((c) => c.id === convId);
  if (!conv) return;
  const lastUser = [...conv.turns].reverse().find((t) => t.role === "user");
  if (!lastUser) return;
  const idx = conv.turns.lastIndexOf(lastUser);
  update(convId, (c) => ({ ...c, turns: c.turns.slice(0, idx) }));
  await sendMessage(bridge, convId, lastUser.content, options);
}

export function activeStream(convId: string): string | null {
  for (const [streamId, v] of live) if (v.conv === convId) return streamId;
  return null;
}

/**
 * Adds `text` to the reply that is streaming in `convId` (MPI-12, MPX-5).
 *
 * - `"now"`: the current reply is closed, the text is recorded as a user turn, and the rest of the stream goes into a
 *   new assistant turn, so the history shows the order the model saw.
 * - `"context"`: the same split, but the model is told to fold the text into the answer it is writing and continue it
 *   (the user turn shows "Context update: …").
 * - `"after"`: a follow-up. Nothing changes until the answer ends; the shell then sends a `follow-up` event and the
 *   split happens there. Follow-ups the answer never reached (it was cut) are reported when the reply ends.
 *
 * Returns an error message, or null on success.
 *
 * Security: the text is trimmed and capped at 32 KiB here and again in the shell (CWE-400); the kind is a fixed union
 * mapped to allow-listed option values, so no caller text reaches the option fields (CWE-20).
 */
export async function injectMessage(
  bridge: Bridge,
  convId: string,
  text: string,
  kind: AddKind = "now",
  extendTokens?: number,
): Promise<string | null> {
  const streamId = activeStream(convId);
  const content = text.trim().slice(0, 32 * 1024);
  if (!streamId || !content) return "There is no reply to add to.";
  const target = live.get(streamId);
  if (kind === "after" && (target?.queued?.length ?? 0) >= MAX_QUEUED_FOLLOW_UPS) return "Too many follow-ups are waiting for this reply.";
  const base =
    kind === "now"
      ? undefined
      : kind === "boundary"
        ? ({ when: "boundary" } as const)
        : kind === "context"
          ? ({ as: "context" } as const)
          : ({ when: "after_answer" } as const);
  const ext = typeof extendTokens === "number" && Number.isInteger(extendTokens) && extendTokens > 0 && extendTokens <= 8192 ? extendTokens : undefined;
  const options = ext !== undefined ? { ...(base ?? {}), extendTokens: ext } : base;
  const r = options ? await bridge.chat.inject(streamId, content, options) : await bridge.chat.inject(streamId, content);
  if (!r.ok) return r.error;
  const conv = getState().conversations.find((c) => c.id === convId);
  const still = live.get(streamId);
  if (!conv || !target || !still) return null; // the reply ended meanwhile; nothing to split
  if (kind === "after") {
    live.set(streamId, { ...still, queued: [...(still.queued ?? []), content] });
    return null;
  }
  splitAt(streamId, still.received, kind === "context" ? CONTEXT_LABEL + content : content, content, r.mode);
  return null;
}

/** MPX-5: extends the active streaming reply's token budget with a context continuation. */
export async function keepGoing(bridge: Bridge, convId: string, extraTokens: number = KEEP_GOING_TOKENS): Promise<string | null> {
  return injectMessage(bridge, convId, KEEP_GOING_PROMPT, "context", extraTokens);
}

/** MPX-5: follow-ups waiting for the reply streaming in `convId` to end. */
export function queuedFollowUps(convId: string): number {
  const streamId = activeStream(convId);
  return (streamId ? live.get(streamId)?.queued?.length : 0) ?? 0;
}

/**
 * Closes the current assistant turn after the first `at` characters of the stream and opens a user turn (`shown`) and
 * a new assistant turn that receives the rest. Text already received past `at` moves to the new turn. `at` is clamped
 * to what was received (CWE-20).
 */
function splitAt(streamId: string, at: number, shown: string, text: string, mode: InjectMode | null): void {
  const l = live.get(streamId);
  if (!l) return;
  const conv = getState().conversations.find((c) => c.id === l.conv);
  if (!conv) return;
  const last = l.parts[l.parts.length - 1];
  const cut = Math.max(last.start, Math.min(at, l.received));
  const current = conv.turns.find((t) => t.id === l.turn);
  const chars = Array.from(current?.content ?? "");
  const keep = chars.slice(0, cut - last.start).join("");
  const moved = chars.slice(cut - last.start).join("");
  const userTurn: ChatTurn = { id: newId("turn"), role: "user", content: shown, ts: Date.now() };
  const next: ChatTurn = { id: newId("turn"), role: "assistant", content: moved, ts: Date.now(), model: conv.model, streaming: true, receipt: null, injectMode: mode ?? current?.injectMode ?? null };
  patchTurn(l.conv, l.turn, { content: keep, streaming: false, injectMode: null });
  update(l.conv, (c) => ({ ...c, updatedAt: Date.now(), turns: [...c.turns, userTurn, next] }));
  live.set(streamId, { ...l, turn: next.id, parts: [...l.parts, { turn: next.id, user: userTurn.id, text, start: cut }] });
}

/**
 * MPX-5: a queued follow-up entered the reply. The oldest queued text becomes the user turn. When the runtime names a
 * position not received yet, the split waits for it (applied in the `delta` handler); otherwise it happens now.
 */
function applyFollowUp(streamId: string, atChars: number | null): void {
  const l = live.get(streamId);
  if (!l) return;
  const [text, ...rest] = l.queued ?? [];
  // SECURITY: an event for a follow-up this window never queued changes nothing (CWE-20).
  if (text === undefined) return;
  live.set(streamId, { ...l, queued: rest });
  const at = typeof atChars === "number" && Number.isFinite(atChars) && atChars >= 0 ? Math.floor(atChars) : null;
  if (at !== null && at > l.received) {
    live.set(streamId, { ...live.get(streamId)!, pendingSplit: { at, text } });
    return;
  }
  splitAt(streamId, at ?? l.received, text, text, null);
}

/** True when the reply streaming in `convId` has a queued follow-up or an added message that can still be taken back (native only). */
export function canUndo(convId: string): boolean {
  const streamId = activeStream(convId);
  const l = streamId ? live.get(streamId) : undefined;
  return !!l && !l.pendingSplit && ((l.queued?.length ?? 0) > 0 || l.parts.length > 1);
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
  const hasQueued = (l?.queued?.length ?? 0) > 0;
  if (!streamId || !l || (!hasQueued && l.parts.length < 2)) return { ok: false, error: "There is no added message to take back." };
  const target = hasQueued ? null : l.parts[l.parts.length - 1];
  const r = await bridge.chat.undo(streamId);
  if (!r.ok) return r;
  const now = live.get(streamId);
  // MPX-5 / MPX-D6: when a queued follow-up was dequeued before entering the reply, drop it from the waiting queue.
  if (hasQueued && r.undo === "dequeued") {
    const q = now?.queued ?? l.queued ?? [];
    if (q.length > 0) {
      const removed = q[q.length - 1];
      if (now) live.set(streamId, { ...now, queued: q.slice(0, -1) });
      return { ok: true, text: removed };
    }
    return { ok: true, text: null };
  }
  // A rollback may already have removed the part (it can arrive before this answer); fold only if it is still there.
  if (target && now && now.parts[now.parts.length - 1]?.turn === target.turn) foldLastPart(streamId);
  return { ok: true, text: target?.text ?? null };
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
  patchTurn(l.conv, last.turn, (t) => ({ content: Array.from(t.content).slice(0, room).join(""), streaming: true, epistemic: trimSpans(t.epistemic, room) }));
  live.set(streamId, { ...l, turn: last.turn, parts, received: keep });
}

// SECURITY: header values come from the proxy (or anything it relays); only plain model-name characters are kept,
// and React renders them as text, so a hostile value can neither inject markup nor grow the store (CWE-20, CWE-79).
const SERVED_MODEL_RE = /^[A-Za-z0-9._:/@+-]{1,200}$/;
const UPSTREAM_RE = /^[a-z0-9_-]{1,32}(:[A-Za-z0-9._-]{1,64})?$/;

/**
 * NSR-17: reads `x-nexus-served-model` and `x-nexus-upstream` from an answer's headers.
 * @param headers the x-nexus-* headers the shell passed on (may be undefined).
 * @returns the fields that passed the allow-lists; missing or malformed values are left out.
 */
export function servedFacts(headers: Record<string, string> | undefined): { servedModel?: string; upstream?: string } {
  const out: { servedModel?: string; upstream?: string } = {};
  const model = headers?.["x-nexus-served-model"]?.trim();
  const upstream = headers?.["x-nexus-upstream"]?.trim();
  if (model && SERVED_MODEL_RE.test(model)) out.servedModel = model;
  if (upstream && UPSTREAM_RE.test(upstream)) out.upstream = upstream;
  return out;
}

/**
 * NSR-15: the model a new chat starts on. The Settings default wins when the proxy serves it; else the first
 * served model; else the default (the send then reports the proxy error instead of switching silently).
 */
export function initialChatModel(defaultModel: string, served: readonly string[] | null | undefined): string {
  const bare = (n: string) => (n.endsWith(":latest") ? n.slice(0, -":latest".length) : n);
  if (!served || served.length === 0) return defaultModel;
  const hit = served.find((n) => bare(n) === bare(defaultModel));
  return hit ?? served[0];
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
      // NSR-17: keep what the proxy says really answered, so the turn never claims the requested model did.
      const served = servedFacts(event.headers);
      patchTurn(target.conv, target.turn, { headers: event.headers, receipt, ...served });
      recordSavings(receipt, bridge);
      break;
    }
    case "delta": {
      const split = target.pendingSplit;
      const n = codePoints(event.content);
      if (split && target.received + n >= split.at) {
        // MPX-5: the follow-up's answer starts inside this piece; split it at the runtime's position.
        const chars = Array.from(event.content);
        const head = chars.slice(0, split.at - target.received).join("");
        patchTurn(target.conv, target.turn, (t) => ({ content: (t.content + head).slice(0, 1_000_000) }));
        live.set(event.streamId, { ...target, received: split.at, pendingSplit: undefined });
        splitAt(event.streamId, split.at, split.text, split.text, null);
        const after = live.get(event.streamId)!;
        const tail = chars.slice(split.at - target.received).join("");
        patchTurn(after.conv, after.turn, (t) => ({ content: (t.content + tail).slice(0, 1_000_000) }));
        after.received += codePoints(tail);
        break;
      }
      // LC-64: plain streamed text is applied at once but re-rendered at most once per frame.
      patchTurnDeferred(target.conv, target.turn, (t) => ({ content: (t.content + event.content).slice(0, 1_000_000) }));
      target.received += n;
      break;
    }
    case "follow-up":
      applyFollowUp(event.streamId, event.atChars);
      break;
    case "epistemic": {
      // CAP-358: colours arrive in stream positions; each part of the reply (a turn) gets its own share.
      const clean = (Array.isArray(event.spans) ? event.spans : []).map(cleanSpan).filter((s): s is EpiSpan => s !== null);
      for (const [turn, spans] of spansByTurn(target.parts, clean)) {
        patchTurnDeferred(target.conv, turn, (t) => ({ epistemic: mergeSpans(t.epistemic, spans) }));
      }
      break;
    }
    case "rollback":
      applyRollback(event.streamId, event.keepChars);
      break;
    case "inject-ready":
      patchTurn(target.conv, target.turn, { injectMode: event.mode });
      break;
    case "injected":
      break;
    case "done": {
      patchTurn(target.conv, target.turn, { streaming: false, stats: event.stats, injectMode: null, nxdb: cleanNxdb(event.nxdb), cutAtLimit: event.stopReason === "length" });
      live.delete(event.streamId);
      // MPX-5: follow-ups are attached only when the answer ends normally; say which were not sent.
      const left = target.queued ?? [];
      const dropped = Math.max(left.length, Math.min(Number(event.followUpsDropped ?? 0) || 0, MAX_QUEUED_FOLLOW_UPS));
      if (dropped > 0)
        toast(
          "info",
          dropped === 1 ? "Follow-up not sent" : `${dropped} follow-ups not sent`,
          `The answer was cut before it ended, so the queued message${dropped === 1 ? " was" : "s were"} not sent. Send ${dropped === 1 ? "it" : "them"} again as a new message.${left[0] ? ` First: "${left[0].slice(0, 80)}"` : ""}`,
        );
      persist(bridge);
      break;
    }
    case "error":
      patchTurn(target.conv, target.turn, { streaming: false, error: event.error, injectMode: null });
      live.delete(event.streamId);
      toast("danger", "The reply stopped", event.error);
      persist(bridge);
      break;
  }
}

/**
 * NXDB-PC-26: keeps a reply's NXDB sources only in the shape the shell sends (store name, whole `n`, short text
 * labels); anything else is dropped. Security: defence in depth for data from the shell, shown as text only (CWE-20).
 */
export function cleanNxdb(v: unknown): NxdbSources | null {
  if (!v || typeof v !== "object") return null;
  const o = v as { store?: unknown; sources?: unknown };
  if (typeof o.store !== "string" || !/^[a-z0-9_-]{1,48}$/.test(o.store)) return null;
  const sources = (Array.isArray(o.sources) ? o.sources : [])
    .filter((x): x is { n: number; label: string } => {
      const s = x as { n?: unknown; label?: unknown };
      return Number.isInteger(s?.n) && (s.n as number) >= 1 && (s.n as number) <= 256 && typeof s.label === "string" && s.label.length > 0 && s.label.length <= 300;
    })
    .slice(0, 32)
    .map((s) => ({ n: s.n, label: s.label }));
  const skipped = (v as { skipped?: unknown }).skipped;
  return typeof skipped === "string" && /^[a-z_]{1,48}$/.test(skipped) ? { store: o.store, sources, skipped } : { store: o.store, sources };
}

/** NXDB-PC-26: stores the Chat picker offers, and which store the runtime adds by itself for a model. */
export interface NxdbChoices {
  names: string[];
  /** Model (bare name, as the runtime compares it) -> store added automatically; empty when automatic use is off. */
  auto: Record<string, string>;
}

/** The runtime's model-name comparison (`nxdb_routes::bare_model`): trimmed, one container suffix removed. */
function bareModel(name: string): string {
  const n = name.trim();
  for (const suf of [".nexus", ".nxm", ".dbrt"]) if (n.endsWith(suf)) return n.slice(0, -suf.length);
  return n;
}

/** Reads the runtime's `nxdbList` answer into picker choices (readable stores only; nothing while the feature is off). */
export function nxdbChoices(data: { enabled?: boolean; auto_bound?: boolean; stores?: { name?: string; ok?: boolean; model?: string | null }[] } | null | undefined): NxdbChoices {
  if (!data?.enabled) return { names: [], auto: {} };
  const ok = (data.stores ?? []).filter((s) => s.ok && typeof s.name === "string" && /^[a-z0-9_-]{1,48}$/.test(s.name));
  const auto: Record<string, string> = {};
  if (data.auto_bound) for (const s of ok) if (s.model && !(bareModel(s.model) in auto)) auto[bareModel(s.model)] = s.name as string;
  return { names: ok.map((s) => s.name as string), auto };
}

/**
 * The picker's options for `model`: the empty choice says what really happens (the store the runtime adds by itself,
 * or none), so the picker never reads "No store" while a store is in use (NXDB-PC-26).
 */
export function nxdbPickerOptions(c: NxdbChoices, model: string): { value: string; label: string }[] {
  const auto = c.auto[bareModel(model)];
  return [{ value: "", label: auto ? `Store: ${auto} (automatic)` : "No store" }, ...c.names.map((n) => ({ value: n, label: `Store: ${n}` }))];
}

/** Exports one conversation as Markdown (idea 44); receipts included, nothing else. */
export function conversationMarkdown(c: Conversation): string {
  const lines = [`# ${c.title}`, "", `Model: ${c.model} · ${new Date(c.createdAt).toLocaleString()}`, ""];
  for (const t of c.turns) {
    lines.push(`## ${t.role === "user" ? "You" : t.editedAt ? "Assistant, changed by you" : "Assistant"}`, "", t.content || (t.error ? `_Error: ${t.error}_` : ""), "");
    if (t.receipt && t.receipt.originalTokens !== null) {
      lines.push(`> Context: ${t.receipt.originalTokens} → ${t.receipt.packedTokens} tokens`, "");
    }
  }
  return lines.join("\n");
}
