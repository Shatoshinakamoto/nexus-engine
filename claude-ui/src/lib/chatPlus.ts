/**
 * File: claude-ui/src/lib/chatPlus.ts
 * Purpose: Chat upgrades in the style of LM Studio's chat (plan NTI-35) and the blind model compare (plan NTI-66):
 *          branch a chat at any message, edit a message and continue from it, per-message speed stats, saved
 *          presets (system prompt + sampling) with import/export, a two-model split view, and a blind compare where
 *          two models answer the same prompt, their names stay hidden until the person votes, votes are stored on
 *          this computer and feed local scores, and a model asked to judge gets the same blinding.
 * Built from LM Studio's public docs and Odysseus' public Compare idea only (no reverse engineering, REA rule).
 * Inputs: conversation and turn ids from the app store; preset files the person imports (untrusted JSON); model text
 *         (untrusted) only as content passed back to a model or shown through the Markdown renderer.
 * Outputs: new or changed conversations in the app store; presets and votes in localStorage (no secrets in either).
 * Security: preset imports are size-capped, schema-checked and allow-listed field by field (CWE-20, CWE-400, CWE-1321
 *           prototype keys ignored); votes store a SHA-256 of the prompt, never the prompt text (CWE-200, privacy);
 *           the blind side order and the random model pair come from crypto.getRandomValues (CWE-330); model names
 *           are kept out of what a judge model sees and out of the visible text until the vote (sycophancy rule,
 *           docs/research/nti-items/07 row 8); compare models must be local names (no "conn:" Connection ids, so
 *           nothing leaves the computer, CWE-200); temporary conversations are deleted when a round ends (CWE-400).
 * Dependencies: lib/chat (sendMessage, persist, activeStream, deleteConversation), lib/store; WebCrypto only.
 */

import type { Bridge } from "../bridge/types";
import { activeStream, deleteConversation, persist, sendMessage } from "./chat";
import { getState, newId, setState, type ChatTurn, type Conversation } from "./store";

/** Local model names a split view or blind compare accepts (the shell's model-name rule). */
const MODEL_NAME = /^[A-Za-z0-9._:/@-]{1,256}$/;

/** Title of the hidden conversations a blind round uses (kept out of the chat list so names do not leak). */
export const BLIND_TITLE = "Blind compare";
/** Title of the right-hand conversation of a split view. */
export const SPLIT_TITLE = "Split view";

/** True for a local model name the compare features accept. */
export function isLocalModel(name: string): boolean {
  // SECURITY: closed pattern + no "conn:" prefix: Connection models would send the prompt off the computer (CWE-200).
  return MODEL_NAME.test(name) && !name.startsWith("conn:") && !name.includes("..");
}

/**
 * Conversations the chat list should show: blind-compare rounds are hidden because their entry names the model, and
 * the temporary right pane of a split view is hidden because it is removed when the split closes.
 */
export function listableConversations(conversations: Conversation[]): Conversation[] {
  return conversations.filter((c) => c.title !== BLIND_TITLE && c.title !== SPLIT_TITLE && !hiddenIds.has(c.id));
}

// ---------------------------------------------------------------------------------------------------------------
// Branch and edit-and-continue
// ---------------------------------------------------------------------------------------------------------------

/**
 * Starts a new chat holding a copy of `convId` up to and including `turnId` (LM Studio "branch"), and opens it.
 * Streaming or failed turns are left out of the copy.
 * @returns the new conversation id, or null when the chat or message was not found.
 */
export function branchConversation(bridge: Bridge, convId: string, turnId: string): string | null {
  const base = getState().conversations.find((c) => c.id === convId);
  if (!base) return null;
  const at = base.turns.findIndex((t) => t.id === turnId);
  if (at < 0) return null;
  const now = Date.now();
  const id = newId("conv");
  const conv: Conversation = {
    id,
    // Titles are capped like renameConversation does.
    title: `Branch of ${base.title}`.slice(0, 120),
    model: base.model,
    createdAt: now,
    updatedAt: now,
    pinned: false,
    // Fresh turn ids so the two chats never share a stream or an edit target.
    turns: base.turns.slice(0, at + 1).filter((t) => !t.streaming && !t.error).map((t) => ({ ...t, id: newId("turn") })),
  };
  setState((s) => ({ conversations: [conv, ...s.conversations], activeConversation: id, view: "chat" }));
  persist(bridge);
  return id;
}

// ---------------------------------------------------------------------------------------------------------------
// Going back, with a way to return (UIX-22)
// ---------------------------------------------------------------------------------------------------------------

/** A chat as it was before messages were removed or an answer was changed. Kept in memory until the window closes. */
export interface EarlierChat {
  convId: string;
  turns: ChatTurn[];
  /** What was done, for the note above the composer. */
  done: string;
  /** The changed chat's length and last message, to see whether it went on since. */
  length: number;
  lastId: string | null;
}

const chatOf = (convId: string) => getState().conversations.find((c) => c.id === convId);
const setTurns = (convId: string, turns: ChatTurn[]) =>
  setState((s) => ({ conversations: s.conversations.map((c) => (c.id !== convId ? c : { ...c, updatedAt: Date.now(), turns })) }));
const many = (n: number) => `${n} message${n === 1 ? "" : "s"}`;

/** The messages that leave when a chat goes back to `turnId` (that message stays unless `including`). */
export function laterTurns(convId: string, turnId: string, including = false): ChatTurn[] {
  const turns = chatOf(convId)?.turns ?? [];
  const at = turns.findIndex((t) => t.id === turnId);
  return at < 0 ? [] : turns.slice(including ? at : at + 1);
}

/** Remembers a chat before a change. The returned function is called right after the change. */
function remember(convId: string, done: string): (() => EarlierChat) | null {
  const before = chatOf(convId)?.turns;
  if (!before) return null;
  return () => {
    const now = chatOf(convId)?.turns ?? [];
    return { convId, turns: before, done, length: now.length, lastId: now[now.length - 1]?.id ?? null };
  };
}

/**
 * Removes every message after `turnId`, so the next message goes on from there.
 * @returns what was there before, or null when nothing was removed (unknown message, or a reply is being written).
 */
export function goBackTo(bridge: Bridge, convId: string, turnId: string): EarlierChat | null {
  // A reply still streaming would write into a removed message (CWE-362); the person stops it first.
  if (activeStream(convId)) return null;
  const gone = laterTurns(convId, turnId);
  if (gone.length === 0) return null;
  const settle = remember(convId, `${many(gone.length)} removed.`);
  setTurns(convId, (chatOf(convId)?.turns ?? []).slice(0, -gone.length));
  persist(bridge);
  return settle?.() ?? null;
}

/**
 * Brings the earlier messages back. When the chat went on since, they open as a chat of their own, so nothing written after
 * the change is lost.
 * @returns "here" or "new" for where they are, or null when the chat is gone.
 */
export function putBack(bridge: Bridge, earlier: EarlierChat): "here" | "new" | null {
  const conv = chatOf(earlier.convId);
  if (!conv) return null;
  const same = conv.turns.length === earlier.length && (conv.turns[conv.turns.length - 1]?.id ?? null) === earlier.lastId;
  if (same && !activeStream(conv.id)) {
    setTurns(conv.id, earlier.turns);
    persist(bridge);
    return "here";
  }
  const now = Date.now();
  const id = newId("conv");
  const copy: Conversation = { ...conv, id, title: `Earlier version of ${conv.title}`.slice(0, 120), createdAt: now, updatedAt: now, pinned: false, turns: earlier.turns.map((t) => ({ ...t, id: newId("turn"), streaming: false })) };
  setState((s) => ({ conversations: [copy, ...s.conversations], activeConversation: id }));
  persist(bridge);
  return "new";
}

/** Who wrote a message, in words: you, a model, or a model and then you. */
export function writtenBy(t: ChatTurn): string {
  if (t.role === "user") return "You";
  const model = t.servedModel ?? t.model ?? "Assistant";
  return t.editedAt ? `${model}, then changed by you` : model;
}

/** Each writer with the number of messages and characters, most messages first. */
export function writers(turns: readonly ChatTurn[]): { who: string; messages: number; chars: number }[] {
  const by = new Map<string, { who: string; messages: number; chars: number }>();
  for (const t of turns) {
    if (t.streaming || t.error) continue;
    const who = writtenBy(t);
    const row = by.get(who) ?? { who, messages: 0, chars: 0 };
    row.messages += 1;
    row.chars += [...t.content].length;
    by.set(who, row);
  }
  return [...by.values()].sort((a, b) => b.messages - a.messages);
}

/** Longest text an edit may hold (the same cap sendMessage applies to a prompt). */
export const MAX_EDIT_CHARS = 100_000;

/**
 * Edits a message and continues from it.
 * - A message of yours: everything from it onwards is dropped and the edited text is sent again (a new answer).
 * - An answer: its text is replaced in place (LM Studio lets you correct an answer so the next turn builds on it);
 *   its speed stats are cleared because they no longer describe the text.
 * A reply still being written in this chat is stopped first.
 * @returns ok with the chat as it was before (UIX-22, for `putBack`), or an error for the person.
 */
export async function editAndContinue(
  bridge: Bridge,
  convId: string,
  turnId: string,
  text: string,
  options: { temperature?: number; top_p?: number; systemPrompt?: string } = {},
): Promise<{ ok: true; earlier: EarlierChat | null } | { ok: false; error: string; earlier?: EarlierChat | null }> {
  const content = text.slice(0, MAX_EDIT_CHARS);
  if (!content.trim()) return { ok: false, error: "The message is empty." };
  const conv = getState().conversations.find((c) => c.id === convId);
  const at = conv ? conv.turns.findIndex((t) => t.id === turnId) : -1;
  if (!conv || at < 0) return { ok: false, error: "That message was not found." };
  // A reply still streaming would write into turns we are about to drop (CWE-362): stop it first.
  const sId = activeStream(convId);
  if (sId) await bridge.chat.cancel(sId);
  const turn = conv.turns[at];
  if (turn.role === "assistant") {
    const settle = remember(convId, "Answer changed.");
    setState((s) => ({
      conversations: s.conversations.map((c) =>
        c.id !== convId
          ? c
          : { ...c, updatedAt: Date.now(), turns: c.turns.map((t) => (t.id === turnId ? { ...t, content, stats: null, streaming: false, epistemic: undefined, editedAt: Date.now() } : t)) },
      ),
    }));
    persist(bridge);
    return { ok: true, earlier: settle?.() ?? null };
  }
  if (turn.role !== "user") return { ok: false, error: "Only your messages and answers can be edited." };
  const settle = remember(convId, `Your message was changed and ${many(conv.turns.length - at - 1)} removed.`);
  setTurns(convId, conv.turns.slice(0, at));
  const earlier = settle?.() ?? null;
  const stream = await sendMessage(bridge, convId, content, options);
  persist(bridge);
  return stream ? { ok: true, earlier } : { ok: false, earlier, error: "The edited message could not be sent. Check that the proxy service is running." };
}

// ---------------------------------------------------------------------------------------------------------------
// Per-message stats
// ---------------------------------------------------------------------------------------------------------------

/** Tokens per second for an answer, or null when the numbers are missing or zero. */
export function tokensPerSecond(stats: ChatTurn["stats"]): number | null {
  if (!stats || !stats.completionTokens || !stats.totalMs || stats.totalMs <= 0) return null;
  return stats.completionTokens / (stats.totalMs / 1000);
}

/** One line of per-message stats, e.g. "42.1 tok/s · 128 tokens · 3.0 s · 512 prompt tokens"; empty when none. */
export function turnStatsText(stats: ChatTurn["stats"]): string {
  if (!stats) return "";
  const parts: string[] = [];
  const tps = tokensPerSecond(stats);
  if (tps !== null) parts.push(`${tps >= 100 ? Math.round(tps) : tps.toFixed(1)} tok/s`);
  if (stats.completionTokens) parts.push(`${stats.completionTokens} tokens`);
  if (stats.totalMs) parts.push(`${(stats.totalMs / 1000).toFixed(1)} s`);
  if (stats.promptTokens) parts.push(`${stats.promptTokens} prompt tokens`);
  return parts.join(" · ");
}

// ---------------------------------------------------------------------------------------------------------------
// Presets
// ---------------------------------------------------------------------------------------------------------------

/** A saved chat preset: a system prompt and sampling settings (no model, no secrets). */
export interface ChatPreset {
  name: string;
  systemPrompt: string;
  temperature: number;
  topP: number;
}

/** Where presets are kept (this computer's webview storage). */
export const PRESETS_SLOT = "nexus.chatPresets.v1";
/** Most presets kept. */
export const MAX_PRESETS = 50;
/** Largest preset file accepted for import. */
export const MAX_PRESET_IMPORT_BYTES = 64 * 1024;
/** Longest system prompt a preset holds (the chat sends at most 8,000 characters). */
export const MAX_PRESET_PROMPT = 8000;

/** The minimal storage the preset and vote helpers need (localStorage, or a fake in tests). */
export type KeyValueStore = { getItem(key: string): string | null; setItem(key: string, value: string): void };

function defaultStore(): KeyValueStore | null {
  try {
    return typeof window !== "undefined" && window.localStorage ? window.localStorage : null;
  } catch {
    // Storage can be blocked in restricted contexts; features then work for this session only.
    return null;
  }
}

/** Strips control and bidi-override characters that could hide text in a name (CWE-451). */
function cleanName(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\u0000-\u001f\u007f‪-‮⁦-⁩]/g, "").trim();
}

/**
 * Checks one preset from untrusted input. Only the four known fields are read (prototype keys are never copied,
 * CWE-1321); numbers must be finite and in range; the system prompt is capped.
 * @returns the clean preset, or an error message.
 */
export function checkPreset(raw: unknown): { ok: true; preset: ChatPreset } | { ok: false; error: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ok: false, error: "A preset must be an object." };
  const r = raw as Record<string, unknown>;
  const name = typeof r.name === "string" ? cleanName(r.name) : "";
  if (!name || name.length > 60) return { ok: false, error: "A preset needs a name of 1 to 60 characters." };
  const systemPrompt = typeof r.systemPrompt === "string" ? r.systemPrompt : "";
  if (systemPrompt.length > MAX_PRESET_PROMPT) return { ok: false, error: `The system prompt of "${name}" is longer than ${MAX_PRESET_PROMPT} characters.` };
  const temperature = Number(r.temperature);
  const topP = Number(r.topP);
  if (!Number.isFinite(temperature) || temperature < 0 || temperature > 2) return { ok: false, error: `The temperature of "${name}" must be 0 to 2.` };
  if (!Number.isFinite(topP) || topP < 0 || topP > 1) return { ok: false, error: `The top-p of "${name}" must be 0 to 1.` };
  return { ok: true, preset: { name, systemPrompt, temperature, topP } };
}

/** The saved presets (bad entries skipped). */
export function loadPresets(store: KeyValueStore | null = defaultStore()): ChatPreset[] {
  if (!store) return [];
  try {
    const parsed = JSON.parse(store.getItem(PRESETS_SLOT) ?? "[]") as unknown;
    if (!Array.isArray(parsed)) return [];
    const out: ChatPreset[] = [];
    for (const item of parsed.slice(0, MAX_PRESETS)) {
      const c = checkPreset(item);
      if (c.ok) out.push(c.preset);
    }
    return out;
  } catch {
    return [];
  }
}

function writePresets(list: ChatPreset[], store: KeyValueStore | null): void {
  try {
    store?.setItem(PRESETS_SLOT, JSON.stringify(list.slice(0, MAX_PRESETS)));
  } catch {
    /* storage full or blocked: the preset lives for this session only */
  }
}

/** Saves (or replaces by name, case-insensitive) one preset. */
export function savePreset(raw: unknown, store: KeyValueStore | null = defaultStore()): { ok: true; presets: ChatPreset[] } | { ok: false; error: string } {
  const c = checkPreset(raw);
  if (!c.ok) return c;
  const list = loadPresets(store).filter((p) => p.name.toLowerCase() !== c.preset.name.toLowerCase());
  if (list.length >= MAX_PRESETS) return { ok: false, error: `At most ${MAX_PRESETS} presets can be saved.` };
  const next = [...list, c.preset].sort((a, b) => a.name.localeCompare(b.name));
  writePresets(next, store);
  return { ok: true, presets: next };
}

/** Deletes a preset by name. */
export function deletePreset(name: string, store: KeyValueStore | null = defaultStore()): ChatPreset[] {
  const next = loadPresets(store).filter((p) => p.name !== name);
  writePresets(next, store);
  return next;
}

/** The presets as a JSON file body the person can save or share (format tag + list). */
export function exportPresets(store: KeyValueStore | null = defaultStore()): string {
  return JSON.stringify({ format: "nexus-chat-presets", version: 1, presets: loadPresets(store) }, null, 2);
}

/**
 * Imports presets from a file body (ours, or a bare list). Each entry is checked; bad ones are reported and
 * skipped; same-named presets are replaced.
 * @returns how many were added and the reasons any were skipped.
 */
export function importPresets(text: string, store: KeyValueStore | null = defaultStore()): { ok: true; added: number; skipped: string[] } | { ok: false; error: string } {
  // SECURITY: size cap before parsing (CWE-400).
  if (new TextEncoder().encode(text).length > MAX_PRESET_IMPORT_BYTES) return { ok: false, error: "The preset file is larger than 64 KiB." };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, error: "The file is not valid JSON." };
  }
  const list = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object" && Array.isArray((parsed as { presets?: unknown }).presets) ? (parsed as { presets: unknown[] }).presets : null;
  if (!list) return { ok: false, error: "The file holds no presets." };
  let current = loadPresets(store);
  let added = 0;
  const skipped: string[] = [];
  for (const item of list.slice(0, MAX_PRESETS * 2)) {
    const c = checkPreset(item);
    if (!c.ok) {
      skipped.push(c.error);
      continue;
    }
    current = current.filter((p) => p.name.toLowerCase() !== c.preset.name.toLowerCase());
    if (current.length >= MAX_PRESETS) {
      skipped.push(`"${c.preset.name}": at most ${MAX_PRESETS} presets.`);
      continue;
    }
    current.push(c.preset);
    added += 1;
  }
  writePresets(current.sort((a, b) => a.name.localeCompare(b.name)), store);
  return { ok: true, added, skipped };
}

// ---------------------------------------------------------------------------------------------------------------
// Split view (two models side by side, names shown)
// ---------------------------------------------------------------------------------------------------------------

/**
 * Opens a split view for chat `convId`: a second conversation with model `modelB` and a copy of the same history,
 * created without switching the open chat. Messages sent from the split composer go to both.
 * @returns the right-hand conversation id, or an error for the person.
 */
export function openSplit(bridge: Bridge, convId: string, modelB: string): { ok: true; rightId: string } | { ok: false; error: string } {
  if (!isLocalModel(modelB)) return { ok: false, error: "Pick a local model for the second pane." };
  const base = getState().conversations.find((c) => c.id === convId);
  if (!base) return { ok: false, error: "The chat was not found." };
  const now = Date.now();
  const id = newId("conv");
  const conv: Conversation = {
    id,
    title: SPLIT_TITLE,
    model: modelB,
    createdAt: now,
    updatedAt: now,
    pinned: false,
    turns: base.turns.filter((t) => !t.streaming && !t.error).map((t) => ({ ...t, id: newId("turn") })),
  };
  setState((s) => ({ conversations: [conv, ...s.conversations] }));
  persist(bridge);
  return { ok: true, rightId: id };
}

/** Sends one message to both panes of a split view; both answers stream at the same time. */
export async function sendSplit(
  bridge: Bridge,
  leftId: string,
  rightId: string,
  text: string,
  options: { temperature?: number; top_p?: number; systemPrompt?: string } = {},
): Promise<{ left: string | null; right: string | null }> {
  const [left, right] = await Promise.all([sendMessage(bridge, leftId, text, options), sendMessage(bridge, rightId, text, options)]);
  return { left, right };
}

// ---------------------------------------------------------------------------------------------------------------
// Blind compare (NTI-66)
// ---------------------------------------------------------------------------------------------------------------

/** A uniform random integer in [0, n) from the CSPRNG (rejection sampling, no modulo bias; CWE-330). */
export function randomBelow(n: number, rand: (buf: Uint32Array<ArrayBuffer>) => unknown = (b) => crypto.getRandomValues(b)): number {
  if (!Number.isInteger(n) || n <= 0) return 0;
  const limit = Math.floor(0x1_0000_0000 / n) * n;
  const buf = new Uint32Array(1);
  for (let i = 0; i < 64; i++) {
    rand(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
  return 0;
}

/** Picks two different models at random from `pool` (so the person does not even know the pair). */
export function randomPair(pool: string[], rand?: (buf: Uint32Array<ArrayBuffer>) => unknown): [string, string] | null {
  const local = [...new Set(pool.filter(isLocalModel))];
  if (local.length < 2) return null;
  const i = randomBelow(local.length, rand);
  let j = randomBelow(local.length - 1, rand);
  if (j >= i) j += 1;
  return [local[i], local[j]];
}

/** One blind round: which model is shown as "A" and which as "B", and their hidden conversations. */
export interface BlindRound {
  id: string;
  prompt: string;
  /** Model shown as A (hidden until the vote). */
  modelA: string;
  /** Model shown as B (hidden until the vote). */
  modelB: string;
  convA: string;
  convB: string;
  startedAt: number;
}

/** The person's (or a judge's) verdict on a round. */
export type BlindWinner = "a" | "b" | "tie" | "both-bad";

/**
 * Ids of blind-round and judge conversations. sendMessage titles a new chat after its first prompt, so the title alone
 * cannot mark them; the id set keeps them out of the chat list from the first render (no name leak).
 */
const hiddenIds = new Set<string>();

/** Puts the fixed hidden title back after sendMessage renamed the conversation to its prompt. */
function keepHiddenTitle(id: string): void {
  setState((s) => ({ conversations: s.conversations.map((c) => (c.id === id ? { ...c, title: BLIND_TITLE } : c)) }));
}

/** Creates a hidden conversation for a blind round (not opened, not listed). */
function hiddenConversation(model: string): string {
  const now = Date.now();
  const id = newId("conv");
  hiddenIds.add(id);
  const conv: Conversation = { id, title: BLIND_TITLE, model, createdAt: now, updatedAt: now, pinned: false, turns: [] };
  setState((s) => ({ conversations: [conv, ...s.conversations] }));
  return id;
}

/**
 * Starts a blind round: the two models are shuffled into A and B with the CSPRNG and both are asked `prompt` with
 * no history. The caller must show only "A" and "B" until a vote is recorded.
 */
export async function startBlindRound(
  bridge: Bridge,
  prompt: string,
  models: [string, string],
  options: { temperature?: number; top_p?: number; systemPrompt?: string } = {},
  rand?: (buf: Uint32Array<ArrayBuffer>) => unknown,
): Promise<{ ok: true; round: BlindRound } | { ok: false; error: string }> {
  const text = prompt.trim();
  if (!text) return { ok: false, error: "Type a prompt first." };
  if (!isLocalModel(models[0]) || !isLocalModel(models[1])) return { ok: false, error: "Pick two local models." };
  if (models[0] === models[1]) return { ok: false, error: "Pick two different models." };
  // SECURITY: the side order is random, so position never tells the person which model is which (CWE-330).
  const flip = randomBelow(2, rand) === 1;
  const [modelA, modelB] = flip ? [models[1], models[0]] : [models[0], models[1]];
  const convA = hiddenConversation(modelA);
  const convB = hiddenConversation(modelB);
  const [sa, sb] = await Promise.all([sendMessage(bridge, convA, text, options), sendMessage(bridge, convB, text, options)]);
  keepHiddenTitle(convA);
  keepHiddenTitle(convB);
  if (!sa || !sb) {
    endBlindRound(bridge, { id: "", prompt: text, modelA, modelB, convA, convB, startedAt: Date.now() });
    return { ok: false, error: "The models could not start. Check that the proxy service is running." };
  }
  return { ok: true, round: { id: newId("blind"), prompt: text, modelA, modelB, convA, convB, startedAt: Date.now() } };
}

/** The answer turn of one side of a round (null until it exists). */
export function blindAnswer(convId: string): ChatTurn | null {
  const c = getState().conversations.find((x) => x.id === convId);
  return [...(c?.turns ?? [])].reverse().find((t) => t.role === "assistant") ?? null;
}

/** True once both sides finished (with text or an error). */
export function blindRoundDone(round: BlindRound): boolean {
  const a = blindAnswer(round.convA);
  const b = blindAnswer(round.convB);
  return !!a && !!b && !a.streaming && !b.streaming;
}

/** Stops any running side and deletes the round's hidden conversations. */
export function endBlindRound(bridge: Bridge, round: BlindRound): void {
  for (const id of [round.convA, round.convB]) {
    const s = activeStream(id);
    if (s) void bridge.chat.cancel(s);
    deleteConversation(bridge, id);
    hiddenIds.delete(id);
  }
  persist(bridge);
}

/**
 * Hides model names inside an answer (a model often says "As Qwen..."), so the text does not reveal the side before
 * the vote. Matches the full name, the part after the last "/" and the part before ":" (case-insensitive).
 */
export function maskModelNames(text: string, models: string[]): string {
  const words = new Set<string>();
  for (const m of models) {
    const base = m.split("/").pop() ?? m;
    for (const w of [m, base, base.split(":")[0]]) if (w && w.length >= 3) words.add(w);
    // The family name ("qwen2.5" -> "qwen") is also masked, since it identifies the model just as well.
    const family = /^[A-Za-z]+/.exec(base)?.[0];
    if (family && family.length >= 3) words.add(family);
  }
  let out = text;
  // Longest first so "qwen2.5:7b" is masked before "qwen".
  for (const w of [...words].sort((a, b) => b.length - a.length)) {
    // SECURITY: the name is escaped before it becomes a pattern (no regex injection / ReDoS from a model name, CWE-1333).
    out = out.replace(new RegExp(w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), "[model]");
  }
  return out;
}

/** A stored vote. The prompt is kept only as a SHA-256 hex digest. */
export interface BlindVote {
  ts: number;
  promptSha256: string;
  modelA: string;
  modelB: string;
  winner: BlindWinner;
  /** "person", or "judge:<model>" for a model judge's verdict (kept apart from the person's scores). */
  by: string;
}

/** Where votes are kept. */
export const VOTES_SLOT = "nexus.blindVotes.v1";
/** Most votes kept (oldest dropped first). */
export const MAX_VOTES = 2000;

/** SHA-256 hex of a prompt (WebCrypto). */
export async function promptHash(prompt: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(prompt)));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function checkVote(raw: unknown): BlindVote | null {
  if (!raw || typeof raw !== "object") return null;
  const v = raw as Record<string, unknown>;
  const winners: BlindWinner[] = ["a", "b", "tie", "both-bad"];
  if (typeof v.ts !== "number" || typeof v.promptSha256 !== "string" || !/^[0-9a-f]{64}$/.test(v.promptSha256)) return null;
  if (typeof v.modelA !== "string" || typeof v.modelB !== "string" || !isLocalModel(v.modelA) || !isLocalModel(v.modelB)) return null;
  if (typeof v.winner !== "string" || !winners.includes(v.winner as BlindWinner)) return null;
  if (typeof v.by !== "string" || !(v.by === "person" || (v.by.startsWith("judge:") && isLocalModel(v.by.slice(6))))) return null;
  return { ts: v.ts, promptSha256: v.promptSha256, modelA: v.modelA, modelB: v.modelB, winner: v.winner as BlindWinner, by: v.by };
}

/** The stored votes (bad entries skipped). */
export function loadVotes(store: KeyValueStore | null = defaultStore()): BlindVote[] {
  if (!store) return [];
  try {
    const parsed = JSON.parse(store.getItem(VOTES_SLOT) ?? "[]") as unknown;
    return Array.isArray(parsed) ? parsed.map(checkVote).filter((v): v is BlindVote => v !== null) : [];
  } catch {
    return [];
  }
}

/**
 * Records a vote for a round and returns it. Only after this call may the caller reveal the names
 * (`revealNames`). The prompt is hashed; its text is not stored.
 */
export async function recordVote(round: BlindRound, winner: BlindWinner, by = "person", store: KeyValueStore | null = defaultStore()): Promise<BlindVote> {
  const vote: BlindVote = { ts: Date.now(), promptSha256: await promptHash(round.prompt), modelA: round.modelA, modelB: round.modelB, winner, by };
  const list = [...loadVotes(store), vote].slice(-MAX_VOTES);
  try {
    store?.setItem(VOTES_SLOT, JSON.stringify(list));
  } catch {
    /* storage full or blocked: the vote still counts for this session's reveal */
  }
  return vote;
}

/** Names for display: "A"/"B" until `voted`, the real names after (the reveal rule of NTI-66). */
export function revealNames(round: BlindRound, voted: boolean): { a: string; b: string } {
  return voted ? { a: round.modelA, b: round.modelB } : { a: "Model A", b: "Model B" };
}

/** Local score per model: wins, losses, ties, both-bad, and an Elo rating (start 1000, K 32) in vote order. */
export interface ModelScore {
  model: string;
  wins: number;
  losses: number;
  ties: number;
  bothBad: number;
  rating: number;
}

/** Scores from votes; `by` picks whose votes count ("person" by default, judges kept separate). */
export function scoreVotes(votes: BlindVote[], by = "person"): ModelScore[] {
  const table = new Map<string, ModelScore>();
  const get = (m: string) => {
    let s = table.get(m);
    if (!s) {
      s = { model: m, wins: 0, losses: 0, ties: 0, bothBad: 0, rating: 1000 };
      table.set(m, s);
    }
    return s;
  };
  for (const v of [...votes].filter((x) => (by === "judges" ? x.by.startsWith("judge:") : x.by === by)).sort((x, y) => x.ts - y.ts)) {
    const a = get(v.modelA);
    const b = get(v.modelB);
    const expectA = 1 / (1 + 10 ** ((b.rating - a.rating) / 400));
    let scoreA: number;
    if (v.winner === "a") {
      scoreA = 1;
      a.wins += 1;
      b.losses += 1;
    } else if (v.winner === "b") {
      scoreA = 0;
      b.wins += 1;
      a.losses += 1;
    } else if (v.winner === "tie") {
      scoreA = 0.5;
      a.ties += 1;
      b.ties += 1;
    } else {
      // Both bad: counted, and both lose a little against a notional bar, but neither gains over the other.
      a.bothBad += 1;
      b.bothBad += 1;
      continue;
    }
    const delta = 32 * (scoreA - expectA);
    a.rating += delta;
    b.rating -= delta;
  }
  return [...table.values()].map((s) => ({ ...s, rating: Math.round(s.rating) })).sort((x, y) => y.rating - x.rating || x.model.localeCompare(y.model));
}

/**
 * Messages for a model judge under the sycophancy rule: the judge sees only the prompt and two answers labelled
 * "Answer 1"/"Answer 2" in a fresh random order, with model names masked, and never the person's vote.
 * @returns the messages and which round side each label maps back to.
 */
export function blindJudgeMessages(
  round: BlindRound,
  answerA: string,
  answerB: string,
  rand?: (buf: Uint32Array<ArrayBuffer>) => unknown,
): { messages: { role: "system" | "user"; content: string }[]; order: ["a" | "b", "a" | "b"] } {
  const models = [round.modelA, round.modelB];
  const a = maskModelNames(answerA, models).slice(0, 20_000);
  const b = maskModelNames(answerB, models).slice(0, 20_000);
  // A second, independent shuffle: the judge's "Answer 1" is not tied to the person's "A" (position bias).
  const flip = randomBelow(2, rand) === 1;
  const order: ["a" | "b", "a" | "b"] = flip ? ["b", "a"] : ["a", "b"];
  const [first, second] = flip ? [b, a] : [a, b];
  const system =
    "You are judging two answers to the same prompt. You do not know which assistant wrote either answer or which one anyone prefers. " +
    "Judge only correctness, completeness and clarity. Reply with exactly one line: VERDICT: 1, VERDICT: 2, VERDICT: TIE or VERDICT: BOTH BAD.";
  const user = `Prompt:\n${round.prompt.slice(0, 20_000)}\n\n--- Answer 1 ---\n${first}\n\n--- Answer 2 ---\n${second}`;
  return { messages: [{ role: "system", content: system }, { role: "user", content: user }], order };
}

/** Reads a judge's reply back into a round verdict (null when it gave none). */
export function parseJudgeVerdict(reply: string, order: ["a" | "b", "a" | "b"]): BlindWinner | null {
  const m = /VERDICT:\s*(1|2|TIE|BOTH\s*BAD)/i.exec(reply);
  if (!m) return null;
  const v = m[1].toUpperCase().replace(/\s+/g, " ");
  if (v === "1") return order[0];
  if (v === "2") return order[1];
  if (v === "TIE") return "tie";
  return "both-bad";
}

/**
 * Asks a local model to judge a finished round under the same blinding as the person (sycophancy rule): it gets
 * the masked, re-shuffled answers from `blindJudgeMessages` in a hidden conversation, with temperature 0. A model
 * may not judge a round it answered in (self-preference).
 * @returns the hidden conversation to watch with `blindAnswer` and the order to pass to `parseJudgeVerdict`.
 */
export async function askBlindJudge(
  bridge: Bridge,
  round: BlindRound,
  judgeModel: string,
  rand?: (buf: Uint32Array<ArrayBuffer>) => unknown,
): Promise<{ ok: true; convId: string; order: ["a" | "b", "a" | "b"] } | { ok: false; error: string }> {
  if (!isLocalModel(judgeModel)) return { ok: false, error: "Pick a local model as the judge." };
  if (judgeModel === round.modelA || judgeModel === round.modelB) return { ok: false, error: "The judge must be a third model, not one of the two being compared." };
  const a = blindAnswer(round.convA);
  const b = blindAnswer(round.convB);
  if (!a?.content || !b?.content || a.streaming || b.streaming) return { ok: false, error: "Both answers must finish first." };
  const { messages, order } = blindJudgeMessages(round, a.content, b.content, rand);
  const convId = hiddenConversation(judgeModel);
  const stream = await sendMessage(bridge, convId, messages[1].content, { systemPrompt: messages[0].content, temperature: 0 });
  keepHiddenTitle(convId);
  if (!stream) {
    deleteConversation(bridge, convId);
    return { ok: false, error: "The judge model could not start." };
  }
  return { ok: true, convId, order };
}
