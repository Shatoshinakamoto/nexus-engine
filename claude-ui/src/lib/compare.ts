/**
 * File: claude-ui/src/lib/compare.ts
 * Purpose: Compare two models on one prompt in a Develop chat (plan DEV-17, like Google AI Studio's compare mode
 *          and Arena). The last prompt of a chat is asked again of a second local model, with the same earlier
 *          history, in a separate comparison conversation; both answers are shown side by side with their receipts
 *          (tokens in and out, time, tokens saved), and "Use this one" puts the chosen answer into the chat.
 * Inputs: the chat's conversation id, the second model's name (from the proxy's own model list).
 * Outputs: a comparison conversation in the app store (removed again on use or close); a changed last answer.
 * Security: only local models (through the proxy, the same path as every chat; no Connection, so nothing leaves the
 *           computer, CWE-200); the model name is checked against a closed pattern (CWE-20); the comparison
 *           conversation is created without switching views and deleted afterwards, so it does not pile up.
 * Dependencies: lib/chat (sendMessage, persist), lib/store.
 */

import type { Bridge } from "../bridge/types";
import { activeStream, deleteConversation, persist, sendMessage } from "./chat";
import { getState, newId, setState, type ChatTurn, type Conversation } from "./store";

/** Model names the comparison accepts (the same shape as the shell's model-name rule). */
const MODEL_NAME = /^[A-Za-z0-9._:/@-]{1,256}$/;

/** The title that marks comparison conversations (a fixed string, never model text). */
export const COMPARE_TITLE = "Develop compare";

/** The prompt and history a comparison re-asks: everything before the chat's last user message, and that message. */
export function comparePoint(turns: ChatTurn[]): { before: ChatTurn[]; prompt: ChatTurn } | null {
  for (let i = turns.length - 1; i >= 0; i--) {
    if (turns[i].role === "user") {
      const after = turns.slice(i + 1);
      // Only when that message already has a finished answer to compare against.
      if (!after.some((t) => t.role === "assistant" && !t.streaming && !t.error && t.content)) return null;
      return { before: turns.slice(0, i).filter((t) => !t.error && !t.streaming), prompt: turns[i] };
    }
  }
  return null;
}

/**
 * Starts a comparison: a new conversation with model `modelB`, the same earlier history, and the last prompt sent.
 * @returns the comparison conversation id, or an error for the person.
 */
export async function startCompare(
  bridge: Bridge,
  convId: string,
  modelB: string,
  options: { systemPrompt?: string; temperature?: number } = {},
): Promise<{ ok: true; convId: string } | { ok: false; error: string }> {
  // SECURITY: closed name pattern; a "conn:" id (a remote Connection) is refused so compare stays local (CWE-20).
  if (!MODEL_NAME.test(modelB) || modelB.startsWith("conn:")) return { ok: false, error: "Pick a local model to compare with." };
  const base = getState().conversations.find((c) => c.id === convId);
  if (!base) return { ok: false, error: "The chat was not found." };
  const point = comparePoint(base.turns);
  if (!point) return { ok: false, error: "Compare needs a finished answer first." };
  const id = newId("conv");
  const now = Date.now();
  const conv: Conversation = {
    id,
    title: COMPARE_TITLE,
    model: modelB,
    createdAt: now,
    updatedAt: now,
    pinned: false,
    turns: point.before.map((t) => ({ ...t, id: newId("turn") })),
  };
  setState((s) => ({ conversations: [conv, ...s.conversations] }));
  const stream = await sendMessage(bridge, id, point.prompt.content, options);
  if (!stream) {
    const err = getState().conversations.find((c) => c.id === id)?.turns.at(-1)?.error;
    deleteConversation(bridge, id);
    return { ok: false, error: err || "The comparison could not start. Check that the proxy service is running." };
  }
  return { ok: true, convId: id };
}

/** The comparison's answer turn (the last assistant turn), or null while there is none. */
export function compareAnswer(compareId: string): ChatTurn | null {
  const c = getState().conversations.find((x) => x.id === compareId);
  return [...(c?.turns ?? [])].reverse().find((t) => t.role === "assistant") ?? null;
}

/**
 * Ends a comparison. With `use` the comparison's answer replaces the chat's last answer and the chat continues
 * with model B; otherwise the chat is left as it was. The comparison conversation is deleted either way.
 */
export function endCompare(bridge: Bridge, convId: string, compareId: string, use: boolean): boolean {
  // A comparison still answering is stopped first (no orphaned stream keeps the model busy, CWE-400).
  const sId = activeStream(compareId);
  if (sId) void bridge.chat.cancel(sId);
  const answer = compareAnswer(compareId);
  let changed = false;
  if (use && answer && !answer.streaming && !answer.error && answer.content) {
    const model = getState().conversations.find((x) => x.id === compareId)?.model;
    setState((s) => ({
      conversations: s.conversations.map((c) => {
        if (c.id !== convId) return c;
        const last = [...c.turns].map((t, i) => [t, i] as const).reverse().find(([t]) => t.role === "assistant");
        if (!last) return c;
        const turns = c.turns.slice();
        turns[last[1]] = { ...answer, id: newId("turn"), streaming: false };
        changed = true;
        return { ...c, model: model ?? c.model, turns, updatedAt: Date.now() };
      }),
    }));
  }
  deleteConversation(bridge, compareId);
  persist(bridge);
  return changed;
}
