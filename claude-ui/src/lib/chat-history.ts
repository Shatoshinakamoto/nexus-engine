/**
 * File: claude-ui/src/lib/chat-history.ts
 * Purpose: Fits a conversation's history into what the shell accepts for one `chat.start`, so a long but
 *          legitimate chat keeps working instead of being refused ("start a new chat") after about 250 exchanges.
 *          Found by the W6 safeguard-friction run (RRB friction F2); the shell's caps are unchanged.
 * Inputs: the messages the chat would send (system prompt first when there is one, newest user message last).
 * Outputs: a copy that the shell's caps accept: the system message and the newest messages are kept, the oldest
 *          are dropped first, and the number dropped is reported so the view can say so.
 * Security: the shell's limits (MAX_CHAT_MESSAGES, MAX_CHAT_MESSAGE_CHARS, MAX_CHAT_REQUEST_BYTES in
 *          claude-rust/core/src/limits.rs) stay in force and are still checked there (CWE-400, CWE-770); this only
 *          keeps a normal chat inside them. Nothing is sent that the person did not write or receive.
 * Dependencies: none (pure, so it is tested without a window).
 */

import type { ChatMessage } from "../bridge/types";

/** The shell allows 500 messages; headroom is left for the system message and the reply slot. */
export const HISTORY_MAX_MESSAGES = 480;
/** The shell allows 100,000 UTF-16 units per message. */
export const HISTORY_MAX_MESSAGE_CHARS = 100_000;
/** The shell allows 2 MiB of request body; JSON escaping, role names and options fit in the 256 KiB left over. */
export const HISTORY_MAX_BYTES = 1_792 * 1024;

const encoder = new TextEncoder();

/** Size of one message as JSON (what the shell measures), counted in UTF-8 bytes. */
function messageBytes(m: ChatMessage): number {
  return encoder.encode(JSON.stringify(m)).length + 1;
}

export interface FittedHistory {
  messages: ChatMessage[];
  /** How many of the oldest non-system messages were left out. */
  dropped: number;
}

/**
 * Keeps the leading system message (if any) and as many of the newest messages as fit the caps. The newest message is
 * always kept (shortened to the per-message cap only when it is longer than the shell accepts).
 */
export function fitHistory(messages: readonly ChatMessage[]): FittedHistory {
  if (messages.length === 0) return { messages: [], dropped: 0 };
  const cap = (m: ChatMessage): ChatMessage => (m.content.length > HISTORY_MAX_MESSAGE_CHARS ? { ...m, content: m.content.slice(0, HISTORY_MAX_MESSAGE_CHARS) } : m);
  const system = messages[0].role === "system" ? cap(messages[0]) : null;
  const rest = (system ? messages.slice(1) : messages).map(cap);
  let budgetMessages = HISTORY_MAX_MESSAGES - (system ? 1 : 0);
  let budgetBytes = HISTORY_MAX_BYTES - (system ? messageBytes(system) : 0);
  const kept: ChatMessage[] = [];
  for (let i = rest.length - 1; i >= 0; i--) {
    const bytes = messageBytes(rest[i]);
    // The newest message is always sent, even when it alone is near the cap.
    if (kept.length > 0 && (budgetMessages < 1 || bytes > budgetBytes)) break;
    kept.push(rest[i]);
    budgetMessages -= 1;
    budgetBytes -= bytes;
  }
  kept.reverse();
  return { messages: system ? [system, ...kept] : kept, dropped: rest.length - kept.length };
}
