/**
 * File: claude-ui/src/views/developConversation.ts
 * Purpose: Creates the chat conversation that holds a Develop thread's messages, without leaving the Develop tab
 *          (lib/chat newConversation switches views). Shared by views/Develop.tsx and the open-chat panel.
 * Inputs: the model name. Outputs: the new conversation id in the app store (the window's encrypted vault).
 * Security: ids come from newId (crypto-random, lib/store); the title is a fixed string, never model text.
 * Dependencies: lib/store.
 */

import { newId, setState, type Conversation } from "../lib/store";

/** Adds an empty conversation for a Develop thread and returns its id. @param model the model to use. */
export function ensureConversation(model: string): string {
  const id = newId("conv");
  const now = Date.now();
  const conv: Conversation = { id, title: "Develop thread", model, createdAt: now, updatedAt: now, pinned: false, turns: [] };
  setState((s) => ({ conversations: [conv, ...s.conversations] }));
  return id;
}
