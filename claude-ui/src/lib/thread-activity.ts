/**
 * File: claude-ui/src/lib/thread-activity.ts
 * Purpose: NTI-38 (Bionic-style project view): which Develop chats are answering right now ("running") and which
 *          finished an answer the person has not looked at yet ("unread"), for the spinner and the dot in the Develop
 *          rail. A chat whose answer asked for something only the person can decide is marked too ("waiting").
 *          Pure functions over the board's threads and the chat store's conversations; the rail keeps the
 *          "seen" map in memory only (nothing is written to disk).
 * Inputs: threads (id, conversationId), conversations (id, turns with role/streaming/error), the "seen" map
 *         (thread id -> id of the last answer the person saw), the open thread. Outputs: marks per thread and the next
 *         "seen" map.
 * Security: reads only ids and flags (no message text), so nothing a model wrote reaches these marks (CWE-79 is
 *           handled by React text rendering in the rail anyway). Bounded by the number of threads.
 * Attribution: idea from LM Studio Bionic's session list (running spinner, blue unread dot), seen in public
 *          screenshots only; no code.
 */

/** What the rail needs to know about one thread. */
export interface ActivityThread {
  id: string;
  conversationId?: string | null;
}

/** What the rail needs to know about one conversation. */
export interface ActivityConversation {
  id: string;
  turns: { id: string; role: string; streaming?: boolean; error?: string | null }[];
}

/** The marks shown next to a thread in the rail. */
export interface ThreadMark {
  running: boolean;
  unread: boolean;
  /** Set when board changes or tool calls of an answer wait for the person (views/developReplies.ts). */
  waiting?: boolean;
}

/** The last finished answer of a conversation (not streaming, not an error), or null. */
export function lastAnswerId(c: ActivityConversation | undefined): string | null {
  if (!c) return null;
  for (let i = c.turns.length - 1; i >= 0; i -= 1) {
    const t = c.turns[i];
    if (t.role === "assistant" && !t.streaming && !t.error) return t.id;
  }
  return null;
}

/**
 * Computes the rail marks and the next "seen" map.
 * - running: the thread's conversation has a streaming turn.
 * - unread: a finished answer arrived that the person has not seen; the open thread is always seen.
 * - A thread seen for the first time counts as read (so starting the app does not light up every chat).
 * @param threads    the board's threads (any order).
 * @param convs      the chat store's conversations.
 * @param seen       thread id -> last answer id the person saw (not changed; a new map is returned).
 * @param open       the thread open in the window, or null.
 * @param waiting    threads that wait for the person's decision.
 * @returns `{ marks, seen }`; only threads with a conversation appear in `marks`.
 */
export function threadMarks(
  threads: readonly ActivityThread[],
  convs: readonly ActivityConversation[],
  seen: ReadonlyMap<string, string | null>,
  open: string | null,
  waiting?: ReadonlySet<string>,
): { marks: Map<string, ThreadMark>; seen: Map<string, string | null> } {
  const byId = new Map(convs.map((c) => [c.id, c]));
  const marks = new Map<string, ThreadMark>();
  const next = new Map<string, string | null>();
  for (const t of threads) {
    const c = t.conversationId ? byId.get(t.conversationId) : undefined;
    if (!c) continue;
    const last = lastAnswerId(c);
    const running = c.turns.some((x) => x.streaming);
    // First sight, or the thread is open: whatever is there now counts as seen.
    const before = seen.has(t.id) ? (seen.get(t.id) ?? null) : last;
    const now = t.id === open ? last : before;
    next.set(t.id, now);
    marks.set(t.id, { running, unread: !running && last !== null && last !== now, ...(waiting?.has(t.id) ? { waiting: true } : {}) });
  }
  return { marks, seen: next };
}

/** Words for a screen reader and the row's tooltip. */
export function markLabel(m: ThreadMark | undefined): string {
  if (!m) return "";
  if (m.running) return "Answering";
  if (m.waiting) return "Waits for your decision";
  return m.unread ? "New answer" : "";
}

/**
 * The role chip of the Develop chat footer (NTI-38: Bionic's "project · branch · role" footer): the thread's kind,
 * plus its coordinator role when it has one.
 * @param kindLabel  the thread kind's label ("Chat", "Planning", ...).
 * @param coordRole  "coordinator" | "worker" | null (from the coordinator store).
 */
export function footerRole(kindLabel: string, coordRole: string | null): string {
  return coordRole === "coordinator" || coordRole === "worker" ? `${kindLabel} · ${coordRole}` : kindLabel;
}
