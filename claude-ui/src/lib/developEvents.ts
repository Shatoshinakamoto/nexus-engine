/**
 * File: claude-ui/src/lib/developEvents.ts
 * Purpose: SHP-13: keeps the open Develop page current. One call waits in the shell (`develop.act eventsWait`,
 *          claude-rust core/src/event_log.rs) until a store changed, then the page reads again. Nothing polls.
 * Inputs: the shell's answers. Outputs: a call to `onChange` per batch of changes.
 * Security: events carry ids and action names, no text; they are only a signal to read again through the normal,
 *          checked calls. A shell that answers wrongly or at once cannot make the page spin (CWE-400, CWE-834).
 * Dependencies: bridge/develop-types (types only).
 */
import type { DevEvent, DevEvents, DevelopActResult } from "../bridge/develop-types";

/** Seconds one call waits in the shell. */
export const WAIT_SECS = 25;
/** Shortest time between two calls that brought nothing, and the longest pause after failures (ms). */
export const MIN_PAUSE = 1_000;
export const MAX_PAUSE = 60_000;

/** True when the board itself may have changed (an empty batch means "cursor too old, read everything"). */
export const needsBoard = (events: DevEvent[]): boolean => events.length === 0 || events.some((e) => e.store === "board");

const pause = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Follows the event file until the returned function is called.
 * @param wait one `eventsWait` call. @param onChange runs after each batch; the next wait starts when it is done, so
 * a busy project causes one refresh at a time. @param sleep only for tests.
 */
export function followEvents(
  wait: (p: { after?: string; timeoutSecs: number }) => Promise<DevelopActResult>,
  onChange: (events: DevEvent[]) => void | Promise<void>,
  sleep: (ms: number) => Promise<void> = pause,
): () => void {
  let live = true;
  // A refresh that fails (also one that throws at once) must not end the loop; the next change tries again.
  const tell = async (events: DevEvent[]) => {
    try {
      await onChange(events);
    } catch {
      /* the page shows its own error */
    }
  };
  void (async () => {
    let after: string | undefined;
    let failed = 0;
    while (live) {
      const started = Date.now();
      const r = await wait(after ? { after, timeoutSecs: WAIT_SECS } : { timeoutSecs: WAIT_SECS }).catch(() => null);
      if (!live) return;
      const v = r?.ok ? (r.value as DevEvents | undefined) : undefined;
      if (!v || typeof v.cursor !== "string" || !Array.isArray(v.events)) {
        // The file cannot be read, or the shell is older: try less and less often, from "now".
        after = undefined;
        await sleep(Math.min(MAX_PAUSE, 5_000 * 2 ** failed++));
        // Changes in between were missed.
        if (live && failed === 1) await tell([]);
        continue;
      }
      failed = 0;
      after = v.cursor;
      if (v.reset || v.events.length) await tell(v.reset ? [] : v.events);
      else if (Date.now() - started < MIN_PAUSE) await sleep(MIN_PAUSE);
    }
  })();
  return () => {
    live = false;
  };
}
