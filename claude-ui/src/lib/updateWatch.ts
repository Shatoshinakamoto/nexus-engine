/**
 * File: claude-ui/src/lib/updateWatch.ts
 * @security Privacy by default: the daily look for an update is off until the person turns it on, and the app checks its
 *           own update switch and Offline Mode again on every look (NIST SP 800-53 AC-21, CWE-359). Stored values are
 *           read with an allow-list and a range check (CWE-20).
 *
 * Purpose: decide when NEXUS Desktop looks for an update by itself (LTX-X6): at most once a day, only while the window is
 *          open. Finding one only tells the person; downloading and installing stay behind their confirmation.
 * Inputs: two values in localStorage (the switch and the time of the last look); the clock.
 * Outputs: whether a look is due, and the look itself through the bridge it is given.
 * Dependencies: none.
 */
import type { UpdateCheck } from "../bridge/types";

/** Shortest time between two looks. */
export const LOOK_EVERY_MS = 24 * 60 * 60 * 1000;
/** How often the open window asks itself whether a look is due. */
export const WAKE_EVERY_MS = 60 * 60 * 1000;

const ON_KEY = "nexus.updates.daily";
const LAST_KEY = "nexus.updates.lastLook";

/** The part of localStorage this file uses, so tests can pass their own. */
export type Store = Pick<Storage, "getItem" | "setItem">;

/** The window's storage, or null where there is none (tests, a blocked store). */
function windowStore(): Store | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage;
  } catch {
    return null;
  }
}

/** True when the person turned the daily look on. Everything but the stored "1" means off. */
export function dailyLookOn(store: Store | null = windowStore()): boolean {
  try {
    return store?.getItem(ON_KEY) === "1";
  } catch {
    return false;
  }
}

/** Turns the daily look on or off. A store that refuses leaves it off, the safe side. */
export function setDailyLook(on: boolean, store: Store | null = windowStore()): void {
  try {
    store?.setItem(ON_KEY, on ? "1" : "0");
  } catch {
    /* stays as it was */
  }
}

/**
 * True when a day has passed since the last look, or when the stored time cannot be true: unreadable, or ahead of the
 * clock because the clock was changed.
 */
export function lookDue(now: number, last: string | null): boolean {
  if (!last || !/^\d{1,15}$/.test(last)) return true;
  const then = Number(last);
  return then > now || now - then >= LOOK_EVERY_MS;
}

/**
 * One turn of the watch: looks for an update when the person wants that and a day has passed.
 * The time is written before the question, so a feed that is down or a window that is closed meanwhile is not asked again
 * within a day.
 * @param allowed the saved switch Settings › Privacy › Check for updates.
 * @returns the version found, or null: nothing new, not due, not allowed, or no answer. A failed look stays quiet, because
 *          the person did not ask at that moment; "Check now" shows the reason.
 */
export async function lookOnce(
  allowed: boolean,
  check: () => Promise<UpdateCheck>,
  now: number = Date.now(),
  store: Store | null = windowStore(),
): Promise<string | null> {
  // SECURITY: without a place to note the time there is no limit of one look a day, so there is no look (CWE-770).
  if (!allowed || !store || !dailyLookOn(store)) return null;
  try {
    if (!lookDue(now, store.getItem(LAST_KEY))) return null;
    store.setItem(LAST_KEY, String(now));
    const found = await check();
    return found.ok && found.available ? found.version : null;
  } catch {
    return null;
  }
}
