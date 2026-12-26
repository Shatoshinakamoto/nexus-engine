/**
 * File: claude-ui/src/lib/passiveTraining.ts
 * Purpose: Pure helper of the Passive training card (Models > Model Workshop): turns the runtime's stable reason codes
 *          (`waiting_for` in `GET /v1/nexus/training/passive`, made by `passive_train::gate`) into plain sentences, so
 *          that a person sees why a model that is switched on does not train.
 * Inputs: one code of a runtime answer. It is untrusted JSON (CWE-20).
 * Outputs: a fixed sentence, or null when there is nothing to say. No I/O.
 * Trust boundary: the runtime answer. SECURITY: a code that is not in the list below gets a general sentence and is
 *          never shown itself, so an answer cannot put its own text into the card (CWE-20, NIST SI-10).
 * Dependencies: none.
 */

/** The reason codes of `passive_train::gate` that a person can wait out or change. */
const WAITING: ReadonlyMap<string, string> = new Map([
  ["busy", "Waiting: the runtime is answering a request."],
  ["not_idle", "Waiting: the runtime has not been idle long enough."],
  ["on_battery", "Waiting: this computer runs on battery."],
  [
    "power_unknown",
    "Does not start: this computer does not report whether it is on mains power. To train anyway, set require_ac_power to false in passive-training.json.",
  ],
  ["daily_budget_spent", "Waiting: today's training minutes are used up. The day changes at midnight UTC."],
  ["generation_limit", "Does not start: the limit of kept generations is reached."],
]);

/**
 * Says why the scheduler does not start a model now.
 * @param enabled whether the model is switched on; a model that is off needs no reason.
 * @param code the `waiting_for` value of the runtime; null means it may start, undefined means an older runtime.
 * @returns a plain sentence, or null when there is nothing to say.
 */
export function waitingText(enabled: boolean, code: unknown): string | null {
  if (!enabled || code === null || code === undefined) return null;
  return (typeof code === "string" ? WAITING.get(code) : undefined) ?? "Does not start now.";
}

/**
 * The power part of the scheduler line.
 * @param onMains the runtime's `on_ac_power`: true, false, or null when the system does not say.
 * @returns the words to show, or null on mains power.
 */
export function powerText(onMains: unknown): string | null {
  if (onMains === false) return "on battery";
  return onMains === null ? "power state unknown" : null;
}
