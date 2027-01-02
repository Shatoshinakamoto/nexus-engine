/**
 * File: claude-ui/src/lib/talk.ts
 * Purpose: a spoken conversation in Chat (roadmap UIX-39): listen until the person pauses, turn it into text, send it, read
 *          the answer aloud, and listen again. This file holds the order of the steps and the pause detector, with no
 *          React and no Web Audio, so that both can be tested.
 * Inputs: the parts that do the work (microphone, speech-to-text, chat, speech), given by lib/useVoice.ts and views/Chat.tsx.
 * Outputs: the current step for the screen.
 * Security: the microphone is on only while the step is "listening" or "hearing"; it is off while the computer thinks and
 *           speaks, so an answer that is read aloud is never taken as the person's words (CWE-359). A conversation in
 *           which nobody speaks ends by itself, so the microphone is not left on.
 * Dependencies: none.
 */

/** What a spoken conversation is doing. */
export type TalkStep = "listening" | "hearing" | "thinking" | "speaking";

/** Times of the pause detector, in milliseconds. */
export interface PauseSettings {
  /** Loud for this long counts as speech (a click or a cough is shorter). */
  speechMs: number;
  /** Quiet for this long after speech ends the turn. */
  quietMs: number;
  /** Nobody spoke for this long: the turn ends without words. */
  nothingMs: number;
  /** Speech is at least this many times the level of the room... */
  ratio: number;
  /** ... and at least this level (0 to 1). */
  minLevel: number;
}

export const DEFAULT_PAUSE: PauseSettings = { speechMs: 200, quietMs: 1400, nothingMs: 20_000, ratio: 3, minLevel: 0.012 };

/**
 * Tells when the person started and stopped speaking, from one sound level (0 to 1) per block of samples. The level of
 * the room is the lowest level heard, which rises slowly, so that a person who speaks at once is not taken for noise.
 */
export class PauseDetector {
  private room = -1;
  private loud = 0;
  private quiet = 0;
  private waited = 0;
  private spoke = false;
  constructor(private readonly s: PauseSettings = DEFAULT_PAUSE) {}

  /** @returns "started" once when speech begins, "ended" after the pause, "nothing" when nobody spoke, else null. */
  push(level: number, ms: number): "started" | "ended" | "nothing" | null {
    if (!Number.isFinite(level) || level < 0 || !Number.isFinite(ms) || ms <= 0) return null;
    // The first block may already be speech, so it can set the room only up to the lowest speech level.
    if (this.room < 0) this.room = Math.min(level, this.s.minLevel);
    else if (level < this.room) this.room = level;
    else if (!this.spoke) this.room += (level - this.room) * Math.min(1, ms / 10_000);
    const speech = level > Math.max(this.room * this.s.ratio, this.s.minLevel);
    if (!this.spoke) {
      this.waited += ms;
      this.loud = speech ? this.loud + ms : 0;
      if (this.loud >= this.s.speechMs) {
        this.spoke = true;
        return "started";
      }
      return this.waited >= this.s.nothingMs ? "nothing" : null;
    }
    this.quiet = speech ? 0 : this.quiet + ms;
    return this.quiet >= this.s.quietMs ? "ended" : null;
  }
}

/** The parts a conversation needs. Every one of them ends early when `signal` is aborted. */
export interface TalkParts {
  /** Records one turn until the person pauses. Null when nobody spoke. Throws with a sentence for the person. */
  listen(onSpeech: () => void, signal: AbortSignal): Promise<string | null>;
  /** Sends the words and waits for the whole answer. Throws with a sentence for the person. */
  ask(words: string, signal: AbortSignal): Promise<string>;
  /** Reads the answer aloud to its end. Throws with a sentence for the person. */
  speak(answer: string, signal: AbortSignal): Promise<void>;
  onStep(step: TalkStep): void;
  /** The conversation is over: with a sentence when it ended by itself, or null when the person ended it. */
  onEnd(why: string | null): void;
}

/** A running conversation. */
export interface Talk {
  /** Ends it, whatever it is doing. */
  end(): void;
  /** Stops reading the answer aloud and listens again. Does nothing in another step. */
  interrupt(): void;
}

export const NOBODY_SPOKE = "Nobody spoke for a while, so the conversation ended and the microphone is off.";

/** Starts a conversation and goes round until it is ended, nobody speaks, or a part fails. */
export function startTalk(p: TalkParts): Talk {
  const all = new AbortController();
  let reading: AbortController | null = null;
  void (async () => {
    let why: string | null = null;
    try {
      while (!all.signal.aborted) {
        p.onStep("listening");
        const words = await p.listen(() => !all.signal.aborted && p.onStep("hearing"), all.signal);
        if (all.signal.aborted) break;
        if (words === null) {
          why = NOBODY_SPOKE;
          break;
        }
        // Sound without words (a door, a radio far away): listen again.
        if (!words.trim()) continue;
        p.onStep("thinking");
        const answer = await p.ask(words.trim(), all.signal);
        if (all.signal.aborted) break;
        p.onStep("speaking");
        const turn = new AbortController();
        reading = turn;
        const stop = () => turn.abort();
        all.signal.addEventListener("abort", stop, { once: true });
        await p.speak(answer, turn.signal);
        all.signal.removeEventListener("abort", stop);
        reading = null;
      }
    } catch (e) {
      why = e instanceof Error && e.message ? e.message : "The conversation stopped.";
    }
    p.onEnd(all.signal.aborted ? null : why);
  })();
  return { end: () => all.abort(), interrupt: () => reading?.abort() };
}
