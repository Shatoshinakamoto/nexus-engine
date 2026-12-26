/**
 * File: claude-ui/tests/talk.test.ts
 * Purpose: tests of a spoken conversation (roadmap UIX-39, lib/talk.ts and askAndWait in lib/chat.ts): the pause detector,
 *          the order of the steps, every way a conversation ends, and that the chat gets the words once.
 * Security: the microphone part is never called while the computer thinks or speaks; levels that are no numbers are ignored
 *           (CWE-20); a conversation in which nobody speaks ends (CWE-359).
 * Dependencies: node:test, the demo bridge.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_PAUSE, NOBODY_SPOKE, PauseDetector, startTalk, type TalkParts, type TalkStep } from "../src/lib/talk.ts";

const BLOCK = 85;
/** Feeds the same level for a time and collects what was reported. */
const feed = (d: PauseDetector, level: number, ms: number) => {
  const out: string[] = [];
  for (let t = 0; t < ms; t += BLOCK) {
    const w = d.push(level, BLOCK);
    if (w) out.push(w);
  }
  return out;
};

test("a sentence starts, a short pause does not end it, a long one does", () => {
  const d = new PauseDetector();
  assert.deepEqual(feed(d, 0.002, 1000), []);
  assert.deepEqual(feed(d, 0.1, 1000), ["started"]);
  assert.deepEqual(feed(d, 0.002, DEFAULT_PAUSE.quietMs - 200), []);
  assert.deepEqual(feed(d, 0.1, 500), []);
  assert.equal(feed(d, 0.002, DEFAULT_PAUSE.quietMs + BLOCK)[0], "ended");
});

test("speaking at once counts, a click does not, a noisy room is learned, and silence ends", () => {
  assert.deepEqual(feed(new PauseDetector(), 0.1, 500), ["started"]);
  const click = new PauseDetector();
  feed(click, 0.002, 500);
  assert.deepEqual([...feed(click, 0.5, BLOCK), ...feed(click, 0.002, 2000)], []);
  // A fan at a steady level is not speech.
  assert.ok(!feed(new PauseDetector(), 0.011, 5000).includes("started"));
  assert.equal(feed(new PauseDetector(), 0.001, DEFAULT_PAUSE.nothingMs + BLOCK)[0], "nothing");
  const odd = new PauseDetector();
  for (const l of [NaN, -1, Infinity]) assert.equal(odd.push(l, BLOCK), null);
  assert.equal(odd.push(0.5, NaN), null);
});

/** Runs a conversation with made-up parts; `turns` is what is heard, one after another. */
function run(turns: (string | null | Error)[], over: Partial<TalkParts> = {}) {
  const log: string[] = [];
  let ended: (why: string | null) => void = () => undefined;
  const done = new Promise<string | null>((r) => (ended = r));
  const talk = startTalk({
    async listen(onSpeech) {
      const w = turns.shift();
      if (w instanceof Error) throw w;
      if (w) onSpeech();
      return w ?? null;
    },
    async ask(words) {
      log.push(`ask:${words}`);
      return `re ${words}`;
    },
    async speak(answer) {
      log.push(`say:${answer}`);
    },
    onStep: (s: TalkStep) => log.push(s),
    onEnd: (why) => ended(why),
    ...over,
  });
  return { talk, log, done };
}

test("listens, asks, speaks and listens again, until nobody speaks", async () => {
  const r = run([" hello ", "  ", "more", null]);
  assert.equal(await r.done, NOBODY_SPOKE);
  assert.deepEqual(r.log, [
    "listening", "hearing", "thinking", "ask:hello", "speaking", "say:re hello",
    // Sound without words is not sent.
    "listening", "hearing",
    "listening", "hearing", "thinking", "ask:more", "speaking", "say:re more", "listening",
  ]);
});

test("a problem ends it with its sentence; the person's end has none", async () => {
  assert.equal(await run([new Error("The microphone stays off.")]).done, "The microphone stays off.");
  assert.equal(await run(["a"], { ask: async () => Promise.reject(new Error("model gone")) }).done, "model gone");
  const quiet = run([], { listen: (_s, signal) => new Promise((r) => signal.addEventListener("abort", () => r(null))) });
  quiet.talk.end();
  assert.equal(await quiet.done, null);
  assert.deepEqual(quiet.log, ["listening"]);
});

test("skipping the reading goes on listening; ending while it reads stops both", async () => {
  let talk: ReturnType<typeof run>["talk"];
  const reading = (act: () => void): TalkParts["speak"] => (_a, signal) =>
    new Promise((r) => {
      signal.addEventListener("abort", () => r());
      setTimeout(act, 0);
    });
  const skip = run(["one", null], { speak: reading(() => talk.interrupt()) });
  talk = skip.talk;
  assert.equal(await skip.done, NOBODY_SPOKE);
  assert.equal(skip.log.at(-1), "listening");
  const end = run(["one", "two"], { speak: reading(() => talk.end()) });
  talk = end.talk;
  assert.equal(await end.done, null);
  assert.ok(!end.log.includes("ask:two"));
});
