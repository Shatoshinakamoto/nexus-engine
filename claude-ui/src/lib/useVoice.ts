/**
 * File: claude-ui/src/lib/useVoice.ts
 * Purpose: voice in a chat window, shared by Chat and Develop (roadmap UIX-39, plan DEV-29): dictation into the message box,
 *          reading an answer aloud, and a spoken conversation (lib/talk.ts).
 * Inputs: the microphone after the shell allowed it (`voice.arm`); the text of an answer.
 * Outputs: words for the message box or for the chat; sound; short messages when something does not work.
 * Security: the shell asks natively before the first use of the microphone in a run and allows it for a short time only; it
 *           is closed again after every recording and when the screen goes away (NIST AC-3, CWE-359). Sound and words stay
 *           on this computer: the local runtime does both. Nothing is sent by dictation itself.
 * Dependencies: React, lib/voice.ts, lib/talk.ts.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { Bridge } from "../bridge/types";
import { toast } from "./store";
import { startTalk, type Talk, type TalkStep } from "./talk";
import { speakPieces, speechPieces, startRecording, toBase64, type Recording, type Speaking } from "./voice";

const NO_MICROPHONE = "Check that a microphone is connected and that the system allows NEXUS Desktop to use it.";

/** The runtime's words for "no speech model" are for programs; this sentence says what to do. */
export function voiceProblem(error: string): string {
  if (/no speech backend is installed|No built-in voice is installed/i.test(error)) return "The model for this is not on this computer yet. Studio offers it under Speech: Understand speech for your words, Fast voice for the answers.";
  return error;
}

export type Dictation = "idle" | "recording" | "transcribing";

/**
 * Dictation: a press starts it, another ends it, and the words are given to `onText`. Never sends anything itself.
 * @returns the state and the button's action.
 */
export function useDictation(bridge: Bridge, onText: (words: string) => void): { state: Dictation; toggle: () => Promise<void> } {
  const [state, setState] = useState<Dictation>("idle");
  const recording = useRef<Recording | null>(null);
  const give = useRef(onText);
  give.current = onText;

  const finish = async () => {
    const rec = recording.current;
    recording.current = null;
    if (!rec) return;
    setState("transcribing");
    const wav = await rec.stop();
    void bridge.voice.arm(false);
    const r = await bridge.voice.transcribe(toBase64(wav));
    setState("idle");
    if (!r.ok) toast("info", "Dictation did not work", voiceProblem(r.error));
    else if (!r.text) toast("info", "Nothing was heard", "Try again a little closer to the microphone.");
    else give.current(r.text);
  };
  const toggle = async () => {
    if (state === "transcribing") return;
    if (recording.current) return finish();
    const armed = await bridge.voice.arm(true);
    if (!armed.ok) {
      if (armed.code !== "E_DECLINED") toast("info", "The microphone is off", armed.error);
      return;
    }
    try {
      recording.current = await startRecording(() => void finish());
      setState("recording");
    } catch {
      void bridge.voice.arm(false);
      toast("info", "The microphone could not be opened", NO_MICROPHONE);
    }
  };
  useEffect(
    () => () => {
      if (!recording.current) return;
      // SECURITY: leaving the screen drops the recording and closes the microphone.
      recording.current.cancel();
      recording.current = null;
      void bridge.voice.arm(false);
    },
    [bridge],
  );
  return { state, toggle };
}

/** Reads one answer at a time aloud. `reading` is the id of the one being read. Code is not read. */
export function useReadAloud(bridge: Bridge): { reading: string | null; toggle: (id: string, answer: string) => void; stop: () => void } {
  const [reading, setReading] = useState<string | null>(null);
  const player = useRef<Speaking | null>(null);
  const stop = useCallback(() => {
    player.current?.stop();
    player.current = null;
    setReading(null);
  }, []);
  const now = useRef<string | null>(null);
  now.current = reading;
  const toggle = (id: string, answer: string) => {
    // Read through a reference, because a finished message keeps the buttons it was drawn with.
    const was = now.current === id;
    stop();
    if (was) return;
    const pieces = speechPieces(answer);
    if (!pieces.length) {
      toast("info", "Nothing to read aloud", "This answer has no text outside code blocks.");
      return;
    }
    const mine = speakPieces(pieces, (words) => bridge.voice.speak(words));
    player.current = mine;
    setReading(id);
    void mine.done.then((r) => {
      if (player.current !== mine) return;
      player.current = null;
      setReading(null);
      if (!r.ok) toast("info", "Read aloud did not work", voiceProblem(r.error));
    });
  };
  useEffect(() => stop, [stop]);
  return { reading, toggle, stop };
}

/** Records until the person pauses. Null when nobody spoke. */
async function listenOnce(bridge: Bridge, onSpeech: () => void, signal: AbortSignal): Promise<string | null> {
  const armed = await bridge.voice.arm(true);
  if (!armed.ok) throw new Error(armed.code === "E_DECLINED" ? "The microphone stays off." : armed.error);
  let rec: Recording | null = null;
  try {
    const heard = await new Promise<boolean>((resolve, reject) => {
      signal.addEventListener("abort", () => resolve(false), { once: true });
      let spoke = false;
      startRecording(
        () => resolve(spoke),
        (what) => {
          if (what === "started") {
            spoke = true;
            onSpeech();
          } else resolve(what === "ended");
        },
      ).then(
        (r) => {
          rec = r;
          // Ended while the microphone was still opening.
          if (signal.aborted) r.cancel();
        },
        () => reject(new Error(`The microphone could not be opened. ${NO_MICROPHONE}`)),
      );
    });
    if (!heard || signal.aborted || !rec) return null;
    const wav = await (rec as Recording).stop();
    void bridge.voice.arm(false);
    const r = await bridge.voice.transcribe(toBase64(wav));
    if (!r.ok) throw new Error(voiceProblem(r.error));
    return r.text;
  } finally {
    // SECURITY: whatever happened, the microphone is closed before the next step.
    (rec as Recording | null)?.cancel();
    void bridge.voice.arm(false);
  }
}

/** Reads an answer aloud to its end, or until `signal`. An answer without words outside code is said to be on screen. */
async function speakOnce(bridge: Bridge, answer: string, signal: AbortSignal): Promise<void> {
  const pieces = speechPieces(answer);
  const player = speakPieces(pieces.length ? pieces : ["The answer is on the screen."], (words) => bridge.voice.speak(words));
  signal.addEventListener("abort", player.stop, { once: true });
  if (signal.aborted) player.stop();
  const r = await player.done;
  if (!r.ok) throw new Error(voiceProblem(r.error));
}

/**
 * A spoken conversation. `ask` sends the words to the chat and gives the whole answer.
 * @returns the step, or null when no conversation runs.
 */
export function useTalk(bridge: Bridge, ask: (words: string, signal: AbortSignal) => Promise<string>): { step: TalkStep | null; start: () => void; end: () => void; interrupt: () => void } {
  const [step, setStep] = useState<TalkStep | null>(null);
  const talk = useRef<Talk | null>(null);
  const send = useRef(ask);
  send.current = ask;
  const end = useCallback(() => {
    talk.current?.end();
    talk.current = null;
    setStep(null);
  }, []);
  const start = () => {
    end();
    const mine: Talk = startTalk({
      listen: (onSpeech, signal) => listenOnce(bridge, onSpeech, signal),
      ask: (words, signal) => send.current(words, signal),
      speak: (answer, signal) => speakOnce(bridge, answer, signal),
      onStep: (s) => {
        // The first step comes before startTalk returns; a later one of an ended conversation is dropped.
        if (talk.current === null || talk.current === mine) setStep(s);
      },
      onEnd: (why) => {
        if (talk.current !== mine) return;
        talk.current = null;
        setStep(null);
        if (why) toast("info", "The conversation ended", why);
      },
    });
    talk.current = mine;
  };
  useEffect(() => end, [end]);
  return { step, start, end, interrupt: () => talk.current?.interrupt() };
}
