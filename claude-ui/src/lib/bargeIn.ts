/**
 * File: claude-ui/src/lib/bargeIn.ts
 * Purpose: barge-in for Studio speech (plan OGEC-14, runtime side OGEC-5): while generated speech plays, listen to the
 *          microphone and stop the speech as soon as the person starts talking. Detection is a small energy detector
 *          (`SpeechOnset`): it learns the room's noise floor for the first frames, then reports speech when the level
 *          stays well above that floor for a short hold time, so a click or a cough alone does not stop playback.
 * Inputs: microphone samples from the web view, only after the shell opened the microphone window (`voice.arm`).
 * Outputs: one callback when speech starts; nothing is recorded, stored or sent anywhere.
 * Security: the shell denies the microphone unless the person allowed it in a native dialog and a microphone window
 *           is open (claude_rust_core::voice, NIST AC-3). Samples are reduced to one level number per frame and
 *           dropped (no audio kept, CWE-359). Every track is stopped when listening ends, so the operating system's
 *           microphone indicator turns off right away.
 * Dependencies: Web Audio (AnalyserNode), the same APIs lib/voice.ts uses.
 */

/** Settings of the onset detector. */
export interface OnsetSettings {
  /** Frames used to learn the noise floor before anything can trigger (default 10, about 0.2 s at 20 ms frames). */
  learnFrames: number;
  /** Speech is a level this many times the noise floor (default 4, about 12 dB). */
  ratio: number;
  /** ... and at least this absolute RMS level (0..1, default 0.02), so a silent room does not make noise "speech". */
  minLevel: number;
  /** Consecutive loud frames needed (default 6, about 120 ms at 20 ms frames). */
  holdFrames: number;
}

export const DEFAULT_ONSET: OnsetSettings = { learnFrames: 10, ratio: 4, minLevel: 0.02, holdFrames: 6 };

/** Root mean square level of one frame of samples in -1..1. */
export function rms(frame: ArrayLike<number>): number {
  if (!frame.length) return 0;
  let s = 0;
  for (let i = 0; i < frame.length; i++) s += frame[i] * frame[i];
  return Math.sqrt(s / frame.length);
}

/**
 * Energy onset detector. Feed one level per frame with `push`; it answers true once, on the frame where speech is
 * judged to have started. The noise floor keeps adapting slowly to quiet frames, so a fan or hum is learned.
 */
export class SpeechOnset {
  private floor = 0;
  private seen = 0;
  private loud = 0;
  private fired = false;
  constructor(private readonly s: OnsetSettings = DEFAULT_ONSET) {}

  /** Adds one frame's RMS level; true exactly once, when speech starts. */
  push(level: number): boolean {
    if (this.fired || !Number.isFinite(level) || level < 0) return false;
    if (this.seen < this.s.learnFrames) {
      // Learning: the floor is the running mean of the first frames.
      this.floor = (this.floor * this.seen + level) / (this.seen + 1);
      this.seen++;
      return false;
    }
    const threshold = Math.max(this.floor * this.s.ratio, this.s.minLevel);
    if (level > threshold) {
      this.loud++;
      if (this.loud >= this.s.holdFrames) {
        this.fired = true;
        return true;
      }
    } else {
      this.loud = 0;
      // Quiet frames keep the floor up to date (slow, so speech cannot drag it up quickly).
      this.floor = this.floor * 0.95 + level * 0.05;
    }
    return false;
  }
}

/** A running listener; `stop()` ends it and turns the microphone off. */
export interface Listener {
  stop(): void;
}

/**
 * Listens to the microphone and calls `onSpeech` once when the person starts talking, then stops by itself.
 * Call only after `voice.arm` answered `armed: true`. Echo cancellation is on, so the speech being played back is
 * mostly removed from the microphone signal (headphones remove it fully).
 * @throws when the microphone is refused or missing.
 */
export async function listenForSpeech(onSpeech: () => void, settings: OnsetSettings = DEFAULT_ONSET): Promise<Listener> {
  const stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true } });
  const ctx = new AudioContext();
  const source = ctx.createMediaStreamSource(stream);
  const analyser = ctx.createAnalyser();
  // About 20 ms frames at 48 kHz (1024 samples); the detector settings are in frames of this size.
  analyser.fftSize = 1024;
  source.connect(analyser);
  const frame = new Float32Array(analyser.fftSize);
  const onset = new SpeechOnset(settings);
  let done = false;
  const stop = () => {
    if (done) return;
    done = true;
    window.clearInterval(timer);
    source.disconnect();
    // SECURITY: every track stops, so the microphone (and the OS indicator) turns off right away.
    for (const t of stream.getTracks()) t.stop();
    void ctx.close();
  };
  const timer = window.setInterval(() => {
    if (done) return;
    analyser.getFloatTimeDomainData(frame);
    if (onset.push(rms(frame))) {
      stop();
      onSpeech();
    }
  }, Math.round((analyser.fftSize / ctx.sampleRate) * 1000));
  return { stop };
}
