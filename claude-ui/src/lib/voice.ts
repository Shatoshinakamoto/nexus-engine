/**
 * File: claude-ui/src/lib/voice.ts
 * Purpose: dictation and read aloud for Chat and Develop (plan DEV-29, DEV-29b; DR-18, DR-19). Records the microphone while the person keeps a recording
 *          open (at most two minutes), turns it into 16 kHz mono 16-bit WAV and hands it to the shell, which sends
 *          it to the local NEXUS runtime's speech-to-text and returns the text.
 * Inputs: microphone samples from the web view (only after the shell opened the microphone window, `voice.arm`).
 * Outputs: a WAV file as base64 for `voice.transcribe`.
 * Security: the shell denies the microphone unless the person allowed dictation in a native dialog and a recording
 *           window is open (claude_rust_core::voice). The recording is kept only in memory and every track is
 *           stopped when recording ends, so the operating system's microphone indicator turns off.
 * Dependencies: Web Audio (ScriptProcessorNode works in WebView2, WKWebView and WebKitGTK alike).
 */

import { rms } from "./bargeIn";
import { PauseDetector } from "./talk";

/** Longest recording, in seconds (the shell refuses longer ones). */
export const MAX_RECORD_SECONDS = 120;
/** Sample rate sent to the runtime (what Whisper-style models use). */
export const TARGET_RATE = 16_000;

/** Averages channels and resamples to `to` Hz by linear interpolation. */
export function downmixResample(channels: Float32Array[], from: number, to: number): Float32Array {
  const n = channels[0]?.length ?? 0;
  const mono = new Float32Array(n);
  for (const ch of channels) for (let i = 0; i < n; i++) mono[i] += ch[i] / channels.length;
  if (from === to) return mono;
  const outLen = Math.floor((n * to) / from);
  const out = new Float32Array(outLen);
  const step = from / to;
  for (let i = 0; i < outLen; i++) {
    const x = i * step;
    const i0 = Math.floor(x);
    const i1 = Math.min(i0 + 1, n - 1);
    const t = x - i0;
    out[i] = mono[i0] * (1 - t) + mono[i1] * t;
  }
  return out;
}

/** 16-bit PCM mono WAV bytes from samples in -1..1 (values outside are clipped). */
export function encodeWav(samples: Float32Array, rate: number): Uint8Array {
  const data = samples.length * 2;
  const buf = new ArrayBuffer(44 + data);
  const v = new DataView(buf);
  const str = (o: number, s: string) => [...s].forEach((c, i) => v.setUint8(o + i, c.charCodeAt(0)));
  str(0, "RIFF");
  v.setUint32(4, 36 + data, true);
  str(8, "WAVEfmt ");
  v.setUint32(16, 16, true);
  v.setUint16(20, 1, true);
  v.setUint16(22, 1, true);
  v.setUint32(24, rate, true);
  v.setUint32(28, rate * 2, true);
  v.setUint16(32, 2, true);
  v.setUint16(34, 16, true);
  str(36, "data");
  v.setUint32(40, data, true);
  for (let i = 0; i < samples.length; i++) {
    const s = Math.max(-1, Math.min(1, samples[i]));
    v.setInt16(44 + i * 2, s < 0 ? s * 0x8000 : s * 0x7fff, true);
  }
  return new Uint8Array(buf);
}

/** Base64 of bytes (chunked, so long recordings do not overflow the argument list). */
export function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

/** True when this web view can record at all (WebKitGTK without media streams cannot). */
export function canRecord(): boolean {
  return typeof navigator !== "undefined" && !!navigator.mediaDevices?.getUserMedia && typeof AudioContext !== "undefined";
}

/** A running recording: `stop()` ends it and returns the WAV; `cancel()` drops it. */
export interface Recording {
  stop(): Promise<Uint8Array>;
  cancel(): void;
}

/**
 * Starts recording. Call only after `voice.arm` answered `armed: true`.
 * @param onLimit called when the two-minute limit stops the recording by itself.
 * @param onPause for a spoken conversation: called when the person starts speaking, pauses, or never speaks.
 * @throws when the microphone is refused or missing.
 */
export async function startRecording(onLimit: () => void, onPause?: (what: "started" | "ended" | "nothing") => void): Promise<Recording> {
  const stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true } });
  const ctx = new AudioContext();
  const source = ctx.createMediaStreamSource(stream);
  const proc = ctx.createScriptProcessor(4096, 1, 1);
  const chunks: Float32Array[] = [];
  let total = 0;
  let done = false;
  const pause = onPause ? new PauseDetector() : null;
  const end = () => {
    if (done) return;
    done = true;
    proc.disconnect();
    source.disconnect();
    // SECURITY: every track stops, so the microphone (and the OS indicator) turns off right away.
    for (const t of stream.getTracks()) t.stop();
    void ctx.close();
  };
  proc.onaudioprocess = (e) => {
    if (done) return;
    const block = new Float32Array(e.inputBuffer.getChannelData(0));
    chunks.push(block);
    total += block.length;
    const what = pause?.push(rms(block), (block.length / ctx.sampleRate) * 1000) ?? null;
    if (what) onPause!(what);
    if (done) return;
    if (total / ctx.sampleRate >= MAX_RECORD_SECONDS) {
      end();
      onLimit();
    }
  };
  source.connect(proc);
  proc.connect(ctx.destination);
  const rate = ctx.sampleRate;
  return {
    async stop() {
      end();
      const all = new Float32Array(total);
      let o = 0;
      for (const c of chunks) {
        all.set(c.subarray(0, Math.min(c.length, total - o)), o);
        o += c.length;
        if (o >= total) break;
      }
      return encodeWav(downmixResample([all], rate, TARGET_RATE).subarray(0, MAX_RECORD_SECONDS * TARGET_RATE), TARGET_RATE);
    },
    cancel: end,
  };
}

// ----------------------------------------------------------------------------------------------------------------
// Read aloud (plan DEV-29b): answers are turned into plain sentences, sent in short pieces to the shell's
// `voice.speak` (local runtime text-to-speech), and the returned WAV is played with Web Audio. Web Audio needs no
// `media-src` in the window's Content-Security-Policy, so the policy stays unchanged.
// ----------------------------------------------------------------------------------------------------------------

/** Longest piece sent in one `voice.speak` call (the shell accepts up to 1000 characters). */
export const SPEAK_CHUNK_CHARS = 500;

/**
 * Turns Markdown into text worth hearing: code blocks become "(code block)", inline code, emphasis, headings,
 * quote marks and list bullets are dropped, links keep their words, and the result is split at sentence ends into
 * pieces of at most `max` characters (a single long sentence is cut at a space).
 */
export function speechPieces(markdown: string, max = SPEAK_CHUNK_CHARS): string[] {
  const plain = markdown
    .replace(/```[\s\S]*?(```|$)/g, " (code block) ")
    .replace(/`([^`]*)`/g, "$1")
    .replace(/!\[[^\]]*\]\([^)]*\)/g, " ")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/^\s{0,3}(#{1,6}|>|[-*+]|\d+[.)])\s+/gm, "")
    .replace(/[*_~|]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!plain) return [];
  const sentences = plain.match(/[^.!?]+[.!?]*\s*/g) ?? [plain];
  const out: string[] = [];
  let cur = "";
  const push = (s: string) => {
    if (s.trim()) out.push(s.trim());
  };
  for (let s of sentences) {
    while (s.length > max) {
      const cut = s.lastIndexOf(" ", max) > max / 2 ? s.lastIndexOf(" ", max) : max;
      push(cur);
      cur = "";
      push(s.slice(0, cut));
      s = s.slice(cut);
    }
    if ((cur + s).length > max) {
      push(cur);
      cur = s;
    } else cur += s;
  }
  push(cur);
  return out;
}

/** PCM16 WAV decoded for Web Audio: one Float32Array per channel. */
export interface DecodedWav {
  rate: number;
  channels: Float32Array<ArrayBuffer>[];
}

/**
 * Decodes a 16-bit PCM WAV (as the shell already checked it) by walking its chunks with bounds checks.
 * @returns null for anything that is not 16-bit PCM with 1-2 channels.
 */
export function decodeWav(bytes: Uint8Array): DecodedWav | null {
  if (bytes.length < 44) return null;
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const tag = (o: number) => String.fromCharCode(bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]);
  if (tag(0) !== "RIFF" || tag(8) !== "WAVE") return null;
  let i = 12;
  let fmt: { format: number; channels: number; rate: number; bits: number } | null = null;
  while (i + 8 <= bytes.length) {
    const id = tag(i);
    const size = v.getUint32(i + 4, true);
    const body = i + 8;
    if (body + size > bytes.length) return null;
    if (id === "fmt " && size >= 16) {
      fmt = { format: v.getUint16(body, true), channels: v.getUint16(body + 2, true), rate: v.getUint32(body + 4, true), bits: v.getUint16(body + 14, true) };
    } else if (id === "data") {
      if (!fmt || fmt.format !== 1 || fmt.bits !== 16 || fmt.channels < 1 || fmt.channels > 2) return null;
      const frames = Math.floor(size / (2 * fmt.channels));
      const channels = Array.from({ length: fmt.channels }, () => new Float32Array(frames));
      for (let f = 0; f < frames; f++) {
        for (let c = 0; c < fmt.channels; c++) channels[c][f] = v.getInt16(body + (f * fmt.channels + c) * 2, true) / 0x8000;
      }
      return { rate: fmt.rate, channels };
    }
    i = body + size + (size & 1);
  }
  return null;
}

/** Bytes from base64. */
export function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** A running read-aloud; `stop()` ends playback and skips the remaining pieces. */
export interface Speaking {
  stop(): void;
  done: Promise<{ ok: true } | { ok: false; error: string }>;
}

/**
 * Reads pieces one after another: the next piece is fetched while the current one plays.
 * @param speak the shell call (`bridge.voice.speak`).
 */
export function speakPieces(
  pieces: string[],
  speak: (text: string) => Promise<{ ok: true; audio: string } | { ok: false; error: string }>,
): Speaking {
  let stopped = false;
  let ctx: AudioContext | null = null;
  let source: AudioBufferSourceNode | null = null;
  let wake: (() => void) | null = null;
  const stop = () => {
    stopped = true;
    try {
      source?.stop();
    } catch {
      // Already stopped.
    }
    wake?.();
    void ctx?.close();
  };
  const done = (async (): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!pieces.length) return { ok: true };
    ctx = new AudioContext();
    let next = speak(pieces[0]);
    for (let i = 0; i < pieces.length && !stopped; i++) {
      const r = await next;
      if (i + 1 < pieces.length) next = speak(pieces[i + 1]);
      if (stopped) break;
      if (!r.ok) {
        stop();
        return { ok: false, error: r.error };
      }
      const wav = decodeWav(fromBase64(r.audio));
      if (!wav || !wav.channels[0].length) continue;
      const buf = ctx.createBuffer(wav.channels.length, wav.channels[0].length, wav.rate);
      wav.channels.forEach((ch, c) => buf.copyToChannel(ch, c));
      source = ctx.createBufferSource();
      source.buffer = buf;
      source.connect(ctx.destination);
      await new Promise<void>((resolve) => {
        wake = resolve;
        source!.onended = () => resolve();
        source!.start();
      });
    }
    if (!stopped) void ctx.close();
    return { ok: true };
  })();
  return { stop, done };
}
