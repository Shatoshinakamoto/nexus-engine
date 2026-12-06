/**
 * File: claude-ui/src/lib/voice.ts
 * Purpose: dictation for Develop chats (plan DEV-29). Records the microphone while the person keeps a recording
 *          open (at most two minutes), turns it into 16 kHz mono 16-bit WAV and hands it to the shell, which sends
 *          it to the local NEXUS runtime's speech-to-text and returns the text.
 * Inputs: microphone samples from the web view (only after the shell opened the microphone window, `voice.arm`).
 * Outputs: a WAV file as base64 for `voice.transcribe`.
 * Security: the shell denies the microphone unless the person allowed dictation in a native dialog and a recording
 *           window is open (claude_rust_core::voice). The recording is kept only in memory and every track is
 *           stopped when recording ends, so the operating system's microphone indicator turns off.
 * Dependencies: Web Audio (ScriptProcessorNode works in WebView2, WKWebView and WebKitGTK alike).
 */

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
 * @throws when the microphone is refused or missing.
 */
export async function startRecording(onLimit: () => void): Promise<Recording> {
  const stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true } });
  const ctx = new AudioContext();
  const source = ctx.createMediaStreamSource(stream);
  const proc = ctx.createScriptProcessor(4096, 1, 1);
  const chunks: Float32Array[] = [];
  let total = 0;
  let done = false;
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
    chunks.push(new Float32Array(e.inputBuffer.getChannelData(0)));
    total += e.inputBuffer.length;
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
