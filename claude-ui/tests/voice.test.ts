/**
 * File: claude-ui/tests/voice.test.ts
 * Purpose: Checks dictation's audio helpers (plan DEV-29): the WAV the page makes is exactly what the shell's
 *          check (claude_rust_core::voice::check_wav) accepts, resampling keeps the length right, base64 survives
 *          long recordings, and the preview bridge answers arm / transcribe. Read aloud (DEV-29b): Markdown becomes
 *          short plain pieces without code, and WAV decoding refuses anything but 16-bit PCM.
 * Security: malicious inputs: samples out of range are clipped; a non-WAV is refused by the preview bridge.
 * Dependencies: node:test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_RECORD_SECONDS, SPEAK_CHUNK_CHARS, TARGET_RATE, decodeWav, downmixResample, encodeWav, fromBase64, speechPieces, toBase64 } from "../src/lib/voice";
import { createMockBridge } from "../src/bridge/mock.ts";

describe("WAV for the shell", () => {
  it("is 16 kHz mono 16-bit PCM with a correct header", () => {
    const wav = encodeWav(new Float32Array([0, 1, -1, 2, -2]), TARGET_RATE);
    const v = new DataView(wav.buffer);
    const tag = (o: number) => String.fromCharCode(...wav.subarray(o, o + 4));
    assert.deepEqual([tag(0), tag(8), tag(12), tag(36)], ["RIFF", "WAVE", "fmt ", "data"]);
    assert.equal(v.getUint32(4, true), wav.length - 8);
    assert.deepEqual([v.getUint16(20, true), v.getUint16(22, true), v.getUint32(24, true), v.getUint16(34, true)], [1, 1, 16000, 16]);
    assert.equal(v.getUint32(40, true), 10);
    assert.deepEqual([v.getInt16(46, true), v.getInt16(48, true), v.getInt16(50, true), v.getInt16(52, true)], [32767, -32768, 32767, -32768], "clipped");
  });
  it("resamples 48 kHz stereo to 16 kHz mono", () => {
    const l = new Float32Array(48_000).fill(0.5);
    const r = new Float32Array(48_000).fill(-0.5);
    const out = downmixResample([l, r], 48_000, TARGET_RATE);
    assert.equal(out.length, 16_000);
    assert.ok(out.every((x) => Math.abs(x) < 1e-6));
    assert.equal(downmixResample([new Float32Array(441)], 44_100, 16_000).length, 160);
  });
  it("keeps two minutes under the shell's 4 MiB cap and survives base64", () => {
    const wav = encodeWav(new Float32Array(MAX_RECORD_SECONDS * TARGET_RATE), TARGET_RATE);
    assert.ok(wav.length <= 4 * 1024 * 1024);
    const b64 = toBase64(wav);
    assert.equal(Buffer.from(b64, "base64").length, wav.length);
  });
});

describe("preview bridge", () => {
  it("arms and transcribes", async () => {
    const b = createMockBridge();
    assert.deepEqual(await b.voice.arm(true), { ok: true, armed: true, seconds: 130 });
    const r = await b.voice.transcribe(toBase64(encodeWav(new Float32Array(16_000), TARGET_RATE)));
    assert.ok(r.ok && r.text.includes("Demo dictation"));
    const bad = await b.voice.transcribe(Buffer.from("OggS....").toString("base64"));
    assert.equal(bad.ok, false);
  });
});

describe("read aloud", () => {
  it("reads words, not code or Markdown marks, in pieces the shell accepts", () => {
    const md = "# Plan\n\nRun **this** with `npm test`. See [the docs](https://x.test/a).\n\n```sh\nrm -rf /\n```\n- Done!";
    const p = speechPieces(md);
    assert.deepEqual(p, ["Plan Run this with npm test. See the docs. (code block) Done!"]);
    assert.ok(!p.join(" ").includes("rm -rf"));
    const long = speechPieces("One sentence here. ".repeat(100) + "x".repeat(1200));
    assert.ok(long.length > 3 && long.every((x) => x.length <= SPEAK_CHUNK_CHARS), long.map((x) => x.length).join(","));
    assert.deepEqual(speechPieces("```\nonly code\n```"), ["(code block)"]);
    assert.deepEqual(speechPieces("  "), []);
  });
  it("decodes the 16-bit WAV the runtime writes and refuses other data", () => {
    const tone = new Float32Array(800).map((_, i) => (i % 2 ? 0.5 : -0.5));
    const d = decodeWav(fromBase64(toBase64(encodeWav(tone, 16000))));
    assert.equal(d?.rate, 16000);
    assert.equal(d?.channels.length, 1);
    assert.equal(d?.channels[0].length, 800);
    assert.ok(Math.abs(d!.channels[0][1] - 0.5) < 0.001);
    assert.equal(decodeWav(new TextEncoder().encode("RIFF....WAVEnot audio at all, just text padding")), null);
    const bad = encodeWav(tone, 16000);
    new DataView(bad.buffer).setUint16(34, 8, true); // 8-bit
    assert.equal(decodeWav(bad), null);
    const cut = encodeWav(tone, 16000).slice(0, 100); // data chunk runs past the end
    assert.equal(decodeWav(cut), null);
  });
  it("preview bridge speaks only 1 to 1000 characters", async () => {
    const b = createMockBridge();
    const ok = await b.voice.speak("Hello");
    assert.ok(ok.ok && decodeWav(fromBase64(ok.audio)));
    assert.equal((await b.voice.speak("")).ok, false);
    assert.equal((await b.voice.speak("x".repeat(1001))).ok, false);
  });
});
