/**
 * File: site/assets/lab/specs/omnimodal-cortex-mpx.js
 * Purpose: Visual Lab spec for one rule of the spoken conversation: when the program decides that the person has
 *          started to speak and stops its own voice. It follows `frame_probability` and `StreamingVad::on_frame` in
 *          crates/nexus-runtime/src/speech_vad.rs and the `SpeechStarted` case in
 *          crates/nexus-runtime/src/realtime_ws.rs.
 * Inputs:  slider values (loudness above the room, length, how much it sounds like hiss) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79). At most 98 listening
 *           pieces are scored in one run (CWE-400).
 * Source of every constant: speech_vad.rs has `FRAME` = 480 samples and `HOP` = 160 samples at `SAMPLE_RATE` = 16000,
 *          so 30 ms and 10 ms; the score uses 9, 2.5, 0.35 and 6 in `frame_probability`; the mean of the last 5
 *          scores is in `on_frame`; `VadParams::default` has `threshold` = 0.5 and `min_speech_ms` = 120.
 *          `interrupt_response` is true by default in realtime_ws.rs.
 * Lab assumptions, not code: 3 seconds of quiet come first (score 0), the sound keeps one loudness, only pieces that lie
 *          fully inside the sound are scored, and the sound is louder than the fixed floor of -62 dB (`ABS_FLOOR_DB`).
 *          The code stops counting when speech has started. The lab counts on to show how far over the limit the sound is.
 */

/** Length of one piece in milliseconds: `FRAME` / `SAMPLE_RATE`. */
const FRAME_MS = 30;
/** A new piece starts every 10 milliseconds: `HOP` / `SAMPLE_RATE`. */
const HOP_MS = 10;
/** Scores in the running mean: `recent.len() == 5` in on_frame. */
const RECENT = 5;
/** Score that counts as speech: `threshold` of `VadParams::default`. */
const THRESHOLD = 0.5;
/** Speech needed in a row: `min_speech_ms` of `VadParams::default`. */
const MIN_SPEECH_MS = 120;

/** Three digits at most. */
const three = (v) => String(Math.round(v * 1000) / 1000);

/** frame_probability: sigmoid((e - noise - 9.0) / 2.5 + (0.35 - flat) * 6.0). `loud` is e - noise. */
function frameScore(loud, flat) {
  // Rounded to 9 digits, so that an x of exactly 0 by hand gives a score of exactly 0.5 here too.
  const x = Math.round(((loud - 9) / 2.5 + (0.35 - flat) * 6) * 1e9) / 1e9;
  return 1 / (1 + Math.exp(-x));
}

/** StreamingVad::on_frame over `frames` pieces with score `p` after a long quiet time. */
function listen(frames, p) {
  const recent = Array(RECENT).fill(0);
  const need = MIN_SPEECH_MS / HOP_MS;
  let run = 0;
  let longest = 0;
  let decidedMs = 0;
  let best = 0;
  // Four more quiet pieces are enough for the mean to run out after the sound.
  for (let f = 0; f < frames + RECENT - 1; f++) {
    recent.shift();
    recent.push(f < frames ? p : 0);
    const mean = recent.reduce((a, b) => a + b, 0) / RECENT;
    best = Math.max(best, mean);
    // A dip below the threshold clears the candidate, so the count starts again.
    run = mean >= THRESHOLD ? run + 1 : 0;
    longest = Math.max(longest, run);
    // now_ms: the end of the newest piece, here counted from the start of the sound.
    if (run >= need && decidedMs === 0) decidedMs = f * HOP_MS + FRAME_MS;
  }
  return { longest, decidedMs, best };
}

export default {
  id: 'omnimodal-cortex-mpx',
  title: 'When you start to talk, the program stops talking',
  summary: 'In a spoken conversation you can interrupt the program. It listens in short pieces, gives each piece a score for speech and waits until the score stays high for 120 milliseconds. Only then does it stop its own voice. A short click does not reach that.',
  status: 'opt-in',
  statusNote: 'Runs only when a program opens the voice channel GET /v1/nexus/realtime/ws and speech models are installed. Inside the channel, interrupting is on by default (interrupt_response). "turn_detection": null switches the listening rule off.',
  sources: [
    { path: 'crates/nexus-runtime/src/speech_vad.rs', symbols: ['StreamingVad', 'on_frame', 'frame_probability', 'VadParams', 'min_speech_ms', 'FRAME', 'HOP', 'SAMPLE_RATE'] },
    { path: 'crates/nexus-runtime/src/realtime_ws.rs', symbols: ['cancel_active', 'interrupt_response', 'turn_detection', 'SpeechStarted', 'WS_PATH'] },
  ],
  formula: 'score = 1 ÷ (1 + e^(−x)), x = (loudness above the room − 9) ÷ 2.5 + (0.35 − hiss) × 6;  speech starts when the mean of the last 5 scores is ≥ 0.5 for 12 pieces of 10 ms in a row',
  archetype: 'wave',
  nodes: ['Listen in pieces', 'Score each piece', 'Count in a row', 'Stop the voice'],
  controls: [
    { id: 'loud', label: 'Louder than the room', min: 0, max: 40, step: 1, value: 20, unit: 'dB' },
    { id: 'length', label: 'Length of the sound', min: 50, max: 1000, step: 10, value: 400, unit: 'ms' },
    { id: 'hiss', label: 'How much it is like hiss', min: 0, max: 100, step: 5, value: 10, unit: '%' },
  ],
  modes: [
    { id: 'normal', label: 'Normal settings' },
    { id: 'keep-talking', label: 'Interrupting switched off' },
    { id: 'manual', label: 'Listening rule off' },
  ],

  /**
   * @param {{loud:number, length:number, hiss:number}} p Clean slider values.
   * @param {string} mode 'normal', 'keep-talking' (`interrupt_response` false) or 'manual' (`turn_detection` null).
   */
  model(p, mode) {
    const manual = mode === 'manual';
    // A piece is 30 ms long and a new one starts every 10 ms.
    const frames = Math.floor((p.length - FRAME_MS) / HOP_MS) + 1;
    const score = frameScore(p.loud, p.hiss / 100);
    const heard = manual ? { longest: 0, decidedMs: 0, best: 0 } : listen(frames, score);
    const speechMs = heard.longest * HOP_MS;
    const started = !manual && speechMs >= MIN_SPEECH_MS;
    const stops = started && mode === 'normal';

    let countText;
    if (manual) countText = 'Nothing is counted. The program that uses the channel must say itself when a person has finished speaking.';
    else if (started) countText = `The mean of the last ${RECENT} scores stays at ${THRESHOLD} or more for at least ${MIN_SPEECH_MS} ms. The program now takes the sound as speech.`;
    else if (speechMs > 0) countText = `The mean of the last ${RECENT} scores reaches ${THRESHOLD}, but not for ${MIN_SPEECH_MS} ms in a row. The count goes back to 0. The sound was too short.`;
    else countText = `The mean of the last ${RECENT} scores never reaches ${THRESHOLD}. The sound does not count as speech.`;

    let endText;
    if (stops) endText = 'The program stops sending its voice, throws away the sound that is still waiting and tells the speech and text models to stop. Then it listens to you.';
    else if (started) endText = 'The program notices that you speak, but it goes on talking, because interrupting is switched off. When you have finished and it starts to answer you, the new answer takes the place of the old one.';
    else if (manual) endText = 'The program goes on talking. It stops when the program that uses the channel sends a cancel message, or when a new answer takes the place of the old one.';
    else endText = 'The program goes on talking. For it, nobody has started to speak.';

    return {
      metric: { label: 'Speech in a row', value: speechMs, unit: 'ms', limit: MIN_SPEECH_MS },
      steps: [
        {
          title: 'The sound is cut into pieces',
          text: `The program looks at pieces of ${FRAME_MS} ms. A new piece starts every ${HOP_MS} ms, so the pieces overlap. The lab counts only pieces that lie fully inside the sound.`,
          node: 0,
          state: 'ok',
          kv: [['Length of the sound', `${p.length} ms`], ['Pieces inside the sound', frames]],
        },
        {
          title: manual ? 'No score is given' : 'Each piece gets a score',
          text: manual
            ? 'The listening rule is switched off, so the program does not look for speech.'
            : 'The score is between 0 and 1. It rises when the piece is louder than the quiet moments of the last 3 seconds. It falls when the piece sounds like even hiss, as from a fan.',
          node: 1,
          state: manual || score < THRESHOLD ? 'warn' : 'ok',
          kv: [['Louder than the room', `${p.loud} dB`], ['Score of one piece', manual ? 'none' : three(score), manual || score < THRESHOLD ? 'warn' : 'good'], ['Score needed', THRESHOLD]],
        },
        {
          title: manual ? 'Nothing is counted' : (started ? 'Speech has started' : 'Not enough speech in a row'),
          text: countText,
          node: 2,
          state: started ? 'ok' : (speechMs > 0 ? 'warn' : 'bad'),
          kv: [
            ['Highest mean of 5 scores', manual ? 'none' : three(heard.best)],
            ['Speech in a row', `${speechMs} ms`, started ? 'good' : 'warn'],
            ['Speech needed', `${MIN_SPEECH_MS} ms`],
            ['Decided after', started ? `${heard.decidedMs} ms` : 'not decided'],
          ],
          meter: {
            title: 'Speech in a row',
            total: Math.max(MIN_SPEECH_MS, speechMs),
            parts: [{ value: speechMs, cls: started ? 'ok' : 'warn' }],
            marks: [{ value: MIN_SPEECH_MS }],
            left: `${speechMs} ms`,
            right: `Needed ${MIN_SPEECH_MS} ms`,
          },
        },
        {
          title: stops ? 'The program stops its own voice' : 'The program goes on talking',
          text: endText,
          node: 3,
          state: stops ? 'ok' : 'warn',
          kv: [['Voice of the program', stops ? 'stopped' : 'goes on', stops ? 'good' : 'warn'], ['Interrupting', manual ? 'by message' : (mode === 'normal' ? 'on' : 'off')]],
        },
      ],
    };
  },

  // Worked by hand from frame_probability and on_frame. Hiss 10 % adds (0.35 - 0.1) × 6 = 1.5 to x.
  // 1. 20 dB: x = 11 ÷ 2.5 + 1.5 = 5.9, score 0.997. The mean of 5 reaches 0.5 with 3 loud pieces. 400 ms give
  //    (400 - 30) ÷ 10 + 1 = 38 pieces. The first 2 are lost, but 2 quiet ones after the end still count: 38 = 380 ms.
  // 2. The same with 130 ms: 11 pieces = 110 ms, under 120, so the voice goes on.
  // 3. The same with 140 ms: 12 pieces = 120 ms, exactly enough.
  // 4. 9 dB: x = 0 + 1.5, score 0.818. Now 4 loud pieces are needed (3 × 0.818 ÷ 5 = 0.491), so 3 are lost at the
  //    start and 1 counts after the end: 36 pieces = 360 ms.
  // 5. 5 dB: x = -1.6 + 1.5 = -0.1, score 0.475. The mean never reaches 0.5: 0.
  // 6. Interrupting off: 380 ms as in 1, but the voice goes on. 7. Listening rule off: nothing is counted.
  checks: [
    { params: { loud: 20, length: 400, hiss: 10 }, mode: 'normal', metric: 380, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { loud: 20, length: 130, hiss: 10 }, mode: 'normal', metric: 110, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { loud: 20, length: 140, hiss: 10 }, mode: 'normal', metric: 120, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { loud: 9, length: 400, hiss: 10 }, mode: 'normal', metric: 360, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { loud: 5, length: 400, hiss: 10 }, mode: 'normal', metric: 0, states: ['ok', 'warn', 'bad', 'warn'] },
    { params: { loud: 20, length: 400, hiss: 10 }, mode: 'keep-talking', metric: 380, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { loud: 20, length: 400, hiss: 10 }, mode: 'manual', metric: 0, states: ['ok', 'warn', 'bad', 'warn'] },
  ],
};
