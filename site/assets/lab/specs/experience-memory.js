/**
 * File: site/assets/lab/specs/experience-memory.js
 * Purpose: Visual Lab spec for the experience memory: how the trust in a remembered fix goes up and down. It follows
 *          `lesson_record_failure`, `lesson_record_fix`, `lesson_verify` and `lessons_compact` in
 *          crates/nexus-catdb/src/lessons.rs, which crates/nexus-proxy/src/failure_memory.rs calls while tools run.
 * Inputs:  slider values (times the fix worked, failures after that, quiet days) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400).
 * Source of every constant: `lesson_record_fix`: start trust 0.6 for "person", 0.2 for "peer", 0.3 for everything else.
 *          `lesson_verify`: trust + (1 - trust) x 0.5. `lesson_record_failure`: trust x 0.5, but only when the status was
 *          "verified". `LessonLimits::default`: `samples_per_lesson` = 4, `max_lessons` = 10,000,
 *          `settle_after_days` = 30.
 * Order in the lab: one error, then the fix is written down, then the fix works some times, then the error comes back
 *          some times, then it stays quiet and the tidy command runs.
 * Where the fix is shown: `lesson_lookup` in mcp.rs for an agent that asks, and `blocked_message` in failure_memory.rs for
 *          a repeated call of a tool built into the proxy. A call that goes through the MCP gateway is blocked without it.
 * What is left out: several fixes for one error (up to 8 are kept, the one with the best record is shown).
 */

/** Trust in a new fix, by who wrote it down: the match on `source` in `lesson_record_fix`. */
const START = { agent: 0.3, person: 0.6, peer: 0.2 };
/** Raw error texts kept for one lesson: `samples_per_lesson`. */
const SAMPLES = 4;
/** Days without a failure before the tidy command settles a lesson: `settle_after_days`. */
const SETTLE = 30;

/** 0.825 -> "0.825", 0.99316 -> "0.993". */
const num = (v) => String(Number(v.toFixed(3)));
/** "1 time", "2 times". */
const times = (v) => `${v} ${v === 1 ? 'time' : 'times'}`;
/** "1 day", "2 days". */
const days = (v) => `${v} ${v === 1 ? 'day' : 'days'}`;

export default {
  id: 'experience-memory',
  title: 'How a remembered fix gains and loses trust',
  summary: 'When a tool fails, the program can remember the error and what fixed it. Such a pair is called a lesson. Each lesson has a trust number between 0 and 1. It goes up each time the fix works. When the error comes back after that, it is cut in half once.',
  status: 'opt-in',
  statusNote: 'Off by default. Set NEXUS_PROXY_LESSONS_DB to a database file and the proxy records failed tool calls. You can also do it by hand with nexus-catdb: lessons fail, lessons fix, lessons verify and lessons compact.',
  sources: [
    { path: 'crates/nexus-catdb/src/lessons.rs', symbols: ['lesson_record_failure', 'lesson_record_fix', 'lesson_verify', 'lessons_compact', 'lessons_evict_for_room', 'LessonLimits', 'samples_per_lesson', 'settle_after_days'] },
    { path: 'crates/nexus-proxy/src/failure_memory.rs', symbols: ['FailureMemory', 'record_failure', 'record_success', 'blocked_message', 'fix_confidence', 'NEXUS_PROXY_LESSONS_DB'] },
    { path: 'crates/nexus-catdb/src/mcp.rs', symbols: ['lesson_lookup', 'lesson_verify'] },
  ],
  formula: 'start = 0.6 person, 0.3 agent, 0.2 other computer;  each time it works: trust + (1 − trust) × 0.5;  first failure after that: trust × 0.5',
  archetype: 'journal',
  nodes: ['Error', 'Fix written down', 'Fix works', 'Error comes back', 'Next time'],
  controls: [
    { id: 'worked', label: 'Times the fix worked', min: 0, max: 10, step: 1, value: 1, unit: 'times' },
    { id: 'failed', label: 'Failures after that', min: 0, max: 10, step: 1, value: 0, unit: 'failures' },
    { id: 'quiet', label: 'Quiet days after that', min: 0, max: 60, step: 1, value: 0, unit: 'days' },
  ],
  modes: [
    { id: 'agent', label: 'Fix from an AI agent' },
    { id: 'person', label: 'Fix from a person' },
    { id: 'peer', label: 'Fix from another computer' },
  ],

  /**
   * @param {{worked:number, failed:number, quiet:number}} p Clean slider values (whole numbers).
   * @param {string} mode Who wrote the fix down: 'agent' (the default), 'person' or 'peer'.
   */
  model(p, mode) {
    const start = START[mode] ?? START.agent;
    // lesson_verify: each success closes half of the gap to 1, so n successes leave (1 - start) x 0.5^n of the gap.
    const proven = 1 - (1 - start) * 0.5 ** p.worked;
    // lesson_record_failure: only a failure of a "verified" lesson halves the trust. The status is then "regressed",
    // so the next failures are counted but do not halve it again. An unproven ("learned") fix keeps its trust.
    const broke = p.worked > 0 && p.failed > 0;
    const trust = broke ? proven * 0.5 : proven;
    let status = 'learned';
    if (broke) status = 'regressed';
    else if (p.worked > 0) status = 'verified';
    // lesson_verify deletes the raw errors. Before that the first error is kept too. Never more than 4.
    const kept = Math.min(SAMPLES, p.worked > 0 ? p.failed : 1 + p.failed);
    // lessons_compact: only lessons that are not verified, after 30 quiet days or more.
    const tidy = p.quiet >= SETTLE && status !== 'verified';
    const raw = tidy ? 0 : kept;

    const who = { agent: 'An AI agent', person: 'A person', peer: 'Another computer that you trust' }[mode] ?? 'An AI agent';
    let backText;
    if (p.failed === 0) backText = 'The error has not come back. The trust stays as it is.';
    else if (broke) backText = `The error came back after the fix had worked. The trust is cut in half once.${p.failed > 1 ? ' The other failures are only counted.' : ''} The lesson is now marked as "regressed".`;
    else backText = 'The error came back, but nobody has shown yet that the fix was used. So the failures are counted and the trust stays the same.';

    let tidyText;
    if (status === 'verified') tidyText = 'The raw error texts were already deleted when the fix worked. Only a short summary is left.';
    else if (tidy) tidyText = `After ${days(p.quiet)} without a failure the tidy command (lessons compact) writes a summary and deletes the raw error texts. The trust does not change.`;
    else tidyText = `The newest ${SAMPLES} raw error texts are kept at most. After ${SETTLE} quiet days the tidy command (lessons compact) can delete them. It does not run by itself.`;

    return {
      metric: { label: 'Trust in the fix', value: Number(trust.toFixed(6)), unit: 'of 1', limit: 1 },
      steps: [
        {
          title: 'Remember the error',
          text: 'Changing parts such as numbers are taken out of the error text, so the same kind of error is found again. Text that looks like a secret is removed before anything is stored. Without a fix the trust is 0.',
          node: 0,
          state: 'ok',
          kv: [['Trust', '0'], ['Status', 'open']],
        },
        {
          title: 'Write down what fixed it',
          text: `${who} wrote down the fix. The start value depends only on who did it. The fix has not been tested here yet.`,
          node: 1,
          state: 'ok',
          kv: [
            ['Person', '0.6', mode === 'person' ? 'hot' : undefined],
            ['AI agent or test', '0.3', mode === 'agent' ? 'hot' : undefined],
            ['Another computer', '0.2', mode === 'peer' ? 'hot' : undefined],
            ['Status', 'learned'],
          ],
        },
        {
          title: 'The fix works',
          text: p.worked === 0
            ? 'The fix has not worked yet, so the trust stays at its start value.'
            : `It worked ${times(p.worked)}. Each time closes half of the gap to 1. The proxy counts only the first time by itself. More are counted with the command "lessons verify" or by an agent.`,
          node: 2,
          state: p.worked === 0 ? 'warn' : 'ok',
          kv: [['Trust before', num(start)], ['Trust after', num(proven), p.worked > 0 ? 'good' : undefined], ['Status', p.worked > 0 ? 'verified' : 'learned']],
        },
        {
          title: 'The error comes back',
          text: backText,
          node: 3,
          state: broke ? 'bad' : p.failed > 0 ? 'warn' : 'ok',
          kv: [['Failures', p.failed], ['Trust now', num(trust), broke ? 'bad' : undefined], ['Status', status]],
        },
        {
          title: 'Tidy up the old errors',
          text: tidyText,
          node: 0,
          state: 'ok',
          kv: [['Quiet days', p.quiet], ['Raw errors kept', `${raw} of ${SAMPLES}`]],
          meter: {
            title: 'Raw error texts kept',
            total: SAMPLES,
            parts: [{ value: raw, cls: 'accent' }, { value: SAMPLES - raw, cls: 'dim' }],
            left: `${raw} kept`,
            right: `Limit ${SAMPLES}`,
          },
        },
        {
          title: 'Show the fix next time',
          text: 'An agent that looks up the same error gets the fix and its trust number as a hint. For its built-in tools the proxy also shows it when it blocks a repeated call. No minimum is needed. When 10,000 lessons are stored, the lowest trust is dropped first.',
          node: 4,
          state: broke ? 'warn' : 'ok',
          kv: [['Fix is found', 'yes', 'good'], ['Shown with trust', num(trust)], ['Runs by itself', 'no']],
          meter: {
            title: 'Trust',
            total: 1,
            parts: [{ value: trust, cls: broke ? 'warn' : 'ok' }, { value: 1 - trust, cls: 'dim' }],
            left: num(trust),
            right: 'Most: 1',
          },
        },
      ],
    };
  },

  // Worked by hand from lesson_record_fix, lesson_verify and lesson_record_failure.
  // 1. Agent, worked once: 0.3 + 0.7 x 0.5 = 0.65.
  // 2. Agent, worked twice: 0.65 + 0.35 x 0.5 = 0.825.
  // 3. Agent, worked once, then one failure: 0.65 x 0.5 = 0.325.
  // 4. The same with 3 failures: the second and third do not halve it again. 0.325.
  // 5. Person, worked once: 0.6 + 0.4 x 0.5 = 0.8.
  // 6. Other computer, never worked: 0.2.
  // 7. Agent, never worked, 2 failures: not proven, so nothing is halved. 0.3.
  checks: [
    { params: { worked: 1, failed: 0, quiet: 0 }, mode: 'agent', metric: 0.65, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { worked: 2, failed: 0, quiet: 0 }, mode: 'agent', metric: 0.825 },
    { params: { worked: 1, failed: 1, quiet: 0 }, mode: 'agent', metric: 0.325, states: ['ok', 'ok', 'ok', 'bad', 'ok', 'warn'] },
    { params: { worked: 1, failed: 3, quiet: 30 }, mode: 'agent', metric: 0.325, states: ['ok', 'ok', 'ok', 'bad', 'ok', 'warn'] },
    { params: { worked: 1, failed: 0, quiet: 0 }, mode: 'person', metric: 0.8 },
    { params: { worked: 0, failed: 0, quiet: 0 }, mode: 'peer', metric: 0.2, states: ['ok', 'ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { worked: 0, failed: 2, quiet: 0 }, mode: 'agent', metric: 0.3, states: ['ok', 'ok', 'warn', 'warn', 'ok', 'ok'] },
  ],
};
