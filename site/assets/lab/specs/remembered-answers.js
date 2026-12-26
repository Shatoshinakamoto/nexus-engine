/**
 * File: site/assets/lab/specs/remembered-answers.js
 * Purpose: Visual Lab spec for the short memory of the gateway. It follows `ToolCache` in
 *          crates/nexus-proxy/src/cache.rs as it is used by crates/nexus-proxy/src/routes/tools.rs and
 *          crates/nexus-proxy/src/executor.rs: the answer of a tool that only reads is kept for a short time and
 *          given again when the same chat sends exactly the same request to the same tool.
 * Inputs:  slider values (age of the kept answer, time limit setting, newer answers) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400).
 * Source of every constant: `DEFAULT_CACHE_TTL_MS` = 60,000 ms and `MAX_READONLY_ENTRIES` = 1,024 in cache.rs;
 *          `readonly_cache_ttl_ms` = 60,000 ms and `semantic_cache_enabled` = true by default (`ProxyRuntimeTuning`)
 *          in crates/nexus-proxy/src/lib.rs.
 * About "similar" requests: `semantic_cache_threshold` (0.85) exists as a setting, but no lookup reads it. The key is a
 *          SHA-256 value of the exact inputs, so a request that is only similar never gets the old answer.
 * What is left out: a shorter time limit sent with one request; results so large that they are stored apart (when
 *          that copy is gone, the tool runs again); the version part of the key, which is the fixed text "gateway-v1" for
 *          every tool of a gateway; and requests without a session id, which all share the name "default-session".
 */

/** Longest life of a kept answer in seconds: `DEFAULT_CACHE_TTL_MS` = 60,000 ms. A larger setting is cut to this. */
const CAP = 60;
/** Kept answers at most, all chats together: `MAX_READONLY_ENTRIES`. */
const ENTRIES = 1024;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 second", "2 seconds". */
const sec = (v) => `${n(v)} ${v === 1 ? 'second' : 'seconds'}`;

export default {
  id: 'remembered-answers',
  title: 'Remembering the answer of a tool',
  summary: 'A model can call tools, for example to look something up. When the same chat asks a tool exactly the same thing again within a minute, the gateway gives the answer it already has. This works only for tools that read and change nothing.',
  status: 'on',
  statusNote: 'On by default for read-only tools once a tool gateway is connected (NEXUS_MCP_GATEWAY_URL and NEXUS_MCP_GATEWAY_TOKEN). Turn it off with semantic_cache_enabled=false or readonly_cache_ttl_ms=0 in /nexus/config.',
  sources: [
    { path: 'crates/nexus-proxy/src/cache.rs', symbols: ['ToolCache', 'get_readonly', 'put_readonly', 'is_expired', 'compute_canonical_args_hash', 'DEFAULT_CACHE_TTL_MS', 'MAX_READONLY_ENTRIES'] },
    { path: 'crates/nexus-proxy/src/routes/tools.rs', symbols: ['execute_gateway_tool', 'cache_allowed', 'cache_age_ms', 'approval_id'] },
    { path: 'crates/nexus-proxy/src/executor.rs', symbols: ['execute_tool_pipeline_core', 'cache_allowed'] },
    { path: 'crates/nexus-proxy/src/lib.rs', symbols: ['ProxyRuntimeTuning', 'semantic_cache_enabled', 'readonly_cache_ttl_ms'] },
    { path: 'crates/nexus-proxy/src/verifier.rs', symbols: ['trusted_side_effect_level'] },
  ],
  formula: 'time left = smaller of (setting, 60 s) − age;  used again when the request is the same, time left > 0 and fewer than 1,024 newer answers came',
  archetype: 'pipeline',
  nodes: ['Tool request', 'Same request?', 'Still fresh?', 'Answer'],
  controls: [
    { id: 'age', label: 'Age of the kept answer', min: 0, max: 120, step: 1, value: 20, unit: 's' },
    { id: 'setting', label: 'Time limit setting', min: 0, max: 300, step: 5, value: 60, unit: 's' },
    { id: 'newer', label: 'Newer answers kept since', min: 0, max: 1200, step: 1, value: 10, unit: 'answers' },
  ],
  modes: [
    { id: 'same', label: 'Exactly the same request' },
    { id: 'similar', label: 'Similar, but not the same' },
    { id: 'changes', label: 'A tool that changes things' },
  ],

  /**
   * @param {{age:number, setting:number, newer:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'same' (the default), 'similar' (one input differs) or 'changes' (a tool that writes).
   */
  model(p, mode) {
    const reads = mode !== 'changes';
    const same = mode !== 'similar';
    // put_readonly: the setting can only make the time shorter than 60 seconds, never longer.
    const limit = Math.min(p.setting, CAP);
    // cache_allowed: only a tool that reads, and only with a time limit above 0.
    const mayKeep = reads && limit > 0;
    // is_expired: at exactly the limit the answer is already too old.
    const fresh = p.age < limit;
    // put_readonly: when 1,024 answers are kept, the next new one pushes out the oldest.
    const pushedOut = p.newer >= ENTRIES;
    const usable = mayKeep && same && fresh && !pushedOut;
    const left = usable ? limit - p.age : 0;

    let keepText;
    if (!reads) keepText = 'This tool changes something, for example it writes a file. Its answer is never kept, because giving an old answer would skip the change. The server decides which tools only read, not the request.';
    else if (limit === 0) keepText = 'The time limit is 0, which turns this memory off. Nothing is kept and the tool runs every time.';
    else keepText = 'This tool only reads, so its answer may be kept. Errors are never kept. A call that a person had to approve is always sent to the tool, also when an old answer exists.';

    let compareText;
    if (!mayKeep) compareText = 'There is no kept answer to compare with.';
    else if (same) compareText = 'The chat, the tool and all inputs are the same. The order of the input fields does not matter. So the gateway finds the kept answer.';
    else compareText = 'One input is different. The gateway compares a fingerprint (a SHA-256 value) of the exact inputs, so a request that is only similar is a new request.';

    let freshText;
    if (!mayKeep) freshText = 'Without a kept answer there is no age to check.';
    else if (pushedOut) freshText = `The gateway keeps ${n(ENTRIES)} answers. ${n(p.newer)} newer ones came in, and when the memory is full the oldest goes first. This answer is gone.`;
    else if (fresh) freshText = `The answer is ${sec(p.age)} old and the limit is ${sec(limit)}, so it is still fresh.${p.setting > CAP ? ' The setting asks for more, but 60 seconds is the most.' : ''}`;
    else freshText = `The answer is ${sec(p.age)} old. The limit is ${sec(limit)}, so it is too old and is not used any more.${p.setting > CAP ? ' The setting asks for more, but 60 seconds is the most.' : ''}`;

    let endText;
    if (usable) endText = `The kept answer is given at once and the tool does not run. This stays so for ${sec(left)}.`;
    else if (!reads) endText = 'The tool runs, and it runs again for every new request.';
    else endText = `The tool runs again.${mayKeep ? ' Its new answer is kept for the next time, unless it is an error.' : ''}`;

    let keepState = 'ok';
    if (!reads) keepState = 'bad';
    else if (limit === 0) keepState = 'warn';
    const later = reads ? 'warn' : 'bad';
    const shown = Math.max(CAP, p.age);

    return {
      metric: { label: 'Time left to use it', value: left, unit: 's', limit: CAP },
      steps: [
        {
          title: 'May this answer be kept at all?',
          text: keepText,
          node: 0,
          state: keepState,
          kv: [
            ['The tool', reads ? 'only reads' : 'changes something', reads ? 'good' : 'bad'],
            ['Answer may be kept', mayKeep ? 'yes' : 'no', mayKeep ? 'good' : 'warn'],
          ],
        },
        {
          title: 'Is it the same request?',
          text: compareText,
          node: 1,
          state: mayKeep && same ? 'ok' : later,
          kv: [
            ['Same chat and same tool', 'yes'],
            ['Same inputs', same ? 'yes' : 'no', same ? 'good' : 'warn'],
            ['Similar is enough', 'no'],
          ],
        },
        {
          title: 'Is the kept answer still there and fresh?',
          text: freshText,
          node: 2,
          state: mayKeep && fresh && !pushedOut ? 'ok' : later,
          kv: [
            ['Age', sec(p.age)],
            ['Setting', sec(p.setting), p.setting > CAP ? 'warn' : undefined],
            ['Limit that counts', sec(limit), limit > 0 ? 'good' : 'warn'],
            ['Newer answers', `${n(p.newer)} of ${n(ENTRIES)}`, pushedOut ? 'warn' : 'good'],
          ],
          meter: {
            title: 'Age and time limit',
            total: shown,
            parts: [{ value: Math.min(p.age, limit), cls: 'ok' }, { value: Math.max(0, p.age - limit), cls: 'over' }],
            marks: [{ value: limit }],
            left: `Age ${sec(p.age)}`,
            right: `Limit ${sec(limit)}`,
          },
        },
        {
          title: 'Give the old answer or run the tool',
          text: endText,
          node: 3,
          state: usable ? 'ok' : later,
          kv: [
            ['Answer comes from', usable ? 'the gateway' : 'the tool', usable ? 'good' : 'warn'],
            ['Tool runs', usable ? 'no' : 'yes', usable ? 'good' : 'warn'],
          ],
        },
      ],
    };
  },

  // Worked by hand from cache_allowed, is_expired and put_readonly.
  // 1. Setting 60 s, age 20 s, 10 newer answers: 60 − 20 = 40 s left.
  // 2. Age 60 s: is_expired uses "age ≥ limit", so it is already too old. 0.
  // 3. Setting 300 s is cut to 60 s. Age 59 s: 60 − 59 = 1 s left.
  // 4. Setting 30 s, age 20 s: 30 − 20 = 10 s left.
  // 5. 1,023 newer answers and this one make 1,024, which fits: 40 s left. The next one pushes it out: 0.
  // 6. One input differs: another fingerprint, so nothing is found. 0.
  // 7. A tool that changes things is never kept. 0.
  // 8. Setting 0 turns the memory off, even for an answer that is 0 s old. 0.
  checks: [
    { params: { age: 20, setting: 60, newer: 10 }, mode: 'same', metric: 40, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { age: 60, setting: 60, newer: 10 }, mode: 'same', metric: 0, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { age: 59, setting: 300, newer: 10 }, mode: 'same', metric: 1 },
    { params: { age: 20, setting: 30, newer: 10 }, mode: 'same', metric: 10 },
    { params: { age: 20, setting: 60, newer: 1023 }, mode: 'same', metric: 40 },
    { params: { age: 20, setting: 60, newer: 1024 }, mode: 'same', metric: 0, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { age: 20, setting: 60, newer: 10 }, mode: 'similar', metric: 0, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { age: 20, setting: 60, newer: 10 }, mode: 'changes', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { age: 0, setting: 0, newer: 0 }, mode: 'same', metric: 0, states: ['warn', 'warn', 'warn', 'warn'] },
  ],
};
