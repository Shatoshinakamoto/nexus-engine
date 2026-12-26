/**
 * File: site/assets/lab/specs/remembered-answers.js
 * Purpose: Visual Lab spec for the short memory of the gateway. It follows `ToolCache` in
 *          crates/nexus-proxy/src/cache.rs as it is used by crates/nexus-proxy/src/routes/tools.rs and
 *          crates/nexus-proxy/src/executor.rs: the answer of a tool that only reads is kept for a short time and
 *          given again when the same chat sends exactly the same request to the same tool. A call that may change
 *          something, in any chat, empties the whole memory when it starts and again when it ends.
 * Inputs:  slider values (age of the kept answer, time limit setting, one yes/no) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400).
 * Source of every constant: `DEFAULT_CACHE_TTL_MS` = 60,000 ms, `MAX_CACHE_TTL_MS` = 86,400,000 ms (24 hours) and
 *          `MAX_READONLY_ENTRIES` = 1,024 in cache.rs; `readonly_cache_ttl_ms` = 60,000 ms and
 *          `semantic_cache_enabled` = true by default (`ProxyRuntimeTuning`) in crates/nexus-proxy/src/lib.rs. The
 *          route /nexus/config refuses a longer setting than 24 hours, so the slider stays far below that limit.
 * About "similar" requests: `semantic_cache_threshold` (0.85) exists as a setting, but no lookup reads it. The key is a
 *          SHA-256 value of the exact inputs, so a request that is only similar never gets the old answer.
 * What is left out: more than 1,024 kept answers (the oldest goes first, whatever its age); a shorter time limit sent
 *          with one request; results so large that they are stored apart (when
 *          that copy is gone, the tool runs again); the version part of the key, which is the fixed text "gateway-v1" for
 *          every tool of a gateway; requests without a session id, which all share the name "default-session"; and a
 *          read that was still running while something changed (its answer is given, but not kept).
 */

/** Longest life of a kept answer in seconds: `MAX_CACHE_TTL_MS` = 86,400,000 ms, 24 hours. */
const CAP = 86400;
/** Kept answers at most, all chats together: `MAX_READONLY_ENTRIES`. */
const ENTRIES = 1024;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 second", "2 seconds". */
const sec = (v) => `${n(v)} ${v === 1 ? 'second' : 'seconds'}`;

export default {
  id: 'remembered-answers',
  title: 'Remembering the answer of a tool',
  summary: 'A model can call tools, for example to look something up. When the same chat asks a tool exactly the same thing again within a minute, the gateway gives the answer it already has. You can set another time. This works only for tools that read, and any call that may change something empties the memory.',
  status: 'on',
  statusNote: 'On for read-only tools once a tool gateway is connected (NEXUS_MCP_GATEWAY_URL, NEXUS_MCP_GATEWAY_TOKEN). In /nexus/config, readonly_cache_ttl_ms sets the time, up to 24 hours; 0 turns it off.',
  sources: [
    { path: 'crates/nexus-proxy/src/cache.rs', symbols: ['get_readonly', 'put_readonly', 'is_expired', 'begin_change', 'compute_canonical_args_hash', 'DEFAULT_CACHE_TTL_MS', 'MAX_CACHE_TTL_MS', 'MAX_READONLY_ENTRIES'] },
    { path: 'crates/nexus-proxy/src/routes/tools.rs', symbols: ['execute_gateway_tool', 'cache_allowed', 'cache_age_ms', 'approval_id', 'begin_change'] },
    { path: 'crates/nexus-proxy/src/executor.rs', symbols: ['execute_tool_pipeline_core', 'cache_allowed', 'begin_change'] },
    { path: 'crates/nexus-proxy/src/lib.rs', symbols: ['ProxyRuntimeTuning', 'semantic_cache_enabled', 'readonly_cache_ttl_ms'] },
    { path: 'crates/nexus-proxy/src/verifier.rs', symbols: ['trusted_side_effect_level'] },
  ],
  formula: 'time left = setting − age;  used again when the request is the same, time left > 0, and no call that changes something came since',
  archetype: 'pipeline',
  nodes: ['Tool request', 'Same request?', 'Still fresh?', 'Answer'],
  controls: [
    { id: 'age', label: 'Age of the kept answer', min: 0, max: 600, step: 1, value: 20, unit: 's' },
    { id: 'setting', label: 'Time limit setting', min: 0, max: 600, step: 5, value: 60, unit: 's' },
    { id: 'changed', label: 'Changing call since (1=yes)', min: 0, max: 1, step: 1, value: 0, unit: '' },
  ],
  modes: [
    { id: 'same', label: 'Exactly the same request' },
    { id: 'similar', label: 'Similar, but not the same' },
    { id: 'changes', label: 'A tool that changes things' },
  ],

  /**
   * @param {{age:number, setting:number, changed:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'same' (the default), 'similar' (one input differs) or 'changes' (a tool that writes).
   */
  model(p, mode) {
    const reads = mode !== 'changes';
    const same = mode !== 'similar';
    // begin_change: a call that may change something, in any chat, removed every kept answer.
    const forgotten = p.changed === 1;
    // put_readonly and is_expired: the setting counts, and never more than 24 hours.
    const limit = Math.min(p.setting, CAP);
    // cache_allowed: only a tool that reads, and only with a time limit above 0.
    const mayKeep = reads && limit > 0;
    // is_expired: at exactly the limit the answer is already too old.
    const fresh = p.age < limit;
    const there = fresh && !forgotten;
    const usable = mayKeep && same && there;
    const left = usable ? limit - p.age : 0;

    let keepText;
    if (!reads) keepText = 'This tool changes something, for example it writes a file. Its answer is never kept, because giving an old answer would skip the change. It also empties the memory: all kept answers of all chats go. The server decides which tools only read, not the request.';
    else if (limit === 0) keepText = 'The time limit is 0, which turns this memory off. Nothing is kept and the tool runs every time.';
    else keepText = 'This tool only reads, so its answer may be kept. Errors are never kept. A call that a person had to approve is always sent to the tool, also when an old answer exists.';

    let compareText;
    if (!mayKeep) compareText = 'There is no kept answer to compare with.';
    else if (same) compareText = 'The chat, the tool and all inputs are the same. The order of the input fields does not matter. So the gateway finds the kept answer.';
    else compareText = 'One input is different. The gateway compares a fingerprint (a SHA-256 value) of the exact inputs, so a request that is only similar is a new request.';

    let freshText;
    if (!mayKeep) freshText = 'Without a kept answer there is no age to check.';
    else if (forgotten) freshText = 'After this answer was kept, a chat used a tool that may change something. The gateway then forgets every kept answer, because a file that was read before can be different now.';
    else if (fresh) freshText = `The answer is ${sec(p.age)} old and the limit is ${sec(limit)}, so it is still fresh. The gateway keeps ${n(ENTRIES)} answers at most. When more come, the oldest goes first.`;
    else freshText = `The answer is ${sec(p.age)} old. The limit is ${sec(limit)}, so it is too old and is not used any more.`;

    let endText;
    if (usable) endText = `The kept answer is given at once and the tool does not run. This stays so for ${sec(left)}, unless a call changes something before.`;
    else if (!reads) endText = 'The tool runs, and it runs again for every new request.';
    else endText = `The tool runs again.${mayKeep ? ' Its new answer is kept for the next time, unless it is an error.' : ''}`;

    let keepState = 'ok';
    if (!reads) keepState = 'bad';
    else if (limit === 0) keepState = 'warn';
    const later = reads ? 'warn' : 'bad';
    const shown = Math.max(1, limit, p.age);

    return {
      metric: { label: 'Time left to use it', value: left, unit: 's', limit: limit > 0 ? limit : undefined },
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
          state: mayKeep && there ? 'ok' : later,
          kv: [
            ['Age', sec(p.age)],
            ['Time limit', sec(limit), limit > 0 ? 'good' : 'warn'],
            ['Something changed since', forgotten ? 'yes' : 'no', forgotten ? 'warn' : 'good'],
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

  // Worked by hand from cache_allowed, is_expired, put_readonly and begin_change.
  // 1. Setting 60 s, age 20 s, nothing changed: 60 − 20 = 40 s left.
  // 2. Age 60 s: is_expired uses "age ≥ limit", so it is already too old. 0.
  // 3. A longer setting counts in full (24 hours at most). Setting 300 s, age 59 s: 300 − 59 = 241 s left.
  // 4. Setting 30 s, age 20 s: 30 − 20 = 10 s left.
  // 5. A changing call came since: begin_change removed the answer, although 60 − 20 = 40 s would be left. 0.
  // 6. One input differs: another fingerprint, so nothing is found. 0.
  // 7. A tool that changes things is never kept. 0.
  // 8. Setting 0 turns the memory off, even for an answer that is 0 s old. 0.
  checks: [
    { params: { age: 20, setting: 60, changed: 0 }, mode: 'same', metric: 40, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { age: 60, setting: 60, changed: 0 }, mode: 'same', metric: 0, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { age: 59, setting: 300, changed: 0 }, mode: 'same', metric: 241 },
    { params: { age: 20, setting: 30, changed: 0 }, mode: 'same', metric: 10 },
    { params: { age: 20, setting: 60, changed: 1 }, mode: 'same', metric: 0, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { age: 20, setting: 60, changed: 0 }, mode: 'similar', metric: 0, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { age: 20, setting: 60, changed: 0 }, mode: 'changes', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { age: 0, setting: 0, changed: 0 }, mode: 'same', metric: 0, states: ['warn', 'warn', 'warn', 'warn'] },
  ],
};
