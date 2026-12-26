/**
 * File: site/assets/lab/specs/tool-pipeline.js
 * Purpose: Visual Lab spec for the checks a tool call passes before it runs. A tool is a small program that a model may
 *          ask for, for example "read this file". The proxy checks every call in a fixed order and stops at the first
 *          check that fails. The lab follows `tools_execute_handler` and `execute_gateway_tool` in
 *          crates/nexus-proxy/src/routes/tools.rs and the `Verifier` in crates/nexus-proxy/src/verifier.rs.
 * Inputs:  slider values (size of the arguments, earlier failures, one yes/no) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports. No tool is run.
 * Security: pure comparisons of small whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops over
 *           reader input (CWE-400).
 * Source of every constant: `MAX_GATEWAY_REQUEST_BYTES` = 256 * 1024 and `MAX_GATEWAY_RESPONSE_BYTES` = 1024 * 1024 in
 *          routes/tools.rs; `failure_loop_guard` = true, `readonly_cache_ttl_ms` = 60,000 (`ProxyRuntimeTuning`) and
 *          `airlock_threshold` = 250 (default of `ProxyConfig`) in crates/nexus-proxy/src/lib.rs.
 * Assumptions of this lab: the tool is known, its arguments fit its form, the gateway answers, and no kept answer of
 *          the same call is used (see the lab "remembered-answers"). The risk of a tool comes from the owner's policy,
 *          not from the caller.
 * What is left out: the four built-in tools that run without a gateway (`is_virtual_tool`), the extra gate
 *          NEXUS_MCP_NX_EXEC=1, the budgets of NEXUS_GUARDRAIL=1, calls that wait for a person (see the lab
 *          "held-tool-calls"), a gateway that is busy (HTTP 503: nothing ran, and it does not count as a failure), and
 *          two small refusals: a write call with an idempotency key (after the form) and a badly formed approval id
 *          (after the size).
 */

/** Largest arguments in KiB: `MAX_GATEWAY_REQUEST_BYTES` = 256 * 1024 bytes. Exactly this size still passes. */
const MAX_ARGS_KIB = 256;
/** Largest answer of a tool in MiB: `MAX_GATEWAY_RESPONSE_BYTES` = 1024 * 1024 bytes. */
const MAX_ANSWER_MIB = 1;
/** An answer with more tokens than this is stored and replaced by a short summary: `airlock_threshold`. */
const AIRLOCK_TOKENS = 250;
/** Checks before a call is sent: on the tool list, permission, form of the arguments, size, earlier failures. */
const CHECKS = 5;

/** Words for the three risk levels that `trusted_side_effect_level` can return. */
const LEVELS = {
  readonly: { word: 'read-only', what: 'It only reads.', list: 'not needed' },
  write: { word: 'write', what: 'It can change something.', list: 'NEXUS_ALLOW_WRITE_TOOLS' },
  destructive: { word: 'destructive', what: 'It can delete something.', list: 'NEXUS_ALLOW_DESTRUCTIVE_TOOLS' },
};

export default {
  id: 'tool-pipeline',
  title: 'The checks before a tool call runs',
  summary: 'A model can ask for a tool, a small program that reads or changes something. NEXUS never runs it at once. The call passes five checks in a fixed order, and the first one that fails stops it. Tools that change things are refused until the owner allows them by name.',
  status: 'opt-in',
  statusNote: 'Tools need a gateway: NEXUS_MCP_GATEWAY_URL, NEXUS_MCP_GATEWAY_TOKEN and NEXUS_MCP_TOOL_POLICIES. With it, all five checks are on by default. Without it only four built-in tools run.',
  sources: [
    { path: 'crates/nexus-proxy/src/routes/tools.rs', symbols: ['tools_execute_handler', 'execute_gateway_tool', 'MAX_GATEWAY_REQUEST_BYTES', 'MAX_GATEWAY_RESPONSE_BYTES'] },
    { path: 'crates/nexus-proxy/src/verifier.rs', symbols: ['trusted_side_effect_level', 'trusted_tool_grant', 'verify_tool_call_for_session', 'verify_side_effect_permissions', 'validate_args_against_schema'] },
    { path: 'crates/nexus-proxy/src/failure_memory.rs', symbols: ['FailureMemory', 'is_blocked', 'record_failure'] },
    { path: 'crates/nexus-proxy/src/server.rs', symbols: ['McpGatewayConfig', 'NEXUS_MCP_GATEWAY_URL', 'NEXUS_MCP_GATEWAY_TOKEN', 'NEXUS_MCP_TOOL_POLICIES'] },
    { path: 'crates/nexus-proxy/src/lib.rs', symbols: ['ProxyRuntimeTuning', 'failure_loop_guard', 'readonly_cache_ttl_ms', 'airlock_threshold'] },
  ],
  formula: 'runs = on the tool list, and (read-only or allowed by name), and arguments fit the form, and arguments ≤ 256 KiB, and the same call has not failed before in this session',
  archetype: 'shield',
  nodes: ['Tool list', 'Permission', 'Arguments', 'Gateway'],
  controls: [
    { id: 'kib', label: 'Size of the arguments', min: 1, max: 512, step: 1, value: 4, unit: 'KiB' },
    { id: 'failed', label: 'Same call failed before', min: 0, max: 3, step: 1, value: 0, unit: 'times' },
    { id: 'allowed', label: 'Allowed by name (1=yes)', min: 0, max: 1, step: 1, value: 0, unit: '' },
  ],
  modes: [
    { id: 'readonly', label: 'Tool that only reads' },
    { id: 'write', label: 'Tool that changes things' },
    { id: 'destructive', label: 'Tool that can delete' },
  ],
  /**
   * @param {{kib:number, failed:number, allowed:number}} p Clean slider values (whole numbers).
   * @param {string} mode The risk level from `trusted_side_effect_level`: 'readonly', 'write' or 'destructive'.
   */
  model(p, mode) {
    const level = LEVELS[mode];
    const safe = mode === 'readonly';
    // trusted_tool_grant: a read-only tool is always allowed. Any other tool must be on the owner's list, exact name.
    const granted = safe || p.allowed === 1;
    // execute_gateway_tool refuses only when the arguments are larger than the limit.
    const small = p.kib <= MAX_ARGS_KIB;
    // is_blocked: one recorded failure of exactly this call in this session is enough.
    const blocked = p.failed >= 1;

    // The order of the code: tool list, permission, form, size, earlier failures. The first failure ends the call.
    const results = [true, granted, true, small, !blocked];
    const firstBad = results.indexOf(false);
    const passed = firstBad === -1 ? CHECKS : firstBad;
    const runs = passed === CHECKS;
    /** True when the call got as far as check number i (0 = first). */
    const reached = (i) => passed >= i;
    /** State of check number i: fine, failed here, or never reached. */
    const stateOf = (i) => (!reached(i) ? 'warn' : results[i] ? 'ok' : 'bad');
    const skipped = 'The call was stopped before this check, so nobody looks at it.';

    let endText;
    if (runs) endText = `The proxy sends the call to the gateway, which starts the tool. The answer may be ${MAX_ANSWER_MIB} MiB at most. An answer of more than ${AIRLOCK_TOKENS} tokens (pieces of words) is stored, and the model gets a short summary of it.`;
    else endText = 'Nothing was sent and no tool was started. The program that made the call gets a short message that says why.';

    return {
      metric: { label: 'Checks passed', value: passed, unit: 'checks' },
      steps: [
        {
          title: 'Is the tool on the list?',
          text: 'The gateway gives the proxy a list of its tools. A call must use the exact name, server and tool. Any other name is refused, except four tools that are built into NEXUS. In this lab the name is right.',
          node: 0,
          state: 'ok',
          kv: [['Tool is on the list', 'yes', 'good']],
        },
        {
          title: 'May this tool run?',
          text: safe
            ? 'The owner\'s policy says how risky the tool is. The caller cannot change that. This tool only reads, so it needs no further permission.'
            : granted
              ? `The owner's policy says how risky the tool is. ${level.what} The owner has put its exact name on the list of allowed tools, so it may run.`
              : `The owner's policy says how risky the tool is. ${level.what} Its name is not on the list of allowed tools, so it is refused. A tool without a policy counts as destructive.`,
          node: 1,
          state: stateOf(1),
          kv: [
            ['Risk level', level.word, safe ? 'good' : 'warn'],
            ['Allowed by name', safe ? 'not needed' : granted ? 'yes' : 'no', granted ? 'good' : 'bad'],
            ['List with the names', level.list],
          ],
        },
        {
          title: 'Do the arguments fit the form?',
          text: reached(2)
            ? 'Arguments are the values the tool gets, for example a file name. Each tool has a form that says which values it takes and of which kind. In this lab they fit. Wrong or missing values would stop the call here.'
            : skipped,
          node: 2,
          state: stateOf(2),
          kv: [['Arguments fit the form', reached(2) ? 'yes' : 'not checked', reached(2) ? 'good' : undefined]],
        },
        {
          title: 'Are the arguments small enough?',
          text: !reached(3)
            ? skipped
            : small
              ? `The arguments are ${p.kib} KiB. Up to ${MAX_ARGS_KIB} KiB is allowed, and exactly ${MAX_ARGS_KIB} KiB still passes.`
              : `The arguments are ${p.kib} KiB. More than ${MAX_ARGS_KIB} KiB is refused.`,
          node: 2,
          state: stateOf(3),
          meter: {
            title: 'Size of the arguments',
            total: Math.max(MAX_ARGS_KIB, p.kib),
            parts: [{ value: p.kib, cls: small ? 'used' : 'over' }],
            marks: [{ value: MAX_ARGS_KIB }],
            left: `${p.kib} KiB`,
            right: `limit ${MAX_ARGS_KIB} KiB`,
          },
        },
        {
          title: 'Did the same call fail before?',
          text: !reached(4)
            ? skipped
            : blocked
              ? 'Exactly this call, with the same arguments, has failed in this session. One failure is enough. It is not tried again, so a model cannot repeat the same mistake for ever. Other arguments make it a new call.'
              : 'The proxy remembers calls that failed in this session. This one has not failed, so it goes on. A call that waited for a yes, or that a busy gateway did not take, does not count as failed.',
          node: 3,
          state: stateOf(4),
          kv: [['Failures of this call', String(p.failed), blocked ? 'bad' : 'good'], ['Failures that block it', '1 or more']],
        },
        {
          title: 'Run the tool, or stop',
          text: endText,
          node: 3,
          state: runs ? 'ok' : 'bad',
          kv: [
            ['Tool runs', runs ? 'yes' : 'no', runs ? 'good' : 'bad'],
            ['Checks passed', `${passed} of ${CHECKS}`],
            ['Answer kept for repeats', !runs ? 'there is no answer' : safe ? '60 s, if you set no other time' : 'never'],
          ],
        },
      ],
    };
  },
  // Worked by hand from the order in `execute_gateway_tool`. The checks are 1 list, 2 permission, 3 form, 4 size
  // (at most 256 KiB), 5 earlier failures (none). The number is how many pass before the first failure.
  // 1. Read-only, 4 KiB, no failure: all 5 pass. The tool runs.
  // 2. Read-only, 256 KiB: 256 > 256 is false, so all 5 pass.
  // 3. Read-only, 257 KiB: 257 > 256, refused at check 4. 3 passed.
  // 4. Read-only, 4 KiB, 1 failure: refused at check 5. 4 passed.
  // 5. Write, not on the list: refused at check 2. 1 passed.
  // 6. Destructive, on the list, 4 KiB, no failure: all 5 pass.
  checks: [
    { params: { kib: 4, failed: 0, allowed: 0 }, mode: 'readonly', metric: 5, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { kib: 256, failed: 0, allowed: 0 }, mode: 'readonly', metric: 5, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { kib: 257, failed: 0, allowed: 0 }, mode: 'readonly', metric: 3, states: ['ok', 'ok', 'ok', 'bad', 'warn', 'bad'] },
    { params: { kib: 4, failed: 1, allowed: 0 }, mode: 'readonly', metric: 4, states: ['ok', 'ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { kib: 4, failed: 0, allowed: 0 }, mode: 'write', metric: 1, states: ['ok', 'bad', 'warn', 'warn', 'warn', 'bad'] },
    { params: { kib: 4, failed: 0, allowed: 1 }, mode: 'destructive', metric: 5, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
