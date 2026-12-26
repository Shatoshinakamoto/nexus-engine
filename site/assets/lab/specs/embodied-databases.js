/**
 * File: site/assets/lab/specs/embodied-databases.js
 * Purpose: Visual Lab spec for one rule of the databases that help an AI agent work on a computer: the task lease. It
 *          follows `start`, `finish` and `recover` in crates/nexus-embodb/src/ledger.rs and the tools `task_start`,
 *          `task_finish` and `task_next` in mcp.rs, which call them.
 * Inputs:  slider values (minutes since the start, length of the lease, number of this try) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400). It explains why only the holder of the lease may report
 *           a step (CWE-639).
 * Source of every constant: mcp.rs: `lease_seconds` is 1800 when it is left out (30 minutes) and is kept between 1 and
 *          86400 s; `max_attempts` is 3 when it is left out.
 * Assumption: another worker asks for work (`task_next`) at the moment the lab shows. `recover` runs only then. If
 *          nobody asks, a late report is still accepted, because `finish` looks at the status and the token, not at
 *          the time.
 */

/** Times a step may be tried before a reported failure ends it: `max_attempts` default in `task_add`. */
const MAX_TRIES = 3;

/** "1 minute", "2 minutes". */
const min = (v) => `${v} ${v === 1 ? 'minute' : 'minutes'}`;

export default {
  id: 'embodied-databases',
  title: 'A step on loan: how two AI agents do not do the same work',
  summary: 'Long work is kept as a list of steps in a small database. An AI agent that takes a step gets it for a limited time. This is called a lease. If the agent stops without a word, the step goes back on the list when the time is over.',
  status: 'opt-in',
  statusNote: 'Off by default. Start nexus-embodb mcp with --tasks FILE and --allow-write, or switch it on in the runtime with POST /v1/nexus/embodb/config {"enabled": true, "allow_write": true}.',
  sources: [
    { path: 'crates/nexus-embodb/src/ledger.rs', symbols: ['Ledger', 'Lease', 'start', 'finish', 'recover', 'next_ready', 'attempts', 'max_attempts'] },
    { path: 'crates/nexus-embodb/src/mcp.rs', symbols: ['task_add', 'task_start', 'task_finish', 'task_next', 'lease_seconds'] },
  ],
  formula: 'time left = lease − time since the start;  the step goes back when time since the start > lease;  a reported failure ends the step when try ≥ 3',
  archetype: 'journal',
  nodes: ['Step on the list', 'Agent takes it', 'Lease runs', 'Report', 'What is next'],
  controls: [
    { id: 'passed', label: 'Time since the start', min: 0, max: 120, step: 1, value: 10, unit: 'min' },
    { id: 'lease', label: 'Length of the lease', min: 1, max: 120, step: 1, value: 30, unit: 'min' },
    { id: 'attempt', label: 'Number of this try', min: 1, max: 5, step: 1, value: 1 },
  ],
  modes: [
    { id: 'silent', label: 'The agent stops, no word' },
    { id: 'done', label: 'The agent reports success' },
    { id: 'failed', label: 'The agent reports failure' },
  ],

  /**
   * @param {{passed:number, lease:number, attempt:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'silent' (the default), 'done' (ok = true) or 'failed' (ok = false).
   */
  model(p, mode) {
    // recover: "lease_until < now". At exactly the end the lease still holds.
    const over = p.passed > p.lease;
    const left = Math.max(0, p.lease - p.passed);
    const reports = mode !== 'silent';
    // finish: the step must still be running. After recover it is "pending", so the late report is refused.
    const accepted = reports && !over;
    // finish with ok = false: failed for good when attempts >= max_attempts, otherwise back on the list.
    const lastTry = p.attempt >= MAX_TRIES;

    let end = 'still with the agent';
    if (over) end = 'back on the list';
    else if (mode === 'done') end = 'done';
    else if (mode === 'failed') end = lastTry ? 'failed for good' : 'back on the list';

    let endState = 'ok';
    if (end === 'failed for good') endState = 'bad';
    else if (end === 'back on the list') endState = 'warn';

    let reportText;
    if (!reports) reportText = over ? 'No report came. The agent may have crashed. Nobody has to notice it, because the lease ends by itself.' : 'No report has come yet. The agent may still be working, so nobody else gets this step.';
    else if (!accepted) reportText = 'Another agent asked for work after the lease had ended, so the step is already back on the list. The program refuses the late report. If nobody had asked for work in between, the late report would still count.';
    else if (mode === 'done') reportText = 'The agent shows its secret token and reports success. The step is still running and the token fits, so the report counts.';
    else reportText = 'The agent shows its secret token and reports that the step did not work. The step is still running and the token fits, so the report counts.';

    let nextText;
    if (end === 'done') nextText = 'The step is done. Steps that were waiting for it can now start.';
    else if (end === 'failed for good') nextText = `This was try ${p.attempt} and ${MAX_TRIES} tries are allowed. The step is marked as failed and is not given out again.`;
    else if (end === 'still with the agent') nextText = 'The other agent gets a different step or waits. This step is not shown to it.';
    else if (over) nextText = `The step can be taken again as try ${p.attempt + 1}. A lease that runs out is not a reported failure, so it never ends a step for good.`;
    else nextText = `The step can be taken again as try ${p.attempt + 1}. A failure reported on try ${MAX_TRIES} or later would end it for good.`;

    const total = Math.max(p.lease, p.passed, 1);
    return {
      metric: { label: 'Time left on the lease', value: left, unit: 'min', limit: p.lease },
      steps: [
        {
          title: 'A step waits on the list',
          text: 'The list says which step comes after which. Only a step with nothing left to wait for can be taken.',
          node: 0,
          state: 'ok',
          kv: [['Status', 'pending'], ['Tries allowed', `${MAX_TRIES}`]],
        },
        {
          title: 'One agent takes the step',
          text: 'The first agent that asks gets the step and a secret token. The database changes the status in one move, so two agents can never both get it.',
          node: 1,
          state: 'ok',
          kv: [['Status', 'running'], ['This is try', p.attempt], ['Lease', min(p.lease)]],
        },
        {
          title: 'The lease runs',
          text: over
            ? `${min(p.passed)} have passed and the lease was ${min(p.lease)}. It is over. When another agent asks for work, the step goes back on the list first.`
            : `The lease is ${min(p.lease)} and ${p.passed === 1 ? '1 minute has' : `${min(p.passed)} have`} passed. Until the lease is over, the step belongs to this agent.`,
          node: 2,
          state: over ? 'warn' : 'ok',
          kv: [['Time passed', min(p.passed)], ['Time left', over ? 'none' : min(left), over ? 'warn' : 'good']],
          meter: {
            title: 'Lease',
            total,
            parts: [{ value: Math.min(p.passed, p.lease), cls: 'used' }, { value: Math.max(0, p.passed - p.lease), cls: 'over' }],
            marks: [{ value: p.lease }],
            left: `${min(p.passed)} passed`,
            right: `Lease ${min(p.lease)}`,
          },
        },
        {
          title: reports ? 'The agent reports' : 'No report',
          text: reportText,
          node: 3,
          state: accepted ? 'ok' : reports ? 'bad' : over ? 'warn' : 'ok',
          kv: [
            ['Report', !reports ? 'none' : mode === 'done' ? 'success' : 'failure'],
            ['Report counts', !reports ? 'nothing to count' : accepted ? 'yes' : 'no, the step was put back', !reports ? undefined : accepted ? 'good' : 'bad'],
          ],
        },
        {
          title: 'Another agent asks for work',
          text: nextText,
          node: 4,
          state: endState,
          kv: [['This step is', end, endState === 'ok' ? 'good' : endState]],
        },
      ],
    };
  },

  // Worked by hand from start, finish and recover.
  // 1. 10 minutes of 30 passed, no word: 30 - 10 = 20 left. The step stays with the agent.
  // 2. 30 of 30 passed: "lease_until < now" is false at exactly the end. 0 left, but still with the agent.
  // 3. 31 of 30 passed: over. 0 left, the step is back on the list.
  // 4. Success after 10 of 30: 20 left, done.
  // 5. Success after 45 of 30: too late, refused. 0 left, back on the list.
  // 6. Failure on try 2 after 5 of 30: 25 left, 2 < 3, back on the list.
  // 7. Failure on try 3 after 5 of 30: 25 left, 3 >= 3, failed for good.
  checks: [
    { params: { passed: 10, lease: 30, attempt: 1 }, mode: 'silent', metric: 20, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { passed: 30, lease: 30, attempt: 1 }, mode: 'silent', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { passed: 31, lease: 30, attempt: 1 }, mode: 'silent', metric: 0, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { passed: 10, lease: 30, attempt: 1 }, mode: 'done', metric: 20, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { passed: 45, lease: 30, attempt: 1 }, mode: 'done', metric: 0, states: ['ok', 'ok', 'warn', 'bad', 'warn'] },
    { params: { passed: 5, lease: 30, attempt: 2 }, mode: 'failed', metric: 25, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { passed: 5, lease: 30, attempt: 3 }, mode: 'failed', metric: 25, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
  ],
};
