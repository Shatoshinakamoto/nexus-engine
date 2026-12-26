/**
 * File: site/assets/lab/specs/held-tool-calls.js
 * Purpose: Visual Lab spec for tool calls that wait for a person. A model may ask for a tool, but a tool on the "Ask me
 *          first" list does not run. The call is held for five minutes until a person says yes or no. The lab follows
 *          `ApprovalQueue` in packages/mcp-gateway/src/host/approvals.ts and, as a second case, `decide` in
 *          crates/nexus-proxy/src/mcp_nx/exec_gate.rs with `ApprovalGate` in mcp_nx/approval.rs.
 * Inputs:  slider values (seconds, waiting calls, one yes/no) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports. Nothing is approved.
 * Security: pure comparisons of small whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *           (CWE-400). The real code compares a SHA-256 fingerprint of the call. This lab only uses the reader's
 *           answer "changed: yes or no" and computes no fingerprint itself.
 * Source of every constant: `APPROVAL_TTL_MS` = 5 * 60 * 1000 ms and `MAX_PENDING` = 16 in approvals.ts; `CARD_TTL_MS`
 *          = 5 * 60 * 1000 ms and `MAX_PENDING` = 16 in exec_gate.rs.
 * Assumptions of this lab: the person says yes in time, and nobody else uses the approval first. In the card case the
 *          tool is a write tool and the separate approver token (NEXUS_MCP_NX_APPROVER_TOKEN) is set. The program that
 *          made the call gets only the number of the approval. The signed card stays in the proxy.
 * A full list: the gateway answers with HTTP 503. `execute_gateway_tool` does not record that as a failed call, because
 *          nothing ran. The same call can be sent again later.
 * What is left out: read-only tools in the card case (they run at once), destructive tools there (refused unless
 *          NEXUS_MCP_NX_ALLOW_DESTRUCTIVE is set, then held like a write tool), a missing approver token (then calls
 *          that write or delete are refused at once), and the checks every call passes anyway (lab "tool-pipeline").
 */

/** How long a held call stays valid, in seconds: `APPROVAL_TTL_MS` and `CARD_TTL_MS`, both 5 * 60 * 1000 ms. */
const LIFE_S = 300;
/** Calls that may wait for an answer at the same time: `MAX_PENDING`, the same number in both files. */
const MAX_WAITING = 16;

/** 90 -> "1 min 30 s", 300 -> "5 min", 20 -> "20 s". */
const time = (s) => {
  const min = Math.floor(s / 60);
  const rest = s % 60;
  if (min === 0) return `${rest} s`;
  return rest === 0 ? `${min} min` : `${min} min ${rest} s`;
};

export default {
  id: 'held-tool-calls',
  title: 'Tool calls that wait for your yes',
  summary: 'You can set a tool to "Ask me first". When a model asks for it, nothing runs. The call waits, and you see the exact tool and its values. Your yes counts once, for exactly that call, and only for five minutes. After that the model has to ask again.',
  status: 'opt-in',
  statusNote: 'NEXUS Desktop: Tools, Gateway, switch Ask me first for each tool (some catalogue tools start with it on). The card in the proxy is a second way: NEXUS_MCP_NX_EXEC=1 with a secret of its own, NEXUS_MCP_NX_APPROVER_TOKEN.',
  sources: [
    { path: 'packages/mcp-gateway/src/host/approvals.ts', symbols: ['ApprovalQueue', 'MAX_PENDING', 'APPROVAL_TTL_MS', 'request', 'decide', 'consume', 'sweep', 'callDigest'] },
    { path: 'packages/mcp-gateway/src/host/gateway-http.ts', symbols: ['NEXUS_MCP_APPROVAL_TOOLS', 'NEXUS_MCP_APPROVER_TOKEN', 'needsApproval', 'ApprovalQueue'] },
    { path: 'crates/nexus-proxy/src/routes/tools.rs', symbols: ['execute_gateway_tool', 'APPROVAL_REQUIRED', 'approval_id', 'GATEWAY_BUSY'] },
    { path: 'crates/nexus-proxy/src/mcp_nx/exec_gate.rs', symbols: ['ENABLE_ENV', 'APPROVER_TOKEN_ENV', 'CARD_TTL_MS', 'MAX_PENDING', 'decide', 'prune_pending', 'release_pending', 'held_response'] },
    { path: 'crates/nexus-proxy/src/mcp_nx/approval.rs', symbols: ['ApprovalGate', 'approve', 'expires_ms'] },
  ],
  formula: 'held when fewer than 16 calls wait;  runs = you said yes, and the call comes again within 300 s, and it is the same call, and this yes was not used before',
  archetype: 'pipeline',
  nodes: ['Tool call', 'Waiting list', 'You', 'Second try'],
  controls: [
    { id: 'seconds', label: 'Call comes again after', min: 0, max: 600, step: 5, value: 60, unit: 's' },
    { id: 'waiting', label: 'Other calls that wait', min: 0, max: 16, step: 1, value: 2, unit: 'calls' },
    { id: 'changed', label: 'Values changed (1=yes)', min: 0, max: 1, step: 1, value: 0, unit: '' },
  ],
  modes: [
    { id: 'ask-me-first', label: 'Ask me first (gateway)' },
    { id: 'approval-card', label: 'Approval card (proxy)' },
    { id: 'not-on-list', label: 'Tool not on the list' },
  ],
  /**
   * @param {{seconds:number, waiting:number, changed:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'ask-me-first' (ApprovalQueue), 'approval-card' (exec_gate) or 'not-on-list' (runs at once).
   */
  model(p, mode) {
    const ask = mode !== 'not-on-list';
    const card = mode === 'approval-card';
    const full = p.waiting >= MAX_WAITING;
    // ApprovalQueue.request gives null when 16 calls wait, and the gateway refuses the new call. The proxy instead
    // takes the oldest card off its list (pending.remove(0)) and still holds the new call.
    const held = ask && (card || !full);
    const left = held ? Math.max(0, LIFE_S - p.seconds) : 0;
    // sweep drops an entry when expires_at <= now, and prune_pending keeps a card only while expires_ms > now. So
    // exactly 300 s is too late in both.
    const inTime = p.seconds < LIFE_S;
    const same = p.changed === 0;
    const runs = !ask || (held && inTime && same);

    let holdText;
    if (!ask) holdText = 'This tool is not on the list, so nothing is held. The other checks for tool calls still count.';
    else if (!full) holdText = `The call is held and gets a number. Up to ${MAX_WAITING} calls can wait at the same time. The model is told that it has to wait.`;
    else if (card) holdText = `${MAX_WAITING} cards wait already. The oldest one drops off the list to make room, and the new call is held.`;
    else holdText = `${MAX_WAITING} calls wait already, so the gateway does not take this one. Nothing ran, and the proxy does not count it as a failed call. The model can send the same call again later.`;

    let youText;
    if (!ask) youText = 'You are not asked.';
    else if (!held) youText = 'You are not asked about this call, because it was refused before it reached you. The other calls still wait for you.';
    else if (card) youText = 'The program that made the call gets only a number. You see the tool and its values in the list of the proxy, and you answer with a secret of your own, NEXUS_MCP_NX_APPROVER_TOKEN. In this lab you say yes in time.';
    else youText = `You see the tool and all its values. If you say no, or do nothing for ${time(LIFE_S)}, the call never runs. In this lab you say yes in time. A yes does not make the time longer.`;

    let checkText;
    if (!ask) checkText = 'There is no second try, because the first one ran.';
    else if (!held) checkText = 'There is no yes to use, so there is nothing to check.';
    else if (!inTime) checkText = `The call comes back after ${time(p.seconds)}. The yes was only good for ${time(LIFE_S)} from the moment the call was held, so it is gone.`;
    else if (!same) checkText = card
      ? 'The yes was for other values. A fingerprint of the tool and its values shows the difference, so the call is refused. The card itself is not used up.'
      : 'The yes was for other values. A fingerprint of the tool and its values shows the difference, so the call is refused. The yes is used up all the same.';
    else checkText = `The call comes back after ${time(p.seconds)}, with the same tool and the same values. The yes is used up by this try, so it can never count twice.`;

    let endText;
    if (!ask) endText = 'The tool ran at once, without a question.';
    else if (runs) endText = 'The tool runs once. The next call of the same tool waits for you again.';
    else if (!held) endText = 'Nothing ran. Answer the calls that wait, so that there is room for new ones.';
    else endText = 'Nothing ran. The model has to ask again, and you get a new question.';

    return {
      metric: { label: 'Time left when it is sent', value: left, unit: 's' },
      steps: [
        {
          title: 'A model asks for a tool',
          text: ask
            ? card
              ? 'With the card switched on, a tool that changes something has to wait, also as a step of a workflow. A tool that only reads runs at once. A tool that can delete is refused. With NEXUS_MCP_NX_ALLOW_DESTRUCTIVE it waits too.'
              : 'You have set this tool to "Ask me first". That works for any tool you allowed, also for one that only reads.'
            : 'The tool is allowed, and you have not set it to "Ask me first".',
          node: 0,
          state: 'ok',
          kv: [['Has to wait for you', ask ? 'yes' : 'no', ask ? 'hot' : undefined]],
        },
        {
          title: 'Hold the call',
          text: holdText,
          node: 1,
          state: !ask ? 'ok' : !held ? 'bad' : full ? 'warn' : 'ok',
          kv: [['This call is held', held ? 'yes' : 'no', held ? 'good' : ask ? 'bad' : undefined]],
          meter: {
            title: 'Calls that wait',
            total: MAX_WAITING,
            parts: [{ value: p.waiting, cls: full ? 'warn' : 'dim' }, { value: held && !full ? 1 : 0, cls: 'accent' }],
            marks: [],
            left: `${p.waiting} others`,
            right: `room for ${MAX_WAITING}`,
          },
        },
        {
          title: 'You decide',
          text: youText,
          node: 2,
          state: ask && !held ? 'bad' : 'ok',
          kv: [['Your answer in this lab', held ? 'yes' : 'not asked', held ? 'good' : undefined], ['A held call lives for', time(LIFE_S)]],
        },
        {
          title: 'The same call comes again',
          text: checkText,
          node: 3,
          state: runs ? 'ok' : 'bad',
          kv: held ? [
            ['In time', inTime ? 'yes' : 'no', inTime ? 'good' : 'bad'],
            ['Same tool and values', same ? 'yes' : 'no', same ? 'good' : 'bad'],
            ['Used before', 'no', 'good'],
          ] : [['Checked', 'no']],
          meter: {
            title: 'Age of the held call',
            total: 600,
            parts: [{ value: held ? p.seconds : 0, cls: inTime ? 'used' : 'over' }],
            marks: [{ value: LIFE_S }],
            left: held ? time(p.seconds) : 'not held',
            right: `ends at ${time(LIFE_S)}`,
          },
        },
        {
          title: 'Run once, or not at all',
          text: endText,
          node: 3,
          state: runs ? 'ok' : 'bad',
          kv: [['Tool runs', runs ? (ask ? 'once' : 'at once') : 'no', runs ? 'good' : 'bad']],
        },
      ],
    };
  },
  // Worked by hand from `request`, `sweep` and `consume` (gateway) and from `prune_pending`, `decide` and `approve` (card).
  // Life = 5 x 60 s = 300 s. Time left = 300 - seconds, never below 0.
  // 1. Gateway, 60 s, 2 wait, same values: held, 300 - 60 = 240 s left. Runs once.
  // 2. Gateway, 300 s: expires_at <= now is true, so the entry is gone. 0 s left, refused.
  // 3. Card, 300 s: expires_ms > now is false, so prune_pending has removed it. 0 s left, refused.
  // 4. Gateway, 16 others wait: 16 >= 16, refused at once. Not held, 0 s.
  // 5. Card, 16 others wait: the oldest drops off the list, this one is held. 300 - 60 = 240 s, runs.
  // 6. Gateway, 60 s, changed values: 240 s left, but the fingerprint differs. Refused.
  // 7. Tool not on the list: not held, 0 s, runs at once.
  checks: [
    { params: { seconds: 60, waiting: 2, changed: 0 }, mode: 'ask-me-first', metric: 240, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { seconds: 300, waiting: 2, changed: 0 }, mode: 'ask-me-first', metric: 0, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { seconds: 300, waiting: 2, changed: 0 }, mode: 'approval-card', metric: 0, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { seconds: 60, waiting: 16, changed: 0 }, mode: 'ask-me-first', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { seconds: 60, waiting: 16, changed: 0 }, mode: 'approval-card', metric: 240, states: ['ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { seconds: 60, waiting: 2, changed: 1 }, mode: 'ask-me-first', metric: 240, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { seconds: 60, waiting: 2, changed: 0 }, mode: 'not-on-list', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
