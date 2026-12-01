/**
 * File: site/assets/lab/scenes/tool-pipeline.js
 * Purpose: Visual Lab scene "Tool calls, MCP gateway and the sandbox". It replays the
 *          path of a tool call through NEXUS, following the code:
 *            1. crates/nexus-runtime/src/tool_calls.rs  extract_tool_calls: a call is
 *               returned only if its name is one of the declared tools and its
 *               arguments are a JSON object; anything else stays assistant text.
 *            2. crates/nexus-proxy/src/routes/tools.rs + executor.rs, POST
 *               /nexus/tools/execute: the verifier (risk from the server-owned policy,
 *               never from request JSON; unknown tools count as destructive; write and
 *               destructive tools need an operator grant), failure memory (an identical
 *               failed call is blocked), the readonly cache (SHA-256 of canonical
 *               arguments), then either a built-in virtual tool in the proxy or the MCP
 *               gateway, then the airlock (outputs over the token threshold are archived
 *               and replaced by a ~30-token concept map).
 *            3. packages/mcp-gateway: allow-list, argument validation, schema pins and
 *               "ask the owner" approvals (HTTP 202 + a one-time approval bound to the
 *               SHA-256 of server, tool and canonical arguments).
 *          Two modes: a live MCP gateway configured (NEXUS_MCP_GATEWAY_URL + token +
 *          NEXUS_MCP_TOOL_POLICIES) or none (then only virtual tools run).
 *
 * What is example data: the tool names, argument values and output sizes. The order of
 *          checks, the messages and the rules are the code's.
 *
 * Security: pure function of its parameters; all text goes through the player's label
 *          API (textContent), never innerHTML.
 * Dependencies: ../core.js
 */

import { THREE, clamp, lerp, snap } from '../core.js';

// Stage x positions on the forward track (y = FY) and the return track (y = RY).
const FY = 0.6;
const RY = -3.3;
const ST = {
  model: { x: -11.2, title: 'model output', sub: 'extract_tool_calls (runtime)' },
  verify: { x: -7.6, title: 'verifier', sub: 'risk from server policy' },
  fail: { x: -4.9, title: 'failure memory', sub: 'loop guard' },
  cache: { x: -2.2, title: 'readonly cache', sub: 'SHA-256 of canonical args' },
  gw: { x: 1.4, title: 'MCP gateway', sub: 'allow-list · schema · approvals' },
  srv: { x: 5.2, title: 'MCP servers', sub: 'stdio / SSE processes' },
  air: { x: 8.8, title: 'airlock', sub: 'archive big outputs' },
};
const SERVERS = {
  filesystem: { y: 2.3, color: 'accent', label: 'filesystem' },
  math: { y: 0.6, color: 'cyan', label: 'math' },
  'linux.build': { y: -1.1, color: 'green', label: 'linux.build', sub: 'P2P-AI linux copy' },
};
const VIRTUAL = { x: 1.4, y: -1.6 };
const ARCHIVE = { x: 11.0, y: -1.2 };
const APPROVAL = { x: 1.4, y: 4.0 };

/**
 * The example calls, in order. `level` is what the server-owned policy says
 * (NEXUS_MCP_TOOL_POLICIES in gateway mode; ToolCard or the built-in name rules otherwise).
 */
const CALLS = [
  { key: 'undeclared', name: 'shell.exec', args: '{"cmd":"rm -rf build"}', declared: false, what: 'an undeclared tool name' },
  { key: 'read', name: 'filesystem:read_file', args: '{"path":"docs/README.md"}', level: 'readonly', server: 'filesystem', tokens: 1840, what: 'read a file' },
  { key: 'read2', name: 'filesystem:read_file', args: '{"path":"docs/README.md"}', level: 'readonly', server: 'filesystem', tokens: 1840, what: 'the same read again' },
  { key: 'query', name: 'artifact.query', args: '{"artifact_id":"…","lines":"1-40"}', level: 'readonly', virtual: true, tokens: 420, what: 'read 40 lines of the archived file' },
  { key: 'write', name: 'filesystem:write_file', args: '{"path":"notes.md","content":"…"}', level: 'write', granted: true, askOwner: true, server: 'filesystem', tokens: 40, what: 'write a file (ask the owner)' },
  { key: 'delete', name: 'filesystem:delete_dir', args: '{"path":"build"}', level: 'destructive', granted: false, server: 'filesystem', what: 'delete a folder (no grant)' },
  { key: 'div', name: 'math:divide', args: '{"a":1,"b":0}', level: 'readonly', server: 'math', fails: true, what: 'divide by zero' },
  { key: 'div2', name: 'math:divide', args: '{"a":1,"b":0}', level: 'readonly', server: 'math', fails: true, what: 'the same broken call again' },
  { key: 'build', name: 'linux.build:run', p2p: 'linux.build.run', args: '{"target":"test"}', level: 'write', granted: true, server: 'linux.build', tokens: 3100, what: 'run a build on the Linux copy' },
];

/** Built-in name rules of trusted_side_effect_level when no gateway policy is set (verifier.rs). */
function levelWithoutGateway(name) {
  const n = name.toLowerCase();
  if (['task.update'].includes(n)) return 'write';
  if (['capability.find', 'artifact.query', 'memory.recall'].includes(n)) return 'readonly';
  if (['delete', 'drop', 'destroy', 'remove', 'truncate'].some((w) => n.includes(w))) return 'destructive';
  if (['write', 'mutation', 'insert', 'update', 'create', 'execute'].some((w) => n.includes(w))) return 'write';
  if (['filesystem:read_file', 'filesystem:list_dir', 'math:calculate', 'math:divide', 'web:search'].includes(n)) return 'readonly';
  return 'destructive';
}

const P = (x, y) => [x, y];

function simulate(p, mode) {
  const gateway = mode === 'gateway';
  const threshold = p.threshold;
  const state = {
    mode, threshold, loopGuard: !!p.loopGuard, cacheOn: !!p.cache,
    call: null, route: [], sizes: [], stop: null, outcome: '', message: '', returned: 0, raw: 0,
    cache: [], failures: [], artifacts: [], approvals: [], log: [], lit: [],
  };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 2.2) => steps.push({ title, text, dur, snap: snap(state) });
  const ret = (x, route, sizes, s) => { route.push(P(x, RY), P(ST.model.x, RY), P(ST.model.x, FY - 1.1)); sizes.push(s, s, s); };

  push('A tool call, start to finish', `The model asks for tools by writing a call; NEXUS checks it at every stage before anything runs. ${gateway ? 'A live MCP gateway is configured, so registered server tools run in MCP server processes behind it.' : 'No MCP gateway is configured and mock tools are off, so only the proxy\'s built-in virtual tools can run; every other call is refused, never faked.'}`, 2.8);

  for (const c of CALLS) {
    const call = { ...c, level: gateway ? c.level : (c.declared === false ? '' : levelWithoutGateway(c.name)) };
    if (!gateway && c.name === 'linux.build:run') call.level = levelWithoutGateway('linux.build:run');
    const grant = call.level === 'readonly' || (gateway && !!c.granted);
    state.call = { name: c.name, p2p: c.p2p || '', args: c.args, what: c.what, level: call.level || '-', grant: call.level ? grant : null, cacheHit: false };
    state.lit = [];
    const route = [P(ST.model.x, FY + 1.2), P(ST.model.x, FY)];
    const sizes = [0.45, 0.45];
    const fwd = (stage) => { route.push(P(ST[stage].x, FY)); sizes.push(0.45); state.lit.push(stage); };
    let title = `Call: ${gateway ? c.what : c.what.replace(' (ask the owner)', '')}`;
    let text = '';
    state.raw = 0; state.returned = 0;

    // 1. Extraction in the runtime.
    if (c.declared === false) {
      state.stop = 'model'; state.outcome = 'not a tool call'; state.lit = ['model'];
      state.message = 'name is not in the request\'s declared tools; the text stays assistant content';
      route.push(P(ST.model.x - 0.01, FY + 2.6)); sizes.push(0.3);
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: not extracted`, cls: 'bad' });
      push(title, `The model wrote <tool_call>{"name":"${c.name}", …}</tool_call>, but the request declared no tool with that name. extract_tool_calls checks every name against the declared tools (at most 64) and needs a JSON object for the arguments, so nothing is returned as a tool call: the text stays in the assistant message. Nothing reaches the proxy.`, 2.6);
      continue;
    }
    fwd('verify');
    // 2. Gateway mode: a non-virtual tool must be a registered ToolCard (exact server:tool id).
    // 3. Verifier: side-effect level from server policy, operator grant for write/destructive.
    if (call.level === 'destructive' && !grant) {
      state.stop = 'verify'; state.outcome = 'denied';
      state.message = `Destructive tool execution for '${c.name}' requires explicit approval (side_effect_level='destructive')`;
      ret(ST.verify.x, route, sizes, 0.3);
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: denied by the verifier`, cls: 'bad' });
      push(title, `${gateway ? 'The gateway policy' : 'With no policy or ToolCard, the built-in name rules'} rate${gateway ? 's' : ''} ${c.name} "destructive"${!gateway && c.name === 'linux.build:run' ? ' (a name the rules do not know is treated as destructive)' : ''}. Only an operator can grant it, by listing the exact name in NEXUS_ALLOW_DESTRUCTIVE_TOOLS; risk fields in the request JSON are ignored. It is not granted, so the verifier refuses and nothing runs.`, 2.6);
      continue;
    }
    if (call.level === 'write' && !grant) {
      state.stop = 'verify'; state.outcome = 'denied';
      state.message = `Write tool execution for '${c.name}' explicitly unapproved`;
      ret(ST.verify.x, route, sizes, 0.3);
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: denied by the verifier`, cls: 'bad' });
      push(title, `${c.name} is rated "write". Write tools run only if an operator lists the exact name in NEXUS_ALLOW_WRITE_TOOLS${gateway ? '' : ' (and with no gateway they could not run anyway)'}. Not granted here, so the verifier refuses before any other stage.`, 2.4);
      continue;
    }
    // 4. Failure memory.
    fwd('fail');
    const fkey = `${c.name} ${c.args}`;
    if (state.loopGuard && state.failures.some((f) => f.key === fkey)) {
      state.stop = 'fail'; state.outcome = 'blocked';
      state.message = 'Blocked by failure memory: repeated broken call detected';
      ret(ST.fail.x, route, sizes, 0.3);
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: blocked (repeat of a failed call)`, cls: 'warn' });
      push(title, 'The same tool with the same canonical arguments failed before in this session. With the loop guard on, failure memory answers at once, so a model stuck in a loop does not hammer the server. A call with different arguments still goes through.', 2.4);
      continue;
    }
    // 5. Readonly cache (never for virtual tools or approved calls).
    fwd('cache');
    const ckey = `${c.name} ${c.args}`;
    const cacheable = state.cacheOn && call.level === 'readonly' && !c.virtual;
    const hit = cacheable && state.cache.find((e) => e.key === ckey);
    if (hit) {
      state.call.cacheHit = true;
      state.stop = 'cache'; state.outcome = 'cache hit';
      state.raw = hit.raw; state.returned = hit.returned;
      state.message = hit.artifact ? `cached concept map; artifact ${hit.artifact} still exists` : 'cached result';
      ret(ST.cache.x, route, sizes, 0.3 + hit.returned / 600);
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: cache hit`, cls: 'good' });
      push(title, `A readonly call with the same canonical arguments (keys sorted, SHA-256) ran ${hit.ago} call(s) ago, inside the cache TTL. The cached answer is returned with cache_hit: true, after checking that its archived artifact still exists. The server is not called again.`, 2.2);
      continue;
    }
    // 6a. Built-in virtual tool, inside the proxy.
    if (c.virtual) {
      route.push(P(VIRTUAL.x, FY), P(VIRTUAL.x, VIRTUAL.y)); sizes.push(0.45, 0.3 + c.tokens / 600);
      state.lit.push('virtual');
      state.stop = 'virtual'; state.outcome = 'ran (virtual)';
      state.raw = c.tokens; state.returned = c.tokens;
      state.message = 'virtual tools read the proxy store; never cached, not airlocked';
      ret(VIRTUAL.x, route, sizes, 0.3 + c.tokens / 600);
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: ran in the proxy (${c.tokens} tokens)`, cls: 'good' });
      push(title, `artifact.query is one of four built-in virtual tools (capability.find, artifact.query, memory.recall, task.update). It runs inside the proxy against its own store, with its own argument checks (lines, jsonpath, section or a size-limited regex). It is not cached, because it must read the current store, and its answer is not airlocked: it is already the small slice the model asked for.`, 2.6);
      continue;
    }
    // 6b. No gateway: refuse honestly.
    if (!gateway) {
      fwd('gw');
      state.stop = 'gw'; state.outcome = 'refused';
      state.message = 'No live MCP Gateway is configured and mock tool execution is disabled';
      ret(ST.gw.x, route, sizes, 0.3);
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: refused (no gateway)`, cls: 'bad' });
      push(title, 'The call passed the checks, but there is nothing to run it: no MCP gateway is configured and mock tools (NEXUS_MOCK_TOOLS) are off. The proxy answers with that error instead of inventing a result.', 2.2);
      continue;
    }
    // 6c. MCP gateway: approvals for "ask the owner" tools.
    fwd('gw');
    if (c.askOwner) {
      const id = 'a3f9…c41e';
      state.approvals.push({ id, tool: c.name, status: 'pending' });
      state.stop = 'gw'; state.outcome = 'waiting for approval';
      state.message = `Waiting for the owner's approval in NEXUS Desktop (approval ${id}). Send the same call again with "approval_id" once it is approved.`;
      route.push(P(APPROVAL.x, APPROVAL.y - 0.6)); sizes.push(0.45);
      state.lit.push('approval');
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: held for the owner (HTTP 202)`, cls: 'warn' });
      push(title, `The operator granted ${c.name} (NEXUS_ALLOW_WRITE_TOOLS) and also marked it "ask the owner". The gateway does not run it: it answers HTTP 202 with a 128-bit random approval id bound to the SHA-256 of server, tool and canonical arguments. Nothing ran, so this is not a failure. At most 16 approvals can be pending; each expires after 5 minutes.`, 2.8);
      state.approvals[state.approvals.length - 1].status = 'approved';
      state.route = [P(APPROVAL.x, APPROVAL.y - 0.6), P(APPROVAL.x, APPROVAL.y + 0.2), P(APPROVAL.x, APPROVAL.y - 0.6)]; state.sizes = [0.45, 0.45, 0.45];
      state.lit = ['approval']; state.outcome = 'approved'; state.message = 'approved with the approver token (a different secret from the caller token)';
      push('The owner approves', 'NEXUS Desktop lists the pending approval with the exact arguments that would run. The owner approves it with the approver token, a separate secret: the caller\'s gateway token cannot approve its own calls (separation of duties).', 2.2);
      state.lit = ['verify', 'fail', 'cache', 'gw', 'srv', 'air'];
      const r2 = [P(ST.model.x, FY + 1.2), P(ST.model.x, FY), P(ST.verify.x, FY), P(ST.fail.x, FY), P(ST.cache.x, FY), P(ST.gw.x, FY), P(ST.srv.x, SERVERS[c.server].y), P(ST.air.x, FY)];
      const s2 = r2.map(() => 0.45);
      state.approvals[state.approvals.length - 1].status = 'used';
      state.raw = c.tokens; state.returned = c.tokens;
      state.stop = 'srv'; state.outcome = 'ran once';
      state.message = `passed through the airlock (${c.tokens} ≤ ${threshold} tokens)`;
      ret(ST.air.x, r2, s2, 0.3 + c.tokens / 600);
      state.route = r2; state.sizes = s2;
      state.log.push({ text: `${c.name}: ran once with the approval`, cls: 'good' });
      push('Send the same call again, with approval_id', 'The caller repeats the identical call with "approval_id". It skips the cache (an approved call must reach the gateway, which spends the approval), the gateway checks that server, tool and arguments hash to the approved digest, runs it once and marks the grant used. Replaying the same approval id is refused.', 2.6);
      continue;
    }
    // 6d. Gateway runs the tool on its MCP server.
    const sv = SERVERS[c.server];
    route.push(P(ST.srv.x, sv.y)); sizes.push(0.45);
    state.lit.push('srv', `srv-${c.server}`);
    if (c.fails) {
      state.failures.push({ key: fkey, tool: c.name, args: c.args, reason: 'MCP server reported a tool execution error' });
      state.stop = 'srv'; state.outcome = 'failed';
      state.message = 'MCP server reported a tool execution error';
      route.push(P(ST.srv.x, RY)); sizes.push(0.3);
      route.push(P(ST.model.x, RY), P(ST.model.x, FY - 1.1)); sizes.push(0.3, 0.3);
      state.route = route; state.sizes = sizes;
      state.log.push({ text: `${c.name}: failed, recorded`, cls: 'bad' });
      push(title, `The math server answers with isError: true. The proxy records the failure (session, tool, SHA-256 of the canonical arguments, reason) in failure memory, at most 4,096 records, and returns an error.${state.loopGuard ? ' An identical retry will now be blocked before it reaches the server.' : ' The loop guard is off, so an identical retry will reach the server again.'}`, 2.4);
      continue;
    }
    // 7. Airlock.
    fwd('air');
    state.raw = c.tokens;
    const intercepted = c.tokens > threshold;
    let artifact = null;
    if (intercepted) {
      artifact = `art_${(state.artifacts.length + 1).toString().padStart(2, '0')}`;
      state.artifacts.push({ id: artifact, tool: c.name, tokens: c.tokens });
      state.returned = 30;
      route.push(P(ARCHIVE.x, ARCHIVE.y + 0.6), P(ST.air.x, FY - 0.2)); sizes.push(0.3 + c.tokens / 600, 0.3 + 30 / 600);
      state.lit.push('archive');
    } else {
      state.returned = c.tokens;
    }
    state.stop = 'air'; state.outcome = intercepted ? 'ran, archived' : 'ran';
    state.message = intercepted ? `${c.tokens} > ${threshold} tokens: archived as ${artifact}; the model gets a ~30-token concept map` : `${c.tokens} ≤ ${threshold} tokens: passed through`;
    ret(ST.air.x, route, sizes, 0.3 + state.returned / 600);
    // Sizes along the forward path up to the server carry the call; after the server, the raw output.
    for (let i = 0; i < route.length; i++) if (route[i][0] >= ST.srv.x - 0.01 && i > 0 && sizes[i] === 0.45) sizes[i] = 0.3 + c.tokens / 600;
    state.route = route; state.sizes = sizes;
    if (cacheable) state.cache.push({ key: ckey, tool: c.name, raw: c.tokens, returned: state.returned, artifact, ago: 1 });
    for (const e of state.cache) if (e.key !== ckey) e.ago += 1;
    state.log.push({ text: `${c.name}: ran${intercepted ? `, ${c.tokens} tokens archived as ${artifact}` : ` (${c.tokens} tokens)`}`, cls: intercepted ? 'hot' : 'good' });
    const p2p = c.p2p ? ` P2P-AI names the tool ${c.p2p}; NEXUS maps <copy>.<toolkit>.<tool> to <copy>.<toolkit>:<tool> exactly (a bijection for the known copies universal, linux, windows, macos and gateway), so the call lands on the Linux workspace copy's build toolkit.` : '';
    push(title, `${call.level === 'readonly' ? 'Readonly, so no grant is needed.' : `Rated "${call.level}" by the gateway policy and granted by the operator.`}${p2p} The gateway checks its allow-list and validates the arguments against the tool's pinned schema, then the ${sv.label} server runs it. The output is ${c.tokens} tokens: ${intercepted ? `over the airlock threshold of ${threshold}, so the raw output is archived (SQLite, with a TTL) as ${artifact} and the model receives a ~30-token concept map plus the id, which it can open piece by piece with artifact.query.` : `within the airlock threshold of ${threshold}, so it passes through unchanged.`}${cacheable ? ' Being readonly, the result is cached.' : ''}`, 2.8);
  }
  state.call = null; state.route = []; state.sizes = []; state.stop = null; state.outcome = ''; state.message = ''; state.lit = [];
  push('Change the knobs', 'Switch the mode, lower or raise the airlock threshold, or turn the cache or the loop guard off, and run the same calls again.', 2.2);
  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group(); ctx.root.add(g);
  const view = { g, gates: new Map(), servers: new Map() };
  // Trust boundaries: the proxy, the gateway, the server processes.
  const proxy = ctx.box(10.2, 6.4, 3, 'accent', { opacity: 0.035, edgeColor: 'accent', edgeOpacity: 0.5 });
  proxy.position.set(-4.75, 0.2, 0); g.add(proxy);
  ctx.label('proxyT').set('nexus-proxy · POST /nexus/tools/execute', '', 'title').at(-4.75, 3.85, 0).show();
  const gwBox = ctx.box(2.8, 6.4, 3, 'violet', { opacity: 0.035, edgeColor: 'violet', edgeOpacity: 0.5 });
  gwBox.position.set(ST.gw.x, 0.2, 0); g.add(gwBox);
  const srvBox = ctx.box(3.0, 5.6, 3, 'green', { opacity: 0.035, edgeColor: 'green', edgeOpacity: 0.5 });
  srvBox.position.set(ST.srv.x, 0.6, 0); g.add(srvBox);
  for (const [id, s] of Object.entries(ST)) {
    if (id === 'srv' || id === 'model') continue;
    const gate = ctx.box(0.35, 2.2, 2.2, id === 'gw' ? 'violet' : id === 'air' ? 'amber' : 'accent', { opacity: 0.35 });
    gate.position.set(s.x, FY, 0); g.add(gate);
    view.gates.set(id, gate);
  }
  const model = ctx.box(1.6, 1.6, 1.6, 'violet', { opacity: 0.6, emissive: 0.2 });
  model.position.set(ST.model.x, FY - 0.2, 0); g.add(model); view.gates.set('model', model);
  for (const [id, s] of Object.entries(SERVERS)) {
    const b = ctx.box(2.0, 1.1, 1.6, s.color, { opacity: 0.55 });
    b.position.set(ST.srv.x, s.y, 0); g.add(b); view.servers.set(id, b);
  }
  const virt = ctx.box(1.8, 0.9, 1.6, 'accent', { opacity: 0.45 });
  virt.position.set(VIRTUAL.x, VIRTUAL.y, 0); g.add(virt); view.gates.set('virtual', virt);
  const appr = ctx.box(2.4, 0.8, 1.4, 'amber', { opacity: 0.4 });
  appr.position.set(APPROVAL.x, APPROVAL.y + 0.4, 0); g.add(appr); view.gates.set('approval', appr);
  const arch = new THREE.Mesh(new THREE.CylinderGeometry(0.9, 0.9, 1.6, 28), ctx.mat('amber', { opacity: 0.45 }));
  arch.position.set(ARCHIVE.x, ARCHIVE.y, 0); g.add(arch); view.gates.set('archive', arch);
  // Tracks.
  g.add(ctx.line([[ST.model.x, FY, 0], [ST.air.x, FY, 0]], 'border', 0.6));
  g.add(ctx.line([[ST.air.x, RY, 0], [ST.model.x, RY, 0]], 'border', 0.6));
  ctx.label('fwdT').set('request →', '', 'plain').at(-9.4, FY + 0.45, 1.2).show();
  ctx.label('retT').set('← answer to the model', '', 'plain').at(-1.0, RY - 0.45, 1.2).show();
  view.packet = ctx.box(1, 1, 1, 'violet', { emissive: 0.4 }); g.add(view.packet);
  return view;
}

/** Point and size at fraction k of the route's arc length. */
function along(route, sizes, k) {
  if (!route.length) return null;
  const segs = []; let total = 0;
  for (let i = 1; i < route.length; i++) { const d = Math.hypot(route[i][0] - route[i - 1][0], route[i][1] - route[i - 1][1]); segs.push(d); total += d; }
  if (total < 1e-6) return { x: route[0][0], y: route[0][1], s: sizes[0], seg: 0 };
  let want = clamp(k, 0, 1) * total;
  for (let i = 0; i < segs.length; i++) {
    if (want <= segs[i] || i === segs.length - 1) {
      const t = segs[i] ? clamp(want / segs[i], 0, 1) : 1;
      return { x: lerp(route[i][0], route[i + 1][0], t), y: lerp(route[i][1], route[i + 1][1], t), s: lerp(sizes[i], sizes[i + 1], t), seg: i };
    }
    want -= segs[i];
  }
  return null;
}

function draw(view, from, to, k, ctx) {
  const lit = new Set(to.lit);
  for (const [id, gate] of view.gates) {
    const base = id === 'gw' || id === 'model' ? 'violet' : id === 'air' || id === 'approval' || id === 'archive' ? 'amber' : 'accent';
    const stopHere = to.stop === id && k > 0.35;
    const bad = stopHere && /denied|blocked|refused|not a tool/.test(to.outcome);
    ctx.paint(gate, bad ? 'red' : base, { opacity: lit.has(id) ? 0.8 : 0.28, emissive: stopHere ? 0.45 : lit.has(id) ? 0.15 : 0 });
  }
  for (const [id, b] of view.servers) {
    const on = lit.has(`srv-${id}`);
    const bad = on && to.outcome === 'failed' && k > 0.35;
    ctx.paint(b, bad ? 'red' : SERVERS[id].color, { opacity: on ? 0.9 : 0.4, emissive: on ? 0.3 : 0 });
  }
  // Archive grows with stored artifacts.
  const arch = view.gates.get('archive');
  const n0 = from.artifacts.length; const n1 = to.artifacts.length;
  arch.scale.y = 0.5 + 0.35 * lerp(n0, n1, k);
  // Stage labels with live counters.
  // Short live subtitles; label heights alternate so neighbouring stages never overlap.
  const sub = {
    model: 'extract_tool_calls',
    verify: to.mode === 'gateway' ? 'risk from gateway policy' : 'risk from name rules',
    fail: `guard ${to.loopGuard ? 'on' : 'off'} · ${to.failures.length} record${to.failures.length === 1 ? '' : 's'}`,
    cache: `${to.cacheOn ? 'TTL 60 s' : 'off'} · ${to.cache.length} entr${to.cache.length === 1 ? 'y' : 'ies'}`,
    gw: to.mode === 'gateway' ? 'allow-list · pins · approvals' : 'not configured',
    srv: 'stdio / SSE processes',
    air: `> ${to.threshold} tokens → archive`,
  };
  const at = { model: [FY + 1.4, 0.9], verify: [FY + 1.65, 1.1], fail: [FY - 1.75, 1.1], cache: [FY + 1.65, 1.1], gw: [3.05, 0], srv: [3.95, 0], air: [FY + 1.65, 1.1] };
  for (const [id, s] of Object.entries(ST)) {
    const cls = to.stop === id && k > 0.35 ? (/denied|blocked|refused|failed|not a tool/.test(to.outcome) ? 'bad' : /approval/.test(to.outcome) ? 'warn' : 'good') : lit.has(id) ? 'hot' : '';
    ctx.label(`st-${id}`).set(s.title, sub[id], cls).at(s.x, at[id][0], at[id][1]).show();
  }
  for (const [id, s] of Object.entries(SERVERS)) ctx.label(`sv-${id}`).set(s.label, s.sub || '', lit.has(`srv-${id}`) ? 'hot' : 'plain').at(ST.srv.x, s.y, 0.9).show();
  ctx.label('virt').set('virtual tools', 'in the proxy store', lit.has('virtual') ? 'hot' : 'plain').at(VIRTUAL.x, VIRTUAL.y - 0.85, 0.9).show();
  ctx.label('appr').set('owner approval', `NEXUS Desktop · ${to.approvals.filter((a) => a.status === 'pending').length} pending`, lit.has('approval') ? 'warn' : 'plain').at(APPROVAL.x, APPROVAL.y + 1.25, 0).show(to.mode === 'gateway');
  view.gates.get('approval').visible = to.mode === 'gateway';
  ctx.label('arch').set('artifact archive', `SQLite · ${to.artifacts.length} stored`, lit.has('archive') ? 'warn' : 'plain').at(ARCHIVE.x, ARCHIVE.y - 1.35, 0).show();
  // The packet.
  const pos = along(to.route, to.sizes, k);
  view.packet.visible = !!(to.call && pos);
  if (pos) {
    view.packet.position.set(pos.x, pos.y, 0.2);
    view.packet.scale.setScalar(pos.s);
    const bad = /denied|blocked|refused|failed|not a tool/.test(to.outcome) && k > 0.4;
    ctx.paint(view.packet, bad ? 'red' : pos.y < RY + 0.1 || pos.s !== 0.45 ? 'amber' : 'violet', { emissive: 0.45 });
    const onReturn = pos.y <= RY + 0.05 || (pos.x === ST.model.x && k > 0.5);
    const txt = onReturn ? (to.returned ? `${to.returned} tokens back` : to.outcome) : to.call.name;
    const sub2 = onReturn ? to.outcome : to.call.args.length > 34 ? `${to.call.args.slice(0, 33)}…` : to.call.args;
    ctx.label('pkt').set(txt, sub2, 'packet').at(pos.x, pos.y + pos.s / 2 + 0.55, 0.4).show();
  } else ctx.label('pkt').show(false);
  ctx.label('msg').set(to.outcome || '', to.message || '', /denied|blocked|refused|failed|not a tool/.test(to.outcome) ? 'bad' : /approval/.test(to.outcome) ? 'warn' : 'good').at(-5.2, 6.3, 0).show(!!to.call && k > 0.55);
}

function panel(to) {
  const c = to.call;
  const out = [];
  out.push({ kv: [
    ['mode', to.mode === 'gateway' ? 'live MCP gateway' : 'no gateway, mock off', 'hot'],
    ['tool', c ? c.name : '-'],
    ...(c && c.p2p ? [['P2P-AI name', c.p2p]] : []),
    ['side-effect level', c ? c.level : '-', c && c.level === 'destructive' ? 'bad' : c && c.level === 'write' ? 'warn' : ''],
    ['operator grant', c && c.grant !== null ? (c.level === 'readonly' ? 'not needed' : c.grant ? 'listed' : 'not listed') : '-'],
    ['outcome', to.outcome || '-', /denied|blocked|refused|failed|not a tool/.test(to.outcome) ? 'bad' : to.outcome ? 'good' : ''],
    ['cache_hit', c ? String(c.cacheHit) : '-'],
  ] });
  if (to.raw) {
    out.push({ title: 'Airlock', meter: { total: Math.max(to.raw, to.threshold) * 1.1, parts: [{ value: to.returned, cls: 'violet' }], marks: [{ value: to.threshold, cls: 'mark' }, { value: to.raw, cls: 'mark2' }], left: `to the model ${to.returned} tokens`, right: `raw ${to.raw} · threshold ${to.threshold}` } });
  }
  if (to.message) out.push({ note: to.message });
  out.push({ title: 'Readonly cache', table: { head: ['tool + args', 'returns'], rows: to.cache.length ? to.cache.map((e) => ({ cells: [e.tool, e.artifact ? `map → ${e.artifact}` : `${e.returned} tok`] })) : [{ cells: ['empty', ''], cls: 'dim' }] } });
  out.push({ title: 'Failure memory', table: { head: ['tool', 'args'], rows: to.failures.length ? to.failures.map((f) => ({ cells: [f.tool, f.args], cls: 'bad' })) : [{ cells: ['empty', ''], cls: 'dim' }] } });
  out.push({ title: 'Archive and approvals', table: { head: ['id', 'what'], rows: [...to.artifacts.map((a) => ({ cells: [a.id, `${a.tool} · ${a.tokens} tok`] })), ...to.approvals.map((a) => ({ cells: [a.id, `${a.tool} · ${a.status}`], cls: a.status === 'pending' ? 'warn' : '' }))].concat(to.artifacts.length + to.approvals.length ? [] : [{ cells: ['none yet', ''], cls: 'dim' }]) } });
  out.push({ title: 'Calls', log: to.log.length ? to.log : [{ text: 'none yet', cls: '' }] });
  out.push({ title: 'Order of checks (executor.rs)', formula: 'extract: name ∈ declared tools ∧ args is object\nlevel = server policy (unknown → destructive)\nwrite/destructive → exact name in\n  NEXUS_ALLOW_{WRITE,DESTRUCTIVE}_TOOLS\nfailure memory: same tool + args hash → block\ncache: readonly ∧ TTL > 0 ∧ no approval_id\nrun: virtual in proxy | MCP gateway\nairlock: tokens > threshold → archive + map' });
  return out;
}

export default {
  title: 'Tool calls, MCP gateway and the sandbox',
  camera: { pos: [0, 3.2, 24.5], target: [0, 0.9, 0], fov: 42 },
  legend: [['violet', 'tool call / model / gateway'], ['accent', 'proxy checks'], ['amber', 'output, airlock, approvals'], ['green', 'MCP server processes'], ['red', 'denied, blocked or failed']],
  modes: { label: 'Mode', value: 'gateway', options: [{ id: 'gateway', label: 'Live MCP gateway configured' }, { id: 'none', label: 'No gateway (mock tools off)' }] },
  params: [
    { id: 'threshold', label: 'Airlock threshold', min: 100, max: 4000, step: 50, value: 250, unit: 'tokens' },
    { id: 'cache', label: 'Readonly cache', min: 0, max: 1, value: 1, format: (v) => (v ? 'on (60 s)' : 'off') },
    { id: 'loopGuard', label: 'Loop guard', min: 0, max: 1, value: 1, format: (v) => (v ? 'on' : 'off') },
  ],
  simulate,
  build,
  draw,
  panel,
};
