/**
 * File: site/assets/lab/scenes-gemini/sandbox-os-airlock.js
 * Purpose: Interactive 3D Visual Lab scene for "Bundled OS Sandbox, Code
 *          Execution & MCP Toolkit Airlock". Visualizes a concentric 3D
 *          security boundary fortress tracing untrusted tool/code inputs:
 *            1. Policy & Side-Effect Gate (`readonly` / `write` / `destructive`
 *               + owner approval bound to SHA-256 of server/tool/canonical args)
 *            2. OS Sandbox Boundary (`UNX-SEC`: Linux `seccomp-bpf` +
 *               `PR_SET_NO_NEW_PRIVS` + `CLONE_NEWNET` + `O_RDONLY` FD, or
 *               Windows Job Object + Low-Integrity AppContainer)
 *            3. `nexus-airlock` Interceptor (>250-token payload archived
 *               losslessly to SQLite `artifacts` -> ~30-token Concept Map
 *               returned to LLM -> targeted `artifact.query` slices).
 *
 * Inputs:  User-selected `mode` (4 security & airlock scenarios) and clamped
 *          parameters (`payloadTokens`, `threshold`, `osProfile`).
 * Outputs: Pure deterministic simulation snapshots, Three.js geometry in
 *          `ctx.root`, projected labels, and structured STRIDE/Airlock telemetry.
 *
 * Trust boundaries: Client-side simulation only; never spawns OS processes or
 *          makes network calls. Accurately reflects the repo's honest split
 *          between OS-sandboxed converters/helpers (`UNX-RUN-21`) and MCP
 *          stdio servers (allow-list + approvals + env scrub, no OS sandbox).
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'` & CWE-79: `textContent` only.
 *   - CWE-20 & CWE-400: mode allow-list and bounded numeric parameters.
 *   - Documents CWE-78, CWE-89, CWE-250, CWE-367, CWE-400, CWE-532, CWE-1333,
 *     OWASP LLM01, and NIST SP 800-53 AC-3 / AC-4 / SC-7 / SC-39.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const OS_PROFILES = [
  {
    id: 'linux',
    label: 'Linux (seccomp-bpf + userns/netns)',
    enforced: true,
    barrier: 'PR_SET_NO_NEW_PRIVS + seccomp-bpf (EACCES on socket/openat) + PR_SET_PDEATHSIG(SIGKILL) + O_RDONLY FD',
  },
  {
    id: 'windows',
    label: 'Windows (Job Object + AppContainer)',
    enforced: true,
    barrier: 'Job Object (KILL_ON_JOB_CLOSE, JOB_MEMORY, ACTIVE_PROCESS=1) + Low-Integrity AppContainer (no internetClient)',
  },
  {
    id: 'macos',
    label: 'macOS (sandbox-exec declared)',
    enforced: false,
    barrier: 'Declared (version 1)(deny default) profile; runtime refuses to spawn unhardened helper if enforced profile missing',
  },
];

const SCENARIOS = {
  readonly_airlock: {
    label: 'Readonly Tool -> Airlock (>θ -> ~30-tok Map)',
    sideEffect: 'readonly',
    toolName: 'linux.build:run',
    blocked: false,
    needsApproval: false,
    usesSandbox: true,
    queryExpr: 'lines:142-156 (rustc error span)',
  },
  write_approval: {
    label: 'Write / Destructive -> Policy & Owner Approval',
    sideEffect: 'write',
    toolName: 'universal.filesystem:write_file',
    blocked: false,
    needsApproval: true,
    usesSandbox: true,
    queryExpr: 'jsonpath:$.diff.hunks[0]',
  },
  unx_sandbox: {
    label: 'Untrusted Helper -> UNX-SEC OS Sandbox',
    sideEffect: 'isolated-helper',
    toolName: 'unx.invoke (cpu-parser / S2 converter)',
    blocked: false,
    needsApproval: false,
    usesSandbox: true,
    queryExpr: 'section:Fidelity Report',
  },
  blocked_attack: {
    label: 'Blocked Attack (Socket Escape / ReDoS / Unapproved)',
    sideEffect: 'destructive (DENIED)',
    toolName: 'unknown:shell_exec + regex:(a+)+$',
    blocked: true,
    needsApproval: true,
    usesSandbox: true,
    queryExpr: 'REFUSED (CWE-284 / CWE-1333)',
  },
};

/**
 * Simulate the concentric security fortress + nexus-airlock pipeline.
 *
 * @param {{ payloadTokens: number, threshold: number, osProfile: number }} rawParams
 * @param {string} rawMode
 * @returns {{ initial: object, steps: Array<object> }}
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp parameters before running simulation (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(SCENARIOS, rawMode) ? rawMode : 'readonly_airlock';
  const payloadTokens = clamp(Math.round(rawParams.payloadTokens ?? 3200), 100, 8000);
  const threshold = clamp(Math.round(rawParams.threshold ?? 250), 150, 500);
  const osIdx = clamp(Math.round(rawParams.osProfile ?? 0), 0, OS_PROFILES.length - 1);

  const sc = SCENARIOS[mode];
  const os = OS_PROFILES[osIdx];
  const intercepted = !sc.blocked && payloadTokens > threshold;
  const conceptMapTokens = 30;
  const querySliceTokens = intercepted ? 95 : 0;
  const returnedTokens = sc.blocked ? 0 : intercepted ? conceptMapTokens : payloadTokens;
  const reductionPct = intercepted ? ((1 - conceptMapTokens / payloadTokens) * 100) : 0;
  const artifactId = 'a9f4c2e1...8b30';

  const makeSnap = (stage, pktR, pktAngle, blockedFlash, airlockDone, queryFired, checkpoints, log) => snap({
    mode,
    sc,
    os,
    payloadTokens,
    threshold,
    intercepted,
    conceptMapTokens,
    querySliceTokens,
    returnedTokens,
    reductionPct,
    artifactId,
    stage,
    pktR,
    pktAngle,
    blockedFlash,
    airlockDone,
    queryFired,
    checkpoints,
    log,
  });

  const logs = [];
  const cp = [
    { gate: '1. Policy & Schema', control: 'SideEffectLevel + JSON Schema', status: 'pending', std: 'CWE-20 / AC-3' },
    { gate: '2. Owner Approval', control: 'SHA-256 bound 128-bit id', status: sc.needsApproval ? 'pending' : 'n/a', std: 'CWE-862' },
    { gate: '3. OS Sandbox', control: os.label, status: 'pending', std: 'SC-39 / CWE-250' },
    { gate: '4. Data Airlock', control: `>${threshold} tok -> SQLite BLOB`, status: 'pending', std: 'CWE-400 / LLM01' },
    { gate: '5. artifact.query', control: 'Linear-time regex (256 KiB)', status: 'pending', std: 'CWE-1333' },
  ];

  const initial = makeSnap('arrive', 6.4, Math.PI, false, false, false, cp, []);
  const steps = [];

  logs.push({ text: `Inbound request: ${sc.toolName} (classified ${sc.sideEffect} by server policy, never caller)`, cls: 'hot' });
  steps.push({
    title: `1 · Untrusted Call Enters Outer Ring (${sc.toolName})`,
    text: `Model proposes ${sc.toolName}. Risk level (${sc.sideEffect}) comes strictly from server-owned policy or registered ToolCards — unknown tools default to destructive and request-supplied risk hints are ignored.`,
    dur: 2.0,
    snap: makeSnap('gate', 5.2, Math.PI * 0.92, false, false, false, cp, [...logs]),
  });

  if (sc.blocked) {
    cp[0].status = 'DENIED';
    cp[1].status = 'DENIED';
    logs.push({ text: 'BLOCKED at Ring 1: unknown tool lacks exact-name grant in NEXUS_ALLOW_DESTRUCTIVE_TOOLS (CWE-284)', cls: 'bad' });
    steps.push({
      title: '2 · Policy Gate Refuses Unapproved Destructive Call',
      text: `Fail-closed gate stops ${sc.toolName} before any process spawns. Even if a helper tried to open a socket or /etc/passwd, Ring 2 (${os.label}) returns EACCES and kills the child.`,
      dur: 2.1,
      snap: makeSnap('denied_gate', 5.2, Math.PI * 0.85, true, false, false, cp, [...logs]),
    });

    cp[2].status = 'BLOCKED (EACCES)';
    cp[4].status = 'BOUNDED (DFA)';
    logs.push({ text: 'Sandbox test: socket(AF_INET) -> EACCES; ReDoS query rejected by Rust linear DFA (256 KiB cap)', cls: 'bad' });
    steps.push({
      title: '3 · Defense-in-Depth: Escape & ReDoS Contained',
      text: `Outbound network calls hit EACCES / no-internetClient AppContainer; evil backtracking regexes cannot hang artifact.query because Rust's finite-automaton regex engine enforces 1,024-byte pattern & 256 KiB DFA limits.`,
      dur: 2.3,
      snap: makeSnap('denied_wall', 3.4, Math.PI * 0.75, true, false, false, cp, [...logs]),
    });
    return { initial, steps };
  }

  cp[0].status = 'PASS';
  if (sc.needsApproval) {
    cp[1].status = 'APPROVED';
    logs.push({ text: 'HTTP 202 approval_required -> Owner approved 128-bit id bound to SHA-256(server, tool, canonical args)', cls: 'warn' });
    steps.push({
      title: '2 · Owner Approval Gate (Separate Approver Secret)',
      text: `Write/destructive calls pause with HTTP 202 and a single-use 128-bit approval ID (5 min TTL) cryptographically bound to SHA-256(server, tool, canonical args). Only the owner's separate approver token unlocks Ring 2.`,
      dur: 2.1,
      snap: makeSnap('approval', 4.3, Math.PI * 0.68, false, false, false, cp, [...logs]),
    });
  } else {
    cp[1].status = 'skip (readonly)';
  }

  cp[2].status = os.enforced ? 'CONTAINED' : 'FAIL-CLOSED';
  logs.push({ text: `Ring 2 OS containment: ${os.barrier}`, cls: os.enforced ? 'good' : 'warn' });
  steps.push({
    title: `3 · OS Sandbox Execution (${os.label})`,
    text: `Isolated helper executes with pre-opened O_RDONLY handles (CWE-367 TOCTOU-proof), sanitized env allow-list, no outbound network, and parent-death kill (${os.enforced ? 'enforced on host' : 'refuses unhardened spawn if not enforced'}). SecretRedactor scrubs output tokens.`,
    dur: 2.1,
    snap: makeSnap('sandbox', 1.9, Math.PI * 0.35, false, false, false, cp, [...logs]),
  });

  cp[3].status = intercepted ? `ARCHIVED (-${reductionPct.toFixed(1)}%)` : 'PASS-THROUGH';
  logs.push({
    text: intercepted
      ? `Airlock intercepted ${payloadTokens} tok > θ=${threshold}: archived SQLite BLOB ${artifactId}, returning ~${conceptMapTokens}-tok Concept Map`
      : `Output ${payloadTokens} tok <= θ=${threshold}: direct AirlockOutcome::PassThrough`,
    cls: intercepted ? 'good' : 'hot',
  });
  steps.push({
    title: intercepted
      ? `4 · nexus-airlock Archives ${payloadTokens} Tokens -> ~30-Token Concept Map`
      : `4 · nexus-airlock Pass-Through (${payloadTokens} <= ${threshold} Tokens)`,
    text: intercepted
      ? `Raw payload (${payloadTokens} tokens) is archived losslessly in SQLite artifacts (SHA-256 id ${artifactId}) wrapped in [UNTRUSTED_BUILD_LOG] delimiters. Only a ~30-token Concept Map enters the LLM prompt (${reductionPct.toFixed(1)}% saved).`
      : `Because ${payloadTokens} tokens does not exceed threshold θ = ${threshold}, Airlock passes the redacted text directly without archiving.`,
    dur: 2.2,
    snap: makeSnap('airlock', 4.6, 0.05, false, intercepted, false, cp, [...logs]),
  });

  cp[4].status = intercepted ? `SLICE (${querySliceTokens} tok)` : 'n/a';
  logs.push({
    text: intercepted
      ? `artifact.query(${artifactId}, "${sc.queryExpr}") -> ${querySliceTokens} verbatim tokens + provenance`
      : 'No artifact.query needed for small pass-through payload',
    cls: 'good',
  });
  steps.push({
    title: intercepted ? `5 · Precision Slice via artifact.query (${sc.queryExpr})` : '5 · Response Delivered to LLM Context',
    text: intercepted
      ? `The model calls artifact.query with "${sc.queryExpr}" to pull only the exact ${querySliceTokens}-token slice it needs (total context cost ${conceptMapTokens + querySliceTokens} vs ${payloadTokens} raw tokens).`
      : `The bounded redacted response arrives cleanly inside the LLM context window with zero unapproved side effects.`,
    dur: 2.3,
    snap: makeSnap('query', 6.4, 0, false, intercepted, intercepted, cp, [...logs]),
  });

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

/**
 * Build the 3D concentric security boundary fortress: 3 nested octagonal rings
 * (Policy Gate -> OS Sandbox Wall -> Execution Core), SQLite artifacts vault
 * cylinder, nexus-airlock compressor chamber, and LLM Context receiver.
 */
function build(ctx) {
  const root = new THREE.Group();
  ctx.root.add(root);

  const fortress = new THREE.Group();
  fortress.position.set(-1.1, 0, 0);
  root.add(fortress);

  // Ring 1 (Outer): Policy & Side-Effect Gate.
  const ring1 = new THREE.Mesh(
    new THREE.TorusGeometry(4.4, 0.16, 10, 8),
    ctx.mat('amber', { opacity: 0.72, emissive: 0.2 }),
  );
  ring1.rotation.x = Math.PI * 0.5;
  fortress.add(ring1);

  // Ring 2 (Middle): OS Sandbox Containment Wall (vertical translucent shield ring).
  const ring2 = new THREE.Mesh(
    new THREE.CylinderGeometry(3.0, 3.0, 2.3, 8, 1, true),
    ctx.mat('cyan', { opacity: 0.22, emissive: 0.15 }),
  );
  ring2.position.y = 0.85;
  const ring2Rim = new THREE.Mesh(
    new THREE.TorusGeometry(3.0, 0.14, 10, 8),
    ctx.mat('cyan', { opacity: 0.85, emissive: 0.3 }),
  );
  ring2Rim.rotation.x = Math.PI * 0.5;
  ring2Rim.position.y = 2.0;
  fortress.add(ring2, ring2Rim);

  // Ring 3 (Inner): Execution Vault Core.
  const coreVault = ctx.box(1.9, 1.8, 1.9, 'violet', { opacity: 0.55, edgeColor: 'violet', edgeOpacity: 0.9 });
  coreVault.position.y = 0.85;
  fortress.add(coreVault);

  ctx.label('r1-lbl').set('Ring 1: Policy & Approval Gate', 'readonly / write / destructive', 'warn').at(-1.1, 0.7, -4.75).show();
  ctx.label('r2-lbl').set('Ring 2: OS Sandbox Wall', 'seccomp-bpf / AppContainer', 'hot').at(-1.1, 2.55, -3.1).show();
  ctx.label('r3-lbl').set('Execution Vault', 'O_RDONLY FD · 0 net', 'packet').at(-1.1, 2.15, 0).show();

  // Right: nexus-airlock Chamber + SQLite Artifacts Cylinder + LLM Context Target.
  const airlockBox = ctx.box(1.9, 2.4, 2.3, 'green', { opacity: 0.24, edgeColor: 'green', edgeOpacity: 0.9 });
  airlockBox.position.set(4.3, 1.0, 0);
  root.add(airlockBox);

  const sqliteVault = new THREE.Mesh(
    new THREE.CylinderGeometry(0.9, 0.9, 1.35, 20),
    ctx.mat('violet', { opacity: 0.75, emissive: 0.25 }),
  );
  sqliteVault.position.set(4.3, -1.35, 0);
  root.add(sqliteVault);
  ctx.label('sql-lbl').set('SQLite artifacts', 'lossless SHA-256 BLOB', 'packet').at(4.3, -2.35, 0).show();
  ctx.label('air-lbl').set('nexus-airlock', '>θ -> ~30-tok Map', 'good').at(4.3, 2.6, 0).show();

  const llmBox = ctx.box(1.6, 2.0, 2.2, 'accent', { opacity: 0.35, edgeColor: 'accent', edgeOpacity: 0.85 });
  llmBox.position.set(7.4, 0.9, 0);
  root.add(llmBox);
  ctx.label('llm-lbl').set('LLM Context', 'clean budget', 'hot').at(7.4, 2.35, 0).show();

  // Raw payload tall pillar (shrinks into SQLite when airlock intercepts).
  const rawSlab = ctx.box(0.85, 2.2, 0.85, 'amber', { opacity: 0.85, emissive: 0.35 });
  root.add(rawSlab);

  // Compact ~30-token Concept Map packet.
  const mapOrb = new THREE.Mesh(new THREE.OctahedronGeometry(0.38, 0), ctx.mat('green', { emissive: 0.55 }));
  root.add(mapOrb);

  // Precision query beam from LLM back to SQLite artifacts.
  const queryBeam = ctx.line([[7.0, 0.5, 0], [4.3, -1.1, 0]], 'cyan', 0.95);
  queryBeam.visible = false;
  root.add(queryBeam);

  return { root, fortress, ring1, ring2, ring2Rim, coreVault, airlockBox, sqliteVault, rawSlab, mapOrb, queryBeam };
}

/**
 * Draw interpolated fortress frame: moves untrusted call inward through rings,
 * flashes red on blocked attacks, archives oversized payload into SQLite, and
 * emits the compact ~30-token Concept Map + precision artifact.query laser.
 */
function draw(view, from, to, k, ctx) {
  const r = lerp(from.pktR ?? 6.4, to.pktR ?? 6.4, k);
  const ang = lerp(from.pktAngle ?? Math.PI, to.pktAngle ?? Math.PI, k);

  // Wall color reacts to blocked attack vs healthy containment.
  const wallCol = to.blockedFlash ? 'red' : 'cyan';
  ctx.paint(view.ring2, wallCol, { opacity: to.blockedFlash ? 0.45 : 0.2, emissive: to.blockedFlash ? 0.45 : 0.12 });
  ctx.paint(view.ring2Rim, wallCol, { opacity: 0.9, emissive: to.blockedFlash ? 0.55 : 0.3 });

  // Position raw call / payload slab.
  const heightFactor = clamp((to.payloadTokens || 1000) / 3200, 0.35, 1.6);
  const cx = -1.1 + Math.cos(ang) * r;
  const cz = Math.sin(ang) * (r * 0.55);

  if (to.airlockDone) {
    // Raw slab drops smoothly into the SQLite vault below the Airlock chamber.
    view.rawSlab.position.set(4.3, lerp(1.1, -1.25, k), 0);
    view.rawSlab.scale.set(0.85, lerp(heightFactor, 0.35, k), 0.85);
    ctx.paint(view.rawSlab, 'violet', { opacity: 0.85, emissive: 0.3 });

    view.mapOrb.visible = true;
    view.mapOrb.position.set(lerp(4.4, 7.2, k), 1.0 + Math.sin(k * Math.PI) * 0.45, 0);
    view.mapOrb.rotation.y = k * Math.PI * 2;
    ctx.label('map-lbl').set(`~${to.conceptMapTokens} tok Map`, `-${to.reductionPct.toFixed(1)}% saved`, 'good').at(view.mapOrb.position.x, view.mapOrb.position.y + 0.72, 0).show();
  } else {
    view.rawSlab.position.set(cx, 0.95 + (to.blockedFlash ? Math.sin(k * Math.PI * 3) * 0.25 : 0), cz);
    view.rawSlab.scale.set(1, heightFactor, 1);
    ctx.paint(view.rawSlab, to.blockedFlash ? 'red' : 'amber', { opacity: 0.88, emissive: 0.4 });
    view.mapOrb.visible = false;
    ctx.label('map-lbl').show(false);
  }

  view.queryBeam.visible = !!to.queryFired;
  if (to.queryFired) {
    ctx.label('q-lbl').set('artifact.query()', to.sc.queryExpr, 'hot').at(5.8, -0.55, 0.3).show();
  } else {
    ctx.label('q-lbl').show(false);
  }

  ctx.label('pkt-lbl').set(
    to.blockedFlash ? 'BLOCKED (FAIL-CLOSED)' : `${to.payloadTokens} tok payload`,
    to.stage.toUpperCase(),
    to.blockedFlash ? 'bad' : 'warn',
  ).at(view.rawSlab.position.x, view.rawSlab.position.y + heightFactor * 1.15 + 0.55, view.rawSlab.position.z).show();
}

/**
 * Render structured side panel with STRIDE checkpoint statuses, Airlock token
 * compression meter, and exact compression / hashing formulas.
 */
function panel(to) {
  return [
    {
      title: 'Fortress & Airlock Telemetry',
      kv: [
        ['scenario', to.sc.label, to.sc.blocked ? 'bad' : 'hot'],
        ['side-effect policy', to.sc.sideEffect, to.sc.blocked ? 'bad' : 'warn'],
        ['OS isolation profile', to.os.label, to.os.enforced ? 'good' : 'warn'],
        ['raw tool output', `${to.payloadTokens} tokens`],
        ['returned to LLM', to.sc.blocked ? '0 (refused)' : `${to.returnedTokens} tokens`, to.sc.blocked ? 'bad' : 'good'],
        ['Airlock reduction', to.intercepted ? `${to.reductionPct.toFixed(1)}% saved` : 'Pass-through (<= θ)', to.intercepted ? 'good' : ''],
      ],
    },
    {
      title: 'LLM Context Savings (Airlock)',
      meter: {
        label: 'Context tokens',
        total: Math.max(1, to.payloadTokens),
        parts: to.sc.blocked
          ? [{ value: to.payloadTokens, cls: 'over' }]
          : [
            { value: to.returnedTokens, cls: 'ok' },
            { value: to.querySliceTokens, cls: 'cyan' },
            { value: Math.max(0, to.payloadTokens - to.returnedTokens - to.querySliceTokens), cls: 'dim' },
          ],
        left: `Prompt cost ${to.returnedTokens + to.querySliceTokens} tok`,
        right: `Archived ${Math.max(0, to.payloadTokens - to.returnedTokens - to.querySliceTokens)} tok`,
      },
    },
    {
      title: 'Trust Boundary Checkpoints',
      table: {
        head: ['gate', 'verdict', 'standard'],
        rows: (to.checkpoints || []).map((c) => ({
          cells: [c.gate, c.status, c.std],
          cls: c.status.includes('DENIED') || c.status.includes('BLOCKED') ? 'bad' : c.status === 'PASS' || c.status === 'CONTAINED' || c.status.startsWith('ARCHIVED') || c.status.startsWith('SLICE') ? 'good' : c.status === 'APPROVED' ? 'warn' : '',
        })),
      },
    },
    {
      title: 'Security Audit Log',
      log: to.log || [],
    },
    {
      title: 'Airlock & Integrity Math',
      formula: [
        `returned(t) = t  if t <= θ (${to.threshold})  else ~30 tok Map`,
        `savings     = 1 − (30 / ${to.payloadTokens}) = ${to.intercepted ? to.reductionPct.toFixed(1) : '0.0'}%`,
        `artifact_id = SHA256(tool || 0x00 || args_hash || 0x00 || raw)`,
        `regex guard = linear DFA · len <= 1024 B · dfa <= 256 KiB`,
      ].join('\n'),
    },
    {
      note: 'Honest boundary: OS sandboxing (seccomp-bpf / Windows AppContainer+Job Object) encloses the PyTorch S2 converter and UNX helpers; MCP stdio servers rely on allow-list, env scrub, and owner approval (run untrusted MCP servers in a container/VM).',
    },
  ];
}

export default {
  title: 'Bundled OS Sandbox, Code Execution & MCP Toolkit Airlock',
  camera: { pos: [1.6, 8.6, 15.8], target: [1.5, 0.3, 0], fov: 39 },
  legend: [
    ['amber', 'Ring 1 Policy Gate / raw payload'],
    ['cyan', 'Ring 2 OS Sandbox / artifact.query'],
    ['violet', 'Execution Vault / SQLite artifacts'],
    ['green', 'nexus-airlock / ~30-tok Concept Map'],
    ['red', 'Fail-closed denial / escape blocked'],
  ],
  modes: {
    label: 'Security Scenario',
    value: 'readonly_airlock',
    options: [
      { id: 'readonly_airlock', label: 'Readonly Tool -> Airlock (>250 tok -> ~30-tok Map)' },
      { id: 'write_approval', label: 'Write / Destructive -> Policy Gate & Owner Approval' },
      { id: 'unx_sandbox', label: 'Untrusted Helper -> UNX-SEC OS Sandbox' },
      { id: 'blocked_attack', label: 'Blocked Attack (Unapproved / Socket Escape / ReDoS)' },
    ],
  },
  params: [
    { id: 'payloadTokens', label: 'Tool Output Size', min: 100, max: 8000, step: 100, value: 3200, unit: 'tok' },
    { id: 'threshold', label: 'Airlock θ', min: 150, max: 500, step: 50, value: 250, unit: 'tok' },
    {
      id: 'osProfile',
      label: 'OS Profile',
      min: 0,
      max: 2,
      step: 1,
      value: 0,
      format: (v) => (OS_PROFILES[clamp(Math.round(v), 0, 2)] || OS_PROFILES[0]).id,
    },
  ],
  simulate,
  build,
  draw,
  panel,
};
