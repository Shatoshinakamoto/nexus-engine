/**
 * File: site/assets/lab/scenes-gemini/capability-router.js
 * Purpose: Gemini 3D Visual Lab scene — Hybrid Embedding & FTS5 Engram Router.
 *          Visualizes `crates/nexus-store` (`route_tools`, `F-07`, `EC-02`) projecting
 *          registered `ToolCard` vectors onto a 3D unit hypersphere (S² projection of
 *          ℝ⁶⁴ deterministic feature-hashed embeddings). An animated 3D query vector
 *          cone sweeps to the active intent and combines dense cosine similarity with
 *          sanitized SQLite FTS5 BM25 lexical scores:
 *              score(q, t) = λ · cos(q, t) + (1 − λ) · BM25_norm(q, t)
 *          Selects only top-k (1–5) compact ToolCard engrams (~28 tokens each) instead
 *          of dumping 20+ full JSON schemas (~215 tokens each) into the prompt context,
 *          and triggers `NEED_CAPABILITY` (`EC-02`, max score < 0.15) lazy schema
 *          mounting when confidence is low.
 *
 * Inputs:  User-selected query scenario `mode` (`code_debug` | `artifact_slice` |
 *          `security_audit` | `ambiguous`) and clamped numeric parameters (`lambda`,
 *          `topK`, `catalogSize`) provided by `LabPlayer` (`../core.js`).
 * Outputs: Pure simulation snapshots, 3D hypersphere + FTS5 lattice + context tray
 *          scene graph in `ctx.root`, and structured mathematical scoring telemetry.
 *
 * Trust Boundaries:
 *   - Untrusted natural-language queries and LLM `capability.find` strings cross into
 *     SQLite FTS5 `MATCH` queries and vector scoring (`crates/nexus-store/src/lib.rs`).
 *   - UI slider values cross from DOM controls and are clamped/allow-listed (CWE-20).
 *
 * Security Controls:
 *   - CSP (`script-src 'self'`, `style-src 'self'`) & CWE-79: zero `innerHTML`, zero
 *     inline styles, zero network calls; text rendered via `LabPlayer` label/panel APIs.
 *   - CWE-89 (SQL Injection, modeled): SQLite FTS5 `MATCH` queries sanitize tokens via
 *     alphanumeric allow-listing and parameterized `?1` bindings (`rusqlite::params!`).
 *   - CWE-400 (Uncontrolled Resource Consumption): hard `top_k` ceiling (1–5) bounds
 *     injected schema tokens; fixed 3D geometry count and quantized material cache keys.
 *
 * Dependencies: ../core.js (Three.js r187 via vendored ES module and `LabPlayer` helpers).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

/** Low-confidence escalation threshold from `crates/nexus-store/src/lib.rs` (`EC-02`). */
const LOW_CONFIDENCE_THRESHOLD = 0.15;

/** Token cost constants for prompt-budget accounting. */
const FULL_SCHEMA_TOKENS = 215;
const ENGRAM_CARD_TOKENS = 28;
const LAZY_MOUNT_SCHEMA_TOKENS = 185;

/** Unit-vector helper in ℝ³. */
function norm3(v) {
  const m = Math.hypot(v[0], v[1], v[2]) || 1;
  return [v[0] / m, v[1] / m, v[2] / m];
}

/** Cosine similarity of two unit vectors clamped to [0, 1] for hybrid scoring. */
function cosPos(a, b) {
  return clamp(a[0] * b[0] + a[1] * b[1] + a[2] * b[2], 0, 1);
}

/**
 * 18 representative `ToolCard` engrams clustered on the unit hypersphere S² by domain.
 * Each entry has a semantic unit vector `vec`, domain color, lexical `terms` indexed in
 * `tool_cards_fts`, side-effect class, and realistic JSON schema token cost.
 */
const TOOL_CATALOG = Object.freeze([
  // Cluster A: Code & Build (upper-right-front)
  { id: 'cargo:check', domain: 'build', color: 'accent', risk: 'readonly', schemaTok: 210, vec: norm3([0.82, 0.45, 0.35]), terms: ['rust', 'cargo', 'borrow', 'compile', 'error', 'check', 'crate'] },
  { id: 'cargo:test', domain: 'build', color: 'accent', risk: 'write', schemaTok: 225, vec: norm3([0.76, 0.56, 0.32]), terms: ['rust', 'cargo', 'unit', 'test', 'packer', 'assert', 'suite'] },
  { id: 'fs:grep_search', domain: 'code', color: 'accent', risk: 'readonly', schemaTok: 195, vec: norm3([0.86, 0.25, 0.44]), terms: ['locate', 'grep', 'search', 'rust', 'error', 'symbol', 'packer'] },
  { id: 'fs:read_file', domain: 'code', color: 'accent', risk: 'readonly', schemaTok: 185, vec: norm3([0.74, 0.18, 0.65]), terms: ['read', 'file', 'source', 'lines', 'rust', 'code'] },

  // Cluster B: Virtual Memory & Airlock Artifacts (upper-left-front)
  { id: 'artifact.query', domain: 'virtual', color: 'cyan', risk: 'readonly', schemaTok: 190, vec: norm3([-0.75, 0.48, 0.45]), terms: ['artifact', 'lines', 'slice', 'inspect', 'archived', 'log', 'query', 'regex'] },
  { id: 'memory.recall', domain: 'virtual', color: 'cyan', risk: 'readonly', schemaTok: 175, vec: norm3([-0.68, 0.62, 0.39]), terms: ['memory', 'recall', 'episodic', 'archived', 'history', 'context'] },
  { id: 'capability.find', domain: 'virtual', color: 'cyan', risk: 'readonly', schemaTok: 165, vec: norm3([-0.55, 0.72, 0.42]), terms: ['capability', 'find', 'schema', 'tool', 'mount', 'discover'] },
  { id: 'task.update', domain: 'virtual', color: 'cyan', risk: 'write', schemaTok: 180, vec: norm3([-0.82, 0.30, 0.48]), terms: ['task', 'subgoal', 'status', 'update', 'graph', 'provenance'] },

  // Cluster C: Security & Git Audit (lower-right-front)
  { id: 'git:diff', domain: 'sec', color: 'green', risk: 'readonly', schemaTok: 205, vec: norm3([0.62, -0.58, 0.52]), terms: ['git', 'diff', 'patch', 'commit', 'scan', 'changes'] },
  { id: 'sec:secret_scan', domain: 'sec', color: 'green', risk: 'readonly', schemaTok: 230, vec: norm3([0.48, -0.76, 0.44]), terms: ['scan', 'secret', 'hardcoded', 'token', 'key', 'leak', 'audit'] },
  { id: 'sec:sast_sql', domain: 'sec', color: 'green', risk: 'readonly', schemaTok: 245, vec: norm3([0.72, -0.64, 0.26]), terms: ['sql', 'injection', 'sast', 'scan', 'cwe', 'query', 'audit'] },
  { id: 'sec:sbom_check', domain: 'sec', color: 'green', risk: 'readonly', schemaTok: 220, vec: norm3([0.36, -0.84, 0.41]), terms: ['sbom', 'cve', 'audit', 'dependency', 'cargo', 'lock'] },

  // Cluster D: Web / Docs / Remote (back-upper)
  { id: 'web:search_docs', domain: 'web', color: 'violet', risk: 'readonly', schemaTok: 215, vec: norm3([-0.22, 0.68, -0.70]), terms: ['docs', 'web', 'reference', 'api', 'search', 'rfc'] },
  { id: 'http:fetch_json', domain: 'web', color: 'violet', risk: 'readonly', schemaTok: 235, vec: norm3([0.14, 0.56, -0.81]), terms: ['http', 'endpoint', 'json', 'fetch', 'api'] },
  { id: 'math:eval', domain: 'math', color: 'violet', risk: 'readonly', schemaTok: 160, vec: norm3([-0.42, 0.26, -0.87]), terms: ['math', 'calculate', 'matrix', 'formula', 'norm'] },

  // Cluster E: Destructive / Admin (lower-back)
  { id: 'fs:write_file', domain: 'admin', color: 'orange', risk: 'write', schemaTok: 240, vec: norm3([-0.48, -0.62, -0.62]), terms: ['write', 'save', 'edit', 'file', 'patch'] },
  { id: 'fs:delete_dir', domain: 'admin', color: 'amber', risk: 'destructive', schemaTok: 210, vec: norm3([-0.72, -0.58, -0.38]), terms: ['delete', 'remove', 'clean', 'dir', 'purge'] },
  { id: 'docker:exec', domain: 'admin', color: 'amber', risk: 'destructive', schemaTok: 265, vec: norm3([-0.15, -0.78, -0.61]), terms: ['container', 'docker', 'exec', 'shell', 'sandbox'] },
]);

/** Allow-listed interactive query scenarios demonstrating cosine, BM25, and EC-02 escalation. */
const QUERIES = Object.freeze({
  code_debug: {
    id: 'code_debug',
    label: 'Rust compiler & test debug',
    prompt: 'locate Rust borrow error in nexus-packer and run unit tests',
    tokens: ['locate', 'rust', 'borrow', 'error', 'packer', 'unit', 'test'],
    vec: norm3([0.84, 0.43, 0.33]),
    mountedTool: 'cargo:check',
    note: 'Dense cosine and FTS5 BM25 agree strongly on the Code/Build cluster.',
  },
  artifact_slice: {
    id: 'artifact_slice',
    label: 'Airlock artifact line slicing',
    prompt: 'inspect lines 40-90 of archived build log artifact_02 with regex',
    tokens: ['inspect', 'lines', 'archived', 'log', 'artifact', 'regex'],
    vec: norm3([-0.62, 0.45, 0.64]),
    mountedTool: 'artifact.query',
    note: 'FTS5 BM25 sharply boosts artifact.query on exact terms "artifact", "lines", "regex".',
  },
  security_audit: {
    id: 'security_audit',
    label: 'Git diff secret & SQLi audit',
    prompt: 'scan git diff for hardcoded secrets and SQL injection vulnerabilities',
    tokens: ['scan', 'git', 'diff', 'hardcoded', 'secret', 'sql', 'injection'],
    vec: norm3([0.61, -0.68, 0.41]),
    mountedTool: 'sec:sast_sql',
    note: 'Hybrid fusion balances semantic security intent with exact FTS5 keywords.',
  },
  ambiguous: {
    id: 'ambiguous',
    label: 'Out-of-domain (EC-02 NEED_CAPABILITY)',
    prompt: 'deploy orbital telemetry transponder over Ka-band downlink',
    tokens: ['deploy', 'orbital', 'telemetry', 'transponder', 'downlink'],
    vec: norm3([0.04, -0.14, 0.99]),
    mountedTool: 'capability.find',
    note: 'No tool clears max score ≥ 0.15 (EC-02): router emits NEED_CAPABILITY to mount lazily.',
  },
});

/**
 * Compute sanitized normalized BM25 score in [0, 1] for one ToolCard against query tokens.
 * Models SQLite FTS5 (`tool_cards_fts`) inverse-document-frequency term weighting.
 */
function computeBm25Normalized(queryTokens, catalog) {
  const N = catalog.length;
  const df = new Map();
  for (const t of catalog) {
    const uniq = new Set(t.terms);
    for (const w of uniq) df.set(w, (df.get(w) || 0) + 1);
  }
  const rawScores = catalog.map((t) => {
    const termSet = new Set(t.terms);
    let score = 0;
    for (const q of queryTokens) {
      if (termSet.has(q)) {
        const n = df.get(q) || 1;
        const idf = Math.log(1 + (N - n + 0.5) / (n + 0.5));
        score += idf * 1.45;
      }
    }
    return score;
  });
  const maxRaw = Math.max(...rawScores, 0);
  if (maxRaw <= 1e-9) return rawScores.map(() => 0);
  return rawScores.map((s) => s / maxRaw);
}

/**
 * Run the deterministic hybrid ToolCard routing & lazy mounting simulation.
 *
 * @param {object} p    Clamped slider params `{ lambda, topK, catalogSize }`.
 * @param {string} mode Allow-listed query mode id.
 * @returns {{ initial: object, steps: Array<object> }}
 *
 * Security: Allow-lists `mode` and clamps all numeric parameters before scoring (CWE-20).
 */
function simulate(p, mode) {
  // SECURITY: allow-list query scenario key and clamp numerical knobs (CWE-20, CWE-400).
  const q = QUERIES[mode] || QUERIES.code_debug;
  const lambda = clamp(Number(p.lambda) ?? 0.65, 0, 1);
  const topK = clamp(Math.round(Number(p.topK) || 3), 1, 5);
  const catalogSize = clamp(Math.round(Number(p.catalogSize) || 24), 12, 36);

  const bm25Norms = computeBm25Normalized(q.tokens, TOOL_CATALOG);

  const scored = TOOL_CATALOG.map((t, idx) => {
    // Out-of-domain queries receive realistic orthogonal damping in ℝ⁶⁴ space
    const rawCos = q.id === 'ambiguous' ? cosPos(q.vec, t.vec) * 0.19 : cosPos(q.vec, t.vec);
    const bm25 = bm25Norms[idx];
    const hybrid = lambda * rawCos + (1 - lambda) * bm25;
    return {
      idx,
      id: t.id,
      domain: t.domain,
      color: t.color,
      risk: t.risk,
      vec: t.vec,
      cos: rawCos,
      bm25,
      score: hybrid,
      selected: false,
      mounted: false,
    };
  });

  const ranked = [...scored].sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
  const maxScore = ranked[0] ? ranked[0].score : 0;
  const lowConfidence = maxScore < LOW_CONFIDENCE_THRESHOLD;
  const topIds = new Set(lowConfidence ? ['capability.find'] : ranked.slice(0, topK).map((r) => r.id));

  // Cone angular aperture matching the k-th selected tool's cosine distance
  const kth = ranked[Math.min(topK - 1, ranked.length - 1)];
  const coneCos = lowConfidence ? 0.94 : clamp(kth ? kth.cos : 0.75, 0.35, 0.96);
  const coneAngleRad = Math.acos(coneCos);

  // Prompt token economics: naive full JSON schema dump vs routed ToolCard engrams + 1 lazy schema
  const naiveDumpTokens = catalogSize * FULL_SCHEMA_TOKENS;
  const routedEngramTokens = (lowConfidence ? 1 : topK) * ENGRAM_CARD_TOKENS;
  const lazyTotalTokens = routedEngramTokens + LAZY_MOUNT_SCHEMA_TOKENS;
  const savedPct = ((naiveDumpTokens - lazyTotalTokens) / naiveDumpTokens) * 100;

  const state = {
    mode: q.id,
    prompt: q.prompt,
    tokens: q.tokens,
    qVec: q.vec,
    lambda,
    topK,
    catalogSize,
    maxScore,
    lowConfidence,
    coneAngleRad,
    naiveDumpTokens,
    routedEngramTokens,
    lazyTotalTokens,
    savedPct,
    stage: 0, // 0=idle, 1=embed, 2=fts5, 3=fuse, 4=mount
    mountedTool: q.mountedTool,
    tools: scored,
    topIds: [],
    log: [],
  };

  const initial = snap(state);
  const steps = [];
  const push = (title, text, dur = 2.1) => steps.push({ title, text, dur, snap: snap(state) });

  // Step 1: Embed query into ℝ⁶⁴ unit hypersphere
  state.stage = 1;
  state.log.push({ text: `embed(q) ∈ S⁶³ · ‖q̂‖₂ = 1.000`, cls: 'hot' });
  push(
    '1. Deterministic ℝ⁶⁴ Query Projection onto S²',
    `Query: "${q.prompt}". nexus-store computes a unit-normalized 64-D feature-hashed embedding q̂ and projects it onto the hypersphere alongside ${catalogSize} registered MCP ToolCards (18 shown on sphere). Dense cosine similarity cos(q̂, t̂) measures angular proximity.`,
    2.4,
  );

  // Step 2: Sanitized SQLite FTS5 BM25 lexical scan
  state.stage = 2;
  const bm25Hits = scored.filter((t) => t.bm25 > 0).length;
  state.log.push({ text: `FTS5 MATCH (${q.tokens.length} sanitized terms) → ${bm25Hits} lexical hits`, cls: bm25Hits ? 'good' : 'warn' });
  push(
    '2. SQLite FTS5 BM25 Lexical Posting-List Scan',
    `Before hitting SQLite tool_cards_fts, untrusted query tokens are strictly alphanumeric-sanitized and bound via parameterized ?1 queries (CWE-89). BM25 fires lexical arcs to ${bm25Hits} exact-keyword ToolCard engrams, rescuing crisp tool identifiers that dense embeddings blur.`,
    2.3,
  );

  // Step 3: Hybrid rank fusion & top-k cone sweep
  state.stage = 3;
  for (const t of state.tools) {
    t.selected = topIds.has(t.id);
  }
  state.topIds = [...topIds];
  if (lowConfidence) {
    state.log.push({ text: `EC-02 LOW CONFIDENCE: max score ${maxScore.toFixed(3)} < 0.15`, cls: 'warn' });
    push(
      '3. EC-02 Low-Confidence Trigger (NEED_CAPABILITY)',
      `Hybrid score = ${lambda.toFixed(2)}·cos + ${(1 - lambda).toFixed(2)}·BM25 yields max score ${maxScore.toFixed(3)} < 0.15 (LOW_ROUTING_CONFIDENCE_THRESHOLD). Instead of hallucinating tools, NEXUS emits NEED_CAPABILITY and surfaces capability.find.`,
      2.6,
    );
  } else {
    state.log.push({ text: `Top-${topK} selected (max=${maxScore.toFixed(3)}, λ=${lambda.toFixed(2)})`, cls: 'good' });
    push(
      `3. Hybrid Fusion & Top-${topK} Cone Selection (λ = ${lambda.toFixed(2)})`,
      `The query cone locks onto the top-${topK} ToolCards by score = ${lambda.toFixed(2)}·cos(q,t) + ${(1 - lambda).toFixed(2)}·BM25_norm: ${[...topIds].join(', ')}. Top-1 confidence = ${maxScore.toFixed(3)} (≥ 0.15 threshold).`,
      2.5,
    );
  }

  // Step 4: Lazy schema mounting & prompt token budget savings
  state.stage = 4;
  for (const t of state.tools) {
    t.mounted = t.id === q.mountedTool;
  }
  state.log.push({
    text: `Lazy mount ${q.mountedTool}: ${lazyTotalTokens} tok vs ${naiveDumpTokens} tok (${savedPct.toFixed(1)}% saved)`,
    cls: 'good',
  });
  push(
    '4. Lazy Schema Mounting & Context Token Savings',
    `Only ${lowConfidence ? 1 : topK} compact ToolCard engrams (${routedEngramTokens} tok) enter Section 2 [AVAILABLE_TOOL_ENGRAMS], plus the single full JSON schema lazily mounted for ${q.mountedTool} (+${LAZY_MOUNT_SCHEMA_TOKENS} tok = ${lazyTotalTokens} tok total). Dumping all ${catalogSize} MCP JSON schemas would burn ${naiveDumpTokens.toLocaleString()} tokens—saving ${savedPct.toFixed(1)}% of prompt budget!`,
    2.7,
  );

  return { initial, steps };
}

const SPHERE_R = 4.65;
const UP_VEC = new THREE.Vector3(0, 1, 0);

/**
 * Build the 3D Unit Hypersphere, Query Vector Cone, FTS5 Inverted Index Lattice,
 * and Right-Side Prompt Context Tray.
 */
function build(ctx, p, mode, sim) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // --- Central Unit Hypersphere S² ---
  const sphereGroup = new THREE.Group();
  root.add(sphereGroup);

  const wireSphere = new THREE.Mesh(
    new THREE.IcosahedronGeometry(SPHERE_R, 2),
    ctx.mat('border', { opacity: 0.18, wire: true }),
  );
  sphereGroup.add(wireSphere);

  // Three orthogonal great-circle basis rings (e1, e2, e3)
  const ringGeom = new THREE.TorusGeometry(SPHERE_R, 0.032, 8, 64);
  const eqXZ = new THREE.Mesh(ringGeom, ctx.mat('border-strong', { opacity: 0.45 }));
  eqXZ.rotation.x = Math.PI / 2;
  sphereGroup.add(eqXZ);
  const eqXY = new THREE.Mesh(new THREE.TorusGeometry(SPHERE_R, 0.025, 8, 64), ctx.mat('border-strong', { opacity: 0.3 }));
  sphereGroup.add(eqXY);
  const eqYZ = new THREE.Mesh(new THREE.TorusGeometry(SPHERE_R, 0.025, 8, 64), ctx.mat('border-strong', { opacity: 0.3 }));
  eqYZ.rotation.y = Math.PI / 2;
  sphereGroup.add(eqYZ);

  // Origin core
  const originCore = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.38, 0),
    ctx.mat('violet', { opacity: 0.9, emissive: 0.4 }),
  );
  sphereGroup.add(originCore);

  // Query Vector Cone + Directional Shaft (oriented via quaternion in draw())
  const conePivot = new THREE.Group();
  sphereGroup.add(conePivot);

  const coneH = SPHERE_R * 1.02;
  const coneGeom = new THREE.ConeGeometry(1.0, coneH, 32, 1, true);
  // Shift geometry so apex sits at origin (0,0,0) and base opens at +Y = coneH
  coneGeom.rotateX(Math.PI);
  coneGeom.translate(0, coneH / 2, 0);
  const queryCone = new THREE.Mesh(coneGeom, ctx.mat('amber', { opacity: 0.22, emissive: 0.15 }));
  conePivot.add(queryCone);

  const coneRimGeom = new THREE.TorusGeometry(1.0, 0.045, 10, 48);
  coneRimGeom.rotateX(Math.PI / 2);
  const coneRim = new THREE.Mesh(coneRimGeom, ctx.mat('amber', { opacity: 0.9, emissive: 0.45 }));
  coneRim.position.y = coneH;
  conePivot.add(coneRim);

  const shaftGeom = new THREE.CylinderGeometry(0.055, 0.055, SPHERE_R * 1.06, 10);
  shaftGeom.translate(0, (SPHERE_R * 1.06) / 2, 0);
  const queryShaft = new THREE.Mesh(shaftGeom, ctx.mat('amber', { opacity: 0.95, emissive: 0.55 }));
  conePivot.add(queryShaft);

  const queryTip = new THREE.Mesh(
    new THREE.ConeGeometry(0.22, 0.52, 12),
    ctx.mat('amber', { opacity: 0.95, emissive: 0.6 }),
  );
  queryTip.position.y = SPHERE_R * 1.08;
  conePivot.add(queryTip);

  // ToolCard engram nodes on the sphere surface + radial stems + FTS5/mount arcs
  const nodes = [];
  const ftsOrigin = new THREE.Vector3(-8.8, 0.4, 0);
  const trayOrigin = new THREE.Vector3(8.6, 0.0, 0);

  sim.initial.tools.forEach((t) => {
    const pos = new THREE.Vector3(t.vec[0] * SPHERE_R, t.vec[1] * SPHERE_R, t.vec[2] * SPHERE_R);
    const orb = new THREE.Mesh(
      new THREE.SphereGeometry(0.26, 16, 12),
      ctx.mat(t.color, { opacity: 0.8 }),
    );
    orb.position.copy(pos);
    sphereGroup.add(orb);

    const halo = new THREE.Mesh(
      new THREE.TorusGeometry(0.42, 0.04, 8, 24),
      ctx.mat('green', { opacity: 0.85, emissive: 0.45 }),
    );
    halo.position.copy(pos);
    halo.lookAt(0, 0, 0);
    halo.visible = false;
    sphereGroup.add(halo);

    const stem = ctx.line([[0, 0, 0], [pos.x, pos.y, pos.z]], 'border-strong', 0.35);
    sphereGroup.add(stem);

    // Lexical BM25 match arc from FTS5 index pillar on the left
    const midFts = new THREE.Vector3(
      (ftsOrigin.x + pos.x) * 0.5,
      Math.max(ftsOrigin.y, pos.y) + 1.2,
      pos.z * 0.5,
    );
    const ftsArc = ctx.line([ftsOrigin, midFts, pos], 'cyan', 0.85);
    ftsArc.visible = false;
    root.add(ftsArc);

    // Engram mounting beam to Prompt Context Tray on the right
    const midTray = new THREE.Vector3(
      (pos.x + trayOrigin.x) * 0.5,
      pos.y * 0.7 + 0.6,
      pos.z * 0.4,
    );
    const mountArc = ctx.line([pos, midTray, trayOrigin], 'green', 0.85);
    mountArc.visible = false;
    root.add(mountArc);

    nodes.push({ orb, halo, stem, ftsArc, mountArc, pos, id: t.id, color: t.color });
  });

  // --- Left Flank (x = -8.8): SQLite FTS5 Inverted Index Lattice ---
  const ftsPillar = ctx.box(2.2, 5.2, 1.8, 'cyan', { opacity: 0.14, edgeColor: 'cyan', edgeOpacity: 0.7 });
  ftsPillar.position.set(-8.8, 0.0, 0);
  root.add(ftsPillar);

  const ftsBars = [];
  for (let i = 0; i < 6; i++) {
    const bar = ctx.box(1.75, 0.46, 1.3, 'cyan', { opacity: 0.55 });
    bar.position.set(-8.8, 2.0 - i * 0.8, 0);
    root.add(bar);
    ftsBars.push(bar);
  }

  // --- Right Flank (x = +8.8): Active Prompt Context Tray (Top-k + Lazy Schema) ---
  const trayVault = ctx.box(2.6, 5.4, 2.0, 'green', { opacity: 0.12, edgeColor: 'green', edgeOpacity: 0.7 });
  trayVault.position.set(8.8, 0.0, 0);
  root.add(trayVault);

  const traySlots = [];
  for (let i = 0; i < 5; i++) {
    const slot = ctx.box(2.1, 0.54, 1.5, 'green', { opacity: 0.85, emissive: 0.25 });
    slot.position.set(8.8, 1.95 - i * 0.78, 0);
    slot.visible = false;
    root.add(slot);
    traySlots.push(slot);
  }

  // EC-02 NEED_CAPABILITY escalation ring orbiting the tray
  const needRing = new THREE.Mesh(
    new THREE.TorusGeometry(2.15, 0.08, 12, 40),
    ctx.mat('amber', { opacity: 0.9, emissive: 0.6 }),
  );
  needRing.position.set(8.8, 0.0, 0);
  needRing.visible = false;
  root.add(needRing);

  // Animated engram packet flying from sphere to tray
  const pkt = ctx.box(0.36, 0.36, 0.36, 'green', { opacity: 0.95, emissive: 0.6 });
  pkt.visible = false;
  root.add(pkt);

  ctx.label('sphereT').set('UNIT HYPERSPHERE S² (ℝ⁶⁴ EMBEDDINGS)', 'crates/nexus-store · ToolCard vectors', 'title').at(0, 5.75, 0).show();
  ctx.label('ftsT').set('SQLITE FTS5 INDEX', 'tool_cards_fts · BM25', 'title').at(-8.8, 3.45, 0).show();
  ctx.label('trayT').set('PROMPT CONTEXT TRAY', 'lazy schema mounting', 'title').at(8.8, 3.45, 0).show();

  return {
    root,
    sphereGroup,
    conePivot,
    queryCone,
    coneRim,
    queryShaft,
    queryTip,
    nodes,
    ftsBars,
    trayVault,
    traySlots,
    needRing,
    pkt,
  };
}

/**
 * Animate the 3D query cone orientation, FTS5 lexical arcs, top-k highlights, and context tray.
 */
function draw(view, from, to, k, ctx) {
  // Orient the query cone smoothly from an initial neutral axis onto qVec
  const targetDir = new THREE.Vector3(to.qVec[0], to.qVec[1], to.qVec[2]).normalize();
  const startDir = from.stage === 0 ? new THREE.Vector3(0, 1, 0) : targetDir;
  const curDir = startDir.clone().lerp(targetDir, to.stage === 1 ? k : 1).normalize();
  const quat = new THREE.Quaternion().setFromUnitVectors(UP_VEC, curDir);
  view.conePivot.quaternion.copy(quat);

  const showCone = to.stage >= 1;
  view.conePivot.visible = showCone;
  if (showCone) {
    const targetRadius = clamp(Math.tan(to.coneAngleRad) * SPHERE_R, 0.65, 3.8);
    const rScale = to.stage === 1 ? lerp(0.25, targetRadius * 0.55, k) : to.stage >= 3 ? targetRadius : targetRadius * 0.55;
    view.queryCone.scale.set(rScale, 1, rScale);
    view.coneRim.scale.set(rScale, 1, rScale);
    const coneCol = to.lowConfidence && to.stage >= 3 ? 'red' : 'amber';
    ctx.paint(view.queryCone, coneCol, { opacity: to.stage >= 3 ? 0.25 : 0.15, emissive: 0.15 });
    ctx.paint(view.coneRim, coneCol, { opacity: 0.9, emissive: 0.5 });
    ctx.paint(view.queryShaft, coneCol, { opacity: 0.95, emissive: 0.55 });
    ctx.paint(view.queryTip, coneCol, { opacity: 0.95, emissive: 0.6 });
  }

  // FTS5 lattice bars pulse during lexical scan
  view.ftsBars.forEach((bar, i) => {
    const lit = to.stage >= 2;
    const pulse = to.stage === 2 ? Math.sin((k * 4 + i * 0.5) * Math.PI) * 0.5 + 0.5 : 0.3;
    ctx.paint(bar, 'cyan', {
      opacity: lit ? Math.round((0.45 + 0.45 * pulse) * 10) / 10 : 0.25,
      emissive: lit && to.stage === 2 ? 0.35 : 0.05,
    });
  });

  // Update every ToolCard node on the hypersphere
  const selectedNodes = [];
  to.tools.forEach((t, i) => {
    const nd = view.nodes[i];
    const isBm25 = t.bm25 > 0.01 && to.stage >= 2;
    const isSel = t.selected && to.stage >= 3;
    const isMounted = t.mounted && to.stage >= 4;

    const sc = isMounted ? 1.65 : isSel ? 1.45 : isBm25 ? 1.15 : 0.85;
    nd.orb.scale.setScalar(sc);
    ctx.paint(nd.orb, isMounted ? 'green' : isSel ? 'amber' : t.color, {
      opacity: isSel || isMounted ? 0.95 : to.stage >= 3 ? 0.3 : 0.75,
      emissive: isMounted ? 0.6 : isSel ? 0.45 : isBm25 ? 0.25 : 0,
    });

    nd.halo.visible = isSel || isMounted;
    if (nd.halo.visible) {
      nd.halo.rotation.z = k * Math.PI * 2;
      ctx.paint(nd.halo, isMounted ? 'green' : 'amber', { opacity: 0.9, emissive: 0.5 });
    }

    nd.stem.material = ctx.lineMat(isSel ? 'amber' : isBm25 ? 'cyan' : 'border-strong', isSel ? 0.85 : 0.25);
    nd.ftsArc.visible = isBm25;
    nd.ftsArc.material = ctx.lineMat('cyan', to.stage === 2 ? 0.9 : 0.35);
    nd.mountArc.visible = isSel && to.stage >= 4;
    nd.mountArc.material = ctx.lineMat(isMounted ? 'green' : 'amber', isMounted ? 0.95 : 0.55);

    if (isSel) selectedNodes.push({ nd, t });

    // Show clean labels for selected tools + highest BM25 hits to avoid clutter
    const showLbl = isSel || (to.stage === 2 && t.bm25 >= 0.45) || (to.stage <= 1 && i % 3 === 0);
    const scoreStr = to.stage >= 3 ? `score ${t.score.toFixed(2)}` : to.stage === 2 ? `BM25 ${t.bm25.toFixed(2)}` : `cos ${t.cos.toFixed(2)}`;
    ctx.label(`nd-${i}`)
      .set(t.id, isMounted ? `${scoreStr} · MOUNTED` : scoreStr, isMounted ? 'good' : isSel ? 'hot' : isBm25 ? 'packet' : 'plain')
      .at(nd.pos.x * 1.16, nd.pos.y * 1.16 + 0.35, nd.pos.z * 1.16)
      .show(showLbl);
  });

  // Prompt Context Tray slots fill on stage 4
  view.traySlots.forEach((slot, idx) => {
    const showSlot = to.stage >= 4 && idx < selectedNodes.length;
    slot.visible = showSlot;
    if (showSlot) {
      const item = selectedNodes[idx];
      slot.scale.x = lerp(0.1, 1, from.stage < 4 ? k : 1);
      ctx.paint(slot, item.t.mounted ? 'green' : 'accent', { opacity: 0.85, emissive: item.t.mounted ? 0.4 : 0.15 });
    }
  });

  // Animated engram flight packet in stage 4
  if (to.stage === 4 && selectedNodes.length > 0) {
    const src = selectedNodes[0].nd.pos;
    view.pkt.visible = true;
    view.pkt.position.set(
      lerp(src.x, 8.8, k),
      lerp(src.y, 1.95, k) + Math.sin(k * Math.PI) * 1.4,
      lerp(src.z, 0, k),
    );
    ctx.paint(view.pkt, to.lowConfidence ? 'amber' : 'green', { opacity: 0.95, emissive: 0.6 });
  } else {
    view.pkt.visible = false;
  }

  // EC-02 NEED_CAPABILITY amber alert ring
  const needCap = to.lowConfidence && to.stage >= 3;
  view.needRing.visible = needCap;
  if (needCap) {
    view.needRing.rotation.y = k * Math.PI * 2;
    view.needRing.rotation.x = Math.PI * 0.25 + k * Math.PI;
  }

  ctx.label('trayInfo')
    .set(
      to.stage >= 4 ? `${to.lazyTotalTokens} tok mounted` : 'awaiting fusion',
      to.stage >= 4 ? `vs ${to.naiveDumpTokens.toLocaleString()} naive (${to.savedPct.toFixed(0)}% saved)` : '',
      to.lowConfidence && to.stage >= 3 ? 'warn' : to.stage >= 4 ? 'good' : 'plain',
    )
    .at(8.8, -3.5, 0)
    .show();

  ctx.label('ec02')
    .set('EC-02: NEED_CAPABILITY', `max score ${to.maxScore.toFixed(3)} < 0.15 → lazy capability.find`, 'warn')
    .at(0, -5.55, 0)
    .show(needCap);
}

/**
 * Render structured hybrid-fusion scoring table, token-budget meter, and formulas.
 */
function panel(to) {
  const ranked = [...to.tools].sort((a, b) => b.score - a.score || a.id.localeCompare(b.id)).slice(0, 7);
  return [
    {
      kv: [
        ['query', to.prompt.slice(0, 36) + (to.prompt.length > 36 ? '…' : ''), 'hot'],
        ['fusion weight λ', `${to.lambda.toFixed(2)} cos · ${(1 - to.lambda).toFixed(2)} BM25`],
        ['top-k / catalog', `${to.topK} engrams / ${to.catalogSize} tools`],
        ['top-1 confidence', to.maxScore.toFixed(3), to.lowConfidence ? 'warn' : 'good'],
        ['EC-02 status', to.lowConfidence ? 'NEED_CAPABILITY (< 0.15)' : 'routed directly', to.lowConfidence ? 'warn' : 'good'],
        ['lazy mounted', to.stage >= 4 ? to.mountedTool : 'pending', to.stage >= 4 ? 'good' : ''],
      ],
    },
    {
      title: 'Prompt Token Savings (Lazy vs Full Dump)',
      meter: {
        total: to.naiveDumpTokens,
        parts: [
          { value: to.routedEngramTokens, cls: 'cyan' },
          { value: to.stage >= 4 ? LAZY_MOUNT_SCHEMA_TOKENS : 0, cls: 'green' },
        ],
        marks: [{ value: to.naiveDumpTokens, cls: 'mark' }],
        left: `NEXUS ${to.stage >= 4 ? to.lazyTotalTokens : to.routedEngramTokens} tok (${to.savedPct.toFixed(1)}% saved)`,
        right: `dump ${to.naiveDumpTokens.toLocaleString()} tok`,
        aria: 'Prompt tokens used by lazy engram routing versus naive full schema dump',
      },
    },
    {
      title: 'Top-1 Confidence vs EC-02 Threshold (0.15)',
      meter: {
        total: 1.0,
        parts: [{ value: to.maxScore, cls: to.lowConfidence ? 'warn' : 'green' }],
        marks: [{ value: LOW_CONFIDENCE_THRESHOLD, cls: 'mark' }],
        left: `max score ${to.maxScore.toFixed(3)}`,
        right: 'EC-02 gate 0.150',
        aria: 'Maximum hybrid routing score against EC-02 confidence threshold',
      },
    },
    {
      title: 'Hybrid Rank Fusion (Top 7 ToolCards)',
      table: {
        head: ['tool', 'cos', 'BM25', 'score'],
        rows: ranked.map((r) => ({
          cells: [r.id, r.cos.toFixed(2), r.bm25.toFixed(2), r.score.toFixed(3)],
          cls: r.mounted && to.stage >= 4 ? 'good' : r.selected && to.stage >= 3 ? 'hot' : 'dim',
        })),
      },
    },
    {
      title: 'Hybrid Engram Formulas (nexus-store)',
      formula:
        'score(q, t) = λ · cos(q̂, t̂) + (1 − λ) · BM25_norm(q, t)\n'
        + 'cos(q̂, t̂) = (q · t) / (‖q‖₂ · ‖t‖₂),   q, t ∈ ℝ⁶⁴\n'
        + 'EC-02: max_t score(q, t) < 0.15  ⇒  NEED_CAPABILITY\n'
        + 'Tok_saved = N·215 − (k·28 + 185)  [lazy schema mount]',
    },
    {
      title: 'Router Trace',
      log: to.log.length ? to.log : [{ text: 'awaiting query', cls: '' }],
    },
  ];
}

export default {
  title: 'Hybrid Embedding & FTS5 Engram Router',
  camera: { pos: [0, 3.2, 22.8], target: [0, 0.2, 0], fov: 40 },
  legend: [
    ['amber', 'query vector cone / selected'],
    ['cyan', 'SQLite FTS5 BM25 / virtual tools'],
    ['green', 'lazy mounted / sec tools'],
    ['accent', 'code & build ToolCards'],
    ['violet', 'web & math ToolCards'],
    ['orange', 'write / admin tools'],
    ['red', 'EC-02 low confidence'],
  ],
  modes: {
    label: 'Query intent',
    value: 'code_debug',
    options: [
      { id: 'code_debug', label: 'Rust borrow error + unit tests (high conf)' },
      { id: 'artifact_slice', label: 'Slice archived log artifact (FTS5 boost)' },
      { id: 'security_audit', label: 'Git diff secrets & SQLi audit (hybrid)' },
      { id: 'ambiguous', label: 'Out-of-domain query (EC-02 NEED_CAPABILITY)' },
    ],
  },
  params: [
    { id: 'lambda', label: 'Hybrid λ (cos)', min: 0, max: 1, step: 0.05, value: 0.65, format: (v) => v.toFixed(2) },
    { id: 'topK', label: 'Top-k engrams', min: 1, max: 5, step: 1, value: 3 },
    { id: 'catalogSize', label: 'MCP catalog', min: 12, max: 36, step: 4, value: 24, unit: 'tools' },
  ],
  simulate,
  build,
  draw,
  panel,
};
