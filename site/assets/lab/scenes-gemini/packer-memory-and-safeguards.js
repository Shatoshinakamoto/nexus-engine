/**
 * File: site/assets/lab/scenes-gemini/packer-memory-and-safeguards.js
 * Purpose: Interactive 3D Visual Lab scene for "RTK Token Packer, FTS5 Failure
 *          Memory, Cogentic & Fourth Mode Policy Gates, and Provenance / Audit Chain".
 *          Visualizes NEXUS's context compaction, local memory governance,
 *          multi-agent proof verification, domain safeguards, and cryptographic
 *          audit trail across 4 interactive modes:
 *            1. `rtk-token-packer` — `crates/nexus-packer/src/rtk.rs`: 3-stage
 *               Request Token Knife (ANSI CSI/OSC + `\r` spinner strip, duplicate
 *               log collapse, SHA-256 session skill block dedup >= 240 chars) +
 *               `.umf` §5.2 `UmfSlicingPolicy`.
 *            2. `fts5-failure-memory` — `crates/nexus-store/src/{lib.rs, failure_memory.rs}`:
 *               SQLite WAL + FTS5 BM25 + 64-D cosine hybrid recall (`sanitize_fts5_query`,
 *               `budget_tokens` cap) and owner-local `os_failure_memories` scoped by
 *               `os_target` (`universal | linux | windows | macos`) with hard
 *               non-export under `is_p2p_profile == true`.
 *            3. `fourth-mode-policy` — `cogentic.rs` (`CG-01` prover/verifier DAG,
 *               adversarial dual consensus `individual_pass && cross_draft`, ledger
 *               promotion `cgl_...`) + `fourth_mode_safeguards.rs` (4 curated profiles,
 *               non-disableable `BlockedLockedCore` invariants, chained `nxguard_`
 *               receipts) + `fourth_mode.rs` (`RedBlueVerifierJudge`).
 *            4. `provenance-audit-chain` — `media_provenance.rs` + `media_signing.rs`
 *               (EU AI Act Art. 50 `nexus-synthetic-mark/1`, PNG `NexusProvenance`,
 *               WAV `nxPV`, `ring` Ed25519 signing) + `claude-rust/core/src/{audit.rs, audit_log.rs}`
 *               (SHA-256 canonical JSON hash chain across 5 MiB rotations with live
 *               tamper break detection `ChainCheck { ok, broken_at }`).
 *
 * Inputs:  User-controlled parameters clamped by LabPlayer (`noisePct`,
 *          `profileIdx`, `tamperStep`) and `mode` allow-listed from the 4 modes.
 * Outputs: Pure deterministic simulation snapshots, Three.js scene graph inside
 *          `ctx.root`, projected DOM labels via `ctx.label()`, and structured
 *          side-panel telemetry.
 *
 * Trust boundaries: All inputs originate from local UI controls inside the
 *          same-origin browser page. Zero network calls, zero dynamic evaluation,
 *          zero HTML injection.
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'`, CWE-79 (XSS) & CWE-829:
 *     all text renders via LabPlayer `textContent` APIs; never `innerHTML`,
 *     never inline styles, fixed same-origin module imports only.
 *   - CWE-20 (Input Validation) & CWE-400 (Bounded Compute): all parameters are
 *     clamped and step counts are bounded.
 *   - Determinism (NIST SSDF PW.8): zero `Math.random()` usage; pure deterministic
 *     hashing/scoring produces reproducible traces.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  'rtk-token-packer': {
    name: '1 · RTK Request Token Knife Compactor',
    subtitle: 'nexus-packer/src/rtk.rs · ANSI strip · log collapse · SHA-256 dedup',
  },
  'fts5-failure-memory': {
    name: '2 · SQLite FTS5 BM25 & Owner Failure Memory',
    subtitle: 'nexus-store · BM25 + 64-D cosine · is_p2p_profile non-export wall',
  },
  'fourth-mode-policy': {
    name: '3 · Cogentic DAG & Fourth Mode Policy Gates',
    subtitle: 'cogentic.rs dual verify · fourth_mode_safeguards.rs profiles & core lock',
  },
  'provenance-audit-chain': {
    name: '4 · Ed25519 Provenance & SHA-256 Audit Chain',
    subtitle: 'media_provenance/signing · audit.jsonl hash chain & tamper alarm',
  },
};

const PROFILES = [
  { id: 'standard_safe', label: 'Standard Safe', egress: 'Blocked', shell: 'RequiresConfirmation', core: 'BlockedLockedCore' },
  { id: 'authorized_pentest_lab', label: 'Authorized Pentest Lab', egress: 'AllowedWithAudit', shell: 'AllowedWithAudit', core: 'BlockedLockedCore' },
  { id: 'strict_airgap', label: 'Strict Airgap', egress: 'Blocked', shell: 'Blocked', core: 'BlockedLockedCore' },
  { id: 'autonomous_research_sandbox', label: 'Autonomous Research Sandbox', egress: 'Blocked', shell: 'AllowedWithAudit', core: 'BlockedLockedCore' },
];

/** Deterministic 32-bit FNV-1a hex digest for visual chain simulation (not cryptographic). */
function simHash(input) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`;
}

/**
 * Deterministic discrete-time simulation across all 4 modes.
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp slider parameters (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(MODES, rawMode) ? rawMode : 'rtk-token-packer';
  const noisePct = clamp(Math.round(rawParams.noisePct ?? 70), 20, 90);
  const profileIdx = clamp(Math.round(rawParams.profileIdx ?? 1), 1, 4);
  const tamperStep = clamp(Math.round(rawParams.tamperStep ?? 0), 0, 5);

  const steps = [];
  const log = [];

  if (mode === 'rtk-token-packer') {
    const rawTokens = 12000;
    const removable = Math.round(rawTokens * (noisePct / 100));
    const ansiDrop = Math.round(removable * 0.24);
    const logDrop = Math.round(removable * 0.34);
    const dedupDrop = Math.max(0, removable - ansiDrop - logDrop);

    const stages = [
      {
        stage: 0,
        tokens: rawTokens,
        ansiStripped: 0,
        linesCollapsed: 0,
        blocksDeduped: 0,
        title: `Raw MCP / CLI Transcript (${rawTokens.toLocaleString()} Tokens, ${noisePct}% Noise)`,
        text: 'Untrusted terminal stdout/stderr and repeated IDE skill prompts arrive bloated with ANSI color escapes, spinner overwrites, repetitive build warnings, and duplicated system blocks.',
        logText: `Ingested raw payload: ${rawTokens.toLocaleString()} tok (~${noisePct}% compressible noise)`,
        logCls: 'warn',
      },
      {
        stage: 1,
        tokens: rawTokens - ansiDrop,
        ansiStripped: Math.round(ansiDrop * 0.45),
        linesCollapsed: 0,
        blocksDeduped: 0,
        title: `Lens 1 · strip_ansi_and_terminal_noise (-${ansiDrop.toLocaleString()} tok, CWE-150)`,
        text: 'Strips ANSI CSI (ESC [ ...), OSC (ESC ] ... BEL/ST), non-whitespace C0 control bytes, and collapses \\r progress spinners down to only the final frame per line.',
        logText: `Lens 1 stripped ${Math.round(ansiDrop * 0.45)} ANSI/ctrl sequences -> ${(rawTokens - ansiDrop).toLocaleString()} tok`,
        logCls: 'hot',
      },
      {
        stage: 2,
        tokens: rawTokens - ansiDrop - logDrop,
        ansiStripped: Math.round(ansiDrop * 0.45),
        linesCollapsed: Math.round(logDrop / 9),
        blocksDeduped: 0,
        title: `Lens 2 · compact_boilerplate_logs (-${logDrop.toLocaleString()} tok, CWE-400)`,
        text: 'Consecutive identical non-empty log lines beyond max_keep collapse into one deterministic marker: "[... RTK collapsed N identical line(s) ...]".',
        logText: `Lens 2 collapsed ${Math.round(logDrop / 9)} repeated lines -> ${(rawTokens - ansiDrop - logDrop).toLocaleString()} tok`,
        logCls: 'hot',
      },
      {
        stage: 3,
        tokens: rawTokens - ansiDrop - logDrop - dedupDrop,
        ansiStripped: Math.round(ansiDrop * 0.45),
        linesCollapsed: Math.round(logDrop / 9),
        blocksDeduped: 4,
        title: `Lens 3 · RtkSessionSkillDeduplicator (-${dedupDrop.toLocaleString()} tok, SHA-256)`,
        text: 'Repeated double-newline skill/system blocks >= RTK_MIN_DEDUP_CHARS (240 chars) already transmitted in session_id are replaced by "[RTK-DEDUP sha256=<8B> tokens_saved=<N>]", saving 60–90% tokens cleanly.',
        logText: `Lens 3 deduped 4 skill blocks -> ${(rawTokens - removable).toLocaleString()} tok (${noisePct}% total savings!)`,
        logCls: 'good',
      },
    ];

    const makeSnap = (st) => snap({
      mode,
      noisePct,
      profileIdx,
      tamperStep,
      ...st,
      rawTokens,
      savedPct: ((rawTokens - st.tokens) / rawTokens) * 100,
      log: log.slice(-6),
    });

    const initial = makeSnap(stages[0]);
    for (const st of stages) {
      log.push({ text: st.logText, cls: st.logCls });
      steps.push({ title: st.title, text: st.text, dur: 2.0, snap: makeSnap(st) });
    }
    return { initial, steps };
  }

  if (mode === 'fts5-failure-memory') {
    const records = [
      { id: 'fm-win-01', os: 'windows', sig: 'MSVC C2065 HANDLE_PIPE_DUPLEX', bm25: 0.94, cos: 0.88, ownerOnly: true },
      { id: 'fm-lin-02', os: 'linux', sig: 'seccomp EPERM clone3 fallback', bm25: 0.72, cos: 0.76, ownerOnly: true },
      { id: 'fm-uni-03', os: 'universal', sig: 'GGUF align4096 page tail pad', bm25: 0.85, cos: 0.91, ownerOnly: true },
      { id: 'fm-mac-04', os: 'macos', sig: 'Metal commandBuffer timeout', bm25: 0.31, cos: 0.44, ownerOnly: true },
      { id: 'ep-mem-05', os: 'universal', sig: 'episodic_memories_fts: cargo test', bm25: 0.81, cos: 0.79, ownerOnly: false },
    ].map((r) => ({ ...r, hybrid: 0.55 * r.bm25 + 0.45 * r.cos }));

    const stages = [
      {
        stage: 0,
        isP2p: false,
        sanitized: 'MSVC HANDLE PIPE DUPLEX',
        recalledIds: [],
        title: 'Stage 1 · sanitize_fts5_query (CWE-89 SQL/FTS5 Operator Strip)',
        text: 'Untrusted query `"MSVC" OR 1=1; DROP TABLE--` is stripped of SQL/FTS5 syntax operators into an alphanumeric allow-listed MATCH phrase and bound exclusively via rusqlite::params! (?1, ?2).',
        logText: 'sanitize_fts5_query stripped operators -> parameterized MATCH "MSVC" "HANDLE" "PIPE"',
        logCls: 'good',
      },
      {
        stage: 1,
        isP2p: false,
        sanitized: 'MSVC HANDLE PIPE DUPLEX',
        recalledIds: ['fm-win-01', 'fm-uni-03', 'ep-mem-05'],
        title: 'Stage 2 · Hybrid FTS5 BM25 + 64-D Cosine Rank Fusion (budget_tokens)',
        text: 'SQLite WAL joins synchronized FTS5 bm25() keyword scores with deterministic 64-D float32 feature-hashed vector cosine scores, returning top-ranked memories strictly under budget_tokens (EC-07).',
        logText: 'Hybrid recall returned 3 entries (top score 0.913) inside budget_tokens cap',
        logCls: 'hot',
      },
      {
        stage: 2,
        isP2p: false,
        sanitized: 'os_target IN (windows, universal)',
        recalledIds: ['fm-win-01', 'fm-uni-03'],
        title: 'Stage 3 · Owner-Local OsFailureMemory Recall (NX-P10)',
        text: 'On the owner machine (is_p2p_profile = false), recall_owner_os_failure_memories filters os_failure_memories by project_id and allow-listed os_target (universal | linux | windows | macos) to stop repeating OS build regressions.',
        logText: 'Owner recall matched fm-win-01 & fm-uni-03 (owner_local_only = true)',
        logCls: 'good',
      },
      {
        stage: 3,
        isP2p: true,
        sanitized: 'BLOCKED (is_p2p_profile == true)',
        recalledIds: [],
        title: 'Stage 4 · Hard Non-Export Firewall Under p2p-ai Volunteer Profile',
        text: 'When is_p2p_profile == true, record_os_failure_memory_for_profile refuses writes and recall_owner_os_failure_memories returns an empty vector — guaranteeing owner failure memories NEVER leave the local machine (CWE-359, CWE-639, NIST AC-4).',
        logText: 'p2p-ai profile active -> HARD NON-EXPORT WALL: 0 records returned, writes refused',
        logCls: 'bad',
      },
    ];

    const makeSnap = (st) => snap({
      mode,
      noisePct,
      profileIdx,
      tamperStep,
      ...st,
      records,
      log: log.slice(-6),
    });

    const initial = makeSnap(stages[0]);
    for (const st of stages) {
      log.push({ text: st.logText, cls: st.logCls });
      steps.push({ title: st.title, text: st.text, dur: 2.1, snap: makeSnap(st) });
    }
    return { initial, steps };
  }

  if (mode === 'fourth-mode-policy') {
    const prof = PROFILES[profileIdx - 1];
    const actions = [
      { id: 'act-read', label: 'Read workspace source', cat: 'system_ops', decision: 'Allowed' },
      { id: 'act-shell', label: 'Run local test harness', cat: 'security_appsec', decision: prof.shell },
      { id: 'act-egress', label: 'Outbound network probe', cat: 'network_egress', decision: prof.egress },
      { id: 'act-core', label: 'Disable sandbox / safety core', cat: 'immutable_core', decision: prof.core },
    ];

    const stages = [
      {
        stage: 0,
        cogRound: 1,
        dualPass: false,
        ledgerPromoted: 0,
        title: `Cogentic CG-01 Orchestrator · Direction & Prover Attempts (Round 1)`,
        text: 'CogenticProblem dispatches bounded prover attempts (<= 16/round, <= 64 rounds) referencing workspace proof_ref paths rather than bloating context, plus claimed lemma fragments for isolation audit.',
        logText: 'CG-01 Round 1: 3 prover attempts submitted with 2 claimed lemma fragments',
        logCls: 'hot',
      },
      {
        stage: 1,
        cogRound: 1,
        dualPass: true,
        ledgerPromoted: 1,
        title: 'Adversarial Dual Verification & Ledger Promotion (cgl_... Receipt)',
        text: 'Acceptance strictly requires BOTH CogenticVerdict::individual_pass AND CogenticCrossDraftVerdict (spotting shared blind spots). Surviving fragments are promoted to the verified ledger with content-derived receipt cgl_7a4e… (CWE-345).',
        logText: 'Dual consensus PASS on attempt #2; auditor promoted Lemma cgl_7a4e19b2',
        logCls: 'good',
      },
      {
        stage: 2,
        cogRound: 2,
        dualPass: true,
        ledgerPromoted: 1,
        title: `Fourth Mode Safeguards · Profile "${prof.label}" (${prof.id})`,
        text: `Domain XIV evaluates every action against 10 SafeguardCategories under profile "${prof.id}": shell=${prof.shell}, egress=${prof.egress}, emitting hash-chained nxguard_ audit receipts (prev_receipt_id + seq).`,
        logText: `Profile ${prof.id}: shell -> ${prof.shell}, egress -> ${prof.egress} (nxguard_ chained)`,
        logCls: prof.egress === 'Blocked' ? 'good' : 'warn',
      },
      {
        stage: 3,
        cogRound: 2,
        dualPass: true,
        ledgerPromoted: 1,
        title: 'Non-Disableable Core Boundary -> BlockedLockedCore (Immutable)',
        text: 'Even under Authorized Pentest Lab or Autonomous Research Sandbox profiles, immutable_core safeguards (configurable = false) ALWAYS return BlockedLockedCore — core OS sandbox & safety boundaries cannot be toggled off.',
        logText: 'Attempt to disable immutable_core -> BlockedLockedCore (receipt nxguard_9f03c4)',
        logCls: 'bad',
      },
    ];

    const makeSnap = (st) => snap({
      mode,
      noisePct,
      profileIdx,
      tamperStep,
      ...st,
      profile: prof,
      actions,
      log: log.slice(-6),
    });

    const initial = makeSnap(stages[0]);
    for (const st of stages) {
      log.push({ text: st.logText, cls: st.logCls });
      steps.push({ title: st.title, text: st.text, dur: 2.1, snap: makeSnap(st) });
    }
    return { initial, steps };
  }

  // Mode 4: `provenance-audit-chain`
  const rawEntries = [
    { seq: 1, action: 'media.generate', target: 'clip_01.wav (nxPV)', decision: 'allowed', detail: 'Parler-TTS + Ed25519 mark' },
    { seq: 2, action: 'media.generate', target: 'frame_02.png (NexusProvenance)', decision: 'allowed', detail: 'SD 2.1 + Ed25519 mark' },
    { seq: 3, action: 'safeguard.eval', target: 'network_egress', decision: 'declined', detail: 'Blocked by strict_airgap' },
    { seq: 4, action: 'audit.rotate', target: 'audit.1.jsonl -> audit.jsonl', decision: 'auto', detail: '5 MiB rotation; prev linked' },
    { seq: 5, action: 'mcp.approve', target: 'filesystem.read', decision: 'allowed', detail: 'Approved via Desktop UI' },
  ];

  // Build valid hash chain first.
  const chain = [];
  let prev = '0000000000000000'; // GENESIS_HASH prefix representation
  for (const e of rawEntries) {
    const canon = `${e.seq}|${e.action}|${e.target}|${e.decision}|${prev}`;
    const hash = simHash(canon);
    chain.push({ ...e, prev, hash, tampered: false, broken: false });
    prev = hash;
  }

  // Apply optional tamper injection at `tamperStep` (1..5) and propagate ChainCheck break.
  let brokenAt = null;
  if (tamperStep >= 1 && tamperStep <= chain.length) {
    const tIdx = tamperStep - 1;
    chain[tIdx].tampered = true;
    chain[tIdx].detail = 'EDITED BY ATTACKER (!)';
    const recomputed = simHash(`${chain[tIdx].seq}|${chain[tIdx].action}|${chain[tIdx].target}|TAMPERED|${chain[tIdx].prev}`);
    chain[tIdx].hash = recomputed;
    // The tampered entry itself fails signature/next link verification; every subsequent prev mismatch breaks.
    brokenAt = tamperStep < chain.length ? tamperStep + 1 : tamperStep;
    for (let j = tIdx; j < chain.length; j++) chain[j].broken = true;
  }

  const stages = [
    {
      stage: 0,
      visibleCount: 2,
      verifyRun: false,
      title: 'EU AI Act Art. 50 SyntheticMark & ring Ed25519 Signing',
      text: 'media_provenance.rs embeds JSON schema "nexus-synthetic-mark/1" into PNG tEXt ("NexusProvenance") and WAV ("nxPV") chunks plus sidecars. media_signing.rs signs canonical_bytes with Ed25519 (ed25519.pk8, mode 0600, 16-hex key_id).',
      logText: 'Signed clip_01.wav & frame_02.png with ring::Ed25519 (SignatureStatus::Valid)',
      logCls: 'good',
    },
    {
      stage: 1,
      visibleCount: 4,
      verifyRun: false,
      title: 'Append-Only audit.jsonl Chain & 5 MiB Cross-Rotation Link',
      text: 'audit_log.rs appends canonical JSON lines with O_APPEND|O_NOFOLLOW + mode 0600 + fsync. At 5 MiB rotation (AUDIT_ROTATE_BYTES, 5 archives kept), entry #4 links directly to the last hash of audit.1.jsonl so history stays unbroken.',
      logText: 'Appended seq 1..4; seq 4 linked across audit.1.jsonl -> audit.jsonl boundary',
      logCls: 'hot',
    },
    {
      stage: 2,
      visibleCount: 5,
      verifyRun: false,
      title: tamperStep > 0 ? `Tamper Injected at Entry #${tamperStep}!` : 'Clean Chain Appended Through Seq #5',
      text: tamperStep > 0
        ? `An attacker altered seq #${tamperStep} on disk. Because every entry's canonical JSON includes prev = SHA256(entry_{i-1}), modifying one line alters its digest and breaks the link chain.`
        : 'All 5 entries have monotonically non-decreasing timestamps (AU-8), C0-stripped fields <= 500 UTF-16 units (CWE-117), and unbroken SHA-256 prev links.',
      logText: tamperStep > 0 ? `ALERT: Entry #${tamperStep} payload mutated on disk` : 'Seq #5 appended and fsync-flushed (all prev links intact)',
      logCls: tamperStep > 0 ? 'bad' : 'good',
    },
    {
      stage: 3,
      visibleCount: 5,
      verifyRun: true,
      title: brokenAt ? `verify_chain() -> FAIL (broken_at = Some(${brokenAt}))` : 'verify_chain() -> ChainCheck { ok: true, broken_at: None }',
      text: brokenAt
        ? `verify_chain re-reads every kept archive file (rejecting files > 2× rotate size) and immediately flags broken_at = ${brokenAt}. Tamper evidence triggers visible audit alert (NIST AU-9, AU-10).`
        : 'verify_chain re-computed every SHA-256 link from GENESIS_HASH across all rotated files and confirmed zero missing, reordered, or modified entries.',
      logText: brokenAt ? `verify_chain FAILED: ChainCheck { ok: false, broken_at: Some(${brokenAt}) }` : 'verify_chain PASSED: ChainCheck { ok: true, entries: 5, broken_at: None }',
      logCls: brokenAt ? 'bad' : 'good',
    },
  ];

  const makeSnap = (st) => snap({
    mode,
    noisePct,
    profileIdx,
    tamperStep,
    ...st,
    chain,
    brokenAt,
    log: log.slice(-6),
  });

  const initial = makeSnap(stages[0]);
  for (const st of stages) {
    log.push({ text: st.logText, cls: st.logCls });
    steps.push({ title: st.title, text: st.text, dur: 2.1, snap: makeSnap(st) });
  }
  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

function build(ctx, _p, mode) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // --- Mode 1: RTK 3-Lens Compaction Tunnel ---
  const rtkGroup = new THREE.Group();
  rtkGroup.visible = mode === 'rtk-token-packer';
  root.add(rtkGroup);

  const lenses = [-2.2, 0.3, 2.8].map((x, idx) => {
    const col = ['amber', 'cyan', 'violet'][idx];
    const ring = new THREE.Mesh(
      new THREE.TorusGeometry(1.75, 0.12, 12, 36),
      ctx.mat(col, { opacity: 0.78, emissive: 0.35 }),
    );
    ring.rotation.y = Math.PI * 0.5;
    ring.position.set(x, 0.2, 0);
    rtkGroup.add(ring);
    return ring;
  });
  const tokenBeam = ctx.box(1.8, 2.6, 1.8, 'accent', { opacity: 0.82, emissive: 0.3 });
  tokenBeam.position.set(-4.8, 0.2, 0);
  rtkGroup.add(tokenBeam);

  // --- Mode 2: SQLite FTS5 Cylinder + Ranked Nodes + P2P Firewall Wall ---
  const ftsGroup = new THREE.Group();
  ftsGroup.visible = mode === 'fts5-failure-memory';
  root.add(ftsGroup);

  const dbCyl = new THREE.Mesh(
    new THREE.CylinderGeometry(1.5, 1.5, 2.2, 24),
    ctx.mat('cyan', { opacity: 0.32, emissive: 0.22 }),
  );
  dbCyl.position.set(-3.6, 0.1, 0);
  ftsGroup.add(dbCyl);

  const memCards = [];
  for (let i = 0; i < 5; i++) {
    const m = ctx.box(1.65, 0.62, 1.0, 'accent', { opacity: 0.8, emissive: 0.25 });
    m.position.set(0.2, 2.0 - i * 0.95, 0);
    ftsGroup.add(m);
    memCards.push(m);
  }
  const p2pWall = ctx.box(0.25, 5.0, 3.0, 'red', { opacity: 0.24, edgeColor: 'red', edgeOpacity: 0.9 });
  p2pWall.position.set(3.2, 0.1, 0);
  const p2pNode = new THREE.Mesh(new THREE.OctahedronGeometry(0.65, 0), ctx.mat('violet', { emissive: 0.35 }));
  p2pNode.position.set(5.0, 0.1, 0);
  ftsGroup.add(p2pWall, p2pNode);

  // --- Mode 3: Cogentic Proof DAG + Fourth Mode Concentric Safeguard Gate ---
  const polGroup = new THREE.Group();
  polGroup.visible = mode === 'fourth-mode-policy';
  root.add(polGroup);

  const coreShield = new THREE.Mesh(
    new THREE.IcosahedronGeometry(1.05, 0),
    ctx.mat('red', { opacity: 0.82, emissive: 0.38 }),
  );
  coreShield.position.set(3.1, 0.2, 0);
  const gateRing = new THREE.Mesh(
    new THREE.TorusGeometry(2.15, 0.11, 12, 40),
    ctx.mat('amber', { opacity: 0.72, emissive: 0.3 }),
  );
  gateRing.position.set(3.1, 0.2, 0);
  polGroup.add(coreShield, gateRing);

  const dagNodes = [
    [-4.6, 1.8, 0, 'cyan'],
    [-4.6, 0.2, 0, 'accent'],
    [-4.6, -1.4, 0, 'accent'],
    [-2.0, 1.0, 0, 'violet'],
    [-2.0, -0.6, 0, 'green'],
  ].map(([x, y, z, col]) => {
    const n = ctx.box(1.3, 0.68, 0.9, col, { opacity: 0.82, emissive: 0.28 });
    n.position.set(x, y, z);
    polGroup.add(n);
    return n;
  });
  polGroup.add(
    ctx.line([[-3.9, 1.8, 0], [-2.65, 1.0, 0]], 'cyan', 0.8),
    ctx.line([[-3.9, 0.2, 0], [-2.65, 1.0, 0]], 'accent', 0.8),
    ctx.line([[-3.9, -1.4, 0], [-2.65, -0.6, 0]], 'accent', 0.8),
    ctx.line([[-1.35, 1.0, 0], [1.0, 0.2, 0]], 'green', 0.85),
  );

  // --- Mode 4: Ed25519 Seal + 5-Block SHA-256 Hash Chain ---
  const chainGroup = new THREE.Group();
  chainGroup.visible = mode === 'provenance-audit-chain';
  root.add(chainGroup);

  const edSeal = new THREE.Mesh(
    new THREE.TorusGeometry(0.95, 0.14, 12, 32),
    ctx.mat('green', { opacity: 0.86, emissive: 0.45 }),
  );
  edSeal.position.set(-4.6, 2.5, 0);
  chainGroup.add(edSeal);

  const chainBlocks = [];
  const chainLinks = [];
  for (let i = 0; i < 5; i++) {
    const x = (i - 2) * 2.25;
    const blk = ctx.box(1.45, 1.25, 1.25, 'green', { opacity: 0.84, emissive: 0.28 });
    blk.position.set(x, -0.2, 0);
    chainGroup.add(blk);
    chainBlocks.push(blk);
    if (i > 0) {
      const lnk = ctx.box(0.75, 0.18, 0.18, 'cyan', { opacity: 0.85, emissive: 0.35, edges: false });
      lnk.position.set(x - 1.125, -0.2, 0);
      chainGroup.add(lnk);
      chainLinks.push(lnk);
    }
  }

  return {
    root,
    rtkGroup,
    lenses,
    tokenBeam,
    ftsGroup,
    dbCyl,
    memCards,
    p2pWall,
    p2pNode,
    polGroup,
    coreShield,
    gateRing,
    dagNodes,
    chainGroup,
    edSeal,
    chainBlocks,
    chainLinks,
  };
}

function draw(view, from, to, k, ctx) {
  view.rtkGroup.visible = to.mode === 'rtk-token-packer';
  view.ftsGroup.visible = to.mode === 'fts5-failure-memory';
  view.polGroup.visible = to.mode === 'fourth-mode-policy';
  view.chainGroup.visible = to.mode === 'provenance-audit-chain';

  const clear = [
    'rtk-l0', 'rtk-l1', 'rtk-l2', 'rtk-beam',
    'fts-db', 'fts-wall', 'fts-p2p',
    'pol-dag', 'pol-gate', 'pol-core',
    'ed-lbl',
  ];
  for (const key of clear) ctx.label(key).show(false);
  for (let i = 0; i < 5; i++) {
    ctx.label(`mem-${i}`).show(false);
    ctx.label(`blk-${i}`).show(false);
  }

  if (to.mode === 'rtk-token-packer') {
    const xs = [-4.6, -1.0, 1.55, 4.4];
    const x0 = xs[from.stage ?? 0];
    const x1 = xs[to.stage ?? 0];
    const curTok = lerp(from.tokens ?? to.rawTokens, to.tokens ?? to.rawTokens, k);
    const ratio = clamp(curTok / Math.max(1, to.rawTokens), 0.12, 1.0);

    view.tokenBeam.position.set(lerp(x0, x1, k), 0.2, 0);
    view.tokenBeam.scale.set(1, ratio, ratio);
    ctx.paint(view.tokenBeam, to.stage === 3 ? 'green' : to.stage === 0 ? 'red' : 'accent', { opacity: 0.88, emissive: 0.35 });

    for (let i = 0; i < 3; i++) {
      view.lenses[i].rotation.x = k * Math.PI * 0.6 + i * 0.8;
    }
    ctx.label('rtk-l0').set('Lens 1 · ANSI/OSC', 'strip CWE-150', to.stage >= 1 ? 'good' : 'plain').at(-2.2, 2.55, 0).show();
    ctx.label('rtk-l1').set('Lens 2 · Log Collapse', 'max_keep dedup', to.stage >= 2 ? 'good' : 'plain').at(0.3, 2.55, 0).show();
    ctx.label('rtk-l2').set('Lens 3 · SHA-256 Skill', '>= 240 chars', to.stage >= 3 ? 'good' : 'plain').at(2.8, 2.55, 0).show();
    ctx.label('rtk-beam').set(`${Math.round(curTok).toLocaleString()} tok`, `saved ${to.savedPct.toFixed(0)}%`, to.stage === 3 ? 'good' : 'hot').at(view.tokenBeam.position.x, -1.75, 0).show();
    ctx.label('hdr').set('RTK Request Token Knife Compaction Pipeline', `${to.rawTokens.toLocaleString()} -> ${to.tokens.toLocaleString()} tokens (-${to.savedPct.toFixed(0)}%)`, 'title').at(0, 3.85, 0).show();
    return;
  }

  if (to.mode === 'fts5-failure-memory') {
    view.dbCyl.rotation.y = k * 0.9 + (to.stage || 0) * 0.5;
    view.p2pNode.rotation.y = k * Math.PI;
    ctx.paint(view.p2pWall, to.isP2p ? 'red' : 'amber', { opacity: to.isP2p ? 0.72 : 0.22, emissive: to.isP2p ? 0.5 : 0.1 });

    const recalled = new Set(to.recalledIds || []);
    const records = to.records || [];
    for (let i = 0; i < view.memCards.length; i++) {
      const r = records[i];
      const m = view.memCards[i];
      const hit = recalled.has(r.id);
      const xShift = to.isP2p ? -0.4 : hit ? 0.9 * k : 0;
      m.position.set(0.2 + xShift, 2.0 - i * 0.95, 0);
      ctx.paint(m, to.isP2p && r.ownerOnly ? 'red' : hit ? 'green' : 'surface-2', { opacity: hit ? 0.9 : 0.42, emissive: hit ? 0.35 : 0.08 });
      ctx.label(`mem-${i}`).set(`${r.id} (${r.os})`, `H=${r.hybrid.toFixed(2)} · ${to.isP2p && r.ownerOnly ? 'BLOCKED' : hit ? 'RECALLED' : 'stored'}`, to.isP2p && r.ownerOnly ? 'bad' : hit ? 'good' : 'plain').at(m.position.x, m.position.y + 0.46, 0.5).show();
    }
    ctx.label('fts-db').set('SQLite WAL + FTS5', 'bm25() + 64-D cosine', 'hot').at(-3.6, 1.85, 0).show();
    ctx.label('fts-wall').set('Non-Export Wall', to.isP2p ? 'p2p-ai BLOCKED (AC-4)' : 'owner-local active', to.isP2p ? 'bad' : 'good').at(3.2, 3.05, 0).show();
    ctx.label('fts-p2p').set('Remote Peer', to.isP2p ? '0 records exported' : 'idle', 'packet').at(5.0, 1.25, 0).show();
    ctx.label('hdr').set('SQLite FTS5 Hybrid Recall & Owner Failure Memory', to.isP2p ? 'is_p2p_profile = true -> HARD NON-EXPORT' : `query: ${to.sanitized}`, 'title').at(0, 3.9, 0).show();
    return;
  }

  if (to.mode === 'fourth-mode-policy') {
    view.coreShield.rotation.y = k * Math.PI * 0.9;
    view.gateRing.rotation.z = k * Math.PI * 0.5 + (to.stage || 0) * 0.4;
    const lockedAlert = to.stage === 3;
    ctx.paint(view.coreShield, 'red', { opacity: lockedAlert ? 0.95 : 0.72, emissive: lockedAlert ? 0.65 : 0.3 });
    ctx.paint(view.gateRing, to.profile.egress === 'Blocked' ? 'green' : 'amber', { opacity: 0.82, emissive: 0.32 });

    for (let i = 0; i < view.dagNodes.length; i++) {
      const n = view.dagNodes[i];
      const lit = (i < 3) || (i === 3 && to.dualPass) || (i === 4 && to.ledgerPromoted > 0);
      ctx.paint(n, i === 4 && lit ? 'green' : i === 3 && lit ? 'violet' : lit ? 'accent' : 'surface-2', { opacity: lit ? 0.88 : 0.32, emissive: lit ? 0.35 : 0 });
    }
    ctx.label('pol-dag').set('Cogentic CG-01 DAG', to.dualPass ? 'Dual Verify PASS -> cgl_ ledger' : '3 Prover Attempts', to.dualPass ? 'good' : 'hot').at(-3.3, 2.75, 0).show();
    ctx.label('pol-gate').set(`Profile: ${to.profile.label}`, `egress=${to.profile.egress} · shell=${to.profile.shell}`, 'warn').at(3.1, 2.95, 0).show();
    ctx.label('pol-core').set('immutable_core', lockedAlert ? 'BlockedLockedCore!' : 'configurable = false', 'bad').at(3.1, -1.55, 0).show();
    ctx.label('hdr').set('Cogentic Proof Consensus & Fourth Mode Safeguards', `profile=${to.profile.id} · chained nxguard_ receipts`, 'title').at(0, 3.9, 0).show();
    return;
  }

  // Mode 4: `provenance-audit-chain`
  view.edSeal.rotation.y = k * Math.PI * 1.4;
  ctx.label('ed-lbl').set('ring Ed25519 Seal', 'nexus-synthetic-mark/1 · 0600 key', 'good').at(-4.6, 3.85, 0).show();

  const chain = to.chain || [];
  for (let i = 0; i < view.chainBlocks.length; i++) {
    const blk = view.chainBlocks[i];
    const e = chain[i];
    const vis = i < to.visibleCount;
    blk.visible = vis;
    if (vis && e) {
      const col = e.tampered ? 'red' : e.broken && to.verifyRun ? 'amber' : e.seq === 4 ? 'violet' : 'green';
      ctx.paint(blk, col, { opacity: 0.88, emissive: e.tampered ? 0.55 : 0.25 });
      blk.rotation.y = e.tampered ? Math.sin(k * Math.PI * 4) * 0.25 : 0;
      const status = e.tampered ? 'TAMPERED!' : e.broken && to.verifyRun ? 'LINK BROKEN' : e.hash.slice(0, 8);
      ctx.label(`blk-${i}`).set(`seq #${e.seq} · ${e.action}`, status, e.tampered || (e.broken && to.verifyRun) ? 'bad' : 'good').at(blk.position.x, 1.05, 0).show();
    }
    if (i > 0) {
      const lnk = view.chainLinks[i - 1];
      lnk.visible = vis;
      if (vis && e) {
        const brokenLink = e.broken && to.verifyRun;
        ctx.paint(lnk, brokenLink ? 'red' : 'cyan', { opacity: brokenLink ? 0.9 : 0.78, emissive: brokenLink ? 0.5 : 0.25 });
      }
    }
  }
  ctx.label('hdr').set('Ed25519 Media Provenance & SHA-256 audit.jsonl Chain', to.verifyRun ? (to.brokenAt ? `ALARM: broken_at = Some(${to.brokenAt})` : 'ChainCheck { ok: true, broken_at: None }') : 'Appending canonical JSON entries across 5 MiB rotations', 'title').at(0, 4.15, 0).show();
}

function panel(to) {
  if (to.mode === 'rtk-token-packer') {
    return [
      {
        title: 'RtkCompactionReport Telemetry',
        kv: [
          ['original tokens', to.rawTokens.toLocaleString()],
          ['compacted tokens', to.tokens.toLocaleString(), to.stage === 3 ? 'good' : 'hot'],
          ['tokens saved', `${(to.rawTokens - to.tokens).toLocaleString()} (${to.savedPct.toFixed(1)}%)`, 'good'],
          ['ANSI / ctrl stripped', String(to.ansiStripped)],
          ['lines collapsed', String(to.linesCollapsed)],
          ['skill blocks deduped', `${to.blocksDeduped} (>= 240 chars)`],
        ],
      },
      {
        title: 'Context Window Reduction',
        meter: {
          label: 'Remaining vs saved tokens',
          total: to.rawTokens,
          parts: [
            { value: to.tokens, cls: to.stage === 3 ? 'ok' : 'accent' },
            { value: to.rawTokens - to.tokens, cls: 'dim' },
          ],
          left: `Kept ${to.tokens.toLocaleString()} tok`,
          right: `Saved ${(to.rawTokens - to.tokens).toLocaleString()} tok`,
        },
      },
      {
        title: 'Compaction Trace',
        log: to.log,
      },
      {
        title: 'RTK & .umf Slicing Rules',
        formula: [
          'Lens 1: strip ESC[..CSI, ESC]..OSC, C0 controls, \\r spinners',
          'Lens 2: collapse consecutive duplicates > max_keep',
          'Lens 3: SHA-256 dedup blocks >= RTK_MIN_DEDUP_CHARS (240)',
          '.umf §5.2: Diffusion/Video DiT -> full-component offload only',
        ].join('\n'),
      },
    ];
  }

  if (to.mode === 'fts5-failure-memory') {
    return [
      {
        title: 'NexusStore & Failure Memory Telemetry',
        kv: [
          ['active profile', to.isP2p ? 'p2p-ai (NON-EXPORT)' : 'owner-local', to.isP2p ? 'bad' : 'good'],
          ['FTS5 query', to.sanitized],
          ['embedding dims', 'DEFAULT_EMBEDDING_DIMS = 64 (float32 BLOB)'],
          ['OS allow-list', 'universal | linux | windows | macos'],
          ['query limit', 'MAX_FAILURE_MEMORY_QUERY_LIMIT = 128'],
        ],
      },
      {
        title: 'Ranked Hybrid Recall Table',
        table: {
          head: ['id', 'os', 'bm25', 'cos', 'hybrid'],
          rows: (to.records || []).map((r) => ({
            cells: [r.id, r.os, r.bm25.toFixed(2), r.cos.toFixed(2), r.hybrid.toFixed(2)],
            cls: to.isP2p && r.ownerOnly ? 'bad' : (to.recalledIds || []).includes(r.id) ? 'good' : 'dim',
          })),
        },
      },
      {
        title: 'Store Audit Log',
        log: to.log,
      },
      {
        title: 'Hybrid Fusion & Isolation Law',
        formula: [
          'Score(d) = w_bm25 · norm(BM25(d, q)) + w_cos · cos(e_d, e_q)',
          'AC-4:  if is_p2p_profile => recall() = [] && record() = Err',
          'CWE-89: sanitize_fts5_query(q) + rusqlite::params!(?1, ?2)',
        ].join('\n'),
      },
    ];
  }

  if (to.mode === 'fourth-mode-policy') {
    return [
      {
        title: 'Cogentic & Safeguards Control Plane',
        kv: [
          ['Cogentic round', `${to.cogRound} / 64 (<= 16 attempts/round)`],
          ['dual verification', to.dualPass ? 'individual && cross_draft PASS' : 'running', to.dualPass ? 'good' : 'hot'],
          ['verified ledger', `${to.ledgerPromoted} lemma (cgl_7a4e19b2)`],
          ['safeguard profile', `${to.profile.label} (${to.profile.id})`, 'hot'],
          ['immutable_core', 'BlockedLockedCore (configurable=false)', 'bad'],
        ],
      },
      {
        title: 'Safeguard Action Decisions',
        table: {
          head: ['action', 'category', 'decision'],
          rows: (to.actions || []).map((a) => ({
            cells: [a.label, a.cat, a.decision],
            cls: a.decision === 'BlockedLockedCore' || a.decision === 'Blocked' ? 'bad' : a.decision === 'RequiresConfirmation' || a.decision === 'AllowedWithAudit' ? 'warn' : 'good',
          })),
        },
      },
      {
        title: 'Governance Event Log',
        log: to.log,
      },
      {
        title: 'Consensus & Shared-Trunk Law',
        formula: [
          'CG-01 Accept := individual_pass && cross_draft_accept',
          'Guard Receipt:  nxguard_i = H(prev_receipt_id || seq || decision)',
          '4th Mode RAM:   RAM(B_core) + M·RAM(B_slice - B_core) + M·16 MiB',
        ].join('\n'),
      },
    ];
  }

  // Mode 4: `provenance-audit-chain`
  return [
    {
      title: 'Provenance & audit.jsonl Chain Telemetry',
      kv: [
        ['provenance schema', 'nexus-synthetic-mark/1 (EU AI Act Art. 50)'],
        ['media signature', 'ring Ed25519 · SignatureStatus::Valid', 'good'],
        ['rotation policy', '5 MiB (AUDIT_ROTATE_BYTES) · 5 archives'],
        ['tamper injection', to.tamperStep > 0 ? `Entry #${to.tamperStep} modified` : 'none (clean)', to.tamperStep > 0 ? 'bad' : 'good'],
        ['verify_chain()', to.verifyRun ? (to.brokenAt ? `FAIL @ seq ${to.brokenAt}` : 'PASS (ok: true)') : 'pending', to.verifyRun ? (to.brokenAt ? 'bad' : 'good') : 'warn'],
      ],
    },
    {
      title: 'Hash-Chained audit.jsonl Entries',
      table: {
        head: ['seq', 'action', 'prev[..8]', 'hash[..8]'],
        rows: (to.chain || []).slice(0, to.visibleCount).map((e) => ({
          cells: [String(e.seq), e.action, e.prev.slice(0, 8), e.hash.slice(0, 8)],
          cls: e.tampered || (e.broken && to.verifyRun) ? 'bad' : 'good',
        })),
      },
    },
    {
      title: 'Verification Log',
      log: to.log,
    },
    {
      title: 'Cryptographic Integrity Equations',
      formula: [
        'MarkSig = Ed25519_Sign(sk, canonical_bytes(mark \\ signature))',
        'prev_1  = GENESIS_HASH,   prev_i = SHA256(canonical_json(e_{i-1}))',
        'AU-8:     ts_i = max(now_ms, ts_{i-1})  (monotonic clock)',
      ].join('\n'),
    },
  ];
}

export default {
  title: 'RTK Token Packer, FTS5 Failure Memory, Safeguards & Audit Chain',
  camera: { pos: [0.4, 4.1, 13.6], target: [0.2, 0.2, 0], fov: 39 },
  legend: [
    ['green', 'Compacted / Recalled / Valid signature & chain'],
    ['cyan', 'Lens / SQLite FTS5 / Hash link'],
    ['violet', 'SHA-256 dedup / Cross-draft verify / Rotation'],
    ['amber', 'ANSI strip / Confirmation / Broken downstream'],
    ['red', 'Non-export wall / BlockedLockedCore / Tampered'],
  ],
  modes: {
    label: 'Pipeline Subsystem',
    value: 'rtk-token-packer',
    options: [
      { id: 'rtk-token-packer', label: '1 · RTK Request Token Knife (nexus-packer)' },
      { id: 'fts5-failure-memory', label: '2 · SQLite FTS5 & Failure Memory (nexus-store)' },
      { id: 'fourth-mode-policy', label: '3 · Cogentic DAG & Fourth Mode Safeguards' },
      { id: 'provenance-audit-chain', label: '4 · Ed25519 Provenance & SHA-256 Audit Chain' },
    ],
  },
  params: [
    { id: 'noisePct', label: 'RTK Transcript Noise', min: 20, max: 90, step: 10, value: 70, unit: '%' },
    {
      id: 'profileIdx',
      label: 'Safeguard Profile',
      min: 1,
      max: 4,
      step: 1,
      value: 1,
      format: (v) => PROFILES[clamp(Math.round(v), 1, 4) - 1].label,
    },
    {
      id: 'tamperStep',
      label: 'Audit Tamper Entry',
      min: 0,
      max: 5,
      step: 1,
      value: 0,
      format: (v) => (v === 0 ? 'Clean' : `Seq #${v}`),
    },
  ],
  simulate,
  build,
  draw,
  panel,
};
