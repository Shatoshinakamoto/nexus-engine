/**
 * File: deprecated/desktop-electron/src/lib/toolkits.js
 * Purpose: Offline-first + GitHub-attached Multi-Runtime MCP Toolkit registry
 *          (npx, uvx, uv, npm, python, node, docker, go, rust, binary) and
 *          Custom & Community Quorum designer helpers for NEXUS Command Center.
 * Security:
 *   - CWE-78: Rejects shell metacharacters in toolkit command & args; never spawns shells.
 *   - CWE-918: Restricts GitHub registry URLs strictly to https://raw.githubusercontent.com.
 *   - CWE-200: Scrubs secret env values when building Gateway or public PR exports.
 */

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ALLOWED_RUNTIMES = new Set(['npx', 'uvx', 'uv', 'npm', 'python', 'node', 'docker', 'go', 'rust', 'binary']);
const ALLOWED_SIDE_EFFECTS = new Set(['readonly', 'write', 'destructive']);
const ALLOWED_VOTING_RULES = new Set([
  'majority',
  'supermajority',
  'unanimous',
  'weighted_consensus',
  'arbiter_veto',
  'parallel_sweep',
]);
const SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const SAFE_ENV_KEY_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
const SHELL_META_RE = /[;|&`$\r\n\0<>]/;
const SECRET_LEAK_RE = /(sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|AIza[0-9A-Za-z_-]{20,}|Bearer\s+[a-zA-Z0-9._-]{16,}|xox[baprs]-[a-zA-Z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const ALLOWED_RAW_HOSTS = new Set(['raw.githubusercontent.com']);

function validateGitHubSegment(raw, pattern, label) {
  const val = String(raw || '').trim();
  if (!val || val.includes('..') || !pattern.test(val)) {
    throw new Error(`Security violation (CWE-20/CWE-918): invalid GitHub ${label} '${raw}'`);
  }
  return val;
}

function resolveDefaultRegistryDir() {
  const candidates = [
    path.resolve(__dirname, '../../../../registry'),
    path.resolve(process.cwd(), 'registry'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'mcp-toolkits.json'))) return dir;
  }
  return candidates[0];
}

function assertGitHubRawRegistryUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    throw new Error(`Malformed GitHub registry URL: ${String(rawUrl)}`);
  }
  if (parsed.protocol !== 'https:' || !ALLOWED_RAW_HOSTS.has(parsed.hostname)) {
    throw new Error(`CWE-918: Registry host '${parsed.hostname}' is not allow-listed (only raw.githubusercontent.com allowed)`);
  }
  if (!parsed.pathname.endsWith('.json')) {
    throw new Error('Registry URL must point to a .json manifest');
  }
  return parsed.toString();
}

function validateToolkit(raw) {
  if (!raw || typeof raw !== 'object') throw new Error('Toolkit must be an object');
  const id = String(raw.id || '').trim().toLowerCase();
  if (!SAFE_SLUG_RE.test(id)) {
    throw new Error(`Invalid toolkit id '${id}' (expected lowercase ^[a-z0-9][a-z0-9_-]{1,63}$)`);
  }
  const name = String(raw.name || '').trim();
  if (!name || name.length > 120) throw new Error('Toolkit name must be 1..120 characters');

  const runtime = String(raw.runtime || '').trim().toLowerCase();
  if (!ALLOWED_RUNTIMES.has(runtime)) throw new Error(`Unsupported MCP runtime '${runtime}'`);

  const command = String(raw.command || '').trim();
  if (!command || command.length > 512 || SHELL_META_RE.test(command)) {
    throw new Error('Unsafe or empty MCP command (shell metacharacters forbidden)');
  }

  const rawArgs = Array.isArray(raw.args)
    ? raw.args
    : typeof raw.args === 'string'
    ? raw.args.split(/\s+/).filter(Boolean)
    : [];
  const args = rawArgs.map((a) => String(a));
  if (args.length > 32 || args.some((a) => a.length > 512 || SHELL_META_RE.test(a))) {
    throw new Error('Unsafe or excessive MCP arguments (shell metacharacters forbidden)');
  }

  const sideEffect = String(raw.default_side_effect_level || 'readonly').trim().toLowerCase();
  if (!ALLOWED_SIDE_EFFECTS.has(sideEffect)) {
    throw new Error(`Invalid default_side_effect_level '${sideEffect}'`);
  }

  const env = {};
  if (raw.env && typeof raw.env === 'object' && !Array.isArray(raw.env)) {
    for (const [k, v] of Object.entries(raw.env)) {
      if (!SAFE_ENV_KEY_RE.test(k)) throw new Error(`Invalid env key '${k}'`);
      env[k] = String(v ?? '');
    }
  }

  const envKeys = Array.isArray(raw.env_keys)
    ? raw.env_keys
        .filter((ek) => ek && typeof ek === 'object' && SAFE_ENV_KEY_RE.test(String(ek.key || '')))
        .map((ek) => ({
          key: String(ek.key).trim(),
          required: Boolean(ek.required),
          description: String(ek.description || '').slice(0, 200),
        }))
    : [];
  for (const k of Object.keys(env)) {
    if (!envKeys.some((e) => e.key === k)) {
      envKeys.push({ key: k, required: false, description: 'Operator supplied environment variable' });
    }
  }

  const sampleTools = Array.isArray(raw.sample_tools) && raw.sample_tools.length > 0
    ? raw.sample_tools.slice(0, 32).map((t) => ({
        name: String(t.name || `${id}_call`).slice(0, 64),
        side_effect_level: ALLOWED_SIDE_EFFECTS.has(t.side_effect_level) ? t.side_effect_level : sideEffect,
        capability_tags: String(t.capability_tags || `${runtime},${id}`).slice(0, 120),
        description: String(t.description || `${name} MCP tool`).slice(0, 240),
      }))
    : [{
        name: `${id.replace(/-/g, '_')}_call`,
        side_effect_level: sideEffect,
        capability_tags: `${runtime},${id},mcp`,
        description: String(raw.description || `${name} MCP tool`).slice(0, 240),
      }];

  return {
    id,
    name,
    runtime,
    category: String(raw.category || 'custom').slice(0, 64),
    package_or_repo: String(raw.package_or_repo || command).slice(0, 200),
    homepage: String(raw.homepage || 'https://github.com/Shatoshinakamoto/nexus-engine').slice(0, 240),
    transport: raw.transport === 'sse' ? 'sse' : 'stdio',
    command,
    args,
    ...(Object.keys(env).length > 0 ? { env } : {}),
    env_keys: envKeys,
    default_side_effect_level: sideEffect,
    description: String(raw.description || `${name} (${runtime})`).slice(0, 400),
    popularity_tier: String(raw.popularity_tier || 'custom'),
    sample_tools: sampleTools,
    is_custom: raw.is_custom !== false,
  };
}

function buildGatewayConfigSnippet(toolkits) {
  const servers = [];
  const mcpServers = {};
  for (const tk of toolkits || []) {
    const scrubbedEnv = {};
    for (const k of Object.keys(tk.env || {})) scrubbedEnv[k] = `<SET_${k}_IN_ENV>`;
    for (const ek of tk.env_keys || []) {
      if (!Object.hasOwn(scrubbedEnv, ek.key)) scrubbedEnv[ek.key] = `<SET_${ek.key}_IN_ENV>`;
    }
    const envBlock = Object.keys(scrubbedEnv).length > 0 ? { env: scrubbedEnv } : {};
    servers.push({ name: tk.id, options: { type: tk.transport || 'stdio', command: tk.command, args: tk.args || [], ...envBlock } });
    mcpServers[tk.id] = { command: tk.command, args: tk.args || [], ...envBlock };
  }
  return { NEXUS_MCP_SERVERS: servers, mcpServers };
}

function buildPublicRegistryExport(repoToolkits, userToolkits) {
  const byId = new Map();
  for (const tk of [...(repoToolkits || []), ...(userToolkits || [])]) {
    const scrubbed = { ...tk };
    delete scrubbed.env;
    delete scrubbed.is_custom;
    if (SECRET_LEAK_RE.test(JSON.stringify(scrubbed))) {
      throw new Error(`Secret pattern detected in '${scrubbed.id}' export; blocked`);
    }
    byId.set(scrubbed.id, scrubbed);
  }
  const merged = Array.from(byId.values());
  return {
    schema_version: '1.0',
    catalog_id: 'nexus-engine-public-mcp-toolkits',
    repo: 'Shatoshinakamoto/nexus-engine',
    raw_url: 'https://raw.githubusercontent.com/Shatoshinakamoto/nexus-engine/main/registry/mcp-toolkits.json',
    count: merged.length,
    toolkits: merged,
  };
}

function validateQuorum(raw) {
  if (!raw || typeof raw !== 'object') throw new Error('Quorum must be an object');
  const id = String(raw.id || '').trim().toLowerCase();
  if (!SAFE_SLUG_RE.test(id)) {
    throw new Error(`Invalid quorum id '${id}' (expected lowercase ^[a-z0-9][a-z0-9_-]{1,63}$)`);
  }
  const name = String(raw.name || '').trim();
  if (!name || name.length > 100) throw new Error('Quorum name must be 1..100 characters');

  const votingRule = String(raw.voting_rule || 'arbiter_veto').trim();
  if (!ALLOWED_VOTING_RULES.has(votingRule)) {
    throw new Error(`Unsupported voting_rule '${votingRule}'`);
  }
  const passThreshold = Math.max(0.1, Math.min(1.0, Number(raw.pass_threshold ?? 0.7)));
  const rawMembers = Array.isArray(raw.members) ? raw.members : [];
  if (rawMembers.length === 0 || rawMembers.length > 32) {
    throw new Error('Quorum must contain 1..32 role seats');
  }

  const members = rawMembers.map((m, idx) => {
    const mid = String(m.id || `seat_${idx + 1}`).trim();
    return {
      id: mid,
      role_name: String(m.role_name || `Seat ${idx + 1}`).trim().slice(0, 80),
      archetype: String(m.archetype || 'specialist').trim().slice(0, 40),
      slice_size_b_hint: Math.max(0.25, Math.min(64, Number(m.slice_size_b_hint ?? 1.0))),
      weight: Math.max(0.1, Math.min(10, Number(m.weight ?? 1.0))),
      has_veto: Boolean(m.has_veto),
      temperature_bias: Math.max(0, Math.min(2, Number(m.temperature_bias ?? 0.15))),
      instructions: String(m.instructions || 'Inspect candidate slice').slice(0, 320),
    };
  });

  return {
    id,
    name,
    author: String(raw.author || 'desktop-operator').slice(0, 80),
    version: String(raw.version || '1.0.0').slice(0, 24),
    is_builtin: raw.is_builtin === true,
    is_community: raw.is_community !== false,
    description: String(raw.description || `${name} quorum`).slice(0, 400),
    voting_rule: votingRule,
    pass_threshold: passThreshold,
    min_concurrency_m: Math.max(1, Number(raw.min_concurrency_m || members.length)),
    default_slice_size_b: Number(raw.default_slice_size_b || members[0].slice_size_b_hint || 1.0),
    safeguard_profile_hint: raw.safeguard_profile_hint ? String(raw.safeguard_profile_hint) : null,
    tags: Array.isArray(raw.tags) ? raw.tags.map((t) => String(t).slice(0, 40)).slice(0, 12) : ['custom'],
    members,
  };
}

function evaluateQuorumOffline(def, prompt = 'Verify repository patch', candidateScores = null) {
  const hash = crypto.createHash('sha256').update(`NEXUS_QUORUM:${def.id}:${prompt}`).digest('hex');
  const risk = /unsafe|rm -rf|drop table|veto/i.test(prompt);
  let totalW = 0;
  let weightedSum = 0;
  let seatsPassed = 0;
  let vetoBy = null;

  const outcomes = def.members.map((m, idx) => {
    const hasOverride = candidateScores && typeof candidateScores[m.id] === 'number' && Number.isFinite(candidateScores[m.id]);
    const score = hasOverride
      ? Math.max(0, Math.min(1, candidateScores[m.id]))
      : risk && (m.has_veto || m.archetype === 'verifier' || m.archetype === 'critic')
      ? 0.31
      : Math.max(0.52, Math.min(0.98, 0.78 + (((hash.charCodeAt(idx % 12) + idx * 5) % 18) / 100) - m.temperature_bias * 0.08));
    const ok = score >= 0.5;
    const vetoed = m.has_veto && score < 0.5;
    if (vetoed && !vetoBy) vetoBy = m.id;
    if (ok) seatsPassed += 1;
    weightedSum += m.weight * (ok ? score : score * 0.5);
    totalW += m.weight;
    return { member_id: m.id, role_name: m.role_name, archetype: m.archetype, weight: m.weight, has_veto: m.has_veto, support_score: Number(score.toFixed(3)), vetoed };
  });

  const weightedRatio = totalW > 0 ? Math.min(1, weightedSum / totalW) : 0;
  const seatRatio = seatsPassed / Math.max(1, outcomes.length);
  const ratio = def.voting_rule === 'weighted_consensus' || def.voting_rule === 'arbiter_veto' ? weightedRatio : seatRatio;
  const threshold = def.voting_rule === 'unanimous' ? 1.0 : def.voting_rule === 'majority' || def.voting_rule === 'parallel_sweep' ? Math.max(0.5, def.pass_threshold) : def.pass_threshold;
  const approved = vetoBy === null && ratio + 1e-9 >= threshold;
  return {
    quorum_id: def.id,
    quorum_name: def.name,
    voting_rule: def.voting_rule,
    approved,
    pass_ratio: Number(ratio.toFixed(3)),
    pass_threshold: threshold,
    veto_triggered_by: vetoBy,
    receipt_id: `nxquorum_${hash.slice(0, 32)}`,
    member_outcomes: outcomes,
  };
}

function buildQuorumPublishPackage({ quorum, authorHandle, notes, targetRepo, targetBranch }) {
  const cleanRepo = validateGitHubSegment(targetRepo || 'Shatoshinakamoto/nexus-engine', /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/, 'repository slug');
  const cleanBranch = validateGitHubSegment(targetBranch || 'main', /^[a-zA-Z0-9_.-]{1,64}$/, 'branch');
  const author = String(authorHandle || quorum.author || '@community-builder').trim().slice(0, 80);
  const cleanNotes = String(notes || '').trim().slice(0, 1200);
  const def = validateQuorum({ ...quorum, author, is_builtin: false, is_community: true });
  const serialized = JSON.stringify(def, null, 2);
  if (SECRET_LEAK_RE.test(serialized) || SECRET_LEAK_RE.test(cleanNotes)) {
    throw new Error('Security violation (CWE-798): secret pattern detected; community quorum publish blocked');
  }
  const sim = evaluateQuorumOffline(def, `Community preflight check for ${def.id}`);
  const sha256 = crypto.createHash('sha256').update(serialized).digest('hex');
  const bundleObj = {
    schema_version: '1.0',
    kind: 'nexus-community-quorum-bundle',
    repo: cleanRepo,
    branch: cleanBranch,
    published_at_utc: new Date().toISOString(),
    verification_receipt_id: sim.receipt_id,
    quorum: def,
  };
  const bundleJson = JSON.stringify(bundleObj, null, 2) + '\n';
  const submissionMarkdown = [
    `### Community Quorum Submission: ${def.name} (\`${def.id}\`)`,
    '',
    `- **Author**: ${author}`,
    `- **Voting Rule**: \`${def.voting_rule}\` (>= ${Math.round(def.pass_threshold * 100)}%)`,
    `- **Seats**: \`${def.members.length}\` · **SHA-256**: \`${sha256}\` · **Receipt**: \`${sim.receipt_id}\``,
    cleanNotes ? `\n**Notes:**\n${cleanNotes}\n` : '',
    '```json',
    serialized,
    '```',
  ]
    .filter(Boolean)
    .join('\n');
  const githubIssueUrl = `https://github.com/${cleanRepo}/issues/new?title=${encodeURIComponent(`[Community Quorum] ${def.name} (${def.id})`)}&labels=community-quorum&body=${encodeURIComponent(submissionMarkdown.slice(0, 4800))}`;
  const githubForkEditUrl = `https://github.com/${cleanRepo}/edit/${cleanBranch}/registry/community-quorums.json`;
  return {
    ok: true,
    kind: 'quorum',
    quorum: def,
    sha256,
    verification_receipt_id: sim.receipt_id,
    bundleJson,
    submissionMarkdown,
    githubIssueUrl,
    githubForkEditUrl,
  };
}

function buildToolkitPublishPackage({ toolkit, authorHandle, notes, targetRepo, targetBranch }) {
  const cleanRepo = validateGitHubSegment(targetRepo || 'Shatoshinakamoto/nexus-engine', /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/, 'repository slug');
  const cleanBranch = validateGitHubSegment(targetBranch || 'main', /^[a-zA-Z0-9_.-]{1,64}$/, 'branch');
  const author = String(authorHandle || '@community-builder').trim().slice(0, 80);
  const cleanNotes = String(notes || '').trim().slice(0, 1200);
  const cleanTk = validateToolkit({ ...toolkit, is_custom: false });
  const exportTk = { ...cleanTk };
  delete exportTk.env;
  delete exportTk.is_custom;
  const serialized = JSON.stringify(exportTk, null, 2);
  if (SECRET_LEAK_RE.test(serialized) || SECRET_LEAK_RE.test(cleanNotes)) {
    throw new Error('Security violation (CWE-798): secret pattern detected in MCP toolkit export');
  }
  const sha256 = crypto.createHash('sha256').update(serialized).digest('hex');
  const bundleObj = {
    schema_version: '1.0',
    kind: 'nexus-public-mcp-toolkit-bundle',
    repo: cleanRepo,
    author,
    published_at_utc: new Date().toISOString(),
    toolkit: exportTk,
  };
  const bundleJson = JSON.stringify(bundleObj, null, 2) + '\n';
  const submissionMarkdown = [
    `### Public MCP Toolkit Submission: ${exportTk.name} (\`${exportTk.id}\`)`,
    '',
    `- **Contributor**: ${author}`,
    `- **Runtime**: \`${exportTk.runtime}\` · **Command**: \`${exportTk.command} ${exportTk.args.join(' ')}\``,
    `- **SHA-256**: \`${sha256}\``,
    cleanNotes ? `\n**Notes:**\n${cleanNotes}\n` : '',
    '```json',
    serialized,
    '```',
  ]
    .filter(Boolean)
    .join('\n');
  const githubIssueUrl = `https://github.com/${cleanRepo}/issues/new?title=${encodeURIComponent(`[MCP Toolkit] ${exportTk.name} (${exportTk.id})`)}&labels=mcp-toolkit&body=${encodeURIComponent(submissionMarkdown.slice(0, 4800))}`;
  return {
    ok: true,
    kind: 'toolkit',
    toolkit: exportTk,
    sha256,
    bundleJson,
    submissionMarkdown,
    githubIssueUrl,
  };
}

function createToolkitStore(opts = {}) {
  const regDir = opts.registryDir || resolveDefaultRegistryDir();
  const userToolkits = [];
  const customQuorums = [];
  const syncedToolkits = [];
  const syncedQuorums = [];

  const readPublicToolkits = () => {
    const file = path.join(regDir, 'mcp-toolkits.json');
    const base = fs.existsSync(file)
      ? (JSON.parse(fs.readFileSync(file, 'utf8')).toolkits || []).map((t) => validateToolkit({ ...t, is_custom: false }))
      : [];
    const byId = new Map(base.map((t) => [t.id, t]));
    for (const s of syncedToolkits) byId.set(s.id, s);
    return Array.from(byId.values());
  };

  const readQuorums = () => {
    const file = path.join(regDir, 'community-quorums.json');
    const base = fs.existsSync(file)
      ? (JSON.parse(fs.readFileSync(file, 'utf8')).quorums || []).map((q) => validateQuorum(q))
      : [];
    const byId = new Map(base.map((q) => [q.id, q]));
    for (const sq of syncedQuorums) {
      if (!byId.get(sq.id)?.is_builtin) byId.set(sq.id, sq);
    }
    for (const cq of customQuorums) {
      if (!byId.get(cq.id)?.is_builtin) byId.set(cq.id, cq);
    }
    return Array.from(byId.values());
  };

  return {
    handleToolkitsAction(payload = {}) {
      try {
        const action = String(payload.action || 'list');
        if (action === 'list') {
          const pub = readPublicToolkits();
          return {
            ok: true,
            publicToolkits: pub,
            userToolkits: [...userToolkits],
            gatewayExport: buildGatewayConfigSnippet(userToolkits),
          };
        }
        if (action === 'add') {
          const entry = validateToolkit({ ...payload.toolkit, is_custom: true });
          const idx = userToolkits.findIndex((u) => u.id === entry.id);
          if (idx >= 0) userToolkits[idx] = entry;
          else userToolkits.push(entry);
          return { ok: true, toolkit: entry, userToolkits: [...userToolkits], gatewayExport: buildGatewayConfigSnippet(userToolkits) };
        }
        if (action === 'import') {
          const parsed = typeof payload.payload === 'string' ? JSON.parse(payload.payload) : payload.payload;
          if (!parsed || typeof parsed !== 'object') throw new Error('Expected .nxmcp.json or toolkit object/array');
          const list = parsed.kind === 'nexus-public-mcp-toolkit-bundle' && parsed.toolkit
            ? [parsed.toolkit]
            : Array.isArray(parsed.toolkits)
            ? parsed.toolkits
            : Array.isArray(parsed)
            ? parsed
            : [parsed];
          if (list.length === 0 || list.length > 32) throw new Error('Expected 1..32 MCP toolkits in bundle');
          const imported = [];
          for (const raw of list) {
            if (SECRET_LEAK_RE.test(JSON.stringify(raw))) {
              throw new Error('Security violation (CWE-798): secret pattern detected in imported toolkit');
            }
            const entry = validateToolkit({ ...raw, is_custom: true });
            const idx = userToolkits.findIndex((u) => u.id === entry.id);
            if (idx >= 0) userToolkits[idx] = entry;
            else userToolkits.push(entry);
            imported.push(entry);
          }
          return { ok: true, count: imported.length, imported, userToolkits: [...userToolkits], gatewayExport: buildGatewayConfigSnippet(userToolkits) };
        }
        if (action === 'publish') {
          return buildToolkitPublishPackage({
            toolkit: payload.toolkit,
            authorHandle: payload.authorHandle,
            notes: payload.notes,
            targetRepo: payload.targetRepo,
            targetBranch: payload.targetBranch,
          });
        }
        if (action === 'delete') {
          const id = String(payload.id || '').trim();
          const before = userToolkits.length;
          const remaining = userToolkits.filter((u) => u.id !== id);
          userToolkits.length = 0;
          userToolkits.push(...remaining);
          return { ok: remaining.length < before, deleted: id, userToolkits: [...userToolkits], gatewayExport: buildGatewayConfigSnippet(userToolkits) };
        }
        if (action === 'generatePublic') {
          const doc = buildPublicRegistryExport(readPublicToolkits(), userToolkits);
          return { ok: true, document: doc, jsonText: JSON.stringify(doc, null, 2) };
        }
        if (action === 'verifyRawUrl') {
          return { ok: true, url: assertGitHubRawRegistryUrl(payload.url) };
        }
        if (action === 'syncGitHub') {
          const repo = validateGitHubSegment(payload.repo || 'Shatoshinakamoto/nexus-engine', /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/, 'repository slug');
          const branch = validateGitHubSegment(payload.branch || 'main', /^[a-zA-Z0-9_.-]{1,64}$/, 'branch');
          const rawUrl = assertGitHubRawRegistryUrl(`https://raw.githubusercontent.com/${repo}/${branch}/registry/mcp-toolkits.json`);
          return fetch(rawUrl, { headers: { accept: 'application/json' }, redirect: 'error' })
            .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
            .then((doc) => {
              const arr = Array.isArray(doc.toolkits) ? doc.toolkits : [];
              syncedToolkits.length = 0;
              arr.forEach((item) => {
                try {
                  syncedToolkits.push(validateToolkit({ ...item, is_custom: false }));
                } catch {
                  // skip invalid remote item
                }
              });
              return { ok: true, count: syncedToolkits.length, url: rawUrl, publicToolkits: readPublicToolkits() };
            })
            .catch((e) => ({ ok: false, error: e instanceof Error ? e.message : String(e) }));
        }
        return { ok: false, error: `Unknown toolkits action: ${action}` };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },
    handleQuorumsAction(payload = {}) {
      try {
        const action = String(payload.action || 'list');
        if (action === 'list') {
          return { ok: true, quorums: readQuorums() };
        }
        if (action === 'save') {
          const def = validateQuorum({ ...payload.quorum, is_builtin: false });
          const existing = readQuorums().find((q) => q.id === def.id);
          if (existing && existing.is_builtin) {
            return { ok: false, error: `Built-in quorum '${def.id}' cannot be overwritten` };
          }
          const idx = customQuorums.findIndex((q) => q.id === def.id);
          if (idx >= 0) customQuorums[idx] = def;
          else customQuorums.push(def);
          return { ok: true, quorum: def, quorums: readQuorums() };
        }
        if (action === 'import') {
          const parsed = typeof payload.payload === 'string' ? JSON.parse(payload.payload) : payload.payload;
          if (!parsed || typeof parsed !== 'object') throw new Error('Expected .nxquorum.json or quorum object/array');
          const list = parsed.kind === 'nexus-community-quorum-bundle' && parsed.quorum
            ? [parsed.quorum]
            : Array.isArray(parsed.quorums)
            ? parsed.quorums
            : Array.isArray(parsed)
            ? parsed
            : [parsed];
          if (list.length === 0 || list.length > 24) throw new Error('Expected 1..24 quorums in bundle');
          const allExisting = readQuorums();
          const imported = [];
          for (const raw of list) {
            if (SECRET_LEAK_RE.test(JSON.stringify(raw))) {
              throw new Error('Security violation (CWE-798): secret pattern detected in imported quorum');
            }
            const def = validateQuorum({ ...raw, is_builtin: false, is_community: true });
            if (allExisting.some((q) => q.id === def.id && q.is_builtin)) {
              throw new Error(`Cannot overwrite built-in quorum '${def.id}'`);
            }
            const idx = customQuorums.findIndex((q) => q.id === def.id);
            if (idx >= 0) customQuorums[idx] = def;
            else customQuorums.push(def);
            imported.push(def);
          }
          return { ok: true, count: imported.length, imported, quorums: readQuorums() };
        }
        if (action === 'publish') {
          return buildQuorumPublishPackage({
            quorum: payload.quorum,
            authorHandle: payload.authorHandle,
            notes: payload.notes,
            targetRepo: payload.targetRepo,
            targetBranch: payload.targetBranch,
          });
        }
        if (action === 'delete') {
          const id = String(payload.id || '').trim();
          const target = readQuorums().find((q) => q.id === id);
          if (target && target.is_builtin) {
            return { ok: false, error: `Built-in quorum '${id}' cannot be deleted` };
          }
          const remaining = customQuorums.filter((q) => q.id !== id);
          customQuorums.length = 0;
          customQuorums.push(...remaining);
          return { ok: true, deleted: id, quorums: readQuorums() };
        }
        if (action === 'evaluate') {
          const def = payload.quorum
            ? validateQuorum(payload.quorum)
            : readQuorums().find((q) => q.id === String(payload.id || 'red_blue_verifier_judge'));
          if (!def) return { ok: false, error: 'Quorum not found' };
          return {
            ok: true,
            report: evaluateQuorumOffline(
              def,
              String(payload.prompt || 'Verify repository patch'),
              payload.candidateScores && typeof payload.candidateScores === 'object' ? payload.candidateScores : null
            ),
          };
        }
        if (action === 'syncGitHub') {
          const repo = validateGitHubSegment(payload.repo || 'Shatoshinakamoto/nexus-engine', /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/, 'repository slug');
          const branch = validateGitHubSegment(payload.branch || 'main', /^[a-zA-Z0-9_.-]{1,64}$/, 'branch');
          const rawUrl = assertGitHubRawRegistryUrl(`https://raw.githubusercontent.com/${repo}/${branch}/registry/community-quorums.json`);
          return fetch(rawUrl, { headers: { accept: 'application/json' }, redirect: 'error' })
            .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
            .then((doc) => {
              const arr = Array.isArray(doc.quorums) ? doc.quorums : [];
              syncedQuorums.length = 0;
              arr.forEach((item) => {
                try {
                  syncedQuorums.push(validateQuorum(item));
                } catch {
                  // skip invalid remote item
                }
              });
              return { ok: true, count: syncedQuorums.length, url: rawUrl, quorums: readQuorums() };
            })
            .catch((e) => ({ ok: false, error: e instanceof Error ? e.message : String(e) }));
        }
        return { ok: false, error: `Unknown quorums action: ${action}` };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },
  };
}

module.exports = {
  ALLOWED_RUNTIMES,
  ALLOWED_VOTING_RULES,
  assertGitHubRawRegistryUrl,
  buildGatewayConfigSnippet,
  buildPublicRegistryExport,
  buildQuorumPublishPackage,
  buildToolkitPublishPackage,
  createToolkitStore,
  evaluateQuorumOffline,
  validateGitHubSegment,
  validateQuorum,
  validateToolkit,
};
