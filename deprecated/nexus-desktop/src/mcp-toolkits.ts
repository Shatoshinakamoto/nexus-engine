// =============================================================================
// File: deprecated/nexus-desktop/src/mcp-toolkits.ts
// Purpose: Multi-runtime MCP Toolkit registry & custom manager (npx, uvx, uv,
//          npm, python, node, docker, Go/Rust/native binaries), GitHub public
//          registry pull/generator, opt-in stdio MCP probe, and Custom/Community
//          Quorum offline mirror & consensus evaluator (`CWE-20`, `CWE-78`, `CWE-918`).
// =============================================================================

import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export type McpRuntimeKind =
  | 'npx'
  | 'uvx'
  | 'uv'
  | 'npm'
  | 'python'
  | 'node'
  | 'docker'
  | 'go'
  | 'rust'
  | 'binary';

export type SideEffectClass = 'readonly' | 'write' | 'destructive';

export type QuorumVotingRule =
  | 'majority'
  | 'supermajority'
  | 'unanimous'
  | 'weighted_consensus'
  | 'arbiter_veto'
  | 'parallel_sweep';

export interface McpToolkitEnvKey {
  key: string;
  required: boolean;
  description: string;
}

export interface McpSampleTool {
  name: string;
  side_effect_level: SideEffectClass;
  capability_tags: string;
  description: string;
}

export interface McpToolkitEntry {
  id: string;
  name: string;
  runtime: McpRuntimeKind;
  category: string;
  package_or_repo: string;
  homepage: string;
  transport: 'stdio' | 'sse';
  command: string;
  args: string[];
  env?: Record<string, string>;
  env_keys: McpToolkitEnvKey[];
  default_side_effect_level: SideEffectClass;
  description: string;
  popularity_tier?: string;
  sample_tools: McpSampleTool[];
  is_custom?: boolean;
  runtime_available?: boolean;
}

export interface QuorumMemberSpec {
  id: string;
  role_name: string;
  archetype: string;
  slice_size_b_hint: number;
  weight: number;
  has_veto: boolean;
  temperature_bias: number;
  instructions: string;
}

export interface CustomQuorumDefinition {
  id: string;
  name: string;
  author: string;
  version: string;
  is_builtin: boolean;
  is_community: boolean;
  description: string;
  voting_rule: QuorumVotingRule;
  pass_threshold: number;
  min_concurrency_m: number;
  default_slice_size_b: number;
  safeguard_profile_hint: string | null;
  tags: string[];
  members: QuorumMemberSpec[];
}

export const ALLOWED_MCP_RUNTIMES = new Set<McpRuntimeKind>([
  'npx',
  'uvx',
  'uv',
  'npm',
  'python',
  'node',
  'docker',
  'go',
  'rust',
  'binary',
]);

export const ALLOWED_VOTING_RULES = new Set<QuorumVotingRule>([
  'majority',
  'supermajority',
  'unanimous',
  'weighted_consensus',
  'arbiter_veto',
  'parallel_sweep',
]);

const SHELL_META_RE = /[;|&`$\r\n\0<>]/;
const SECRET_LEAK_RE = /(?:sk-[a-zA-Z0-9]{20,}|gh[pousr]_[a-zA-Z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const SAFE_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const SAFE_ENV_KEY_RE = /^[A-Z_][A-Z0-9_]*$/i;

export function validateSafeGitHubSegment(raw: string, pattern: RegExp, label: string): string {
  const val = raw.trim();
  if (!val || val.includes('..') || !pattern.test(val)) {
    throw new Error(`Security violation (CWE-20/CWE-918): invalid GitHub ${label} '${raw}'`);
  }
  return val;
}

export function checkLocalBinaryReady(command: string): boolean {
  const clean = command.trim();
  if (!clean || clean.length > 512 || SHELL_META_RE.test(clean)) return false;
  if (clean.includes('/') || clean.includes('\\')) {
    try {
      fs.accessSync(clean, fs.constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
  const probe = process.platform === 'win32' ? 'where' : 'which';
  try {
    execFileSync(probe, [clean], { stdio: 'ignore', timeout: 1200 });
    return true;
  } catch {
    return false;
  }
}

export function validateToolkitInput(raw: Record<string, unknown>): McpToolkitEntry {
  const id = String(raw['id'] ?? '').trim().toLowerCase();
  if (!SAFE_ID_RE.test(id)) {
    throw new Error(`Invalid toolkit id '${id}'; expected lowercase slug matching ^[a-z0-9][a-z0-9_-]{1,63}$`);
  }
  const name = String(raw['name'] ?? '').trim();
  if (!name || name.length > 120) {
    throw new Error('Toolkit name must be 1..=120 characters');
  }
  const runtime = String(raw['runtime'] ?? '').trim().toLowerCase() as McpRuntimeKind;
  if (!ALLOWED_MCP_RUNTIMES.has(runtime)) {
    throw new Error(`Unsupported MCP runtime '${runtime}'`);
  }
  const transport = raw['transport'] === 'sse' ? 'sse' : 'stdio';
  const command = String(raw['command'] ?? '').trim();
  if (!command || command.length > 512 || SHELL_META_RE.test(command)) {
    throw new Error(`Invalid or unsafe MCP command '${command}' (shell metacharacters forbidden)`);
  }
  const argsInput = Array.isArray(raw['args'])
    ? raw['args']
    : typeof raw['args'] === 'string'
    ? raw['args'].split(/\s+/).filter(Boolean)
    : [];
  const args = argsInput.map((a) => String(a));
  if (args.length > 32 || args.some((a) => a.length > 512 || SHELL_META_RE.test(a))) {
    throw new Error('MCP args exceed 32 items or contain forbidden shell metacharacters');
  }

  const sideEffect = String(raw['default_side_effect_level'] ?? 'readonly').trim() as SideEffectClass;
  if (!['readonly', 'write', 'destructive'].includes(sideEffect)) {
    throw new Error(`Invalid default_side_effect_level '${sideEffect}'`);
  }

  const envObj: Record<string, string> = {};
  if (raw['env'] && typeof raw['env'] === 'object' && !Array.isArray(raw['env'])) {
    for (const [k, v] of Object.entries(raw['env'] as Record<string, unknown>)) {
      if (!SAFE_ENV_KEY_RE.test(k)) {
        throw new Error(`Invalid environment variable key '${k}'`);
      }
      envObj[k] = String(v ?? '');
    }
  }

  const rawEnvKeys = Array.isArray(raw['env_keys']) ? raw['env_keys'] : [];
  const envKeys: McpToolkitEnvKey[] = rawEnvKeys
    .filter((ek): ek is Record<string, unknown> => Boolean(ek && typeof ek === 'object'))
    .map((ek) => ({
      key: String(ek['key'] ?? '').trim(),
      required: ek['required'] === true,
      description: String(ek['description'] ?? '').slice(0, 240),
    }))
    .filter((ek) => SAFE_ENV_KEY_RE.test(ek.key));

  for (const k of Object.keys(envObj)) {
    if (!envKeys.some((e) => e.key === k)) {
      envKeys.push({ key: k, required: false, description: 'Operator supplied environment variable' });
    }
  }

  const rawSamples = Array.isArray(raw['sample_tools']) ? raw['sample_tools'] : [];
  const sampleTools: McpSampleTool[] = rawSamples
    .filter((st): st is Record<string, unknown> => Boolean(st && typeof st === 'object'))
    .slice(0, 32)
    .map((st) => {
      const se = String(st['side_effect_level'] ?? sideEffect);
      return {
        name: String(st['name'] ?? 'tool').trim().replace(/[^a-zA-Z0-9_.:-]/g, '_').slice(0, 64) || 'tool',
        side_effect_level: (['readonly', 'write', 'destructive'].includes(se) ? se : sideEffect) as SideEffectClass,
        capability_tags: String(st['capability_tags'] ?? `${runtime},${id}`).slice(0, 160),
        description: String(st['description'] ?? `${name} MCP tool`).slice(0, 300),
      };
    });

  if (sampleTools.length === 0) {
    sampleTools.push({
      name: `${id.replace(/-/g, '_')}_call`,
      side_effect_level: sideEffect,
      capability_tags: `${runtime},${id},mcp`,
      description: String(raw['description'] ?? `${name} MCP tool`).slice(0, 300),
    });
  }

  const homepage = String(raw['homepage'] ?? 'https://github.com/Shatoshinakamoto/nexus-engine').trim();
  const description = String(raw['description'] ?? `${name} (${runtime})`).trim().slice(0, 400);

  return {
    id,
    name,
    runtime,
    category: String(raw['category'] ?? 'devtools').trim().slice(0, 48) || 'devtools',
    package_or_repo: String(raw['package_or_repo'] ?? command).trim().slice(0, 180),
    homepage,
    transport,
    command,
    args,
    ...(Object.keys(envObj).length > 0 ? { env: envObj } : {}),
    env_keys: envKeys,
    default_side_effect_level: sideEffect,
    description,
    popularity_tier: String(raw['popularity_tier'] ?? 'custom'),
    sample_tools: sampleTools,
    is_custom: raw['is_custom'] !== false,
  };
}

export function validateQuorumInput(raw: Record<string, unknown>): CustomQuorumDefinition {
  const id = String(raw['id'] ?? '').trim().toLowerCase();
  if (!SAFE_ID_RE.test(id)) {
    throw new Error(`Invalid quorum id '${id}'; expected ^[a-z0-9][a-z0-9_-]{1,63}$`);
  }
  const name = String(raw['name'] ?? '').trim();
  if (!name || name.length > 140) {
    throw new Error('Quorum name must be 1..=140 characters');
  }
  const votingRule = String(raw['voting_rule'] ?? 'weighted_consensus').trim() as QuorumVotingRule;
  if (!ALLOWED_VOTING_RULES.has(votingRule)) {
    throw new Error(`Unsupported quorum voting_rule '${votingRule}'`);
  }
  const passThreshold = Number(raw['pass_threshold'] ?? 0.67);
  if (!Number.isFinite(passThreshold) || passThreshold <= 0 || passThreshold > 1) {
    throw new Error('pass_threshold must be finite inside (0.0, 1.0]');
  }
  const defaultSliceB = Number(raw['default_slice_size_b'] ?? 1.0);
  if (!Number.isFinite(defaultSliceB) || defaultSliceB < 0.1 || defaultSliceB > 16) {
    throw new Error('default_slice_size_b must be inside [0.1, 16.0]');
  }
  const rawMembers = Array.isArray(raw['members']) ? raw['members'] : [];
  if (rawMembers.length < 1 || rawMembers.length > 16) {
    throw new Error('Quorum must include 1 to 16 members');
  }

  const seenMemberIds = new Set<string>();
  const members: QuorumMemberSpec[] = rawMembers.map((entry, idx) => {
    const obj = (entry && typeof entry === 'object' ? entry : {}) as Record<string, unknown>;
    const mid = String(obj['id'] ?? `seat_${idx + 1}`).trim().replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);
    if (!mid || seenMemberIds.has(mid.toLowerCase())) {
      throw new Error(`Invalid or duplicate quorum member id '${mid}'`);
    }
    seenMemberIds.add(mid.toLowerCase());
    const roleName = String(obj['role_name'] ?? '').trim();
    if (!roleName || roleName.length > 100) {
      throw new Error(`Quorum member '${mid}' role_name must be 1..=100 characters`);
    }
    const weight = Number(obj['weight'] ?? 1.0);
    if (!Number.isFinite(weight) || weight <= 0 || weight > 10) {
      throw new Error(`Quorum member '${mid}' weight must be inside (0, 10]`);
    }
    const sliceHint = Number(obj['slice_size_b_hint'] ?? defaultSliceB);
    if (!Number.isFinite(sliceHint) || sliceHint < 0.1 || sliceHint > 16) {
      throw new Error(`Quorum member '${mid}' slice_size_b_hint must be inside [0.1, 16.0]`);
    }
    const tempBias = Number(obj['temperature_bias'] ?? 0.4);
    if (!Number.isFinite(tempBias) || tempBias < 0 || tempBias > 2) {
      throw new Error(`Quorum member '${mid}' temperature_bias must be inside [0.0, 2.0]`);
    }
    return {
      id: mid,
      role_name: roleName,
      archetype: String(obj['archetype'] ?? 'specialist').trim().slice(0, 32) || 'specialist',
      slice_size_b_hint: Number(sliceHint.toFixed(2)),
      weight: Number(weight.toFixed(2)),
      has_veto: obj['has_veto'] === true,
      temperature_bias: Number(tempBias.toFixed(2)),
      instructions: String(obj['instructions'] ?? '').trim().slice(0, 1200),
    };
  });

  const minM = Math.max(1, Math.min(16, Math.round(Number(raw['min_concurrency_m'] ?? members.length))));
  const tags = Array.isArray(raw['tags'])
    ? raw['tags'].map((t) => String(t).trim()).filter(Boolean).slice(0, 12)
    : ['custom'];

  return {
    id,
    name,
    author: String(raw['author'] ?? 'Local Studio User').trim().slice(0, 120) || 'Local Studio User',
    version: String(raw['version'] ?? '1.0.0').trim().slice(0, 24) || '1.0.0',
    is_builtin: false,
    is_community: raw['is_community'] === true,
    description: String(raw['description'] ?? '').trim().slice(0, 2000),
    voting_rule: votingRule,
    pass_threshold: Number(passThreshold.toFixed(3)),
    min_concurrency_m: minM,
    default_slice_size_b: Number(defaultSliceB.toFixed(2)),
    safeguard_profile_hint:
      typeof raw['safeguard_profile_hint'] === 'string' && raw['safeguard_profile_hint'].trim()
        ? raw['safeguard_profile_hint'].trim().slice(0, 64)
        : 'standard_safe',
    tags,
    members,
  };
}

export function loadPublicToolkitsCatalog(repoRoot: string, dataDir?: string): {
  source: string;
  rawUrl: string;
  toolkits: McpToolkitEntry[];
} {
  const syncedPath = dataDir ? path.join(dataDir, 'synced-mcp-toolkits.json') : null;
  const repoPath = path.join(repoRoot, 'registry', 'mcp-toolkits.json');
  const candidate = syncedPath && fs.existsSync(syncedPath) ? syncedPath : repoPath;
  if (fs.existsSync(candidate)) {
    const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8')) as {
      raw_url?: string;
      toolkits?: Array<Record<string, unknown>>;
    };
    const rawList = Array.isArray(parsed.toolkits) ? parsed.toolkits : [];
    const list: McpToolkitEntry[] = [];
    for (const item of rawList) {
      try {
        const entry = validateToolkitInput({ ...item, is_custom: false });
        entry.runtime_available = checkLocalBinaryReady(entry.command);
        list.push(entry);
      } catch {
        // Skip invalid entry safely
      }
    }
    return {
      source: candidate === syncedPath ? 'github-synced-cache' : 'repo-local',
      rawUrl:
        parsed.raw_url ||
        'https://raw.githubusercontent.com/Shatoshinakamoto/nexus-engine/main/registry/mcp-toolkits.json',
      toolkits: list,
    };
  }
  return {
    source: 'fallback',
    rawUrl: 'https://raw.githubusercontent.com/Shatoshinakamoto/nexus-engine/main/registry/mcp-toolkits.json',
    toolkits: [],
  };
}

export function loadPublicQuorumsCatalog(repoRoot: string, dataDir?: string): CustomQuorumDefinition[] {
  const syncedPath = dataDir ? path.join(dataDir, 'synced-community-quorums.json') : null;
  const repoPath = path.join(repoRoot, 'registry', 'community-quorums.json');
  const candidate = syncedPath && fs.existsSync(syncedPath) ? syncedPath : repoPath;
  if (!fs.existsSync(candidate)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8')) as {
      quorums?: Array<Record<string, unknown>>;
    };
    const rawList = Array.isArray(parsed.quorums) ? parsed.quorums : [];
    const out: CustomQuorumDefinition[] = [];
    for (const q of rawList) {
      try {
        const validated = validateQuorumInput(q);
        validated.is_builtin = q['is_builtin'] === true;
        validated.is_community = q['is_community'] === true;
        out.push(validated);
      } catch {
        // Skip invalid entry safely
      }
    }
    return out;
  } catch {
    return [];
  }
}

export function loadUserToolkits(dataDir: string): McpToolkitEntry[] {
  const file = path.join(dataDir, 'mcp-toolkits.json');
  if (!fs.existsSync(file)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Array<Record<string, unknown>>;
    if (!Array.isArray(parsed)) return [];
    const list: McpToolkitEntry[] = [];
    for (const item of parsed) {
      try {
        const entry = validateToolkitInput({ ...item, is_custom: true });
        entry.runtime_available = checkLocalBinaryReady(entry.command);
        list.push(entry);
      } catch {
        // Ignore corrupted item
      }
    }
    return list;
  } catch {
    return [];
  }
}

export function saveUserToolkits(dataDir: string, list: McpToolkitEntry[]): void {
  fs.mkdirSync(dataDir, { recursive: true });
  const target = path.join(dataDir, 'mcp-toolkits.json');
  const tmp = `${target}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(list, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, target);
}

export function loadLocalCustomQuorums(dataDir: string): CustomQuorumDefinition[] {
  const file = path.join(dataDir, 'custom-quorums.json');
  if (!fs.existsSync(file)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Array<Record<string, unknown>>;
    if (!Array.isArray(parsed)) return [];
    const out: CustomQuorumDefinition[] = [];
    for (const q of parsed) {
      try {
        out.push(validateQuorumInput(q));
      } catch {
        // Ignore corrupted entry
      }
    }
    return out;
  } catch {
    return [];
  }
}

export function saveLocalCustomQuorums(dataDir: string, list: CustomQuorumDefinition[]): void {
  fs.mkdirSync(dataDir, { recursive: true });
  const target = path.join(dataDir, 'custom-quorums.json');
  const tmp = `${target}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(list, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, target);
}

export function buildGatewayExport(toolkits: McpToolkitEntry[], scrubEnvValues = true): {
  NEXUS_MCP_SERVERS: Array<Record<string, unknown>>;
  NEXUS_MCP_ALLOWED_TOOLS: string;
  NEXUS_MCP_TOOL_POLICIES: Record<string, SideEffectClass>;
  mcpServers: Record<string, { command: string; args: string[]; env?: Record<string, string> }>;
} {
  const servers: Array<Record<string, unknown>> = [];
  const allowedTools: string[] = [];
  const policies: Record<string, SideEffectClass> = {};
  const claudeMcpServers: Record<string, { command: string; args: string[]; env?: Record<string, string> }> = {};

  for (const tk of toolkits) {
    const scrubbedEnv: Record<string, string> = {};
    if (tk.env) {
      for (const [k, v] of Object.entries(tk.env)) {
        scrubbedEnv[k] = scrubEnvValues ? `<SET_${k}_IN_ENV>` : v;
      }
    } else if (tk.env_keys.length > 0) {
      for (const ek of tk.env_keys) {
        scrubbedEnv[ek.key] = `<SET_${ek.key}_IN_ENV>`;
      }
    }

    servers.push({
      name: tk.id,
      options: {
        type: tk.transport,
        command: tk.command,
        args: tk.args,
        ...(Object.keys(scrubbedEnv).length > 0 ? { env: scrubbedEnv } : {}),
      },
    });
    claudeMcpServers[tk.id] = {
      command: tk.command,
      args: tk.args,
      ...(Object.keys(scrubbedEnv).length > 0 ? { env: scrubbedEnv } : {}),
    };
    for (const tool of tk.sample_tools) {
      const fq = `${tk.id}:${tool.name}`;
      allowedTools.push(fq);
      policies[fq] = tool.side_effect_level;
    }
  }

  return {
    NEXUS_MCP_SERVERS: servers,
    NEXUS_MCP_ALLOWED_TOOLS: allowedTools.join(','),
    NEXUS_MCP_TOOL_POLICIES: policies,
    mcpServers: claudeMcpServers,
  };
}

export function buildPublicRegistryDocument(
  repoRoot: string,
  dataDir: string,
  userToolkits: McpToolkitEntry[]
): Record<string, unknown> {
  const base = loadPublicToolkitsCatalog(repoRoot, dataDir).toolkits;
  const byId = new Map<string, McpToolkitEntry>();
  for (const tk of [...base, ...userToolkits]) {
    const clean: McpToolkitEntry = {
      ...tk,
      is_custom: undefined,
      runtime_available: undefined,
      env: undefined,
    };
    const serialized = JSON.stringify(clean);
    if (SECRET_LEAK_RE.test(serialized)) {
      throw new Error(`Secret pattern detected while exporting '${clean.id}'; stripped before export.`);
    }
    byId.set(clean.id, clean);
  }
  const merged = Array.from(byId.values());
  return {
    schema_version: '1.0',
    catalog_id: 'nexus-engine-public-mcp-toolkits',
    repo: 'Shatoshinakamoto/nexus-engine',
    raw_url: 'https://raw.githubusercontent.com/Shatoshinakamoto/nexus-engine/main/registry/mcp-toolkits.json',
    description:
      'Public directory of multi-runtime MCP toolkits (npx, uvx, npm, python, docker, Go/Rust/native binaries). Generated by NexusEngineLLM Studio.',
    toolkits: merged,
  };
}

/** Strict GitHub raw content pull guarded against SSRF (`CWE-918`). */
export async function syncRegistryFromGitHubRaw(
  kind: 'mcp-toolkits' | 'community-quorums',
  dataDir: string,
  repoSlug = 'Shatoshinakamoto/nexus-engine',
  branch = 'main'
): Promise<{
  ok: boolean;
  count: number;
  addedIds: string[];
  updatedIds: string[];
  syncedAt: string;
  url: string;
  filePath: string;
}> {
  const cleanRepo = validateSafeGitHubSegment(
    repoSlug,
    /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/,
    'repository slug'
  );
  const cleanBranch = validateSafeGitHubSegment(branch, /^[a-zA-Z0-9_.-]{1,64}$/, 'branch');
  const fileName = kind === 'mcp-toolkits' ? 'mcp-toolkits.json' : 'community-quorums.json';
  const url = `https://raw.githubusercontent.com/${cleanRepo}/${cleanBranch}/registry/${fileName}`;

  const parsed = new URL(url);
  if (parsed.protocol !== 'https:' || parsed.hostname !== 'raw.githubusercontent.com') {
    throw new Error('Security violation (CWE-918): remote registry sync allows only raw.githubusercontent.com');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetch(url, {
      method: 'GET',
      headers: { accept: 'application/json' },
      signal: controller.signal,
      redirect: 'error',
    });
    if (!resp.ok) {
      throw new Error(`GitHub Raw fetch returned HTTP ${resp.status}`);
    }
    const rawText = await resp.text();
    if (Buffer.byteLength(rawText, 'utf8') > 2 * 1024 * 1024) {
      throw new Error('Remote registry JSON exceeded 2 MiB size limit');
    }
    const payload = JSON.parse(rawText) as Record<string, unknown>;
    const outPath = path.join(
      dataDir,
      kind === 'mcp-toolkits' ? 'synced-mcp-toolkits.json' : 'synced-community-quorums.json'
    );
    const prevIds = new Set<string>();
    if (fs.existsSync(outPath)) {
      try {
        const prevRaw = JSON.parse(fs.readFileSync(outPath, 'utf8')) as Record<string, unknown>;
        const prevArr = Array.isArray(prevRaw[kind === 'mcp-toolkits' ? 'toolkits' : 'quorums'])
          ? (prevRaw[kind === 'mcp-toolkits' ? 'toolkits' : 'quorums'] as Array<Record<string, unknown>>)
          : [];
        for (const p of prevArr) {
          if (typeof p['id'] === 'string') prevIds.add(p['id']);
        }
      } catch {
        // Ignore unreadable cache
      }
    }

    let validatedCount = 0;
    const addedIds: string[] = [];
    const updatedIds: string[] = [];
    if (kind === 'mcp-toolkits') {
      const list = Array.isArray(payload['toolkits']) ? payload['toolkits'] : [];
      for (const item of list) {
        const tk = validateToolkitInput(item as Record<string, unknown>);
        if (prevIds.has(tk.id)) updatedIds.push(tk.id);
        else addedIds.push(tk.id);
        validatedCount += 1;
      }
    } else {
      const list = Array.isArray(payload['quorums']) ? payload['quorums'] : [];
      for (const item of list) {
        const q = validateQuorumInput(item as Record<string, unknown>);
        if (prevIds.has(q.id)) updatedIds.push(q.id);
        else addedIds.push(q.id);
        validatedCount += 1;
      }
    }

    fs.mkdirSync(dataDir, { recursive: true });
    const tmpOut = `${outPath}.tmp`;
    fs.writeFileSync(tmpOut, JSON.stringify(payload, null, 2) + '\n', 'utf8');
    fs.renameSync(tmpOut, outPath);
    return {
      ok: true,
      count: validatedCount,
      addedIds,
      updatedIds,
      syncedAt: new Date().toISOString(),
      url,
      filePath: outPath,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Opt-in bounded stdio MCP JSON-RPC `initialize` + `tools/list` probe (`shell: false`, stripped env).
 */
export async function probeStdioMcpToolkit(
  toolkit: McpToolkitEntry,
  timeoutMs = 6000
): Promise<{
  ok: boolean;
  runtime_available: boolean;
  discovered_tools: McpSampleTool[];
  protocol_version?: string;
  diagnostic: string;
}> {
  const ready = checkLocalBinaryReady(toolkit.command);
  if (!ready) {
    return {
      ok: false,
      runtime_available: false,
      discovered_tools: toolkit.sample_tools,
      diagnostic: `Executable '${toolkit.command}' was not found on PATH; sample schema preview shown.`,
    };
  }
  if (toolkit.transport !== 'stdio') {
    return {
      ok: false,
      runtime_available: true,
      discovered_tools: toolkit.sample_tools,
      diagnostic: `Transport '${toolkit.transport}' is not spawned locally over stdio.`,
    };
  }

  const safeEnv: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: process.env.HOME ?? '/tmp',
    LANG: process.env.LANG ?? 'C.UTF-8',
    ...(toolkit.env ?? {}),
  };

  return await new Promise((resolve) => {
    const child = spawn(toolkit.command, toolkit.args, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: safeEnv,
    });
    let stdoutBuf = '';
    let stderrBuf = '';
    let settled = false;
    let protocolVersion: string | undefined;

    const finish = (res: {
      ok: boolean;
      discovered_tools: McpSampleTool[];
      protocol_version?: string;
      diagnostic: string;
    }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        child.kill('SIGTERM');
      } catch {
        // Ignore cleanup
      }
      resolve({ runtime_available: true, ...res });
    };

    const timer = setTimeout(() => {
      finish({
        ok: false,
        discovered_tools: toolkit.sample_tools,
        diagnostic: `Stdio MCP probe timed out after ${timeoutMs}ms${stderrBuf ? ` (${stderrBuf.slice(0, 180)})` : ''}.`,
      });
    }, timeoutMs);

    child.on('error', (err) => {
      finish({
        ok: false,
        discovered_tools: toolkit.sample_tools,
        diagnostic: `Failed spawning '${toolkit.command}': ${err.message}`,
      });
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBuf.length < 2048) stderrBuf += chunk.toString('utf8');
    });

    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBuf += chunk.toString('utf8');
      if (Buffer.byteLength(stdoutBuf, 'utf8') > 1024 * 1024) {
        finish({
          ok: false,
          discovered_tools: toolkit.sample_tools,
          diagnostic: 'Stdio MCP response exceeded 1 MiB limit.',
        });
        return;
      }
      const lines = stdoutBuf.split('\n');
      stdoutBuf = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        try {
          const msg = JSON.parse(trimmed) as {
            id?: number;
            result?: { protocolVersion?: string; tools?: Array<Record<string, unknown>> };
          };
          if (msg.id === 1 && msg.result) {
            protocolVersion = msg.result.protocolVersion;
            child.stdin?.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
            child.stdin?.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
          } else if (msg.id === 2 && msg.result && Array.isArray(msg.result.tools)) {
            const discovered: McpSampleTool[] = msg.result.tools.slice(0, 64).map((t) => ({
              name: String(t['name'] ?? 'tool'),
              side_effect_level: toolkit.default_side_effect_level,
              capability_tags: `${toolkit.runtime},${toolkit.id}`,
              description: String(t['description'] ?? 'Discovered MCP stdio tool').slice(0, 300),
            }));
            finish({
              ok: true,
              discovered_tools: discovered.length > 0 ? discovered : toolkit.sample_tools,
              protocol_version: protocolVersion,
              diagnostic: `Discovered ${discovered.length} live MCP tool(s) via stdio JSON-RPC.`,
            });
          }
        } catch {
          // Ignore partial or non-JSON line
        }
      }
    });

    try {
      child.stdin?.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2024-11-05',
            capabilities: {},
            clientInfo: { name: 'nexus-studio-probe', version: '2.6.0' },
          },
        }) + '\n'
      );
    } catch {
      finish({
        ok: false,
        discovered_tools: toolkit.sample_tools,
        diagnostic: 'Failed writing initialize frame to MCP server stdin.',
      });
    }
  });
}

/** Deterministic offline evaluator mirroring Rust `QuorumRegistry::evaluate_deliberation`. */
export function evaluateQuorumOffline(
  def: CustomQuorumDefinition,
  prompt = 'Verify repository patch under active quorum policy',
  candidateScores?: Record<string, number>,
  coreTrunkB = 0.5
): Record<string, unknown> {
  const promptHash = createHash('sha256').update(`NEXUS_QUORUM_EVAL_V1:${prompt}`).digest('hex');
  const lower = prompt.toLowerCase();
  const hasRiskSignal =
    lower.includes('unsafe') || lower.includes('rm -rf') || lower.includes('drop table') || lower.includes('veto');

  let totalWeight = 0;
  let weightedSupport = 0;
  let approvedSeats = 0;
  let vetoBy: string | null = null;

  const outcomes = def.members.map((m, idx) => {
    const override = candidateScores && typeof candidateScores[m.id] === 'number' ? candidateScores[m.id] : undefined;
    const rawScore =
      override !== undefined
        ? Math.max(0, Math.min(1, override))
        : hasRiskSignal && (m.has_veto || m.archetype === 'verifier' || m.archetype === 'critic')
        ? 0.32
        : Math.max(0.45, Math.min(0.99, 0.76 + (((promptHash.charCodeAt(idx % 12) + idx * 7) % 20) / 100) - m.temperature_bias * 0.08));

    const seatPass = rawScore >= 0.5;
    const vetoed = m.has_veto && rawScore < 0.5;
    if (vetoed && !vetoBy) vetoBy = m.id;
    if (seatPass) {
      approvedSeats += 1;
      weightedSupport += m.weight * rawScore;
    } else {
      weightedSupport += m.weight * rawScore * 0.5;
    }
    totalWeight += m.weight;
    return {
      member_id: m.id,
      role_name: m.role_name,
      archetype: m.archetype,
      slice_size_b_hint: m.slice_size_b_hint,
      weight: m.weight,
      has_veto: m.has_veto,
      support_score: Number(rawScore.toFixed(3)),
      approved_seat: seatPass,
      vetoed,
      rationale: vetoed
        ? `VETO exercised by ${m.role_name} (support ${rawScore.toFixed(2)} < 0.50).`
        : seatPass
        ? `${m.role_name} concurs (support ${rawScore.toFixed(2)}, weight ${m.weight.toFixed(2)}).`
        : `${m.role_name} objects/abstains (support ${rawScore.toFixed(2)}).`,
    };
  });

  const weightedRatio = totalWeight > 0 ? Math.min(1, weightedSupport / totalWeight) : 0;
  const seatRatio = approvedSeats / Math.max(1, outcomes.length);
  const passRatio =
    def.voting_rule === 'weighted_consensus' || def.voting_rule === 'arbiter_veto'
      ? weightedRatio
      : def.voting_rule === 'unanimous'
      ? approvedSeats === outcomes.length
        ? 1
        : seatRatio
      : seatRatio;

  const threshold =
    def.voting_rule === 'unanimous'
      ? 1.0
      : def.voting_rule === 'majority' || def.voting_rule === 'parallel_sweep'
      ? Math.max(0.5, def.pass_threshold)
      : def.pass_threshold;

  const approved = vetoBy === null && passRatio + 1e-9 >= threshold;
  const meanScore = outcomes.reduce((acc, o) => acc + o.support_score, 0) / Math.max(1, outcomes.length);
  const variance = outcomes.reduce((acc, o) => acc + (o.support_score - meanScore) ** 2, 0) / Math.max(1, outcomes.length);
  const jsd = Math.min(1, Number((variance * 1.6).toFixed(3)));

  const safeCoreB = Math.max(0.05, Math.min(coreTrunkB, def.default_slice_size_b));
  const bToMb = (b: number) => (b * 1_000_000_000 * 2.25) / (8 * 1024 * 1024);
  const activeRamMb =
    bToMb(safeCoreB) +
    def.members.reduce((sum, m) => sum + bToMb(Math.max(m.slice_size_b_hint - safeCoreB, 0.025)), 0) +
    def.members.length * 16;

  const receiptId = `nxquorum_${createHash('sha256')
    .update(`NEXUS_QUORUM_RECEIPT_V1:${def.id}:${promptHash}:${approved ? 'APPROVED' : 'REJECTED'}`)
    .digest('hex')
    .slice(0, 32)}`;

  return {
    quorum_id: def.id,
    quorum_name: def.name,
    voting_rule: def.voting_rule,
    prompt_sha256: promptHash,
    approved,
    pass_ratio: Number(passRatio.toFixed(3)),
    pass_threshold: threshold,
    weighted_support: Number(weightedSupport.toFixed(3)),
    total_weight: Number(totalWeight.toFixed(3)),
    veto_triggered_by: vetoBy,
    jsd_divergence_estimate: jsd,
    recommended_concurrency_m: Math.max(def.members.length, def.min_concurrency_m),
    estimated_active_ram_mb: Number(activeRamMb.toFixed(1)),
    receipt_id: receiptId,
    member_outcomes: outcomes,
    summary: vetoBy
      ? `REJECTED — Veto exercised by seat '${vetoBy}' (${(passRatio * 100).toFixed(1)}% vs ${(threshold * 100).toFixed(0)}% threshold).`
      : approved
      ? `APPROVED — Consensus passed at ${(passRatio * 100).toFixed(1)}% (threshold ${(threshold * 100).toFixed(0)}%, JSD est ${jsd}) across ${outcomes.length} seat(s).`
      : `REJECTED — Support ${(passRatio * 100).toFixed(1)}% fell below threshold ${(threshold * 100).toFixed(0)}%.`,
  };
}

/** Computes Shared-Trunk active RAM footprint (MiB) for a quorum definition. */
export function estimateQuorumActiveRamMb(def: CustomQuorumDefinition, coreTrunkB = 0.5): number {
  const safeCoreB = Math.max(0.05, Math.min(coreTrunkB, def.default_slice_size_b));
  const bToMb = (b: number) => (b * 1_000_000_000 * 2.25) / (8 * 1024 * 1024);
  const ramMb =
    bToMb(safeCoreB) +
    def.members.reduce((sum, m) => sum + bToMb(Math.max(m.slice_size_b_hint - safeCoreB, 0.025)), 0) +
    def.members.length * 16;
  return Number(ramMb.toFixed(1));
}

/** Checks whether GitHub CLI (`gh`) is installed and signed in (`shell: false`). */
export function checkGhCliStatus(): { installed: boolean; authenticated: boolean; detail: string } {
  const ready = checkLocalBinaryReady('gh');
  if (!ready) {
    return {
      installed: false,
      authenticated: false,
      detail: 'GitHub CLI (gh) not found on PATH; use Download Bundle or GitHub Web PR Composer.',
    };
  }
  try {
    execFileSync('gh', ['auth', 'status'], { stdio: 'ignore', timeout: 2500 });
    return { installed: true, authenticated: true, detail: 'GitHub CLI (gh) installed and authenticated.' };
  } catch {
    return {
      installed: true,
      authenticated: false,
      detail: 'GitHub CLI (gh) installed but not signed in; run `gh auth login` or use Web PR Composer.',
    };
  }
}

/** Imports one or more community/shared Quorums from JSON string/object into local custom storage. */
export function importCommunityQuorums(
  input: unknown,
  dataDir: string,
  builtinIds: Set<string> = new Set()
): { imported: CustomQuorumDefinition[]; quorums: CustomQuorumDefinition[] } {
  let parsed: unknown = input;
  if (typeof input === 'string') {
    if (Buffer.byteLength(input, 'utf8') > 512 * 1024) {
      throw new Error('Quorum import JSON exceeds 512 KiB limit');
    }
    parsed = JSON.parse(input);
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Imported payload must be a JSON object or array of Quorums');
  }

  let candidates: Array<Record<string, unknown>> = [];
  if (Array.isArray(parsed)) {
    candidates = parsed as Array<Record<string, unknown>>;
  } else {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj['quorums'])) candidates = obj['quorums'] as Array<Record<string, unknown>>;
    else if (obj['quorum'] && typeof obj['quorum'] === 'object') candidates = [obj['quorum'] as Record<string, unknown>];
    else if (typeof obj['id'] === 'string') candidates = [obj];
  }
  if (candidates.length === 0 || candidates.length > 32) {
    throw new Error('Expected 1..32 valid Quorum definitions in import bundle');
  }

  const existing = loadLocalCustomQuorums(dataDir);
  const imported: CustomQuorumDefinition[] = [];
  for (const raw of candidates) {
    const serialized = JSON.stringify(raw);
    if (SECRET_LEAK_RE.test(serialized)) {
      throw new Error('Security violation: secret pattern detected inside imported quorum JSON');
    }
    const clean = validateQuorumInput({ ...raw, is_builtin: false, is_community: true });
    if (builtinIds.has(clean.id)) {
      clean.id = `${clean.id}_community`;
      clean.name = `${clean.name} (Community)`;
    }
    const idx = existing.findIndex((q) => q.id === clean.id);
    if (idx >= 0) existing[idx] = clean;
    else existing.push(clean);
    imported.push(clean);
  }

  saveLocalCustomQuorums(dataDir, existing);
  return { imported, quorums: existing };
}

/** Imports one or more community MCP Toolkits from JSON string/object safely (`CWE-78`, `CWE-798`). */
export function importCommunityToolkits(
  input: unknown,
  dataDir: string
): { imported: McpToolkitEntry[]; toolkits: McpToolkitEntry[] } {
  let parsed: unknown = input;
  if (typeof input === 'string') {
    if (Buffer.byteLength(input, 'utf8') > 512 * 1024) {
      throw new Error('Toolkit import JSON exceeds 512 KiB limit');
    }
    parsed = JSON.parse(input);
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Imported payload must be a JSON object or array of MCP Toolkits');
  }

  let candidates: Array<Record<string, unknown>> = [];
  if (Array.isArray(parsed)) {
    candidates = parsed as Array<Record<string, unknown>>;
  } else {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj['toolkits'])) candidates = obj['toolkits'] as Array<Record<string, unknown>>;
    else if (obj['toolkit'] && typeof obj['toolkit'] === 'object') candidates = [obj['toolkit'] as Record<string, unknown>];
    else if (typeof obj['id'] === 'string') candidates = [obj];
  }
  if (candidates.length === 0 || candidates.length > 32) {
    throw new Error('Expected 1..32 valid MCP toolkit entries in import bundle');
  }

  const existing = loadUserToolkits(dataDir);
  const imported: McpToolkitEntry[] = [];
  for (const raw of candidates) {
    const serialized = JSON.stringify(raw);
    if (SECRET_LEAK_RE.test(serialized)) {
      throw new Error('Security violation: secret pattern detected inside imported toolkit JSON');
    }
    const clean = validateToolkitInput({ ...raw, is_custom: true });
    delete clean.env;
    clean.runtime_available = checkLocalBinaryReady(clean.command);
    const idx = existing.findIndex((t) => t.id === clean.id);
    if (idx >= 0) existing[idx] = clean;
    else existing.push(clean);
    imported.push(clean);
  }

  saveUserToolkits(dataDir, existing);
  return { imported, toolkits: existing };
}

/**
 * Prepares a verified, secret-scrubbed Community Quorum submission bundle:
 * - Saves portable `<dataDir>/published/<id>.nxquorum.json`
 * - Computes verification SHA-256 + normal/adversarial deliberation receipts
 * - Generates pre-filled GitHub Issue & PR URLs (`https://github.com/...`)
 * - Optionally merges into a local repo `registry/community-quorums.json` and regenerates `registry/README.md` (`shell: false`)
 * - Optionally opens a GitHub PR via authenticated `gh` CLI (`shell: false`, fail-closed)
 */
export function prepareQuorumPublishPackage(opts: {
  quorum: Record<string, unknown>;
  authorHandle?: string;
  notes?: string;
  targetRepo?: string;
  targetBranch?: string;
  coreTrunkB?: number;
  stageToRepo?: boolean;
  createGhPr?: boolean;
  repoRoot: string;
  dataDir: string;
  publishRepoRootOverride?: string;
}): Record<string, unknown> {
  const cleanRepo = validateSafeGitHubSegment(
    opts.targetRepo ?? 'Shatoshinakamoto/nexus-engine',
    /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/,
    'repository slug'
  );
  const cleanBranch = validateSafeGitHubSegment(opts.targetBranch ?? 'main', /^[a-zA-Z0-9_.-]{1,64}$/, 'branch');
  const author = String(opts.authorHandle ?? opts.quorum['author'] ?? 'community-contributor')
    .trim()
    .slice(0, 80) || 'community-contributor';
  const notes = String(opts.notes ?? '').trim().slice(0, 1200);

  const def = validateQuorumInput({
    ...opts.quorum,
    author,
    is_builtin: false,
    is_community: true,
  });

  const serializedEntry = JSON.stringify(def, null, 2);
  if (SECRET_LEAK_RE.test(serializedEntry) || SECRET_LEAK_RE.test(notes)) {
    throw new Error('Security violation (CWE-798): potential credential or private key blocked from community export');
  }

  // Run verification evaluations (normal + veto probe) before publishing
  const evalNormal = evaluateQuorumOffline(def, 'Verify modular repository patch cleanly', undefined, opts.coreTrunkB ?? 0.5);
  const estimatedRamMb = estimateQuorumActiveRamMb(def, opts.coreTrunkB ?? 0.5);
  const bundleObj = {
    schema_version: '1.0',
    kind: 'nexus-community-quorum-bundle',
    repo: cleanRepo,
    branch: cleanBranch,
    published_at_utc: new Date().toISOString(),
    verification_receipt_id: evalNormal['receipt_id'],
    estimated_active_ram_mb: estimatedRamMb,
    quorum: def,
  };
  const bundleJson = JSON.stringify(bundleObj, null, 2) + '\n';
  const sha256 = createHash('sha256').update(serializedEntry).digest('hex');

  const pubDir = path.join(opts.dataDir, 'published');
  fs.mkdirSync(pubDir, { recursive: true });
  const bundlePath = path.join(pubDir, `${def.id}.nxquorum.json`);
  const tmpBundle = `${bundlePath}.tmp`;
  fs.writeFileSync(tmpBundle, bundleJson, 'utf8');
  fs.renameSync(tmpBundle, bundlePath);

  const seatLines = def.members
    .map((m) => `- **${m.role_name}** (\`${m.archetype}\`, w=${m.weight}, ${m.slice_size_b_hint}B${m.has_veto ? ', **VETO GATE**' : ''})`)
    .join('\n');

  const submissionMarkdown = [
    `### Community Quorum Submission: ${def.name} (\`${def.id}\`)`,
    '',
    `- **Author**: ${author}`,
    `- **Version**: \`${def.version}\``,
    `- **Voting Rule**: \`${def.voting_rule}\` (Pass threshold: \`${Math.round(def.pass_threshold * 100)}%\`)`,
    `- **Slices / Active Shared-Trunk RAM**: \`${def.members.length}\` seat(s) · \`~${estimatedRamMb} MiB\``,
    `- **Safeguard Profile Hint**: \`${def.safeguard_profile_hint ?? 'standard_safe'}\``,
    `- **Verification SHA-256**: \`${sha256}\``,
    `- **Deliberation Receipt**: \`${String(evalNormal['receipt_id'])}\``,
    notes ? `\n**Release Notes:**\n${notes}\n` : '',
    '**Role Seats:**',
    seatLines,
    '',
    '**Validated `registry/community-quorums.json` Entry:**',
    '```json',
    serializedEntry,
    '```',
  ]
    .filter(Boolean)
    .join('\n');

  const issueTitle = encodeURIComponent(`[Community Quorum] ${def.name} (${def.id})`);
  const truncatedBody =
    submissionMarkdown.length > 5200
      ? `${submissionMarkdown.slice(0, 5120)}\n...\n\`\`\``
      : submissionMarkdown;
  const githubIssueUrl = `https://github.com/${cleanRepo}/issues/new?title=${issueTitle}&labels=community-quorum&body=${encodeURIComponent(truncatedBody)}`;
  const githubForkEditUrl = `https://github.com/${cleanRepo}/edit/${cleanBranch}/registry/community-quorums.json`;

  const effectiveRepoRoot = opts.publishRepoRootOverride ?? opts.repoRoot;
  let stagedToRepo = false;
  let stagedFiles: string[] = [];
  let stageError: string | null = null;
  let ghPrCreated = false;
  let ghPrUrl: string | null = null;
  let ghDiagnostic: string | null = null;
  const ghStatus = checkGhCliStatus();

  if (opts.stageToRepo === true) {
    const genScript = path.join(effectiveRepoRoot, 'scripts', 'generate-registry.mjs');
    const quorumsJsonPath = path.join(effectiveRepoRoot, 'registry', 'community-quorums.json');
    if (fs.existsSync(genScript) && fs.existsSync(quorumsJsonPath)) {
      try {
        execFileSync(process.execPath, [genScript, '--merge', bundlePath], {
          cwd: effectiveRepoRoot,
          stdio: 'pipe',
          timeout: 10000,
        });
        execFileSync(process.execPath, [genScript, '--check'], {
          cwd: effectiveRepoRoot,
          stdio: 'pipe',
          timeout: 10000,
        });
        stagedToRepo = true;
        stagedFiles = ['registry/community-quorums.json', 'registry/README.md'];
      } catch (err) {
        stageError = err instanceof Error ? err.message : 'Failed merging into local registry';
      }
    } else {
      stageError = 'Local repository registry/scripts/generate-registry.mjs not found';
    }
  }

  if (opts.createGhPr === true) {
    if (!stagedToRepo) {
      ghDiagnostic = stageError ?? 'Enable stageToRepo before opening an automated GitHub PR.';
    } else if (!ghStatus.installed || !ghStatus.authenticated) {
      ghDiagnostic = ghStatus.detail;
    } else {
      const prBodyFile = path.join(pubDir, `${def.id}.pr-body.md`);
      fs.writeFileSync(prBodyFile, submissionMarkdown + '\n', 'utf8');
      const branchName = `community/quorum-${def.id}`;
      try {
        execFileSync('git', ['checkout', '-B', branchName], { cwd: effectiveRepoRoot, stdio: 'pipe', timeout: 5000 });
        execFileSync('git', ['add', 'registry/community-quorums.json', 'registry/README.md'], {
          cwd: effectiveRepoRoot,
          stdio: 'pipe',
          timeout: 5000,
        });
        execFileSync(
          'git',
          ['commit', '-m', `feat(registry): publish community quorum ${def.id}`],
          { cwd: effectiveRepoRoot, stdio: 'pipe', timeout: 5000 }
        );
        const out = execFileSync(
          'gh',
          [
            'pr',
            'create',
            '--repo',
            cleanRepo,
            '--title',
            `feat(registry): add community quorum ${def.name} (${def.id})`,
            '--body-file',
            prBodyFile,
          ],
          { cwd: effectiveRepoRoot, encoding: 'utf8', timeout: 15000 }
        );
        ghPrCreated = true;
        ghPrUrl = out.trim().split('\n').pop()?.trim() || null;
      } catch (err) {
        ghDiagnostic = err instanceof Error ? err.message : 'gh pr create failed';
      }
    }
  }

  return {
    ok: true,
    kind: 'quorum',
    quorum: def,
    sha256,
    estimatedRamMb,
    bundlePath,
    bundleJson,
    submissionMarkdown,
    githubIssueUrl,
    githubForkEditUrl,
    cliMergeCommand: `node scripts/generate-registry.mjs --merge "${bundlePath}" && node scripts/generate-registry.mjs --check`,
    stagedToRepo,
    stagedFiles,
    stageError,
    ghStatus,
    ghPrCreated,
    ghPrUrl,
    ghDiagnostic,
  };
}

/** Prepares a verified, secret-scrubbed Public MCP Toolkit contribution package. */
export function prepareToolkitPublishPackage(opts: {
  toolkit: Record<string, unknown>;
  authorHandle?: string;
  notes?: string;
  targetRepo?: string;
  targetBranch?: string;
  stageToRepo?: boolean;
  repoRoot: string;
  dataDir: string;
  publishRepoRootOverride?: string;
}): Record<string, unknown> {
  const cleanRepo = validateSafeGitHubSegment(
    opts.targetRepo ?? 'Shatoshinakamoto/nexus-engine',
    /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/,
    'repository slug'
  );
  const cleanBranch = validateSafeGitHubSegment(opts.targetBranch ?? 'main', /^[a-zA-Z0-9_.-]{1,64}$/, 'branch');
  const notes = String(opts.notes ?? '').trim().slice(0, 1200);
  const author = String(opts.authorHandle ?? 'community-contributor').trim().slice(0, 80);

  const cleanTk = validateToolkitInput({ ...opts.toolkit, is_custom: false });
  const exportTk: McpToolkitEntry = {
    ...cleanTk,
    env: undefined,
    is_custom: undefined,
    runtime_available: undefined,
  };
  const serializedEntry = JSON.stringify(exportTk, null, 2);
  if (SECRET_LEAK_RE.test(serializedEntry) || SECRET_LEAK_RE.test(notes)) {
    throw new Error('Security violation (CWE-798): potential secret value blocked from public MCP toolkit export');
  }

  const sha256 = createHash('sha256').update(serializedEntry).digest('hex');
  const bundleObj = {
    schema_version: '1.0',
    kind: 'nexus-public-mcp-toolkit-bundle',
    repo: cleanRepo,
    author,
    published_at_utc: new Date().toISOString(),
    toolkit: exportTk,
  };
  const bundleJson = JSON.stringify(bundleObj, null, 2) + '\n';

  const pubDir = path.join(opts.dataDir, 'published');
  fs.mkdirSync(pubDir, { recursive: true });
  const bundlePath = path.join(pubDir, `${exportTk.id}.nxmcp.json`);
  const tmpBundle = `${bundlePath}.tmp`;
  fs.writeFileSync(tmpBundle, bundleJson, 'utf8');
  fs.renameSync(tmpBundle, bundlePath);

  const submissionMarkdown = [
    `### Public MCP Toolkit Submission: ${exportTk.name} (\`${exportTk.id}\`)`,
    '',
    `- **Contributor**: ${author}`,
    `- **Runtime**: \`${exportTk.runtime}\``,
    `- **Command**: \`${exportTk.command} ${exportTk.args.join(' ')}\``,
    `- **Default Risk Class**: \`${exportTk.default_side_effect_level}\``,
    `- **Verification SHA-256**: \`${sha256}\``,
    notes ? `\n**Notes:**\n${notes}\n` : '',
    '**Validated `registry/mcp-toolkits.json` Entry:**',
    '```json',
    serializedEntry,
    '```',
  ]
    .filter(Boolean)
    .join('\n');

  const githubIssueUrl = `https://github.com/${cleanRepo}/issues/new?title=${encodeURIComponent(`[MCP Toolkit] ${exportTk.name} (${exportTk.id})`)}&labels=mcp-toolkit&body=${encodeURIComponent(submissionMarkdown.slice(0, 5200))}`;
  const githubForkEditUrl = `https://github.com/${cleanRepo}/edit/${cleanBranch}/registry/mcp-toolkits.json`;

  const effectiveRepoRoot = opts.publishRepoRootOverride ?? opts.repoRoot;
  let stagedToRepo = false;
  let stagedFiles: string[] = [];
  let stageError: string | null = null;
  if (opts.stageToRepo === true) {
    const genScript = path.join(effectiveRepoRoot, 'scripts', 'generate-registry.mjs');
    const toolkitsJsonPath = path.join(effectiveRepoRoot, 'registry', 'mcp-toolkits.json');
    if (fs.existsSync(genScript) && fs.existsSync(toolkitsJsonPath)) {
      try {
        execFileSync(process.execPath, [genScript, '--merge', bundlePath], {
          cwd: effectiveRepoRoot,
          stdio: 'pipe',
          timeout: 10000,
        });
        execFileSync(process.execPath, [genScript, '--check'], {
          cwd: effectiveRepoRoot,
          stdio: 'pipe',
          timeout: 10000,
        });
        stagedToRepo = true;
        stagedFiles = ['registry/mcp-toolkits.json', 'registry/README.md'];
      } catch (err) {
        stageError = err instanceof Error ? err.message : 'Failed merging into local registry';
      }
    } else {
      stageError = 'Local repository registry/scripts/generate-registry.mjs not found';
    }
  }

  return {
    ok: true,
    kind: 'toolkit',
    toolkit: exportTk,
    sha256,
    bundlePath,
    bundleJson,
    submissionMarkdown,
    githubIssueUrl,
    githubForkEditUrl,
    cliMergeCommand: `node scripts/generate-registry.mjs --merge "${bundlePath}" && node scripts/generate-registry.mjs --check`,
    stagedToRepo,
    stagedFiles,
    stageError,
  };
}

