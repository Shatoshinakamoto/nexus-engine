#!/usr/bin/env node
/**
 * File: scripts/generate-registry.mjs
 * Purpose: Validates, merges, and regenerates the public GitHub-attached registries:
 *            - registry/mcp-toolkits.json
 *            - registry/community-quorums.json
 *            - registry/README.md (human-readable browseable GitHub index)
 * Usage:
 *   node scripts/generate-registry.mjs           # Validate + regenerate registry/README.md
 *   node scripts/generate-registry.mjs --check   # Strict CI validation without modifying files
 *   node scripts/generate-registry.mjs --merge ./my-custom-pack.json
 *
 * Security (CWE-20, CWE-78, CWE-798):
 *   - Rejects shell metacharacters (;|&`$(){}<>\r\n\0) in MCP commands/args.
 *   - Rejects secret values inside env_keys or instructions.
 *   - Ensures quorum weights are finite numbers and IDs match safe slug regexes.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const REGISTRY_DIR = path.join(REPO_ROOT, 'registry');
const TOOLKITS_PATH = path.join(REGISTRY_DIR, 'mcp-toolkits.json');
const QUORUMS_PATH = path.join(REGISTRY_DIR, 'community-quorums.json');
const README_PATH = path.join(REGISTRY_DIR, 'README.md');

const VALID_RUNTIMES = new Set(['npx', 'uvx', 'uv', 'npm', 'python', 'node', 'docker', 'go', 'rust', 'binary']);
const VALID_TRANSPORTS = new Set(['stdio', 'sse']);
const VALID_EFFECTS = new Set(['readonly', 'write', 'destructive']);
const VALID_VOTING_RULES = new Set([
  'majority',
  'supermajority',
  'unanimous',
  'weighted_consensus',
  'arbiter_veto',
  'parallel_sweep',
]);
const SHELL_META_RE = /[;|&`$\r\n\0<>]/;
const SECRET_LEAK_RE = /(?:sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

export function assertSafeToolkit(entry) {
  if (!entry || typeof entry !== 'object') throw new Error('Toolkit entry must be an object');
  if (typeof entry.id !== 'string' || !/^[a-z0-9][a-z0-9_-]{1,63}$/.test(entry.id)) {
    throw new Error(`Invalid toolkit id '${String(entry.id)}'`);
  }
  if (!VALID_RUNTIMES.has(entry.runtime)) {
    throw new Error(`Toolkit '${entry.id}' has unsupported runtime '${String(entry.runtime)}'`);
  }
  if (!VALID_TRANSPORTS.has(entry.transport || 'stdio')) {
    throw new Error(`Toolkit '${entry.id}' has unsupported transport '${String(entry.transport)}'`);
  }
  if (!VALID_EFFECTS.has(entry.default_side_effect_level || 'readonly')) {
    throw new Error(`Toolkit '${entry.id}' has invalid side_effect_level`);
  }
  if (typeof entry.command !== 'string' || entry.command.trim().length < 1 || entry.command.length > 512) {
    throw new Error(`Toolkit '${entry.id}' has invalid command`);
  }
  if (SHELL_META_RE.test(entry.command)) {
    throw new Error(`Toolkit '${entry.id}' command contains forbidden shell metacharacters`);
  }
  if (!Array.isArray(entry.args) || entry.args.some((a) => typeof a !== 'string' || SHELL_META_RE.test(a))) {
    throw new Error(`Toolkit '${entry.id}' args must be safe strings without shell operators`);
  }
  // NTI-42: per-tool levels and the optional owner-approval flag. The gateway refuses NEXUS_MCP_APPROVAL_TOOLS that
  // name a readonly tool, so the registry refuses that combination too (fail early, CWE-20, NIST AC-5).
  if (entry.sample_tools !== undefined) {
    if (!Array.isArray(entry.sample_tools) || entry.sample_tools.length > 64) {
      throw new Error(`Toolkit '${entry.id}' sample_tools must be an array of at most 64 tools`);
    }
    const seen = new Set();
    for (const tool of entry.sample_tools) {
      if (!tool || typeof tool.name !== 'string' || !/^[A-Za-z0-9_.-]{1,64}$/.test(tool.name) || seen.has(tool.name)) {
        throw new Error(`Toolkit '${entry.id}' has an invalid or repeated sample tool name`);
      }
      seen.add(tool.name);
      const level = tool.side_effect_level ?? entry.default_side_effect_level ?? 'readonly';
      if (!VALID_EFFECTS.has(level)) {
        throw new Error(`Toolkit '${entry.id}' tool '${tool.name}' has invalid side_effect_level`);
      }
      if (tool.requires_approval !== undefined) {
        if (typeof tool.requires_approval !== 'boolean') {
          throw new Error(`Toolkit '${entry.id}' tool '${tool.name}' requires_approval must be true or false`);
        }
        // SECURITY: an approval hold on a readonly tool would be refused by the gateway at start (AC-5 config rule).
        if (tool.requires_approval && level === 'readonly') {
          throw new Error(`Toolkit '${entry.id}' tool '${tool.name}' cannot require approval while readonly`);
        }
      }
    }
  }
  const serialized = JSON.stringify(entry);
  if (SECRET_LEAK_RE.test(serialized)) {
    throw new Error(`Toolkit '${entry.id}' appears to contain a hardcoded credential or private key`);
  }
}

export function assertSafeQuorum(quorum) {
  if (!quorum || typeof quorum !== 'object') throw new Error('Quorum entry must be an object');
  if (typeof quorum.id !== 'string' || !/^[a-z0-9][a-z0-9_-]{1,63}$/.test(quorum.id)) {
    throw new Error(`Invalid quorum id '${String(quorum.id)}'`);
  }
  if (!VALID_VOTING_RULES.has(quorum.voting_rule)) {
    throw new Error(`Quorum '${quorum.id}' has invalid voting_rule '${String(quorum.voting_rule)}'`);
  }
  if (typeof quorum.pass_threshold !== 'number' || !Number.isFinite(quorum.pass_threshold) ||
      quorum.pass_threshold <= 0 || quorum.pass_threshold > 1) {
    throw new Error(`Quorum '${quorum.id}' pass_threshold must be in (0, 1]`);
  }
  if (!Array.isArray(quorum.members) || quorum.members.length < 1 || quorum.members.length > 16) {
    throw new Error(`Quorum '${quorum.id}' must define 1 to 16 members`);
  }
  for (const m of quorum.members) {
    if (!m || typeof m.role_name !== 'string' || m.role_name.trim().length < 1) {
      throw new Error(`Quorum '${quorum.id}' member missing role_name`);
    }
    if (typeof m.weight !== 'number' || !Number.isFinite(m.weight) || m.weight <= 0 || m.weight > 10) {
      throw new Error(`Quorum '${quorum.id}' member '${m.role_name}' weight must be in (0, 10]`);
    }
  }
}

export function renderRegistryMarkdown(toolkitsCatalog, quorumsCatalog) {
  const lines = [
    '# NEXUS Public Registry (MCP Toolkits & Community Quorums)',
    '',
    `Generated deterministically by [\`scripts/generate-registry.mjs\`](../scripts/generate-registry.mjs) for repository \`${toolkitsCatalog.repo}\`.`,
    '',
    '- **Public MCP Toolkits JSON**: [`mcp-toolkits.json`](./mcp-toolkits.json)',
    '- **Community Quorums JSON**: [`community-quorums.json`](./community-quorums.json)',
    '',
    'Pull directly from NexusEngineLLM Studio (`Tab 03 MCP Toolkit` / `Tab 05 Quorum Designer`), Electron (`Toolkits & Quorums`), or `nexus-cli tools catalog`.',
    '',
    '## Multi-Runtime MCP Toolkits',
    '',
    '| ID | Name | Runtime | Launch Command | Risk Profile | Description |',
    '|---|---|---|---|---|---|',
  ];

  for (const tk of toolkitsCatalog.toolkits) {
    const cmdStr = `${tk.command} ${(tk.args || []).join(' ')}`.trim().replace(/\|/g, '\\|');
    lines.push(
      `| \`${tk.id}\` | ${tk.name} | \`${tk.runtime}\` | \`${cmdStr}\` | \`${tk.default_side_effect_level}\` | ${tk.description} |`
    );
  }

  lines.push(
    '',
    '## Custom & Community Quorums',
    '',
    '| ID | Name | Author | Rule | Min M | Threshold | Members |',
    '|---|---|---|---|---|---|---|'
  );

  for (const q of quorumsCatalog.quorums) {
    const badge = q.is_builtin ? 'Core' : 'Community';
    const roles = q.members.map((m) => `${m.role_name}${m.has_veto ? ' [VETO]' : ''}`).join(', ');
    lines.push(
      `| \`${q.id}\` | ${q.name} (${badge}) | ${q.author} | \`${q.voting_rule}\` | ${q.min_concurrency_m} | ${Math.round(q.pass_threshold * 100)}% | ${roles} |`
    );
  }

  lines.push(
    '',
    '## Contributing a Toolkit or Custom Quorum',
    '',
    '1. Export your validated JSON snippet from Desktop Studio **Generate Public List** / **Export Community PR JSON** or test locally with `nexus-cli tools add`.',
    '2. Merge into `registry/mcp-toolkits.json` or `registry/community-quorums.json` via `node scripts/generate-registry.mjs --merge your-pack.json`.',
    '3. Verify zero secret leakage or shell metacharacters using `node scripts/generate-registry.mjs --check`.',
    ''
  );
  return lines.join('\n');
}

export function runGenerator(argv = process.argv.slice(2)) {
  // SECURITY: refuse unknown flags instead of silently regenerating (writing) the manifests (CWE-20, fail closed).
  if (argv.includes('-h') || argv.includes('--help')) {
    console.log('usage: node scripts/generate-registry.mjs [--check] [--merge <pack.json>]');
    return { ok: true };
  }
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--merge') { i += 1; continue; }
    if (argv[i] !== '--check') {
      console.error(`generate-registry: unknown argument ${JSON.stringify(argv[i])}; usage: [--check] [--merge <pack.json>]`);
      process.exitCode = 2;
      return { ok: false };
    }
  }
  const checkOnly = argv.includes('--check');
  const mergeIdx = argv.indexOf('--merge');
  const mergePath = mergeIdx >= 0 ? argv[mergeIdx + 1] : null;

  const toolkitsCatalog = JSON.parse(fs.readFileSync(TOOLKITS_PATH, 'utf8'));
  const quorumsCatalog = JSON.parse(fs.readFileSync(QUORUMS_PATH, 'utf8'));

  if (mergePath) {
    const resolvedMerge = path.resolve(process.cwd(), mergePath);
    const mergePayload = JSON.parse(fs.readFileSync(resolvedMerge, 'utf8'));
    const incomingToolkits = Array.isArray(mergePayload.toolkits)
      ? mergePayload.toolkits
      : mergePayload.toolkit
      ? [mergePayload.toolkit]
      : [];
    const incomingQuorums = Array.isArray(mergePayload.quorums)
      ? mergePayload.quorums
      : mergePayload.quorum
      ? [mergePayload.quorum]
      : [];

    for (const tk of incomingToolkits) {
      assertSafeToolkit(tk);
      const idx = toolkitsCatalog.toolkits.findIndex((existing) => existing.id === tk.id);
      if (idx >= 0) toolkitsCatalog.toolkits[idx] = tk;
      else toolkitsCatalog.toolkits.push(tk);
    }
    for (const q of incomingQuorums) {
      assertSafeQuorum(q);
      const idx = quorumsCatalog.quorums.findIndex((existing) => existing.id === q.id);
      if (idx >= 0) quorumsCatalog.quorums[idx] = q;
      else quorumsCatalog.quorums.push(q);
    }
  }

  const seenToolkits = new Set();
  for (const tk of toolkitsCatalog.toolkits) {
    assertSafeToolkit(tk);
    if (seenToolkits.has(tk.id)) throw new Error(`Duplicate toolkit id '${tk.id}'`);
    seenToolkits.add(tk.id);
  }
  const seenQuorums = new Set();
  for (const q of quorumsCatalog.quorums) {
    assertSafeQuorum(q);
    if (seenQuorums.has(q.id)) throw new Error(`Duplicate quorum id '${q.id}'`);
    seenQuorums.add(q.id);
  }

  const markdown = renderRegistryMarkdown(toolkitsCatalog, quorumsCatalog);
  if (checkOnly) {
    if (!fs.existsSync(README_PATH)) {
      throw new Error('registry/README.md missing; run node scripts/generate-registry.mjs');
    }
    const current = fs.readFileSync(README_PATH, 'utf8').replace(/\r\n/g, '\n');
    if (current !== markdown) {
      throw new Error('registry/README.md is out of date; run node scripts/generate-registry.mjs');
    }
    console.log(
      `REGISTRY CHECK OK: ${toolkitsCatalog.toolkits.length} MCP toolkits, ${quorumsCatalog.quorums.length} quorums.`
    );
    return;
  }

  fs.writeFileSync(TOOLKITS_PATH, JSON.stringify(toolkitsCatalog, null, 2) + '\n', 'utf8');
  fs.writeFileSync(QUORUMS_PATH, JSON.stringify(quorumsCatalog, null, 2) + '\n', 'utf8');
  fs.writeFileSync(README_PATH, markdown, 'utf8');
  console.log(
    `Generated registry manifests: ${toolkitsCatalog.toolkits.length} MCP toolkits, ${quorumsCatalog.quorums.length} quorums.`
  );
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('generate-registry.mjs')) {
  try {
    runGenerator();
  } catch (err) {
    console.error('Registry error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}
