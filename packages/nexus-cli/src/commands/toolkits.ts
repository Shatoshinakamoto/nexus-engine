// =============================================================================
// File: packages/nexus-cli/src/commands/toolkits.ts
// Purpose: Implements `nexus-cli tools catalog`, `nexus-cli tools add`, and
//          `nexus-cli registry generate` for multi-runtime MCP toolkits
//          (npx, uvx, npm, python, docker, Go/Rust/binary) and public GitHub repo catalogs.
// Security Controls:
//   - CWE-20 / CWE-78: Validates commands and args without shell metacharacters (`shell: false`).
//   - CWE-798: Scrubs env var values from exported public manifests.
// =============================================================================

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { compileToolCard, McpToolDefinition, SqliteStore, ToolCard } from '@nexus-engine/mcp-gateway';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_REPO_ROOT = path.resolve(__dirname, '../../../..');

const VALID_RUNTIMES = new Set([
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
const SHELL_META_RE = /[;|&`$\r\n\0<>]/;

export interface PublicToolkitEntry {
  id: string;
  name: string;
  runtime: string;
  category?: string;
  package_or_repo?: string;
  homepage?: string;
  transport?: 'stdio' | 'sse';
  command: string;
  args: string[];
  env_keys?: Array<{ key: string; required?: boolean; description?: string }>;
  default_side_effect_level?: 'readonly' | 'write' | 'destructive';
  description: string;
  popularity_tier?: string;
  sample_tools?: Array<{
    name: string;
    side_effect_level?: 'readonly' | 'write' | 'destructive';
    capability_tags?: string;
    description?: string;
    /** NTI-42: the gateway holds this tool's calls until the owner approves them (NEXUS_MCP_APPROVAL_TOOLS). */
    requires_approval?: boolean;
  }>;
}

export interface ToolsCatalogOptions {
  runtime?: string;
  query?: string;
  registry?: string;
  json?: boolean;
}

export interface ToolsAddOptions {
  preset?: string;
  name?: string;
  runtime?: string;
  command?: string;
  args?: string;
  env?: string;
  sideEffect?: string;
  registerSqlite?: boolean;
  db?: string;
  outGateway?: string;
  exportPublic?: string;
  registry?: string;
}

export interface RegistryGenerateOptions {
  check?: boolean;
  merge?: string;
}

export function resolvePublicToolkitsPath(explicitPath?: string): string {
  if (explicitPath) {
    return path.resolve(process.cwd(), explicitPath);
  }
  const fromCwd = path.resolve(process.cwd(), 'registry/mcp-toolkits.json');
  if (fs.existsSync(fromCwd)) return fromCwd;
  return path.join(DEFAULT_REPO_ROOT, 'registry/mcp-toolkits.json');
}

export function loadPublicToolkitsCatalog(explicitPath?: string): PublicToolkitEntry[] {
  const filePath = resolvePublicToolkitsPath(explicitPath);
  if (!fs.existsSync(filePath)) {
    throw new Error(`Public MCP toolkit catalog not found at '${filePath}'`);
  }
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as { toolkits?: PublicToolkitEntry[] };
  if (!parsed || !Array.isArray(parsed.toolkits)) {
    throw new Error(`Invalid public MCP toolkit catalog structure in '${filePath}'`);
  }
  return parsed.toolkits;
}

export function checkBinaryOnPath(binaryName: string): boolean {
  const clean = binaryName.trim();
  if (!clean || SHELL_META_RE.test(clean)) return false;
  if (clean.includes('/') || clean.includes('\\')) {
    try {
      fs.accessSync(clean, fs.constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
  const probeCmd = process.platform === 'win32' ? 'where' : 'which';
  try {
    execFileSync(probeCmd, [clean], { stdio: 'ignore', timeout: 1500 });
    return true;
  } catch {
    return false;
  }
}

function assertSafeServerInput(name: string, runtime: string, command: string, args: string[]): void {
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(name)) {
    throw new Error(`Invalid toolkit name '${name}'; expected ^[a-zA-Z0-9_-]{1,64}$`);
  }
  if (!VALID_RUNTIMES.has(runtime)) {
    throw new Error(`Unsupported runtime '${runtime}'`);
  }
  if (!command || command.length > 512 || SHELL_META_RE.test(command)) {
    throw new Error(`Unsafe or invalid MCP command '${command}'`);
  }
  if (args.some((a) => SHELL_META_RE.test(a))) {
    throw new Error('MCP arguments must not contain shell metacharacters (;|&`$<>\\r\\n\\0)');
  }
}

export async function executeToolsCatalog(options: ToolsCatalogOptions): Promise<void> {
  let toolkits = loadPublicToolkitsCatalog(options.registry);
  if (options.runtime) {
    const rt = options.runtime.trim().toLowerCase();
    toolkits = toolkits.filter((t) => t.runtime.toLowerCase() === rt);
  }
  if (options.query) {
    const q = options.query.trim().toLowerCase();
    toolkits = toolkits.filter(
      (t) =>
        t.id.toLowerCase().includes(q) ||
        t.name.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        (t.category || '').toLowerCase().includes(q)
    );
  }

  const enriched = toolkits.map((tk) => ({
    ID: tk.id,
    Runtime: tk.runtime,
    Ready: checkBinaryOnPath(tk.command) ? 'READY' : `missing:${tk.command}`,
    Risk: tk.default_side_effect_level || 'readonly',
    Command: `${tk.command} ${(tk.args || []).join(' ')}`.trim(),
  }));

  if (options.json) {
    console.log(JSON.stringify({ count: toolkits.length, toolkits }, null, 2));
    return;
  }

  console.log(`\n=== Public MCP Toolkit Registry (${toolkits.length} entries) ===`);
  if (enriched.length === 0) {
    console.log('No matching MCP toolkits found.');
    return;
  }
  console.table(enriched);
}

export async function executeToolsAdd(options: ToolsAddOptions): Promise<void> {
  let presetEntry: PublicToolkitEntry | undefined;
  if (options.preset) {
    const catalog = loadPublicToolkitsCatalog(options.registry);
    presetEntry = catalog.find(
      (t) =>
        t.id.toLowerCase() === options.preset!.trim().toLowerCase() ||
        (t.package_or_repo && t.package_or_repo.toLowerCase() === options.preset!.trim().toLowerCase())
    );
    if (!presetEntry) {
      throw new Error(`Preset toolkit '${options.preset}' not found in public catalog`);
    }
  }

  const name = (options.name || presetEntry?.id || '').trim();
  const runtime = (options.runtime || presetEntry?.runtime || '').trim().toLowerCase();
  const command = (options.command || presetEntry?.command || '').trim();
  const args: string[] =
    typeof options.args === 'string'
      ? options.args
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : [...(presetEntry?.args || [])];
  const sideEffect = (options.sideEffect || presetEntry?.default_side_effect_level || 'readonly').trim() as
    | 'readonly'
    | 'write'
    | 'destructive';

  if (!name || !runtime || !command) {
    throw new Error('Provide --preset <id> OR --name <name> --runtime <rt> --command <cmd>');
  }
  if (!['readonly', 'write', 'destructive'].includes(sideEffect)) {
    throw new Error(`Invalid --side-effect '${sideEffect}'`);
  }
  assertSafeServerInput(name, runtime, command, args);

  const envMap: Record<string, string> = {};
  const envKeys: Array<{ key: string; required: boolean; description: string }> = [
    ...(presetEntry?.env_keys || []).map((ek) => ({
      key: ek.key,
      required: Boolean(ek.required),
      description: ek.description || '',
    })),
  ];
  if (options.env) {
    for (const pair of options.env.split(',').map((s) => s.trim()).filter(Boolean)) {
      const eq = pair.indexOf('=');
      if (eq <= 0) throw new Error(`Invalid --env entry '${pair}'; expected KEY=VALUE`);
      const k = pair.slice(0, eq).trim();
      const v = pair.slice(eq + 1);
      if (!/^[A-Z_][A-Z0-9_]*$/i.test(k)) {
        throw new Error(`Invalid environment variable name '${k}'`);
      }
      envMap[k] = v;
      if (!envKeys.some((e) => e.key === k)) {
        envKeys.push({ key: k, required: true, description: 'Operator supplied environment variable' });
      }
    }
  }

  const toolsMeta = presetEntry?.sample_tools?.length
    ? presetEntry.sample_tools
    : [
        {
          name: `${runtime}_default_tool`,
          side_effect_level: sideEffect,
          capability_tags: `${runtime},mcp,custom`,
          description: presetEntry?.description || `Custom ${runtime} MCP server entry`,
        },
      ];
  const allowedTools = toolsMeta.map((t) => `${name}:${t.name}`);
  const toolPolicies: Record<string, 'readonly' | 'write' | 'destructive'> = {};
  for (const t of toolsMeta) {
    toolPolicies[`${name}:${t.name}`] = t.side_effect_level || sideEffect;
  }

  // NTI-42: tools the catalog marks `requires_approval` wait for the owner's app before they run. The gateway then
  // also needs NEXUS_MCP_APPROVER_TOKEN (a separate secret, never written here; NIST AC-5, CWE-798).
  // SECURITY: the flag holds a tool of any risk level (readonly too since 2026-12-22). Dropping it here for some tools
  // would let them run without the asking that the catalog promises (CWE-636, NIST AC-3).
  const approvalTools = toolsMeta
    .filter((t) => (t as { requires_approval?: boolean }).requires_approval === true)
    .map((t) => `${name}:${t.name}`);

  const gatewayEnvConfig = {
    NEXUS_MCP_SERVERS: [
      {
        name,
        options: {
          type: 'stdio',
          command,
          args,
          ...(Object.keys(envMap).length > 0 ? { env: envMap } : {}),
        },
      },
    ],
    NEXUS_MCP_ALLOWED_TOOLS: allowedTools.join(','),
    NEXUS_MCP_TOOL_POLICIES: toolPolicies,
    ...(approvalTools.length > 0
      ? // SECURITY: no placeholder token is written (a placeholder could be used as a real secret, CWE-798/CWE-1392);
        // the gateway refuses to start until NEXUS_MCP_APPROVER_TOKEN is set, so the hold fails closed.
        { NEXUS_MCP_APPROVAL_TOOLS: approvalTools.join(',') }
      : {}),
  };

  if (options.outGateway) {
    const outPath = path.resolve(process.cwd(), options.outGateway);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(gatewayEnvConfig, null, 2) + '\n', 'utf8');
  }

  const publicEntry: PublicToolkitEntry = {
    id: name,
    name: presetEntry?.name || `${name} (${runtime})`,
    runtime,
    category: presetEntry?.category || 'devtools',
    package_or_repo: presetEntry?.package_or_repo || command,
    homepage: presetEntry?.homepage || 'https://github.com/Shatoshinakamoto/nexus-engine',
    transport: 'stdio',
    command,
    args,
    env_keys: envKeys,
    default_side_effect_level: sideEffect,
    description: presetEntry?.description || `Custom ${runtime} MCP toolkit registered via nexus-cli.`,
    popularity_tier: 'community',
    sample_tools: toolsMeta,
  };

  if (options.exportPublic) {
    const pubPath = path.resolve(process.cwd(), options.exportPublic);
    fs.mkdirSync(path.dirname(pubPath), { recursive: true });
    fs.writeFileSync(pubPath, JSON.stringify({ toolkit: publicEntry }, null, 2) + '\n', 'utf8');
  }

  let registeredCount = 0;
  if (options.registerSqlite) {
    const allowedEnv = process.env.NEXUS_ALLOWED_SERVERS || process.env.MCP_ALLOWED_SERVERS;
    const allowedServers = allowedEnv
      ? allowedEnv.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
      : null;
    if (allowedServers && !allowedServers.includes(name.toLowerCase())) {
      throw new Error(`Security violation: MCP server '${name}' is not authorized by allow-list`);
    }
    const dbPath = options.db || process.env.NEXUS_DB_PATH || './nexus_state.db';
    const store = new SqliteStore(dbPath);
    try {
      const cards: ToolCard[] = toolsMeta.map((t) => {
        const def: McpToolDefinition = {
          name: t.name,
          description: t.description || publicEntry.description,
          side_effect_level: t.side_effect_level || sideEffect,
          capability_tags: t.capability_tags || `${runtime},${name}`,
          inputSchema: { type: 'object', properties: {} },
        };
        return compileToolCard(name, def);
      });
      store.upsertToolCards(cards);
      registeredCount = cards.length;
    } finally {
      store.close();
    }
  }

  console.log(
    JSON.stringify(
      {
        ok: true,
        toolkit: name,
        runtime,
        runtime_available_locally: checkBinaryOnPath(command),
        registered_sqlite_cards: registeredCount,
        gateway_env: gatewayEnvConfig,
        public_registry_entry: publicEntry,
      },
      null,
      2
    )
  );
}

export async function executeRegistryGenerate(options: RegistryGenerateOptions): Promise<void> {
  const genScript = path.join(DEFAULT_REPO_ROOT, 'scripts/generate-registry.mjs');
  if (!fs.existsSync(genScript)) {
    throw new Error(`Registry generator script not found at '${genScript}'`);
  }
  const args = [genScript];
  if (options.check) args.push('--check');
  if (options.merge) args.push('--merge', path.resolve(process.cwd(), options.merge));
  const output = execFileSync(process.execPath, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  process.stdout.write(output);
}
