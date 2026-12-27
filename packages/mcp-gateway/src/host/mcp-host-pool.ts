// =============================================================================
// File: packages/mcp-gateway/src/host/mcp-host-pool.ts
// Purpose: Multi-server MCP host pool using @modelcontextprotocol/sdk (`F-11`).
//          Connects to stdio/SSE servers, validates schemas with Zod, enforces
//          allow-lists, rate limits, secret redaction, and compiles tools into
//          compact ToolCard rows in SQLite nexus-store.
// Inputs: Server connection configurations, tool execution calls.
// Outputs: Registered ToolCards, execution results with secret scrubbing.
// Trust Boundaries:
//   - Subprocesses (stdio), remote HTTP/SSE endpoints, and untrusted tool inputs.
// Security Controls:
//   - CWE-284 (Improper Access Control): AllowListEnforcer rejects unapproved servers.
//   - CWE-400 (Resource Consumption): RateLimiter prevents call flooding.
//   - CWE-532 (Credential Exposure): SecretRedactor scrubs tokens, passwords, keys.
//   - NIST SP 800-53 AC-3, SC-5, IA-9: Complete access, rate, and credential gating.
// Dependencies: `@modelcontextprotocol/sdk`, `zod`, `SqliteStore`.
// =============================================================================

import { isIP } from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { DEFAULT_INHERITED_ENV_VARS, StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ListToolsResultSchema, ToolListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { AllowListEnforcer } from '../security/allow-list.js';
import { RateLimiter } from '../security/rate-limiter.js';
import { SecretRedactor } from '../security/redactor.js';
import { compileToolArgumentValidator } from '../security/tool-argument-validator.js';
import { fingerprintInputSchema } from '../security/schema-fingerprint.js';
import { compileToolCard } from '../compiler/tool-card-compiler.js';
import { limitSseResponse } from './sse-event-limit.js';
import { START_TAIL_BYTES, containedLaunch, runsIn, startFailure, type ContainedLaunch, type ContainmentOptions, type RunsIn } from './containment.js';
import { routedFetch } from './local-fetch.js';
import { createBoundedSsePostFetch, validateSsePostLimits, MAX_PENDING_SSE_POSTS, MAX_SSE_POST_HEADER_TIMEOUT_MS, type SsePostLimits } from './sse-post-limit.js';
import { SqliteStore } from '../store/sqlite-store.js';
import { GatewaySecurityOptions, McpToolDefinition, ToolCard } from '../types.js';

export interface StdioServerOptions {
  type: 'stdio';
  command: string;
  args?: string[];
  env?: Record<string, string>;
  /** Start it in a container, VM or namespace sandbox (host/containment.ts); absent = directly on this computer. */
  contain?: ContainmentOptions;
}

export interface SseServerOptions {
  type: 'sse';
  url: string;
}

export type ServerConnectionOptions = StdioServerOptions | SseServerOptions;

/** A known server is disconnected or has an invalidated registry. */
export class McpServerUnavailableError extends Error {
  constructor() { super('MCP server is stale or not connected'); }
}

/**
 * Builds the child-process environment for stdio MCP servers.
 *
 * Only non-secret operating-system essentials are inherited. Application
 * credentials and runtime configuration must be passed explicitly by the
 * operator in `overrides`, preventing accidental secret disclosure to child
 * processes (CWE-200, CWE-522).
 *
 * @param overrides Explicit environment entries configured for this server.
 * @param parentEnv Source environment; injectable for deterministic tests.
 * @returns A new, minimal environment object for the child process.
 * @throws Error when an override key is malformed or its value is not a string.
 */
export function buildStdioEnv(
  overrides: Record<string, string> = {},
  parentEnv: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const safeInheritedKeys = [
    'PATH', 'HOME', 'TMPDIR', 'TMP', 'TEMP',
    'SYSTEMROOT', 'WINDIR', 'PATHEXT', 'COMSPEC',
    'USERPROFILE', 'LANG', 'LC_ALL', 'LC_CTYPE',
  ];
  const result: Record<string, string> = {};

  // SECURITY: Inherit only platform essentials, never the full parent env.
  for (const key of safeInheritedKeys) {
    const value = parentEnv[key];
    if (typeof value === 'string') result[key] = value;
  }

  // SECURITY: Explicit per-server values are operator-approved, validated,
  // and merged after safe defaults so they can deliberately override them.
  for (const [key, value] of Object.entries(overrides)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || typeof value !== 'string') {
      throw new Error('Invalid stdio MCP environment variable');
    }
    result[key] = value;
  }

  return result;
}

const MAX_DISCOVERY_PAGES = 32;
const MAX_DISCOVERY_TOOLS = 2048;
const MAX_DISCOVERY_BYTES = 2 * 1024 * 1024;
const MAX_CURSOR_BYTES = 1024;
const DISCOVERY_TIMEOUT_MS = 25_000;
// Limits SDK stdio read buffering before JSON parsing, including call results.
const MAX_STDIO_READ_BUFFER_BYTES = 2 * 1024 * 1024;

function copyToolCard(card: ToolCard): ToolCard {
  return { ...card, embedding: Buffer.from(card.embedding) };
}

/** SDK request timeouts start only after the transport's opening handshake. */
export async function waitForMcpOpening(opening: Promise<void>, closed: Promise<never>, timeoutMs: number): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([opening, closed, new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error('MCP connection timed out')), timeoutMs);
    })]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

type RegistryFingerprint = { input: string; output: string | null; taskSupport: string | null };
class RegistryDriftError extends Error {}

function registryFingerprint(inputSchema: unknown, outputSchema: unknown, taskSupport: string | undefined): RegistryFingerprint {
  return {
    input: fingerprintInputSchema(JSON.stringify(inputSchema)),
    output: outputSchema === undefined ? null : fingerprintInputSchema(JSON.stringify(outputSchema)),
    taskSupport: taskSupport ?? null,
  };
}

export interface ManagedMcpServer {
  name: string;
  options: ServerConnectionOptions;
  client?: Client;
  transport?: StdioClientTransport | SSEClientTransport;
  connected: boolean;
  /** Reject further calls after a list-change notification or transport closure. */
  stale: boolean;
  staleReason?: 'tool_list_changed' | 'connection_closed' | 'schema_drift' | 'schema_check_failed';
  connecting?: Promise<ToolCard[]>;
  checking?: Promise<void>;
  tools: Map<string, ToolCard>;
  validators: Map<string, (args: unknown) => void>;
  fingerprints: Map<string, RegistryFingerprint>;
  /** Set while a contained server may be running: removes its container. */
  cleanup?: () => Promise<void>;
}

function isLoopbackHost(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (clean === 'localhost' || clean === '::1') return true;
  return isIP(clean) === 4 && clean.startsWith('127.');
}

function validateSseUrl(rawUrl: string, allowRemoteSse: boolean): URL {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('MCP SSE server URL is invalid');
  }
  if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password) {
    throw new Error('MCP SSE server must use http(s) without embedded credentials');
  }
  if (!allowRemoteSse && !isLoopbackHost(url.hostname)) {
    throw new Error('Security violation (CWE-918): MCP SSE server URL must use a loopback host unless allowRemoteSse is enabled');
  }
  return url;
}

/**
 * Manages a pool of active MCP servers and synchronizes their tool definitions.
 */
export class McpHostPool {
  private readonly servers: Map<string, ManagedMcpServer>;
  private readonly store?: SqliteStore;
  private readonly allowList: AllowListEnforcer;
  private readonly rateLimiter: RateLimiter;
  private readonly redactSecrets: boolean;
  private readonly verifyRegistryBeforeCall: boolean;
  private readonly ssePostLimits: SsePostLimits;
  private readonly allowRemoteSse: boolean;

  /**
   * Initializes host pool with security controls.
   *
   * @param store Optional SqliteStore for automatic ToolCard persistence.
   * @param securityOpts Security controls (allow-lists, rate limits, secret redaction).
   */
  constructor(store?: SqliteStore, securityOpts: GatewaySecurityOptions = {}) {
    this.servers = new Map<string, ManagedMcpServer>();
    this.store = store;
    this.allowList = new AllowListEnforcer(securityOpts.allowedServers, securityOpts.allowedTools);
    this.rateLimiter = new RateLimiter(securityOpts.rateLimitPerMinute ?? 60);
    this.redactSecrets = securityOpts.redactSecrets ?? true;
    this.verifyRegistryBeforeCall = securityOpts.verifyRegistryBeforeCall ?? false;
    this.allowRemoteSse = securityOpts.allowRemoteSse ?? false;
    this.ssePostLimits = {
      maxPending: securityOpts.sseMaxPendingPosts === undefined ? MAX_PENDING_SSE_POSTS : securityOpts.sseMaxPendingPosts,
      headerTimeoutMs: securityOpts.ssePostHeaderTimeoutMs === undefined ? MAX_SSE_POST_HEADER_TIMEOUT_MS : securityOpts.ssePostHeaderTimeoutMs,
    };
    // Validate at construction, even if this pool never connects an SSE server.
    validateSsePostLimits(this.ssePostLimits);
  }

  /**
   * Registers a server configuration in the pool.
   *
   * @param name Unique name for the MCP server.
   * @param options Connection parameters (stdio or SSE).
   * @throws Error if server is not authorized by allow-list.
   *
   * @security Enforces server allow-list before accepting configuration (CWE-284).
   */
  public registerServer(name: string, options: ServerConnectionOptions): void {
    if ([...this.servers.keys()].some((registered) => registered.toLowerCase() === name.toLowerCase())) {
      throw new Error(`MCP server '${name}' is already registered`);
    }
    if (!this.allowList.isServerAllowed(name)) {
      throw new Error(`Security violation: MCP server '${name}' is not authorized by allow-list (CWE-284)`);
    }
    if (options.type === 'sse') {
      validateSseUrl(options.url, this.allowRemoteSse);
    }

    this.servers.set(name, {
      name,
      options,
      connected: false,
      stale: false,
      tools: new Map<string, ToolCard>(),
      validators: new Map<string, (args: unknown) => void>(),
      fingerprints: new Map<string, RegistryFingerprint>(),
    });
  }

  /**
   * Connects to a registered MCP server, lists tools, compiles ToolCards, and stores them in SQLite.
   *
   * @param name Name of the server to connect.
   * @returns Array of compiled ToolCards.
   */
  public async connectServer(name: string): Promise<ToolCard[]> {
    const entry = this.servers.get(name);
    if (!entry) {
      throw new Error(`Server '${name}' is not registered`);
    }
    if (entry.stale) throw new Error(`MCP server '${name}' is stale; restart and review its tool definitions`);
    if (entry.connected && entry.client) return [...entry.tools.values()].map(copyToolCard);
    if (entry.connecting) return entry.connecting;

    const connecting = this.connectServerEntry(name, entry);
    entry.connecting = connecting;
    try {
      return await connecting;
    } finally {
      if (entry.connecting === connecting) entry.connecting = undefined;
    }
  }

  private async connectServerEntry(name: string, entry: ManagedMcpServer): Promise<ToolCard[]> {
    // Initialize MCP Client
    const client = new Client(
      {
        name: `nexus-gateway-${name}`,
        version: '0.1.0',
      },
      {
        capabilities: {},
      }
    );

    let closed = false;
    let errorTail: string | undefined; // the last error output of a contained server, until it has started
    let rejectOpening!: (error: Error) => void;
    const closedDuringOpening = new Promise<never>((_resolve, reject) => { rejectOpening = reject; });
    // Register before discovery so a notification racing the initial list is
    // not lost. Never refresh/reapprove changed schemas automatically.
    client.setNotificationHandler(ToolListChangedNotificationSchema, () => {
      entry.stale = true;
      entry.staleReason ??= 'tool_list_changed';
      entry.tools.clear();
      entry.validators.clear();
      entry.fingerprints.clear();
    });
    client.onclose = () => {
      closed = true;
      rejectOpening(new Error('MCP transport closed during connection'));
      if (entry.client === client) {
        entry.stale = true;
        entry.staleReason ??= 'connection_closed';
        entry.tools.clear();
        entry.validators.clear();
        entry.fingerprints.clear();
      }
    };

    let transport: StdioClientTransport | SSEClientTransport;
    if (entry.options.type === 'stdio') {
      // The SDK merges its own default inherited variables even when env is
      // supplied. Mask them with undefined first, then apply our allow-list and
      // explicit operator overrides. Node's spawn omits undefined env entries.
      const sdkDefaultsMasked = Object.fromEntries(DEFAULT_INHERITED_ENV_VARS.map((key) => [key, undefined]));
      const base = buildStdioEnv();
      // SECURITY: `contain` replaces the command as a whole. When the wall cannot be built this throws and the server
      // does not start; it never falls back to a direct start (CWE-636).
      const launch: Omit<ContainedLaunch, 'runsIn' | 'cleanup'> & Partial<ContainedLaunch> = entry.options.contain === undefined
        ? { command: entry.options.command, args: entry.options.args ?? [], env: buildStdioEnv(entry.options.env) }
        : containedLaunch(name, entry.options.command, entry.options.args ?? [], buildStdioEnv(entry.options.env, {}), base, entry.options.contain);
      entry.cleanup = launch.cleanup;
      transport = new StdioClientTransport({
        command: launch.command,
        args: launch.args,
        // SDK's env type excludes undefined, but its runtime forwards this map
        // to Node spawn, where undefined explicitly removes an inherited key.
        env: { ...sdkDefaultsMasked, ...launch.env } as unknown as Record<string, string>,
        // Do not forward arbitrary upstream stderr into Gateway logs. A contained server's is read, so that a start that
        // fails can be told in fixed words (startFailure); nothing else is done with it.
        stderr: launch.cleanup ? 'pipe' : 'ignore',
        maxBufferSize: MAX_STDIO_READ_BUFFER_BYTES,
      });
      if (launch.cleanup) {
        errorTail = '';
        // SECURITY: always drained, so a chatty server never blocks, and only a bounded end is kept (CWE-400).
        transport.stderr?.on('data', (chunk: Buffer) => {
          if (errorTail !== undefined) errorTail = (errorTail + chunk.toString('utf8')).slice(-START_TAIL_BYTES);
        });
      }
    } else {
      const sseUrl = validateSseUrl(entry.options.url, this.allowRemoteSse);
      transport = new SSEClientTransport(sseUrl, {
        eventSourceInit: {
          fetch: async (url, init) => limitSseResponse(await routedFetch(url instanceof Request ? url.url : url, { ...init, redirect: 'error' }), () => { void transport.close(); }),
        },
        // The SDK's JSON-RPC deadline does not abort the original POST. Bound
        // pending header waits independently and retain non-2xx body disposal.
        fetch: createBoundedSsePostFetch(this.ssePostLimits),
      });
    }

    try {
      // SDK's request timeout does not cover waiting for the SSE endpoint event.
      // Bound the entire opening/handshake and handle closure before initialization.
      await waitForMcpOpening(
        client.connect(transport, { timeout: 25_000, maxTotalTimeout: 25_000 }),
        closedDuringOpening,
        25_000,
      );

      // Discover and compile before publishing the connection as available. A
      // failed handshake/discovery must not leave a half-connected entry that
      // can accept calls or leak a child process/socket.
      const compiledCards: ToolCard[] = [];
      const validators = new Map<string, (args: unknown) => void>();
      const fingerprints = new Map<string, RegistryFingerprint>();
      const names = new Set<string>();
      const cursors = new Set<string>();
      let cursor: string | undefined;
      let totalTools = 0;
      let totalBytes = 0;
      let paginated = false;
      let hasOutputOrTaskMetadata = false;
      const deadline = performance.now() + DISCOVERY_TIMEOUT_MS;
      for (let page = 0; ; page += 1) {
        const remaining = Math.floor(deadline - performance.now());
        if (page >= MAX_DISCOVERY_PAGES || remaining <= 0) throw new Error('MCP tool discovery limit exceeded');
        const toolsResult = await client.listTools(cursor === undefined ? undefined : { cursor }, {
          timeout: remaining, maxTotalTimeout: remaining,
        });
        if (entry.stale || closed) throw new Error('MCP server changed or disconnected during tool discovery');
        totalTools += toolsResult.tools.length;
        totalBytes += Buffer.byteLength(JSON.stringify(toolsResult));
        if (totalTools > MAX_DISCOVERY_TOOLS || totalBytes > MAX_DISCOVERY_BYTES) {
          throw new Error('MCP tool discovery limit exceeded');
        }
        for (const rawTool of toolsResult.tools) {
          // Qualified operator policies are case-insensitive; reject ambiguous names.
          const normalized = rawTool.name.toLowerCase();
          if (names.has(normalized)) throw new Error('Duplicate discovered tool name');
          names.add(normalized);
          if (!this.allowList.isToolAllowed(name, rawTool.name)) continue;
          hasOutputOrTaskMetadata ||= rawTool.outputSchema !== undefined || rawTool.execution?.taskSupport !== undefined;
          const card = compileToolCard(name, { ...rawTool, server_name: name } as McpToolDefinition);
          validators.set(card.tool_name, compileToolArgumentValidator(JSON.parse(card.full_schema_json)));
          if (this.verifyRegistryBeforeCall) {
            if (card.tool_name !== rawTool.name) throw new Error('MCP tool name is not exact');
            fingerprints.set(card.tool_name, registryFingerprint(JSON.parse(card.full_schema_json), rawTool.outputSchema, rawTool.execution?.taskSupport));
          }
          compiledCards.push(card);
        }
        const next = toolsResult.nextCursor;
        if (next === undefined) break;
        if (!next || Buffer.byteLength(next) > MAX_CURSOR_BYTES || cursors.has(next)) {
          throw new Error('Invalid MCP tool discovery cursor');
        }
        cursors.add(next);
        paginated = true;
        cursor = next;
      }
      // SDK listTools replaces its output-validator/task metadata cache on each
      // page. Do not silently lose these checks for tools on earlier pages.
      if (paginated && hasOutputOrTaskMetadata) {
        throw new Error('Paginated MCP tools with output schemas or task metadata are unsupported');
      }
      if (entry.stale || closed) throw new Error('MCP server changed or disconnected during tool discovery');
      if (this.store) {
        // Persist the complete discovered set and FTS rows as one transaction.
        this.store.upsertToolCards(compiledCards);
      }
      entry.tools = new Map(compiledCards.map((card) => [card.tool_name, card]));
      entry.validators = validators;
      entry.fingerprints = fingerprints;
      entry.client = client;
      entry.transport = transport;
      entry.connected = true;
      errorTail = undefined;
      return compiledCards.map(copyToolCard);
    } catch (error) {
      const ended = closed; // before the clean-up below closes it anyway
      entry.connected = false;
      entry.client = undefined;
      entry.transport = undefined;
      entry.tools.clear();
      entry.validators.clear();
      entry.fingerprints.clear();
      try {
        await client.close();
      } catch {
        // Preserve the original connect/discovery error.
      }
      await entry.cleanup?.();
      entry.cleanup = undefined;
      if (ended && errorTail !== undefined) throw startFailure(name, errorTail);
      throw error;
    }
  }

  /**
   * Directly registers pre-compiled or mock tools without launching external processes.
   *
   * @param serverName Server name.
   * @param tools List of raw MCP tool definitions.
   * @returns Compiled ToolCards.
   */
  public registerToolsDirect(serverName: string, tools: McpToolDefinition[]): ToolCard[] {
    if (!this.allowList.isServerAllowed(serverName)) {
      throw new Error(`Security violation: MCP server '${serverName}' is not authorized by allow-list`);
    }

    let entry = this.servers.get(serverName);
    if (entry?.stale || entry?.client || entry?.connecting) {
      throw new Error('Direct tool registration cannot alter a live MCP connection');
    }
    const compiled: ToolCard[] = [];
    const validators = new Map<string, (args: unknown) => void>();
    for (const tool of tools) {
      if (!this.allowList.isToolAllowed(serverName, tool.name)) {
        continue;
      }
      const card = compileToolCard(serverName, { ...tool, server_name: serverName });
      validators.set(card.tool_name, compileToolArgumentValidator(JSON.parse(card.full_schema_json)));
      compiled.push(card);
    }
    // No live registry mutation occurs unless all schemas compile and all
    // persistence succeeds. A failed batch leaves existing cards unchanged.
    if (this.store) this.store.upsertToolCards(compiled);
    if (!entry) {
      entry = {
        name: serverName,
        options: { type: 'stdio', command: 'internal' },
        connected: true,
        stale: false,
        tools: new Map<string, ToolCard>(),
        validators: new Map<string, (args: unknown) => void>(),
        fingerprints: new Map<string, RegistryFingerprint>(),
      };
      this.servers.set(serverName, entry);
    }
    for (const card of compiled) {
      entry.tools.set(card.tool_name, card);
      entry.validators.set(card.tool_name, validators.get(card.tool_name)!);
    }
    return compiled.map(copyToolCard);
  }

  /** Recheck without calling SDK listTools, which replaces its output-validator cache. */
  private async verifyRegistry(entry: ManagedMcpServer, client: Client): Promise<void> {
    const expected = new Map(entry.fingerprints);
    const names = new Set<string>();
    const cursors = new Set<string>();
    const found = new Set<string>();
    let cursor: string | undefined;
    let totalTools = 0;
    let totalBytes = 0;
    const deadline = performance.now() + DISCOVERY_TIMEOUT_MS;
    for (let page = 0; ; page += 1) {
      const remaining = Math.floor(deadline - performance.now());
      if (page >= MAX_DISCOVERY_PAGES || remaining <= 0) throw new Error('MCP registry check limit exceeded');
      const result = await client.request(
        { method: 'tools/list', params: cursor === undefined ? undefined : { cursor } },
        ListToolsResultSchema,
        { timeout: remaining, maxTotalTimeout: remaining },
      );
      if (entry.stale || !entry.connected || entry.client !== client) throw new Error('MCP registry unavailable');
      totalTools += result.tools.length;
      totalBytes += Buffer.byteLength(JSON.stringify(result));
      if (totalTools > MAX_DISCOVERY_TOOLS || totalBytes > MAX_DISCOVERY_BYTES) throw new Error('MCP registry check limit exceeded');
      for (const rawTool of result.tools) {
        const normalized = rawTool.name.toLowerCase();
        if (names.has(normalized)) throw new RegistryDriftError();
        names.add(normalized);
        if (!this.allowList.isToolAllowed(entry.name, rawTool.name)) continue;
        const prior = expected.get(rawTool.name);
        if (!prior) throw new RegistryDriftError();
        const current = registryFingerprint(rawTool.inputSchema, rawTool.outputSchema, rawTool.execution?.taskSupport);
        if (prior.input !== current.input || prior.output !== current.output || prior.taskSupport !== current.taskSupport) {
          throw new RegistryDriftError();
        }
        found.add(rawTool.name);
      }
      const next = result.nextCursor;
      if (next === undefined) break;
      if (!next || Buffer.byteLength(next) > MAX_CURSOR_BYTES || cursors.has(next)) throw new Error('Invalid MCP registry cursor');
      cursors.add(next);
      cursor = next;
    }
    if (found.size !== expected.size) throw new RegistryDriftError();
    if (entry.stale || !entry.connected || entry.client !== client) throw new Error('MCP registry unavailable');
  }

  private async verifyRegistrySingleFlight(entry: ManagedMcpServer, client: Client): Promise<void> {
    if (!entry.checking) {
      entry.checking = this.verifyRegistry(entry, client).catch((error: unknown) => {
        if (!entry.stale) {
          entry.stale = true;
          entry.staleReason = error instanceof RegistryDriftError ? 'schema_drift' : 'schema_check_failed';
          entry.tools.clear();
          entry.validators.clear();
          entry.fingerprints.clear();
        }
        throw new McpServerUnavailableError();
      });
    }
    const checking = entry.checking;
    try { await checking; }
    finally { if (entry.checking === checking) entry.checking = undefined; }
  }

  /** Wait independently: one cancelled caller must not cancel the shared registry check. */
  private async awaitRegistryCheck(check: Promise<void>, signal: AbortSignal | undefined, deadline: number): Promise<void> {
    // The shared check continues even if this caller has already stopped waiting.
    void check.catch(() => {});
    if (signal?.aborted) throw new Error('MCP call was cancelled before dispatch');
    const remaining = Math.floor(deadline - performance.now());
    if (remaining <= 0) throw new Error('MCP call timed out before dispatch');
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    const stopped = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error('MCP call timed out before dispatch')), remaining);
      if (signal) {
        onAbort = () => reject(new Error('MCP call was cancelled before dispatch'));
        signal.addEventListener('abort', onAbort, { once: true });
      }
    });
    try { await Promise.race([check, stopped]); }
    finally {
      if (timer) clearTimeout(timer);
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
    }
  }

  /**
   * Executes an authorized tool with rate limiting and output secret redaction; preserves caller arguments for legitimate credential use.
   *
   * @param serverName Name of the server.
   * @param toolName Name of the tool to execute.
   * @param args Tool call arguments.
   * @returns Tool execution result.
   */
  public async callTool(
    serverName: string,
    toolName: string,
    args: Record<string, unknown> = {},
    requestOptions: { signal?: AbortSignal; timeoutMs?: number } = {},
  ): Promise<unknown> {
    const timeoutMs = requestOptions.timeoutMs ?? 25_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error('Invalid MCP call timeout');
    const deadline = performance.now() + timeoutMs;
    // 1. Resolve a connected, registered server before allocating rate-limit state.
    const entry = this.servers.get(serverName);
    if (!entry) throw new Error(`Server '${serverName}' is not registered`);
    if (!entry.connected || !entry.client || entry.stale) throw new McpServerUnavailableError();

    // SECURITY: Only invoke tools discovered and registered from this server.
    // This also bounds rate-limiter keys to the finite registered tool set.
    if (!entry.tools.has(toolName)) {
      throw new Error(`Security: Tool '${serverName}:${toolName}' is not registered`);
    }

    // 2. Authorization check.
    if (!this.allowList.isToolAllowed(serverName, toolName)) {
      throw new Error(`Security: Tool '${serverName}:${toolName}' execution denied by allow-list`);
    }

    // 3. Rate limit check after validation to prevent attacker-controlled key growth.
    const rateStatus = this.rateLimiter.checkLimit(`${serverName}:${toolName}`);
    if (!rateStatus.allowed) {
      throw new Error(`Security: Rate limit exceeded for '${serverName}:${toolName}' (reset in ${rateStatus.resetMs}ms)`);
    }

    // 4. Enforce the discovered schema on every call, including direct pool users.
    // Unsupported schemas fail during discovery and cannot reach this point.
    const validate = entry.validators.get(toolName);
    if (!validate) throw new Error('Tool input validator unavailable');
    validate(args);

    if (this.verifyRegistryBeforeCall) {
      const client = entry.client;
      await this.awaitRegistryCheck(this.verifyRegistrySingleFlight(entry, client), requestOptions.signal, deadline);
      if (!entry.connected || entry.stale || entry.client !== client) throw new McpServerUnavailableError();
    }

    // Forward caller arguments unchanged to the explicitly authorized tool.
    // SECURITY: Redacting here would corrupt legitimate credentials required by
    // the tool. Arguments are not logged or persisted by this method.

    // 5. Execute tool call via MCP SDK Client.
    if (requestOptions.signal?.aborted) throw new Error('MCP call was cancelled before dispatch');
    const remainingMs = Math.floor(deadline - performance.now());
    if (remainingMs <= 0) throw new Error('MCP call timed out before dispatch');
    const result = await entry.client.callTool({
      name: toolName,
      arguments: args,
    }, undefined, {
      signal: requestOptions.signal,
      timeout: remainingMs,
      maxTotalTimeout: remainingMs,
    });

    // 6. Redact the result before returning it to the model/client so secrets
    // from tool output are not exposed in subsequent context.
    return this.redactSecrets ? SecretRedactor.redactObject(result) : result;
  }

  /** Only currently connected, non-stale servers can expose live tool cards. */
  public listTools(): ToolCard[] {
    return [...this.servers.values()].flatMap((entry) => entry.stale ? [] : [...entry.tools.values()].map(copyToolCard));
  }

  /** Sanitized operator-facing status; never includes connection URLs, env or schemas. */
  public serverStatuses(): Array<{ name: string; state: string }> {
    return [...this.servers.values()].map((entry) => ({
      name: entry.name,
      state: entry.staleReason ?? (entry.connecting ? 'connecting' :
        entry.connected && entry.client ? 'ready' : 'not_connected'),
    }));
  }

  /**
   * Where a server's tools run, for the badge a person sees. It follows the settings that {@link connectServerEntry}
   * enforces: a server that says `container` here has no other way to start.
   */
  public runsIn(name: string): RunsIn {
    const options = this.servers.get(name)?.options;
    if (options?.type === 'sse') return isLoopbackHost(new URL(options.url).hostname) ? 'host' : 'remote';
    return runsIn(options?.contain);
  }

  /** Readiness, distinct from process liveness; operator restart required on drift. */
  public isReady(): boolean {
    return this.servers.size > 0 && [...this.servers.values()].every(
      (entry) => entry.connected && !!entry.client && !entry.stale,
    );
  }

  /**
   * Disconnects all active MCP server connections.
   */
  public async close(): Promise<void> {
    for (const entry of this.servers.values()) {
      if (entry.connecting) {
        try {
          await entry.connecting;
        } catch {
          // A failed in-progress connection already performs its own cleanup.
        }
      }
      if (entry.connected && entry.client) {
        try {
          await entry.client.close();
        } catch {
          // Ignore close errors
        }
        entry.connected = false;
      }
    }
    // Together, so 32 slow engines cannot outlast the service's own 10 s stop limit.
    await Promise.all([...this.servers.values()].map((entry) => entry.cleanup?.()));
    this.servers.clear();
  }
}
