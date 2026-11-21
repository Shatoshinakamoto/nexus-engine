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

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { DEFAULT_INHERITED_ENV_VARS, StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { ToolListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { AllowListEnforcer } from '../security/allow-list.js';
import { RateLimiter } from '../security/rate-limiter.js';
import { SecretRedactor } from '../security/redactor.js';
import { compileToolArgumentValidator } from '../security/tool-argument-validator.js';
import { compileToolCard } from '../compiler/tool-card-compiler.js';
import { limitSseResponse } from './sse-event-limit.js';
import { SqliteStore } from '../store/sqlite-store.js';
import { GatewaySecurityOptions, McpToolDefinition, ToolCard } from '../types.js';

export interface StdioServerOptions {
  type: 'stdio';
  command: string;
  args?: string[];
  env?: Record<string, string>;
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

export interface ManagedMcpServer {
  name: string;
  options: ServerConnectionOptions;
  client?: Client;
  transport?: StdioClientTransport | SSEClientTransport;
  connected: boolean;
  /** Reject further calls after a list-change notification or transport closure. */
  stale: boolean;
  staleReason?: 'tool_list_changed' | 'connection_closed';
  connecting?: Promise<ToolCard[]>;
  tools: Map<string, ToolCard>;
  validators: Map<string, (args: unknown) => void>;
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

    this.servers.set(name, {
      name,
      options,
      connected: false,
      stale: false,
      tools: new Map<string, ToolCard>(),
      validators: new Map<string, (args: unknown) => void>(),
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
    let rejectOpening!: (error: Error) => void;
    const closedDuringOpening = new Promise<never>((_resolve, reject) => { rejectOpening = reject; });
    // Register before discovery so a notification racing the initial list is
    // not lost. Never refresh/reapprove changed schemas automatically.
    client.setNotificationHandler(ToolListChangedNotificationSchema, () => {
      entry.stale = true;
      entry.staleReason ??= 'tool_list_changed';
      entry.tools.clear();
      entry.validators.clear();
    });
    client.onclose = () => {
      closed = true;
      rejectOpening(new Error('MCP transport closed during connection'));
      if (entry.client === client) {
        entry.stale = true;
        entry.staleReason ??= 'connection_closed';
        entry.tools.clear();
        entry.validators.clear();
      }
    };

    let transport: StdioClientTransport | SSEClientTransport;
    if (entry.options.type === 'stdio') {
      // The SDK merges its own default inherited variables even when env is
      // supplied. Mask them with undefined first, then apply our allow-list and
      // explicit operator overrides. Node's spawn omits undefined env entries.
      const sdkDefaultsMasked = Object.fromEntries(DEFAULT_INHERITED_ENV_VARS.map((key) => [key, undefined]));
      transport = new StdioClientTransport({
        command: entry.options.command,
        args: entry.options.args ?? [],
        // SDK's env type excludes undefined, but its runtime forwards this map
        // to Node spawn, where undefined explicitly removes an inherited key.
        env: { ...sdkDefaultsMasked, ...buildStdioEnv(entry.options.env) } as unknown as Record<string, string>,
        // Do not forward arbitrary upstream stderr into Gateway logs.
        stderr: 'ignore',
        maxBufferSize: MAX_STDIO_READ_BUFFER_BYTES,
      });
    } else {
      transport = new SSEClientTransport(new URL(entry.options.url), {
        eventSourceInit: {
          fetch: async (url, init) => limitSseResponse(await fetch(url, init), () => { void transport.close(); }),
        },
        // The SDK otherwise reads a non-2xx POST body with response.text(),
        // allowing an untrusted server to stream an unbounded error into memory.
        fetch: async (url, init) => {
          const response = await fetch(url, init);
          if (!response.ok && response.body) void response.body.cancel().catch(() => {});
          return response;
        },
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
        for (const card of compiledCards) this.store.upsertToolCard(card);
      }
      entry.tools = new Map(compiledCards.map((card) => [card.tool_name, card]));
      entry.validators = validators;
      entry.client = client;
      entry.transport = transport;
      entry.connected = true;
      return compiledCards.map(copyToolCard);
    } catch (error) {
      entry.connected = false;
      entry.client = undefined;
      entry.transport = undefined;
      entry.tools.clear();
      entry.validators.clear();
      try {
        await client.close();
      } catch {
        // Preserve the original connect/discovery error.
      }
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
    if (!entry) {
      entry = {
        name: serverName,
        options: { type: 'stdio', command: 'internal' },
        connected: true,
        stale: false,
        tools: new Map<string, ToolCard>(),
        validators: new Map<string, (args: unknown) => void>(),
      };
      this.servers.set(serverName, entry);
    }

    const compiled: ToolCard[] = [];
    for (const tool of tools) {
      if (!this.allowList.isToolAllowed(serverName, tool.name)) {
        continue;
      }

      const card = compileToolCard(serverName, { ...tool, server_name: serverName });
      const validator = compileToolArgumentValidator(JSON.parse(card.full_schema_json));
      entry.tools.set(card.tool_name, card);
      entry.validators.set(card.tool_name, validator);
      compiled.push(copyToolCard(card));

      if (this.store) {
        this.store.upsertToolCard(card);
      }
    }

    return compiled;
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

    // Forward caller arguments unchanged to the explicitly authorized tool.
    // SECURITY: Redacting here would corrupt legitimate credentials required by
    // the tool. Arguments are not logged or persisted by this method.

    // 5. Execute tool call via MCP SDK Client.
    const timeoutMs = requestOptions.timeoutMs ?? 25_000;
    const result = await entry.client.callTool({
      name: toolName,
      arguments: args,
    }, undefined, {
      signal: requestOptions.signal,
      timeout: timeoutMs,
      maxTotalTimeout: timeoutMs,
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
    this.servers.clear();
  }
}
