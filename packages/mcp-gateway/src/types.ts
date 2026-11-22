// =============================================================================
// File: packages/mcp-gateway/src/types.ts
// Purpose: Core TypeScript interfaces, type definitions, and domain contracts for
//          the NEXUS MCP Gateway, ToolCard compilation, and security enforcement.
// Inputs: Structured schemas, MCP tool objects, and client configurations.
// Outputs: Typed ToolCard definitions, security options, and routing structs.
// Trust Boundaries:
//   - External MCP JSON schemas and tool inputs validated before persistence.
// Security Controls:
//   - CWE-20 (Improper Input Validation): Strict type constraints on side effects.
//   - NIST SP 800-53 SI-10: Input validation for all MCP schema attributes.
// Dependencies: None (standard TypeScript type definitions).
// =============================================================================

/**
 * Allowed side-effect levels for tool execution safety gating (CWE-284, CWE-863).
 */
export type SideEffectLevel = 'readonly' | 'write' | 'destructive';

/**
 * Pre-compiled ToolCard representation stored in SQLite `tool_cards` table.
 * Adheres strictly to `docs/files/sqlite-schema.md` and `PROJECT.md` §Interface Contracts 1 & 6.
 */
export interface ToolCard {
  /** Unique composite identifier: `<server_name>:<tool_name>` */
  id: string;
  /** Originating MCP server name */
  server_name: string;
  /** Executable MCP tool name */
  tool_name: string;
  /** Comma-separated capability tags for FTS5 indexing */
  capability_tags: string;
  /** Compact summary strictly <= 15 words */
  one_line_purpose: string;
  /** Minified signature, e.g. `tool(param: type, [opt]: type): returnType` */
  compact_signature: string;
  /** Complete MCP JSON Schema serialized as JSON string */
  full_schema_json: string;
  /** Side effect security level: readonly, write, or destructive */
  side_effect_level: SideEffectLevel;
  /** Little-endian 64-dim float32 embedding vector (256 bytes) */
  embedding: Buffer;
}

/**
 * Raw MCP Tool definition according to @modelcontextprotocol/sdk.
 */
export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: {
    type?: string;
    properties?: Record<string, unknown>;
    required?: string[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

/**
 * Security and rate limiting options for MCP Gateway.
 */
export interface GatewaySecurityOptions {
  /** Explicit server allow-list; empty or undefined denies all servers. */
  allowedServers?: string[];
  /** Optional tool allow-list within approved servers; empty or undefined allows all tools on those servers. */
  allowedTools?: string[];
  /** Max requests per minute per server/tool (0 = unlimited) */
  rateLimitPerMinute?: number;
  /** Enable secret redaction on tool arguments and outputs */
  redactSecrets?: boolean;
  /** Compare the live allowed registry with the initially discovered schema/metadata before dispatch. */
  verifyRegistryBeforeCall?: boolean;
  /** Per-SSE-transport pending POST cap, from 1 to 64; defaults to 64. */
  sseMaxPendingPosts?: number;
  /** Per-SSE-POST response-header deadline, from 1 to 25000 ms; defaults to 25000. */
  ssePostHeaderTimeoutMs?: number;
  /** Allow non-loopback SSE transport URLs when explicitly permitted by operator policy (defaults to false). */
  allowRemoteSse?: boolean;
}

/**
 * Scored tool card returned by hybrid router.
 */
export interface ScoredToolCard {
  card: ToolCard;
  score: number;
  bm25_score: number;
  vector_score: number;
}
