// =============================================================================
// File: packages/mcp-gateway/src/compiler/tool-card-compiler.ts
// Purpose: Compiles verbose MCP JSON schemas into compact ToolCard rows (`F-11`).
//          Performs Zod schema validation, signature minification, purpose truncation
//          (<= 15 words), capability tag extraction, side-effect inference, and
//          deterministic L2-normalized float32 vector embedding generation.
// Inputs: Server name and raw MCP Tool definition from @modelcontextprotocol/sdk.
// Outputs: Validated, deterministic ToolCard ready for SQLite persistence.
// Trust Boundaries:
//   - Untrusted third-party MCP schemas and tool descriptions.
// Security Controls:
//   - CWE-20 (Improper Input Validation): Zod schema validation on tool schemas.
//   - CWE-284 (Side Effect Gating): Fail-closed side_effect_level inference.
//   - NIST SP 800-53 SI-10: Strict schema and constraint compliance.
// Dependencies: `zod` for declarative validation, `node:buffer` for BLOB encoding.
// =============================================================================

import { z } from 'zod';
import { McpToolDefinition, SideEffectLevel, ToolCard } from '../types.js';
import { SecretRedactor } from '../security/redactor.js';

export const DEFAULT_EMBEDDING_DIMS = 64;

/**
 * Zod schema for validating untrusted MCP tool definitions at the trust boundary.
 */
export const McpToolSchema = z.object({
  name: z
    .string()
    .min(1, 'Tool name must not be empty')
    .max(128, 'Tool name exceeds 128 characters')
    .regex(/^[a-zA-Z0-9_\-.:]+$/, 'Tool name contains illegal characters')
    .optional(),
  tool_name: z
    .string()
    .min(1, 'Tool name must not be empty')
    .max(128, 'Tool name exceeds 128 characters')
    .regex(/^[a-zA-Z0-9_\-.:]+$/, 'Tool name contains illegal characters')
    .optional(),
  server_name: z.string().optional(),
  side_effect_level: z.enum(['readonly', 'write', 'destructive']).optional(),
  capability_tags: z.string().optional(),
  one_line_purpose: z.string().optional(),
  compact_signature: z.string().optional(),
  description: z.string().optional(),
  inputSchema: z
    .object({
      type: z.string().optional(),
      properties: z.record(z.string(), z.unknown()).optional(),
      required: z.array(z.string()).optional(),
    })
    .passthrough()
    .optional(),
}).passthrough();

/**
 * 64-bit FNV-1a hash matching Rust nexus-store implementation.
 */
export function fnv1a64(text: string): bigint {
  const bytes = Buffer.from(text, 'utf8');
  let hash = 0xcbf29ce484222325n;
  const prime = 0x00000100000001b3n;
  const mask64 = 0xffffffffffffffffn;

  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]!);
    hash = (hash * prime) & mask64;
  }
  return hash;
}

/**
 * Computes a deterministic L2-normalized float32 embedding vector of length `dims`
 * using multi-granular signed feature hashing, exactly matching `crates/nexus-store`.
 *
 * @param text Input text (tool name, description, tags).
 * @param dims Vector dimensions (default: 64).
 * @returns Float32Array of length `dims`.
 */
export function computeDeterministicEmbedding(text: string, dims: number = DEFAULT_EMBEDDING_DIMS): Float32Array {
  const vec = new Float32Array(dims);
  const words = text
    .split(/[^a-zA-Z0-9_]+/)
    .map((w) => w.replace(/^_+|_+$/g, '').toLowerCase())
    .filter((w) => w.length > 0);

  if (words.length === 0) {
    vec[0] = 1.0;
    return vec;
  }

  const addFeature = (feat: string, weight: number): void => {
    const h = fnv1a64(feat);
    const dimsBig = BigInt(dims);

    const idx1 = Number(h % dimsBig);
    const sign1 = ((h >> 32n) & 1n) === 0n ? 1.0 : -1.0;
    vec[idx1] = (vec[idx1] ?? 0) + sign1 * weight;

    const idx2 = Number((h >> 16n) % dimsBig);
    const sign2 = ((h >> 48n) & 1n) === 0n ? 1.0 : -1.0;
    vec[idx2] = (vec[idx2] ?? 0) + sign2 * (weight * 0.5);
  };

  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;

    // 1. Word unigram
    addFeature(w, 3.0);

    // 2. 4-char and 5-char prefixes
    if (w.length >= 4) {
      addFeature(`p4:${w.slice(0, 4)}`, 2.0);
    }
    if (w.length >= 5) {
      addFeature(`p5:${w.slice(0, 5)}`, 2.0);
    }

    // 3. Word bigram
    if (i + 1 < words.length) {
      addFeature(`bg:${w}_${words[i + 1]}`, 1.5);
    }

    // 4. Character 3-grams
    if (w.length >= 3) {
      const limit = Math.min(w.length, 24);
      for (let c = 0; c <= limit - 3; c++) {
        addFeature(`c3:${w.slice(c, c + 3)}`, 0.75);
      }
    }
  }

  // L2 normalize
  let sumSq = 0;
  for (let i = 0; i < dims; i++) {
    const val = vec[i]!;
    sumSq += val * val;
  }
  const norm = Math.sqrt(sumSq);

  if (norm > 1e-8) {
    for (let i = 0; i < dims; i++) {
      vec[i] = vec[i]! / norm;
    }
  } else {
    vec[0] = 1.0;
  }

  return vec;
}

/**
 * Encodes Float32Array to little-endian byte buffer.
 */
export function encodeEmbeddingBlob(vec: Float32Array): Buffer {
  return Buffer.from(vec.buffer, vec.byteOffset, vec.byteLength);
}

/**
 * Decodes little-endian byte buffer to Float32Array.
 */
export function decodeEmbeddingBlob(buf: Buffer | Uint8Array): Float32Array {
  const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  return new Float32Array(ab);
}

/**
 * Infers side-effect level from tool name and description.
 * Defaults to 'write' if ambiguous (fail-closed security).
 */
export function inferSideEffectLevel(name: string, description: string = ''): SideEffectLevel {
  const normalized = `${name} ${description}`.toLowerCase().replace(/[_\-.:/]/g, ' ');

  // Destructive operations
  if (/\b(delete|deletes|remove|removes|rm|drop|drops|destroy|destroys|purge|purges|truncate|truncates|kill|kills|terminate|terminates)\b/.test(normalized)) {
    return 'destructive';
  }

  // Purely readonly operations
  if (/\b(read|reads|reading|get|gets|list|lists|search|searches|check|checks|query|queries|fetch|fetches|inspect|inspects|status|describe|view|views|find|finds|stat)\b/.test(normalized) &&
      !/\b(write|writes|create|creates|update|updates|modify|modifies|set|sets|post|posts|put|puts)\b/.test(normalized)) {
    return 'readonly';
  }

  // Default to write (modifying state)
  return 'write';
}

/**
 * Summarizes tool purpose into <= 15 words.
 */
export function buildOneLinePurpose(name: string, description: string = ''): string {
  const raw = description.trim() || `Execute ${name} operation`;
  const firstSentence = raw.split(/[.\n\r]/)[0]?.trim() || raw;
  const words = firstSentence.split(/\s+/).filter((w) => w.length > 0);

  if (words.length <= 15) {
    return words.join(' ');
  }
  return words.slice(0, 15).join(' ');
}

/**
 * Generates compact signature, e.g. `read_file(path: string, [offset]: number): object`.
 */
export function buildCompactSignature(
  toolName: string,
  properties?: Record<string, unknown>,
  required?: string[]
): string {
  if (!properties || Object.keys(properties).length === 0) {
    return `${toolName}(): object`;
  }

  const reqSet = new Set(required || []);
  const params: string[] = [];

  for (const [propName, propDef] of Object.entries(properties)) {
    const isRequired = reqSet.has(propName);
    const propType = (propDef && typeof propDef === 'object' && 'type' in propDef && typeof propDef.type === 'string')
      ? propDef.type
      : 'any';

    if (isRequired) {
      params.push(`${propName}: ${propType}`);
    } else {
      params.push(`[${propName}]: ${propType}`);
    }
  }

  return `${toolName}(${params.join(', ')}): object`;
}

/**
 * Extracts comma-separated capability tags for FTS5 indexing.
 */
export function extractCapabilityTags(
  toolName: string,
  description: string = '',
  properties?: Record<string, unknown>
): string {
  const tokens = new Set<string>();

  // Extract from tool name (split by _ and -)
  for (const part of toolName.split(/[_\-.:]/)) {
    const clean = part.toLowerCase().trim();
    if (clean.length > 1) {
      tokens.add(clean);
    }
  }

  // Extract property names
  if (properties) {
    for (const prop of Object.keys(properties)) {
      const clean = prop.toLowerCase().trim();
      if (clean.length > 1) {
        tokens.add(clean);
      }
    }
  }

  // Extract high-signal keywords from description
  const descWords = description.toLowerCase().split(/[^a-z0-9_]+/);
  const stopWords = new Set(['the', 'and', 'for', 'with', 'this', 'that', 'from', 'into', 'tool', 'does']);
  for (const w of descWords) {
    if (w.length >= 3 && !stopWords.has(w)) {
      tokens.add(w);
      if (tokens.size >= 12) break;
    }
  }

  return Array.from(tokens).join(',');
}

/**
 * Compiles a raw MCP tool definition into a persistent ToolCard.
 *
 * @param serverName Originating MCP server name.
 * @param rawTool Raw MCP tool definition.
 * @param overrideSideEffect Optional explicit side-effect override.
 * @returns Fully compiled and validated ToolCard.
 *
 * @security Validates input with Zod, prevents SQL injection by strictly typing columns (CWE-20, CWE-89).
 */
export function compileToolCard(
  serverName: string,
  rawTool: McpToolDefinition,
  overrideSideEffect?: SideEffectLevel
): ToolCard {
  const rawObj: Record<string, unknown> = { ...(rawTool as Record<string, unknown>) };
  const toolName = String(rawObj.name ?? rawObj.tool_name ?? '').trim();
  if (!toolName) {
    throw new z.ZodError([
      {
        code: z.ZodIssueCode.custom,
        path: ['name'],
        message: 'Tool definition must provide a non-empty name or tool_name',
      },
    ]);
  }
  if (!rawObj.name) {
    rawObj.name = toolName;
  }
  const srvName = String(rawObj.server_name ?? serverName ?? 'custom-server').trim() || 'custom-server';

  // SECURITY: Validate untrusted MCP schema with Zod (CWE-20)
  const validated = McpToolSchema.parse(rawObj);

  const cleanServer = srvName;
  const cleanTool = String(validated.name ?? validated.tool_name ?? toolName).trim();
  const id = `${cleanServer}:${cleanTool}`;

  // SECURITY: Redact sensitive secrets from metadata before storage/indexing (CWE-532)
  const rawDesc = validated.description || '';
  const description = SecretRedactor.redactString(rawDesc);
  const properties = validated.inputSchema?.properties as Record<string, unknown> | undefined;
  const required = validated.inputSchema?.required;

  const side_effect_level =
    overrideSideEffect ||
    validated.side_effect_level ||
    inferSideEffectLevel(cleanTool, description);
  const one_line_purpose =
    validated.one_line_purpose || buildOneLinePurpose(cleanTool, description);
  const compact_signature =
    validated.compact_signature || buildCompactSignature(cleanTool, properties, required);
  const extractedTags = extractCapabilityTags(cleanTool, description, properties);
  const capability_tags = validated.capability_tags
    ? SecretRedactor.redactString(validated.capability_tags)
    : extractedTags;
  const full_schema_json = JSON.stringify(validated.inputSchema || { type: 'object' });

  // Compute deterministic L2 embedding over name, purpose, and capability tags
  const embeddingText = `${cleanTool} ${capability_tags.replace(/,/g, ' ')} ${one_line_purpose}`;
  const floatVec = computeDeterministicEmbedding(embeddingText);
  const embedding = encodeEmbeddingBlob(floatVec);

  return {
    id,
    server_name: cleanServer,
    tool_name: cleanTool,
    capability_tags,
    one_line_purpose,
    compact_signature,
    full_schema_json,
    side_effect_level,
    embedding,
  };
}
