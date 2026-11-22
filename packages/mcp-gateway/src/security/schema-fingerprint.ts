/**
 * @file schema-fingerprint.ts
 * @description Version 1 operator-review SHA-256 fingerprints for ToolCard input schemas.
 * This is deliberately not a generic JSON Canonicalization Scheme implementation.
 * @security FIPS 140-3 (SHA-256), NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2 V5.1, CWE-345 / CWE-400.
 */
import { createHash } from 'node:crypto';
import type { ToolCard } from '../types.js';

const MAX_SCHEMA_BYTES = 64 * 1024;
const MAX_DEPTH = 64;
const TOOL_ID = /^[a-zA-Z0-9_-]{1,64}:[a-zA-Z0-9_.:-]{1,128}$/;

function canonicalJson(value: unknown, depth: number): string {
  if (depth > MAX_DEPTH) throw new Error('Schema exceeds fingerprint depth limit');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(item => canonicalJson(item, depth + 1)).join(',')}]`;
  if (value && typeof value === 'object') {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(object[key], depth + 1)}`).join(',')}}`;
  }
  throw new Error('Schema is not finite JSON');
}

/** SHA-256 of recursively key-sorted, compact JSON; arrays retain their order. */
export function fingerprintInputSchema(schemaJson: string): string {
  if (Buffer.byteLength(schemaJson, 'utf8') > MAX_SCHEMA_BYTES) throw new Error('Schema exceeds fingerprint size limit');
  const schema: unknown = JSON.parse(schemaJson);
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) throw new Error('Schema must be a JSON object');
  return createHash('sha256').update(canonicalJson(schema, 0), 'utf8').digest('hex');
}

/** Generate candidate pins from a registry, never treating them as approval. */
export function candidateSchemaPins(cards: Pick<ToolCard, 'id' | 'full_schema_json'>[]): Record<string, string> {
  if (!Array.isArray(cards) || cards.length < 1 || cards.length > 512) throw new Error('Invalid tool registry');
  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  const normalized = new Set<string>();
  for (const card of cards) {
    if (!card || typeof card.id !== 'string' || !TOOL_ID.test(card.id) ||
        typeof card.full_schema_json !== 'string' || normalized.has(card.id.toLowerCase())) {
      throw new Error('Invalid or duplicate tool registry entry');
    }
    normalized.add(card.id.toLowerCase());
    result[card.id] = fingerprintInputSchema(card.full_schema_json);
  }
  return result;
}
