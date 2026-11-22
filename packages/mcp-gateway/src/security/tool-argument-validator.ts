// Bounded, fail-closed MCP input-schema compilation and argument validation.
// The accepted profile is intentionally narrower than the JSON Schema standard.
// No remote schemas are fetched; regexes use RE2 rather than Node's backtracking engine.
// @security NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20 / CWE-400 / CWE-1333.

import { Ajv as AjvDraft7 } from 'ajv';
import { Ajv2020 } from 'ajv/dist/2020.js';
import type { ValidateFunction } from 'ajv';
import { RE2 } from 're2-wasm';

const MAX_SCHEMA_BYTES = 64 * 1024;
const MAX_SCHEMA_NODES = 512;
const MAX_SCHEMA_DEPTH = 24;
const MAX_BRANCHES = 8;
const MAX_BRANCH_DEPTH = 4;
const MAX_PATTERN_BYTES = 256;
const MAX_ARGUMENT_BYTES = 256 * 1024;
const MAX_ARGUMENT_NODES = 8192;
const MAX_ARGUMENT_DEPTH = 32;

const DRAFT_7 = 'http://json-schema.org/draft-07/schema#';
const DRAFT_2020 = 'https://json-schema.org/draft/2020-12/schema';
const schemaKeys = new Set([
  '$schema', '$ref', '$defs', 'definitions', '$comment',
  'title', 'description', 'default', 'examples', 'deprecated', 'readOnly', 'writeOnly',
  'type', 'enum', 'const', 'properties', 'patternProperties', 'required', 'additionalProperties',
  'minProperties', 'maxProperties', 'propertyNames', 'dependentRequired', 'dependentSchemas', 'dependencies',
  'items', 'prefixItems', 'additionalItems', 'contains', 'minContains', 'maxContains', 'minItems', 'maxItems', 'uniqueItems',
  'minLength', 'maxLength', 'pattern', 'minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf',
  'allOf', 'anyOf', 'oneOf', 'not', 'if', 'then', 'else', 'unevaluatedProperties', 'unevaluatedItems',
]);
const schemaMaps = new Set(['$defs', 'definitions', 'properties', 'patternProperties', 'dependentSchemas']);
const schemaSingles = new Set(['additionalProperties', 'additionalItems', 'propertyNames', 'items', 'contains', 'not', 'if', 'then', 'else', 'unevaluatedProperties', 'unevaluatedItems']);
const schemaArrays = new Set(['allOf', 'anyOf', 'oneOf', 'prefixItems']);
const branching = new Set(['allOf', 'anyOf', 'oneOf', 'if', 'not', 'contains']);

export class ToolArgumentValidationError extends Error {
  constructor() { super('Tool arguments do not satisfy the supported input schema'); }
}

/** Deliberately generic; neither schema contents nor caller input should reach HTTP errors. */
export class UnsupportedToolSchemaError extends Error {
  constructor() { super('Tool input schema is invalid, unsupported, or exceeds safety limits'); }
}

const regexEngine = Object.assign((pattern: string, flags: string) => new RE2(pattern, flags || 'u'), {
  code: 'require("re2-wasm").RE2',
});

function asObject(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined;
}

function localRef(root: Record<string, unknown>, ref: unknown): unknown {
  if (typeof ref !== 'string' || !/^#\/(\$defs|definitions)\//.test(ref)) throw new UnsupportedToolSchemaError();
  let target: unknown = root;
  for (const encoded of ref.slice(2).split('/')) {
    if (/~(?![01])/.test(encoded)) throw new UnsupportedToolSchemaError();
    const key = encoded.replace(/~1/g, '/').replace(/~0/g, '~');
    const obj = asObject(target);
    if (!obj || !Object.hasOwn(obj, key)) throw new UnsupportedToolSchemaError();
    target = obj[key];
  }
  return target;
}

function inspectSchema(root: Record<string, unknown>): void {
  let nodes = 0;
  const visit = (value: unknown, depth: number, branchDepth: number, refs: Set<string>): void => {
    if (++nodes > MAX_SCHEMA_NODES || depth > MAX_SCHEMA_DEPTH || branchDepth > MAX_BRANCH_DEPTH) {
      throw new UnsupportedToolSchemaError();
    }
    if (typeof value === 'boolean') return;
    const schema = asObject(value);
    if (!schema) throw new UnsupportedToolSchemaError();
    for (const [key, child] of Object.entries(schema)) {
      if (!schemaKeys.has(key)) throw new UnsupportedToolSchemaError();
      if (key === '$schema' && depth !== 0) throw new UnsupportedToolSchemaError();
      if (key === '$ref') {
        if (typeof child !== 'string' || refs.has(child)) throw new UnsupportedToolSchemaError();
        const target = localRef(root, child);
        const next = new Set(refs);
        next.add(child);
        visit(target, depth + 1, branchDepth, next);
      } else if (key === 'pattern') {
        if (typeof child !== 'string' || Buffer.byteLength(child) > MAX_PATTERN_BYTES) throw new UnsupportedToolSchemaError();
        new RE2(child, 'u');
      } else if (schemaMaps.has(key)) {
        const map = asObject(child);
        if (!map || Object.keys(map).length > MAX_SCHEMA_NODES) throw new UnsupportedToolSchemaError();
        for (const [name, item] of Object.entries(map)) {
          if (key === 'patternProperties') {
            if (Buffer.byteLength(name) > MAX_PATTERN_BYTES) throw new UnsupportedToolSchemaError();
            new RE2(name, 'u');
          }
          visit(item, depth + 1, branchDepth, refs);
        }
      } else if (key === 'dependencies') {
        const map = asObject(child);
        if (!map) throw new UnsupportedToolSchemaError();
        for (const item of Object.values(map)) {
          if (!Array.isArray(item)) visit(item, depth + 1, branchDepth, refs);
        }
      } else if (schemaArrays.has(key)) {
        if (!Array.isArray(child) || child.length > MAX_BRANCHES) throw new UnsupportedToolSchemaError();
        for (const item of child) visit(item, depth + 1, branchDepth + (branching.has(key) ? 1 : 0), refs);
      } else if (schemaSingles.has(key)) {
        if (key === 'items' && Array.isArray(child)) {
          if (child.length > MAX_BRANCHES) throw new UnsupportedToolSchemaError();
          for (const item of child) visit(item, depth + 1, branchDepth, refs);
        } else {
          visit(child, depth + 1, branchDepth + (branching.has(key) ? 1 : 0), refs);
        }
      }
    }
  };
  visit(root, 0, 0, new Set());
}

function isBoundedJsonObject(value: unknown): boolean {
  const root = asObject(value);
  if (!root) return false;
  const stack: Array<{ value: unknown; depth: number }> = [{ value, depth: 0 }];
  const seen = new WeakSet<object>();
  let count = 0;
  let stringBytes = 0;
  while (stack.length) {
    const current = stack.pop()!;
    if (++count > MAX_ARGUMENT_NODES || current.depth > MAX_ARGUMENT_DEPTH) return false;
    const item = current.value;
    if (typeof item === 'string') {
      stringBytes += Buffer.byteLength(item);
      if (stringBytes > MAX_ARGUMENT_BYTES) return false;
      continue;
    }
    if (item === null || typeof item === 'boolean') continue;
    if (typeof item === 'number') { if (!Number.isFinite(item)) return false; continue; }
    if (typeof item !== 'object' || seen.has(item)) return false;
    seen.add(item);
    // Bounds quadratic keywords such as uniqueItems and large property scans.
    if (Array.isArray(item) && item.length > 256) return false;
    if (!Array.isArray(item) && Object.getPrototypeOf(item) !== Object.prototype && Object.getPrototypeOf(item) !== null) return false;
    const entries = Object.entries(item);
    if (entries.length > MAX_ARGUMENT_NODES || count + stack.length + entries.length > MAX_ARGUMENT_NODES) return false;
    for (const [key, child] of entries) {
      stringBytes += Buffer.byteLength(key);
      if (stringBytes > MAX_ARGUMENT_BYTES) return false;
      stack.push({ value: child, depth: current.depth + 1 });
    }
  }
  try { return Buffer.byteLength(JSON.stringify(value)) <= MAX_ARGUMENT_BYTES; }
  catch { return false; }
}

/** Compile an allowed schema once at discovery; invalid or unsupported schemas prevent connection. */
export function compileToolArgumentValidator(schemaValue: unknown): (args: unknown) => void {
  let validate: ValidateFunction;
  try {
    const schema = asObject(schemaValue);
    if (!schema || schema.type !== 'object' || Buffer.byteLength(JSON.stringify(schema)) > MAX_SCHEMA_BYTES) throw new UnsupportedToolSchemaError();
    if (schema.$schema !== undefined && schema.$schema !== DRAFT_7 && schema.$schema !== DRAFT_2020 && schema.$schema !== `${DRAFT_2020}#`) throw new UnsupportedToolSchemaError();
    inspectSchema(schema);
    const options = { strictSchema: true, strictTypes: false, strictTuples: false, ownProperties: true, allErrors: false, code: { regExp: regexEngine } };
    const ajv = schema.$schema === DRAFT_7 ? new AjvDraft7(options) : new Ajv2020(options);
    validate = ajv.compile(schema);
  } catch {
    throw new UnsupportedToolSchemaError();
  }
  return (args: unknown): void => {
    try {
      if (!isBoundedJsonObject(args) || !validate(args)) throw new ToolArgumentValidationError();
    } catch {
      throw new ToolArgumentValidationError();
    }
  };
}
