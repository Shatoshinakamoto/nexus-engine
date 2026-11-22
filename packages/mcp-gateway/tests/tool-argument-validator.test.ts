// @security NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20 / CWE-1333.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { compileToolArgumentValidator, ToolArgumentValidationError, UnsupportedToolSchemaError } from '../src/security/tool-argument-validator.js';

describe('bounded MCP argument schema validation', () => {
  it('enforces nested object constraints, enum, numeric bounds, patterns, local refs, and composition', () => {
    const validate = compileToolArgumentValidator({
      type: 'object',
      properties: {
        request: { $ref: '#/$defs/request' },
        token: { type: 'string', pattern: '^[a-z]+$' },
      },
      required: ['request', 'token'], additionalProperties: false,
      $defs: {
        request: {
          type: 'object', properties: { kind: { enum: ['read', 'list'] }, count: { type: 'integer', minimum: 1, maximum: 3 } },
          required: ['kind', 'count'], additionalProperties: false,
          allOf: [{ properties: { count: { multipleOf: 1 } } }],
        },
      },
    });
    const original = { request: { kind: 'read', count: 2 }, token: 'abc' };
    validate(original);
    assert.deepEqual(original, { request: { kind: 'read', count: 2 }, token: 'abc' });
    for (const args of [
      {}, { request: { kind: 'delete', count: 2 }, token: 'abc' },
      { request: { kind: 'read', count: 4 }, token: 'abc' },
      { request: { kind: 'read', count: 1, extra: true }, token: 'abc' },
      { request: { kind: 'read', count: 1 }, token: 'INVALID!' },
      { request: { kind: 'read', count: 1 }, token: 'abc', extra: 1 },
    ]) assert.throws(() => validate(args), ToolArgumentValidationError);
  });

  it('rejects invalid, unknown, external, recursive, or unsupported schema features at discovery', () => {
    const bad = [
      { type: 'array' },
      { type: 'object', properties: { x: { type: 'banana' } } },
      { type: 'object', properties: { x: { format: 'email' } } },
      { type: 'object', properties: { x: { unknownConstraint: 7 } } },
      { type: 'object', properties: { x: { $ref: 'https://example.com/schema' } } },
      { type: 'object', properties: { x: { $ref: '#/$defs/a' } }, $defs: { a: { $ref: '#/$defs/a' } } },
      { type: 'object', properties: { x: { type: 'string', pattern: '(?=a)' } } },
      { type: 'object', $schema: 'http://json-schema.org/draft-04/schema#' },
      { type: 'object', $id: 'https://example.com/external' },
    ];
    for (const schema of bad) assert.throws(() => compileToolArgumentValidator(schema), UnsupportedToolSchemaError, JSON.stringify(schema));
  });

  it('accepts draft-07 when declared and fails safely on excessive or non-JSON arguments', () => {
    const validate = compileToolArgumentValidator({ $schema: 'http://json-schema.org/draft-07/schema#', type: 'object', properties: { n: { type: 'number', exclusiveMinimum: 0 } } });
    validate({ n: 1 });
    assert.throws(() => validate({ n: 0 }), ToolArgumentValidationError);
    assert.throws(() => validate({ value: 'x'.repeat(262_145) }), ToolArgumentValidationError);
    assert.throws(() => validate({ values: Array.from({ length: 257 }, (_, i) => i) }), ToolArgumentValidationError);
    const cyclic: Record<string, unknown> = {}; cyclic.self = cyclic;
    assert.throws(() => validate(cyclic), ToolArgumentValidationError);
    assert.throws(() => validate({ n: NaN }), ToolArgumentValidationError);
  });

  it('does not satisfy required properties via the object prototype', () => {
    const validate = compileToolArgumentValidator({ type: 'object', properties: { toString: { type: 'string' } }, required: ['toString'] });
    assert.throws(() => validate({}), ToolArgumentValidationError);
    validate({ toString: 'present' });
  });

  it('uses bounded-time RE2 for nested-quantifier patterns rather than Node backtracking', () => {
    const validate = compileToolArgumentValidator({ type: 'object', properties: { text: { type: 'string', pattern: '(a+)+b' } } });
    validate({ text: 'a'.repeat(10_000) + 'b' });
    assert.throws(() => validate({ text: 'a'.repeat(10_000) + '!' }), ToolArgumentValidationError);
  });
});
