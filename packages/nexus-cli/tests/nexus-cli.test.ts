// =============================================================================
// File: packages/nexus-cli/tests/nexus-cli.test.ts
// Purpose: Unit test suite for Developer CLI commands (`F-16`).
// @security NIST SP 800-53, OWASP ASVS L2, CWE-20: Test coverage for CLI commands
// =============================================================================

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { extractLines, extractJsonPath, extractSection } from '../src/commands/airlock.js';
import { executeStatus } from '../src/commands/status.js';
import { executeToolsRegister, executeToolsRoute } from '../src/commands/tools.js';
import { executeGraphInspect } from '../src/commands/graph.js';
import { executeAirlockQuery } from '../src/commands/airlock.js';
import { SqliteStore } from '@nexus-engine/mcp-gateway';

describe('Airlock Structural Extraction (F-08, F-16)', () => {
  it('should extract line slices 1-indexed inclusive', () => {
    const text = 'line 1\nline 2\nline 3\nline 4\nline 5';
    assert.equal(extractLines(text, 2, 4), 'line 2\nline 3\nline 4');
    assert.equal(extractLines(text, 1, 1), 'line 1');
  });

  it('should extract JSONPath fields', () => {
    const json = JSON.stringify({
      status: 'success',
      data: {
        items: [1, 2, 3],
        count: 3,
      },
    });
    assert.equal(extractJsonPath(json, '$.status'), 'success');
    assert.equal(extractJsonPath(json, 'data.count'), '3');
  });

  it('should extract markdown sections', () => {
    const md = '# Header 1\nContent 1\n## Section A\nDetail A\n# Header 2\nContent 2';
    const extracted = extractSection(md, 'Section A');
    assert.match(extracted, /Detail A/);
    assert.doesNotMatch(extracted, /Header 2/);
  });
});

describe('CLI Commands Integration (F-16)', () => {
  const testDb = path.resolve(process.cwd(), 'test_cli_state.db');
  const testToolsFile = path.resolve(process.cwd(), 'test_tools.json');

  before(() => {
    if (fs.existsSync(testDb)) fs.unlinkSync(testDb);
    fs.writeFileSync(
      testToolsFile,
      JSON.stringify([
        {
          name: 'fs_read',
          description: 'Reads file from disk',
          inputSchema: { type: 'object', properties: { path: { type: 'string' } } },
        },
      ])
    );
  });

  after(() => {
    if (fs.existsSync(testDb)) fs.unlinkSync(testDb);
    if (fs.existsSync(testToolsFile)) fs.unlinkSync(testToolsFile);
  });

  it('should execute status command against test DB', async () => {
    await executeStatus({ db: testDb });
  });

  it('should register tools and route tools via CLI functions', async () => {
    await executeToolsRegister({ file: testToolsFile, server: 'fs-server', db: testDb });
    await executeToolsRoute({ query: 'read file', topK: '2', db: testDb });
  });

  it('should inspect task graph and query airlock via CLI functions', async () => {
    const store = new SqliteStore(testDb);
    store.insertArtifact({
      id: 'art-12345',
      tool_name: 'test_tool',
      args_hash: 'hash-abc',
      raw_payload: Buffer.from(JSON.stringify({ message: 'hello airlock' })),
      byte_size: 26,
      structure_map: '{"kind":"json"}',
      created_at: Date.now(),
      ttl: null,
    });
    store.close();

    await executeGraphInspect({ db: testDb });
    await executeAirlockQuery({ artifactId: 'art-12345', query: '$.message', db: testDb });
  });
});
