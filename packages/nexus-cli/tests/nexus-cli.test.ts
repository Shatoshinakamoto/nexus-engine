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

// These are HTTP fixtures, not model inference or performance evidence.
describe('CLI HTTP benchmark integration', () => {
  it('measures local streaming requests, preserves reports, and fails honestly', async () => {
    const { createServer } = await import('node:http');
    const { spawn } = await import('node:child_process');
    const os = await import('node:os');
    const { fileURLToPath } = await import('node:url');
    const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-cli-bench-'));
    let requests: any[] = [];
    let failure = false;
    const server = createServer((req, res) => {
      let body = '';
      req.setEncoding('utf8');
      req.on('data', chunk => { body += chunk; });
      req.on('end', () => {
        requests.push({ path: req.url, body: JSON.parse(body) });
        if (failure) { res.writeHead(503); res.end('unavailable'); return; }
        res.writeHead(200, { 'content-type': 'application/x-ndjson' });
        res.write(JSON.stringify({ message: { role: 'assistant', content: 'hello' }, done: false }) + '\n');
        res.end(JSON.stringify({ message: { role: 'assistant', content: '' }, done: true, eval_count: 3 }) + '\n');
      });
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    assert.ok(address && typeof address !== 'string');
    const endpoint = `fixture,http://127.0.0.1:${address.port},fixture-model`;
    const run = (args: string[], input = '') => new Promise<{ code: number | null; stderr: string; stdout: string }>((resolve, reject) => {
      const child = spawn(process.execPath, [cli, 'benchmark', ...args], { cwd: temp, stdio: 'pipe' });
      let stdout = '', stderr = '';
      child.stdout.on('data', chunk => { stdout += chunk; });
      child.stderr.on('data', chunk => { stderr += chunk; });
      child.on('error', reject);
      child.on('close', code => resolve({ code, stdout, stderr }));
      child.stdin.end(input);
    });
    try {
      const args = ['--endpoint', endpoint, '--prompt-stdin', '--warmups', '0', '--repetitions', '1', '--output', 'report.json'];
      const success = await run(args, 'private prompt');
      assert.equal(success.code, 0, success.stderr);
      assert.equal(requests.length, 1);
      assert.equal(requests[0].path, '/api/chat');
      assert.equal(requests[0].body.messages[0].content, 'private prompt');
      const reportFile = path.join(temp, 'report.json');
      const reportText = fs.readFileSync(reportFile, 'utf8');
      const report = JSON.parse(reportText);
      assert.equal(report.measurement_kind, 'http_endpoint_measurement');
      assert.equal(report.status, 'completed');
      assert.equal(report.endpoints[0].summary.trials_completed, 1);
      assert.ok(!reportText.includes('private prompt'));
      const noClobber = await run(args, 'different');
      assert.notEqual(noClobber.code, 0);
      assert.equal(fs.readFileSync(reportFile, 'utf8'), reportText);
      assert.equal(requests.length, 1);
      failure = true;
      const failed = await run([...args, '--overwrite'], 'private prompt');
      assert.notEqual(failed.code, 0);
      const failedReport = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
      assert.equal(failedReport.status, 'incomplete_or_failed');
      assert.equal(failedReport.endpoints[0].trials[0].http_status, 503);
      assert.equal(requests.length, 2);
      for (const invalid of [[], ['--mode', 'live', '--output', 'bad.json'],
        ['--endpoint', 'invalid', '--prompt', 'q', '--output', 'bad.json'],
        ['--mode', 'mock', '--prompt', 'q'], ['--mode', 'other']]) {
        assert.notEqual((await run(invalid)).code, 0);
      }
      assert.equal(requests.length, 2);
      assert.ok(!fs.existsSync(path.join(temp, 'bad.json')));
      failure = false;
      const pair = await run(['--endpoint', endpoint, '--endpoint', `other,http://127.0.0.1:${address.port},model,two`,
        '--prompt', 'question', '--expected', 'not hello', '--warmups', '0', '--repetitions', '1', '--output', 'pair.json']);
      assert.notEqual(pair.code, 0);
      const pairReport = JSON.parse(fs.readFileSync(path.join(temp, 'pair.json'), 'utf8'));
      assert.equal(pairReport.status, 'incomplete_or_failed');
      assert.equal(pairReport.endpoints.length, 2);
      assert.equal(requests.length, 4);
      assert.ok(requests.some(request => request.body.model === 'model,two'));
      const mock = await run(['--mode', 'mock', '--output', 'mock.json']);
      assert.equal(mock.code, 0, mock.stderr);
      const mockText = fs.readFileSync(path.join(temp, 'mock.json'), 'utf8');
      assert.match(mockText, /synthetic/i);
      assert.equal(requests.length, 4);
    } finally {
      await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
      fs.rmSync(temp, { recursive: true, force: true });
    }
  });
});
