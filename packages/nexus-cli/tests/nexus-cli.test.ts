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
    assert.equal(extractJsonPath(json, '$.data.items[1]'), '2');
  });

  it('should extract markdown sections', () => {
    const md = '# Header 1\nContent 1\n## Section A\nDetail A\n# Header 2\nContent 2';
    const extracted = extractSection(md, 'Section A');
    assert.match(extracted, /Detail A/);
    assert.doesNotMatch(extracted, /Header 2/);
    const bracketDoc = '[ALPHA]\nAlpha body\n[BETA]\nBeta body';
    const alpha = extractSection(bracketDoc, 'ALPHA');
    assert.match(alpha, /Alpha body/);
    assert.doesNotMatch(alpha, /Beta body/);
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

  it('supports === Header === sections, avoids creating DBs on read-only calls, and enforces ms/0 TTLs + ReDoS guards', async () => {
    const doc = 'Intro\n=== Summary ===\nSummary line\n=== Details ===\nDetail line';
    const summary = extractSection(doc, 'summary');
    assert.match(summary, /Summary line/);
    assert.doesNotMatch(summary, /Detail line/);

    const nonExistent = path.resolve(process.cwd(), 'does_not_exist_cli_test.db');
    if (fs.existsSync(nonExistent)) fs.unlinkSync(nonExistent);
    await executeStatus({ db: nonExistent });
    assert.equal(fs.existsSync(nonExistent), false, 'status must not create empty DB');
    await assert.rejects(() => executeGraphInspect({ db: nonExistent }), /Database not found/);
    assert.equal(fs.existsSync(nonExistent), false, 'graph inspect must not create empty DB');
    await assert.rejects(() => executeToolsRoute({ query: 'test', db: nonExistent }), /Database not found/);
    assert.equal(fs.existsSync(nonExistent), false, 'tools route must not create empty DB');

    const store = new SqliteStore(testDb);
    store.insertArtifact({
      id: 'art-expired-zero',
      tool_name: 't',
      args_hash: 'h',
      raw_payload: Buffer.from('body'),
      byte_size: 4,
      structure_map: '{}',
      created_at: Date.now(),
      ttl: 0,
    });
    store.insertArtifact({
      id: 'art-expired-rel-ms',
      tool_name: 't',
      args_hash: 'h',
      raw_payload: Buffer.from('body'),
      byte_size: 4,
      structure_map: '{}',
      created_at: Date.now() - 5_000,
      ttl: 1_000,
    });
    store.close();

    await assert.rejects(() => executeAirlockQuery({ artifactId: 'art-expired-zero', query: 'lines:1-1', db: testDb }), /expired/i);
    await assert.rejects(() => executeAirlockQuery({ artifactId: 'art-expired-rel-ms', query: 'lines:1-1', db: testDb }), /expired/i);
    await assert.rejects(() => executeAirlockQuery({ artifactId: 'art-12345', query: 'regex:(a+)+', db: testDb }), /ReDoS/i);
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
    let catalogReads = 0;
    let catalogDrift = false;
    let responseModelMismatch = false;
    const server = createServer((req, res) => {
      if (req.method === 'GET' && req.url === '/api/tags') {
        catalogReads += 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ models: [{ name: 'fixture-model', model: 'fixture-model',
          digest: (catalogDrift && catalogReads > 1 ? 'b' : 'a').repeat(64) }] }));
        return;
      }
      let body = '';
      req.setEncoding('utf8');
      req.on('data', chunk => { body += chunk; });
      req.on('end', () => {
        requests.push({ path: req.url, body: JSON.parse(body) });
        if (failure) { res.writeHead(503); res.end('unavailable'); return; }
        res.writeHead(200, { 'content-type': 'application/x-ndjson' });
        const model = JSON.parse(body).model;
        res.write(JSON.stringify({ model, message: { role: 'assistant', content: 'hello' }, done: false }) + '\n');
        res.end(JSON.stringify({ model: responseModelMismatch ? 'wrong' : model, message: { role: 'assistant', content: '' }, done: true, eval_count: 3 }) + '\n');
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
      catalogReads = 0;
      const checkedArgs = ['--endpoint', endpoint, '--prompt', 'question', '--warmups', '0', '--repetitions', '1',
        '--require-stable-catalog', '--require-response-model', '--request-deadline', '3', '--output', 'checked.json'];
      const checked = await run(checkedArgs);
      assert.equal(checked.code, 0, checked.stderr);
      const checkedReport = JSON.parse(fs.readFileSync(path.join(temp, 'checked.json'), 'utf8'));
      assert.equal(checkedReport.endpoints[0].catalog_check.state, 'stable_reported');
      assert.equal(checkedReport.workload.request_deadline_seconds, 3);
      assert.equal(checkedReport.workload.require_response_model, true);
      assert.equal(checkedReport.endpoints[0].summary.response_model_check_passed, true);
      assert.ok(checkedReport.endpoints[0].trials[0].supervisor_wall_seconds > 0);
      assert.equal(catalogReads, 2);
      catalogReads = 0;
      responseModelMismatch = true;
      const mismatched = await run([...checkedArgs, '--overwrite']);
      assert.notEqual(mismatched.code, 0);
      const mismatchReport = JSON.parse(fs.readFileSync(path.join(temp, 'checked.json'), 'utf8'));
      assert.equal(mismatchReport.status, 'incomplete_or_failed');
      assert.equal(mismatchReport.endpoints[0].summary.response_model_check_passed, false);
      assert.equal(mismatchReport.endpoints[0].trials[0].response_model_check, 'mismatch_or_missing');
      responseModelMismatch = false;
      catalogReads = 0;
      catalogDrift = true;
      const changed = await run([...checkedArgs, '--overwrite']);
      assert.notEqual(changed.code, 0);
      const changedReport = JSON.parse(fs.readFileSync(path.join(temp, 'checked.json'), 'utf8'));
      assert.equal(changedReport.endpoints[0].catalog_check.state, 'changed_reported');
      assert.equal(changedReport.status, 'incomplete_or_failed');
      assert.equal(catalogReads, 2);
      assert.notEqual((await run(['--mode', 'mock', '--require-stable-catalog'])).code, 0);
      assert.notEqual((await run(['--mode', 'mock', '--require-response-model'])).code, 0);
      assert.notEqual((await run(['--mode', 'mock', '--request-deadline', '1'])).code, 0);
      const mock = await run(['--mode', 'mock', '--output', 'mock.json']);
      assert.equal(mock.code, 0, mock.stderr);
      const mockText = fs.readFileSync(path.join(temp, 'mock.json'), 'utf8');
      assert.match(mockText, /synthetic/i);
      assert.equal(requests.length, 7);
    } finally {
      await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
      fs.rmSync(temp, { recursive: true, force: true });
    }
  });

  it('tools catalog, multi-runtime tools add (npx/uvx/binary), SQLite registration, and registry generate --check work safely', async () => {
    const { spawn } = await import('node:child_process');
    const os = await import('node:os');
    const { fileURLToPath } = await import('node:url');
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-cli-toolkits-'));
    const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
    const run = (args: string[]) => new Promise<{ code: number | null; stderr: string; stdout: string }>((resolve, reject) => {
      const child = spawn(process.execPath, [cli, ...args], { cwd: temp, stdio: 'pipe' });
      let stdout = '', stderr = '';
      child.stdout.on('data', chunk => { stdout += chunk; });
      child.stderr.on('data', chunk => { stderr += chunk; });
      child.on('error', reject);
      child.on('close', code => resolve({ code, stdout, stderr }));
    });
    try {
      const cat = await run(['tools', 'catalog', '--runtime', 'uvx', '--json']);
      assert.equal(cat.code, 0, cat.stderr);
      const catJson = JSON.parse(cat.stdout);
      assert.ok(catJson.count >= 4);
      assert.ok(catJson.toolkits.every((t: { runtime: string }) => t.runtime === 'uvx'));

      const dbPath = path.join(temp, 'tk.db');
      const gwPath = path.join(temp, 'gw.json');
      const pubPath = path.join(temp, 'pr-pub.json');
      const addPreset = await run([
        'tools', 'add',
        '--preset', 'filesystem',
        '--register-sqlite',
        '--db', dbPath,
        '--out-gateway', gwPath,
        '--export-public', pubPath,
      ]);
      assert.equal(addPreset.code, 0, addPreset.stderr);
      const added = JSON.parse(addPreset.stdout);
      assert.equal(added.ok, true);
      assert.equal(added.toolkit, 'filesystem');
      assert.ok(added.registered_sqlite_cards >= 2);
      const gw = JSON.parse(fs.readFileSync(gwPath, 'utf8'));
      assert.equal(gw.NEXUS_MCP_SERVERS[0].options.command, 'npx');
      const pub = JSON.parse(fs.readFileSync(pubPath, 'utf8'));
      assert.equal(pub.toolkit.id, 'filesystem');
      assert.equal(gw.NEXUS_MCP_APPROVAL_TOOLS, undefined, 'no approval hold unless the catalog asks for one');

      // NTI-42: the fast-anything preset holds the app-changing and program-running tools for the owner's approval,
      // keeps every other tool at its catalog level, and never writes an approver token (CWE-798).
      const faGwPath = path.join(temp, 'gw-fast.json');
      const addFast = await run(['tools', 'add', '--preset', 'fast-anything', '--out-gateway', faGwPath]);
      assert.equal(addFast.code, 0, addFast.stderr);
      const faGw = JSON.parse(fs.readFileSync(faGwPath, 'utf8'));
      assert.deepEqual(faGw.NEXUS_MCP_SERVERS[0].options, { type: 'stdio', command: 'fast-anything', args: ['mcp'] });
      assert.deepEqual(faGw.NEXUS_MCP_APPROVAL_TOOLS.split(',').sort(),
        ['fast-anything:fast_cuda_trace', 'fast-anything:fast_enable', 'fast-anything:fast_scan']);
      assert.equal(faGw.NEXUS_MCP_TOOL_POLICIES['fast-anything:fast_enable'], 'write');
      assert.equal(faGw.NEXUS_MCP_TOOL_POLICIES['fast-anything:fast_status'], 'readonly');
      assert.equal(faGw.NEXUS_MCP_ALLOWED_TOOLS.split(',').length, 12);
      assert.equal('NEXUS_MCP_APPROVER_TOKEN' in faGw, false);

      const addBinary = await run([
        'tools', 'add',
        '--name', 'custom_go_bin',
        '--runtime', 'binary',
        '--command', '/usr/local/bin/my-mcp',
        '--args', '--stdio,--readonly',
        '--env', 'API_KEY=secret_should_not_leak_in_public',
        '--export-public', pubPath,
      ]);
      assert.equal(addBinary.code, 0, addBinary.stderr);
      const pubBin = JSON.parse(fs.readFileSync(pubPath, 'utf8'));
      assert.equal(pubBin.toolkit.runtime, 'binary');
      assert.equal(JSON.stringify(pubBin).includes('secret_should_not_leak_in_public'), false);

      // Shell injection metacharacters must fail closed
      const badCmd = await run([
        'tools', 'add',
        '--name', 'bad_srv',
        '--runtime', 'npx',
        '--command', 'npx;rm -rf /',
      ]);
      assert.notEqual(badCmd.code, 0);

      const regCheck = await run(['registry', 'generate', '--check']);
      assert.equal(regCheck.code, 0, regCheck.stderr);
      assert.match(regCheck.stdout, /REGISTRY CHECK OK/);
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  });
});
