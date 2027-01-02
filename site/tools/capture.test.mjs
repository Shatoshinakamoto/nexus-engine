/**
 * File: site/tools/capture.test.mjs
 * Purpose: Tests for the command line of capture.mjs and for what it does with error replies.
 * Inputs:  none from outside. A stand-in for the runtime listens on a loopback port of this test.
 * Security controls: CWE-20 (wrong options are refused before anything is sent), CWE-755 (an error reply never
 *          replaces a good recording), CWE-377 (work happens in a fresh temporary folder that is removed).
 * Dependencies: Node.js standard library (node:test).
 * Run:     node --test site/tools/capture.test.mjs
 */
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { readArgs } from './capture.mjs';

const TOOL = join(dirname(fileURLToPath(import.meta.url)), 'capture.mjs');
const IDS = ['runtime-models', 'chat-basic'];

test('options are read as the manual says', () => {
  assert.deepEqual(readArgs([], IDS), { only: null, model: undefined, embedModel: undefined, commit: undefined, dryRun: false });
  const a = readArgs(['--only', 'chat-basic, runtime-models', '--model', 'm', '--embed-model', 'e', '--commit', '0123456789abcdef', '--dry-run'], IDS);
  assert.deepEqual([...a.only], ['chat-basic', 'runtime-models']);
  assert.deepEqual([a.model, a.embedModel, a.commit, a.dryRun], ['m', 'e', '01234567', true]);
});

test('a wrong option, a missing value and an unknown entry are refused', () => {
  for (const argv of [['--bogus'], ['--only'], ['--dry-run=yes'], ['extra'], ['--only', ''], ['--only', '../x'], ['--only', 'chat-basic,nope'], ['--commit', 'main'], ['--commit', '<b>1234567']]) {
    assert.throws(() => readArgs(argv, IDS), Error, argv.join(' '));
  }
});

/** Runs the copied tool and resolves with its exit code and output. */
const run = (file, args) => new Promise((done) => {
  execFile(process.execPath, [file, ...args], { timeout: 20000 }, (err, stdout, stderr) => done({ code: err ? err.code : 0, text: stdout + stderr }));
});

test('an error reply keeps the earlier recording', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'capture-test-'));
  let status = 200;
  const server = createServer((req, res) => {
    if (req.url === '/v1/models') { res.end('{"data":[{"id":"m"}]}'); return; }
    res.statusCode = status;
    res.end(JSON.stringify({ version: status === 200 ? '0.1.0' : 'broken' }));
  });
  try {
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    // The tool writes beside itself and asks one fixed port, so the test runs a copy that names the port of the stand-in.
    mkdirSync(join(dir, 'tools'));
    const copy = join(dir, 'tools', 'capture.mjs');
    cpSync(TOOL, copy);
    writeFileSync(copy, readFileSync(copy, 'utf8').replaceAll('http://127.0.0.1:11436', `http://127.0.0.1:${server.address().port}`));
    const good = await run(copy, ['--only', 'runtime-version']);
    assert.equal(good.code, 0, good.text);
    const file = join(dir, 'content', 'transcripts', 'runtime-version.json');
    const before = readFileSync(file, 'utf8');
    assert.match(before, /0\.1\.0/);
    status = 500;
    const bad = await run(copy, ['--only', 'runtime-version']);
    assert.equal(bad.code, 1);
    assert.match(bad.text, /HTTP 500, the earlier recording was kept/);
    assert.equal(readFileSync(file, 'utf8'), before);
    assert.deepEqual(readdirSync(dirname(file)), ['runtime-version.json']);
  } finally {
    server.closeAllConnections();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
