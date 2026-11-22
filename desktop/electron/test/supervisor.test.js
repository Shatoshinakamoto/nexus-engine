/**
 * File: test/supervisor.test.js
 * Purpose: Lifecycle tests for the nexus-proxy supervisor (spawn, readiness, restarts, logs, shutdown).
 * Scope: F-29 (Desktop Command Center) - see docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');

const { createSupervisor, backoffDelay } = require('../src/lib/supervisor.js');

function fakeChild(pid = 4242) {
  const child = new EventEmitter();
  child.pid = pid;
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  child.killed = false;
  child.signals = [];
  child.kill = (signal) => {
    child.killed = true;
    child.signals.push(signal);
    setImmediate(() => child.emit('exit', null, signal));
    return true;
  };
  return child;
}

function healthyFetch(body = { status: 'ok', service: 'nexus-proxy' }) {
  return async () => ({ ok: true, status: 200, json: async () => body });
}

test('backoffDelay grows exponentially and is capped', () => {
  assert.equal(backoffDelay(1, 500, 15000), 500);
  assert.equal(backoffDelay(2, 500, 15000), 1000);
  assert.equal(backoffDelay(3, 500, 15000), 2000);
  assert.equal(backoffDelay(20, 500, 15000), 15000);
});

test('start() spawns the binary without a shell and waits for health', async () => {
  const spawned = [];
  const supervisor = createSupervisor({
    spawnImpl: (cmd, args, opts) => {
      const child = fakeChild();
      spawned.push({ cmd, args, opts, child });
      return child;
    },
    fetchImpl: healthyFetch(),
    pollIntervalMs: 1,
    readinessTimeoutMs: 500,
    env: { NEXUS_MOCK_OLLAMA: '1' },
    args: ['--mock-ollama', '--port', '11435'],
  });

  const snapshot = await supervisor.start();
  assert.equal(snapshot.state, 'running');
  assert.equal(snapshot.pid, 4242);
  assert.equal(spawned.length, 1);
  assert.equal(spawned[0].cmd, 'nexus-proxy');
  assert.deepEqual(spawned[0].args, ['--mock-ollama', '--port', '11435']);
  assert.equal(spawned[0].opts.shell, false);
  assert.equal(spawned[0].opts.env.NEXUS_MOCK_OLLAMA, '1');
  await supervisor.stop();
});

test('stdout/stderr are captured in the log ring buffer', async () => {
  let childRef;
  const supervisor = createSupervisor({
    spawnImpl: () => (childRef = fakeChild()),
    fetchImpl: healthyFetch(),
    pollIntervalMs: 1,
    readinessTimeoutMs: 500,
    logLimit: 5,
  });

  await supervisor.start();
  for (let i = 0; i < 10; i += 1) childRef.stdout.emit('data', `line-${i}\n`);
  childRef.stderr.emit('data', 'boom\n');

  const logs = supervisor.logs;
  assert.equal(logs.length, 5, 'ring buffer must be bounded');
  assert.deepEqual(
    logs.map((entry) => entry.line),
    ['line-6', 'line-7', 'line-8', 'line-9', 'boom'],
  );
  assert.equal(logs[logs.length - 1].stream, 'stderr');
  await supervisor.stop();
});

test('stop() terminates the child and reports the stopped state', async () => {
  let childRef;
  const states = [];
  const supervisor = createSupervisor({
    spawnImpl: () => (childRef = fakeChild()),
    fetchImpl: healthyFetch(),
    pollIntervalMs: 1,
    readinessTimeoutMs: 500,
  });
  supervisor.on('state', (state) => states.push(state));

  await supervisor.start();
  await supervisor.stop();

  assert.deepEqual(childRef.signals, ['SIGTERM']);
  assert.equal(supervisor.state, 'stopped');
  assert.deepEqual(states, ['starting', 'running', 'stopped']);
});

test('unexpected exits restart with backoff until maxRestarts, then fail', async () => {
  let spawned = 0;
  const supervisor = createSupervisor({
    spawnImpl: () => {
      spawned += 1;
      const child = fakeChild(500 + spawned);
      // exit immediately after spawn to force the restart path
      setImmediate(() => child.emit('exit', 1, null));
      return child;
    },
    fetchImpl: healthyFetch(),
    pollIntervalMs: 1,
    readinessTimeoutMs: 50,
    maxRestarts: 2,
  });

  supervisor.on('state', () => {});
  await supervisor.start().catch(() => {});

  const deadline = Date.now() + 4000;
  while (supervisor.state !== 'failed' && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 25));
  }

  assert.equal(supervisor.state, 'failed');
  assert.equal(supervisor.snapshot().restarts, 2);
  assert.ok(spawned >= 3, `expected at least 3 spawns, saw ${spawned}`);
});

test('start() rejects when health never becomes ready', async () => {
  const supervisor = createSupervisor({
    spawnImpl: () => fakeChild(),
    fetchImpl: async () => {
      throw new Error('ECONNREFUSED');
    },
    pollIntervalMs: 1,
    readinessTimeoutMs: 60,
  });

  await assert.rejects(supervisor.start(), /did not become healthy/);
  assert.equal(supervisor.state, 'failed');
});

test('a spawn error rejects start() and leaves the supervisor stopped', async () => {
  const supervisor = createSupervisor({
    spawnImpl: () => {
      throw new Error('ENOENT: nexus-proxy not found');
    },
    fetchImpl: healthyFetch(),
  });

  await assert.rejects(supervisor.start(), /ENOENT/);
  assert.equal(supervisor.state, 'stopped');
});

test('refuses non-loopback healthUrl, kills child on readiness timeout, buffers split chunks, and scrubs PEM/userinfo credentials', async () => {
  assert.throws(
    () => createSupervisor({ healthUrl: 'http://evil.example:11435/health' }),
    /Refusing non-loopback supervisor healthUrl/,
  );

  let timedOutChild;
  const timeoutSup = createSupervisor({
    spawnImpl: () => (timedOutChild = fakeChild(909)),
    fetchImpl: async () => {
      throw new Error('ECONNREFUSED');
    },
    pollIntervalMs: 1,
    readinessTimeoutMs: 25,
  });
  await assert.rejects(timeoutSup.start(), /did not become healthy/);
  assert.equal(timeoutSup.state, 'failed');
  assert.ok(timedOutChild.killed && timedOutChild.signals.includes('SIGKILL'));

  let chunkChild;
  const sup = createSupervisor({
    spawnImpl: () => (chunkChild = fakeChild()),
    fetchImpl: healthyFetch(),
    pollIntervalMs: 1,
    readinessTimeoutMs: 500,
  });
  await sup.start();
  chunkChild.stdout.emit('data', 'partial ');
  chunkChild.stdout.emit('data', 'https://alice:secret@host/repo\n');
  chunkChild.stderr.emit('data', '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n');
  const joined = sup.logs.map((l) => l.line).join('\n');
  assert.match(joined, /https:\/\/\[REDACTED\]:\[REDACTED\]@host\/repo/);
  assert.doesNotMatch(joined, /alice:secret/);
  await sup.stop();
});
