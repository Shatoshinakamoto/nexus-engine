/**
 * File: test/ipc-guard.test.js
 * Purpose: Tests for the IPC allow-lists and payload ceiling enforced in the Electron main process.
 * Scope: F-29 (Desktop Command Center) - see docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  ALLOWED_CHANNELS,
  IpcGuardError,
  assertChannel,
  clampPayload,
  resolveProxyMethod,
} = require('../src/lib/ipc-guard.js');

test('allow-listed channels pass and unknown ones are blocked', () => {
  for (const channel of ALLOWED_CHANNELS) assert.equal(assertChannel(channel), channel);
  for (const required of ['models:scan', 'catalog:search', 'graph:apply', 'shell:openExternal']) {
    assert.equal(assertChannel(required), required);
  }

  assert.throws(() => assertChannel('shell:exec'), IpcGuardError);
  assert.throws(() => assertChannel(''), IpcGuardError);
  assert.throws(() => assertChannel(42), IpcGuardError);
});

test('proxy actions map to client methods and nothing else', () => {
  assert.equal(resolveProxyMethod('health'), 'health');
  assert.equal(resolveProxyMethod('executeWorkflow'), 'executeWorkflow');
  assert.equal(resolveProxyMethod('openaiChat'), 'openaiChat');
  assert.equal(resolveProxyMethod('stateDetails'), 'stateDetails');
  assert.equal(resolveProxyMethod('statePrune'), 'statePrune');
  assert.equal(resolveProxyMethod('toolsList'), 'toolsList');
  assert.equal(resolveProxyMethod('toolsRoute'), 'toolsRoute');
  assert.equal(resolveProxyMethod('airlockQuery'), 'airlockQuery');
  assert.equal(resolveProxyMethod('configGet'), 'configGet');
  assert.equal(resolveProxyMethod('configPost'), 'configPost');
  assert.equal(resolveProxyMethod('configReset'), 'configReset');

  assert.throws(() => resolveProxyMethod('request'), IpcGuardError, 'raw request escape hatch is blocked');
  assert.throws(() => resolveProxyMethod('__proto__'), IpcGuardError);
  assert.throws(() => resolveProxyMethod(undefined), IpcGuardError);
});

test('payloads must be plain objects', () => {
  assert.deepEqual(clampPayload({ a: 1 }), { a: 1 });
  assert.equal(clampPayload(undefined), null);
  assert.throws(() => clampPayload('text'), IpcGuardError);
  assert.throws(() => clampPayload([1, 2]), IpcGuardError);
});

test('payloads above the byte ceiling are rejected', () => {
  const big = { blob: 'x'.repeat(2048) };
  assert.throws(() => clampPayload(big, 512), /too large/);
  assert.equal(typeof clampPayload(big, 4096), 'object');
});
