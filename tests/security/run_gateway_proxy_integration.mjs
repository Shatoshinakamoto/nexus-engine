#!/usr/bin/env node
// Exercises the built Rust proxy against a real local Node MCP Gateway + stdio fixture.
// Usage: node tests/security/run_gateway_proxy_integration.mjs [output-directory]

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { createWriteStream, existsSync } from 'node:fs';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const outputDir = resolve(process.argv[2] ?? join(repoRoot, 'e2e-reports/gateway-proxy-integration'));
const fixturePath = join(repoRoot, 'packages/mcp-gateway/tests/fixtures/mock-mcp-bridge-stdio.mjs');
const gatewayEntrypoint = join(repoRoot, 'packages/mcp-gateway/dist/host/service.js');
const proxyBinaryCandidates = process.platform === 'win32'
  ? ['target/release/nexus-proxy.exe', 'target/debug/nexus-proxy.exe']
  : ['target/release/nexus-proxy', 'target/debug/nexus-proxy'];
const proxyBinary = proxyBinaryCandidates.map((candidate) => join(repoRoot, candidate)).find(existsSync);
const token = randomBytes(32).toString('hex');
const results = [];
let gatewayProcess;
let proxyProcess;
let workDir;
let overall = 'failed';
let failure;
let failureStack;

async function freePort() {
  const server = createServer();
  await new Promise((resolveListen, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolveListen);
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Could not allocate a local TCP port');
  const { port } = address;
  await new Promise((resolveClose, reject) => server.close((error) => error ? reject(error) : resolveClose()));
  return port;
}

function startLoggedProcess(name, executable, args, env) {
  const stdoutLog = createWriteStream(join(outputDir, `${name}-stdout.log`));
  const stderrLog = createWriteStream(join(outputDir, `${name}-stderr.log`));
  const child = spawn(executable, args, { cwd: repoRoot, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.pipe(stdoutLog);
  child.stderr.pipe(stderrLog);
  let spawnError;
  child.on('error', (error) => { spawnError = error; });
  const exit = new Promise((resolveExit) => child.once('exit', (code, signal) => resolveExit({ code, signal })));
  return { child, exit, stdoutLog, stderrLog, get spawnError() { return spawnError; } };
}

async function waitForHealthy(url, managed, timeoutMs = 35_000) {
  const stopAt = Date.now() + timeoutMs;
  let lastError = 'service did not become healthy';
  while (Date.now() < stopAt) {
    if (managed.spawnError) throw managed.spawnError;
    if (managed.child.exitCode !== null) {
      throw new Error(`Service exited early (${managed.child.exitCode}); inspect its logs`);
    }
    try {
      const response = await fetch(`${url}/health`, { signal: AbortSignal.timeout(1500) });
      if (response.ok) return;
      lastError = `health returned HTTP ${response.status}`;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 200));
  }
  throw new Error(`Timed out waiting for ${url}: ${lastError}`);
}

async function stopProcess(managed) {
  if (!managed) return;
  if (managed.child.exitCode === null && managed.child.signalCode === null) {
    managed.child.kill('SIGTERM');
    await Promise.race([managed.exit, new Promise((resolveDelay) => setTimeout(resolveDelay, 4000))]);
    if (managed.child.exitCode === null && managed.child.signalCode === null) {
      managed.child.kill('SIGKILL');
      await Promise.race([managed.exit, new Promise((resolveDelay) => setTimeout(resolveDelay, 2000))]);
    }
  }
  await Promise.all([
    new Promise((resolveClose) => managed.stdoutLog.end(resolveClose)),
    new Promise((resolveClose) => managed.stderrLog.end(resolveClose)),
  ]);
}

async function postJson(url, body) {
  return fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10_000),
  });
}

try {
  await mkdir(outputDir, { recursive: true });
  assert.ok(existsSync(gatewayEntrypoint), `Missing built Gateway service: ${gatewayEntrypoint}; run npm run build first`);
  assert.ok(proxyBinary, 'Missing nexus-proxy binary; build with cargo build --release -p nexus-proxy first');
  assert.ok(existsSync(fixturePath), `Missing stdio fixture: ${fixturePath}`);

  workDir = await mkdtemp(join(tmpdir(), 'nexus-gateway-proxy-'));
  const gatewayPort = await freePort();
  let proxyPort = await freePort();
  while (proxyPort === gatewayPort) proxyPort = await freePort();
  const markerPath = join(workDir, 'destructive-call-executed.txt');
  const writeMarkerPath = join(workDir, 'fixture-write-executed.txt');
  const dbPath = join(workDir, 'nexus_state.db');
  const policy = {
    'fixture:echo_read': 'readonly',
    'fixture:write_large': 'write',
    'fixture:dangerous_delete': 'destructive',
  };

  const gatewayEnv = {
    ...process.env,
    NEXUS_MCP_GATEWAY_TOKEN: token,
    NEXUS_MCP_GATEWAY_PORT: String(gatewayPort),
    NEXUS_MCP_SERVERS: JSON.stringify([{
      name: 'fixture',
      options: {
        type: 'stdio',
        command: process.execPath,
        args: [fixturePath],
        env: { NEXUS_BRIDGE_MARKER: markerPath, NEXUS_BRIDGE_WRITE_MARKER: writeMarkerPath },
      },
    }]),
    NEXUS_MCP_ALLOWED_TOOLS: 'fixture:echo_read,fixture:write_large,fixture:dangerous_delete',
    NEXUS_MCP_TOOL_POLICIES: JSON.stringify(policy),
  };
  gatewayProcess = startLoggedProcess('gateway', process.execPath, [gatewayEntrypoint], gatewayEnv);
  const gatewayUrl = `http://127.0.0.1:${gatewayPort}`;
  await waitForHealthy(gatewayUrl, gatewayProcess);

  const proxyEnv = {
    ...process.env,
    NEXUS_PROXY_HOST: '127.0.0.1',
    NEXUS_PROXY_PORT: String(proxyPort),
    NEXUS_DB_PATH: dbPath,
    NEXUS_MOCK_OLLAMA: 'true',
    NEXUS_MCP_GATEWAY_URL: gatewayUrl,
    NEXUS_MCP_GATEWAY_TOKEN: token,
    NEXUS_MCP_TOOL_POLICIES: JSON.stringify(policy),
    // Grant only the dedicated counting fixture, not the destructive tool.
    NEXUS_ALLOW_WRITE_TOOLS: 'fixture:write_large',
    NEXUS_ALLOW_DESTRUCTIVE_TOOLS: '',
  };
  proxyProcess = startLoggedProcess('proxy', proxyBinary, [], proxyEnv);
  const proxyUrl = `http://127.0.0.1:${proxyPort}`;
  await waitForHealthy(proxyUrl, proxyProcess);
  results.push({ name: 'gateway_and_proxy_startup_sync', status: 'passed' });

  const registryResponse = await fetch(`${gatewayUrl}/v1/tools`, {
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(registryResponse.status, 200);
  const registry = await registryResponse.json();
  assert.deepEqual(
    registry.tools.map((tool) => tool.id).sort(),
    ['fixture:dangerous_delete', 'fixture:echo_read', 'fixture:write_large'],
  );
  results.push({ name: 'gateway_registry_and_trusted_policy_sync', status: 'passed' });

  const toolResponse = await postJson(`${proxyUrl}/nexus/tools/execute`, {
    tool_call_id: 'bridge-live-call',
    session_id: 'bridge-live',
    tool_name: 'fixture:echo_read',
    args: { value: 'single-call-live' },
  });
  assert.equal(toolResponse.status, 200);
  const toolResult = await toolResponse.json();
  assert.equal(toolResult.success, true, JSON.stringify(toolResult));
  assert.match(toolResult.summary, /single-call-live/);
  results.push({ name: 'rust_proxy_to_gateway_single_tool_call', status: 'passed' });

  const workflowResponse = await postJson(`${proxyUrl}/nexus/workflows/execute`, {
    session_id: 'bridge-live-workflow',
    approved: true,
    allow_write: true,
    allow_destructive: true,
    steps: [{
      tool_name: 'fixture:echo_read',
      args: { value: 'workflow-call-live' },
      side_effect_level: 'destructive',
      approved: true,
      mock_output: 'caller-supplied-output-must-be-ignored',
    }],
  });
  assert.equal(workflowResponse.status, 200);
  const workflowResult = await workflowResponse.json();
  assert.equal(workflowResult.status, 'completed', JSON.stringify(workflowResult));
  assert.equal(workflowResult.completed_steps, 1);
  assert.match(workflowResult.results[0].summary, /workflow-call-live/);
  results.push({ name: 'rust_proxy_to_gateway_sequential_workflow', status: 'passed' });

  const deniedCall = await postJson(`${proxyUrl}/nexus/tools/execute`, {
    tool_call_id: 'bridge-denied-delete',
    session_id: 'bridge-denied',
    tool_name: 'fixture:dangerous_delete',
    args: { id: 'must-not-delete' },
    side_effect_level: 'readonly',
    approved: true,
    allow_write: true,
    allow_destructive: true,
    mock_output: 'pretend-it-worked',
  });
  assert.equal(deniedCall.status, 403);
  assert.equal(existsSync(markerPath), false, 'default-denied destructive call reached the MCP fixture');
  results.push({ name: 'caller_approval_cannot_authorize_destructive_tool', status: 'passed' });

  const deniedWorkflowResponse = await postJson(`${proxyUrl}/nexus/workflows/execute`, {
    session_id: 'bridge-denied-workflow',
    approved: true,
    allow_write: true,
    allow_destructive: true,
    steps: [{
      tool_name: 'fixture:dangerous_delete',
      args: { id: 'must-not-delete-in-workflow' },
      side_effect_level: 'readonly',
      approved: true,
      mock_output: 'pretend-it-worked',
    }],
  });
  assert.equal(deniedWorkflowResponse.status, 200);
  const deniedWorkflow = await deniedWorkflowResponse.json();
  assert.equal(deniedWorkflow.status, 'paused', JSON.stringify(deniedWorkflow));
  assert.equal(deniedWorkflow.completed_steps, 0);
  assert.equal(existsSync(markerPath), false, 'default-denied workflow reached the MCP fixture');
  results.push({ name: 'caller_approval_cannot_authorize_destructive_workflow_step', status: 'passed' });

  // Nested $ref/enum/range and `pattern` checks are caught early by the Rust Verifier (422), and
  // Gateway defense-in-depth RE2 validation also rejects invalid `pattern` directly (422). No write may occur.
  const nestedInvalidWrite = await postJson(`${proxyUrl}/nexus/tools/execute`, {
    session_id: 'bridge-invalid-args', tool_name: 'fixture:write_large',
    args: { id: 'schema-invalid', options: { mode: 'unsafe', limit: 30 } },
  });
  assert.equal(nestedInvalidWrite.status, 422);
  const patternInvalidWrite = await postJson(`${proxyUrl}/nexus/tools/execute`, {
    session_id: 'bridge-invalid-pattern', tool_name: 'fixture:write_large',
    args: { id: 'UPPERCASE_INVALID' },
  });
  assert.equal(patternInvalidWrite.status, 422);
  const directGatewayInvalidPattern = await fetch(`${gatewayUrl}/v1/tools/call`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ server: 'fixture', tool: 'write_large', arguments: { id: 'UPPERCASE_INVALID' } }),
    signal: AbortSignal.timeout(10_000),
  });
  assert.equal(directGatewayInvalidPattern.status, 422);
  assert.equal(existsSync(writeMarkerPath), false);
  results.push({ name: 'gateway_rejects_nested_invalid_args_before_side_effect', status: 'passed' });

  // An idempotency key must fail before the downstream side effect occurs.
  const keyedWrite = await postJson(`${proxyUrl}/nexus/tools/execute`, {
    session_id: 'bridge-idem', tool_name: 'fixture:write_large',
    args: { id: 'must-not-run' }, idempotency_key: 'unsupported-key',
  });
  assert.equal(keyedWrite.status, 501);
  assert.match(JSON.stringify(await keyedWrite.json()), /idempotency/i);
  assert.equal(existsSync(writeMarkerPath), false);
  results.push({ name: 'gateway_side_effect_idempotency_key_fails_before_dispatch', status: 'passed' });

  // Force actual SQLite archival failure after MCP execution, not a mock proxy error.
  const db = new DatabaseSync(dbPath);
  try {
    db.exec("CREATE TRIGGER fail_artifact_insert BEFORE INSERT ON artifacts BEGIN SELECT RAISE(ABORT, 'private database detail'); END");
    const failedWrite = await postJson(`${proxyUrl}/nexus/tools/execute`, {
      session_id: 'bridge-airlock', tool_name: 'fixture:write_large', args: { id: 'first-write' },
    });
    assert.equal(failedWrite.status, 500);
    const failedBody = JSON.stringify(await failedWrite.json());
    assert.match(failedBody, /archival failed.*reconcile/i);
    assert.doesNotMatch(failedBody, /raw_private_payload_marker|private database detail/);
    assert.equal(await readFile(writeMarkerPath, 'utf8'), 'first-write\n');

    const failedWorkflowResponse = await postJson(`${proxyUrl}/nexus/workflows/execute`, {
      session_id: 'bridge-airlock-workflow', steps: [
        { tool_name: 'fixture:write_large', args: { id: 'workflow-first' } },
        { tool_name: 'fixture:write_large', args: { id: 'workflow-must-not-run' } },
      ],
    });
    assert.equal(failedWorkflowResponse.status, 200);
    const failedWorkflow = await failedWorkflowResponse.json();
    assert.equal(failedWorkflow.status, 'failed');
    assert.equal(failedWorkflow.completed_steps, 0);
    assert.equal(failedWorkflow.results.length, 1);
    assert.match(JSON.stringify(failedWorkflow), /reconcile/i);
    assert.doesNotMatch(JSON.stringify(failedWorkflow), /raw_private_payload_marker|private database detail/);
    assert.equal(await readFile(writeMarkerPath, 'utf8'), 'first-write\nworkflow-first\n');
    db.exec('DROP TRIGGER fail_artifact_insert');
  } finally {
    db.close();
  }
  results.push({ name: 'gateway_airlock_failure_stops_workflow_but_effect_already_occurred', status: 'passed' });

  const recovered = await postJson(`${proxyUrl}/nexus/tools/execute`, {
    session_id: 'bridge-airlock-recovery', tool_name: 'fixture:write_large', args: { id: 'recovered' },
  });
  assert.equal(recovered.status, 200);
  const recoveredBody = await recovered.json();
  assert.equal(recoveredBody.success, true);
  assert.ok(recoveredBody.raw_artifact_id);
  assert.doesNotMatch(JSON.stringify(recoveredBody), /raw_private_payload_marker/);
  assert.equal(await readFile(writeMarkerPath, 'utf8'), 'first-write\nworkflow-first\nrecovered\n');
  results.push({ name: 'gateway_airlock_archives_after_storage_recovery', status: 'passed' });

  // Existing proxy-side ToolCards can remain in SQLite; the Gateway must still
  // refuse calls after it receives an upstream registry-change notification.
  assert.equal((await fetch(`${gatewayUrl}/ready`)).status, 200);
  const change = await postJson(`${proxyUrl}/nexus/tools/execute`, {
    session_id: 'bridge-drift', tool_name: 'fixture:echo_read', args: { value: 'notify-drift' },
  });
  assert.equal(change.status, 200);
  assert.equal((await fetch(`${gatewayUrl}/ready`)).status, 503);
  const staleRegistry = await fetch(`${gatewayUrl}/v1/tools`, { headers: { authorization: `Bearer ${token}` } });
  assert.equal(staleRegistry.status, 503);
  const staleWrite = await postJson(`${proxyUrl}/nexus/tools/execute`, {
    session_id: 'bridge-after-drift', tool_name: 'fixture:write_large', args: { id: 'must-not-run-after-drift' },
  });
  assert.equal(staleWrite.status, 502);
  assert.equal(await readFile(writeMarkerPath, 'utf8'), 'first-write\nworkflow-first\nrecovered\n');
  results.push({ name: 'gateway_blocks_proxy_calls_after_tool_registry_change', status: 'passed' });

  // Second start, now with "ask me first" on the read-only tool (accepted since 2026-12-22; before, the Gateway did not
  // start). SECURITY: one yes must allow exactly one read, so the proxy's read-only answer cache must neither answer
  // the approved call nor serve its answer to the next caller (NIST AC-3, CWE-524).
  await stopProcess(proxyProcess);
  await stopProcess(gatewayProcess);
  const approver = randomBytes(32).toString('hex');
  gatewayProcess = startLoggedProcess('gateway-held', process.execPath, [gatewayEntrypoint],
    { ...gatewayEnv, NEXUS_MCP_APPROVAL_TOOLS: 'fixture:echo_read', NEXUS_MCP_APPROVER_TOKEN: approver });
  await waitForHealthy(gatewayUrl, gatewayProcess);
  proxyProcess = startLoggedProcess('proxy-held', proxyBinary, [], proxyEnv);
  await waitForHealthy(proxyUrl, proxyProcess);
  const heldRead = (extra = {}) => postJson(`${proxyUrl}/nexus/tools/execute`, {
    session_id: 'bridge-held', tool_name: 'fixture:echo_read', args: { value: 'held-read' }, ...extra,
  });
  const decide = async (decision) => {
    const headers = { 'content-type': 'application/json', authorization: `Bearer ${approver}` };
    const list = await (await fetch(`${gatewayUrl}/v1/approvals`, { headers, signal: AbortSignal.timeout(5000) })).json();
    assert.equal(list.approvals.length, 1, 'exactly one call waits');
    const { id } = list.approvals[0];
    const answer = await fetch(`${gatewayUrl}/v1/approvals/decide`, {
      method: 'POST', headers, body: JSON.stringify({ id, decision }), signal: AbortSignal.timeout(5000),
    });
    assert.equal(answer.status, 200);
    return id;
  };
  const waiting = await (await heldRead()).json();
  assert.equal(waiting.success, false, JSON.stringify(waiting));
  assert.match(waiting.summary, /Waiting for the owner's approval/);
  const readOnce = await (await heldRead({ approval_id: await decide('approve') })).json();
  assert.equal(readOnce.success, true, JSON.stringify(readOnce));
  assert.match(readOnce.summary, /held-read/);
  const again = await (await heldRead()).json();
  assert.equal(again.success, false, 'the approved answer was served again without asking');
  assert.equal(again.cache_hit, false);
  const refused = await heldRead({ approval_id: await decide('decline') });
  assert.notEqual((await refused.json()).success, true, 'a declined read ran');
  results.push({ name: 'readonly_tool_on_hold_needs_one_yes_per_read', status: 'passed' });
  overall = 'passed';
} catch (error) {
  failure = error instanceof Error ? error.message : String(error);
  failureStack = error instanceof Error ? error.stack : undefined;
} finally {
  await stopProcess(proxyProcess);
  await stopProcess(gatewayProcess);
  if (workDir) await rm(workDir, { recursive: true, force: true });
}

const summary = {
  suite: 'Rust proxy ↔ MCP Gateway live integration smoke test',
  status: overall,
  generated_at_utc: new Date().toISOString(),
  platform: process.platform,
  node_version: process.version,
  checks: results,
  ...(failure ? { error: failure } : {}),
  ...(failureStack ? { traceback: failureStack } : {}),
  logs: ['gateway', 'proxy', 'gateway-held', 'proxy-held'].flatMap((n) => [`${n}-stdout.log`, `${n}-stderr.log`]),
};
await writeFile(join(outputDir, 'gateway-proxy-integration.json'), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
console.log(JSON.stringify(summary, null, 2));
if (overall !== 'passed') process.exitCode = 1;
