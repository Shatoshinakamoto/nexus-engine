/**
 * File: deprecated/desktop-electron/test/toolkits.test.js
 * Purpose: Unit tests for Multi-Runtime MCP Toolkit validation, public registry
 *          export scrubbing, SSRF GitHub Raw guards, and Custom Quorum designer
 *          logic in NEXUS Command Center.
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const {
  ALLOWED_RUNTIMES,
  assertGitHubRawRegistryUrl,
  createToolkitStore,
} = require('../src/lib/toolkits.js');

test('validates multi-runtime MCP toolkits, scrubs secrets, and blocks SSRF/shell injection', () => {
  for (const rt of ['npx', 'uvx', 'uv', 'npm', 'python', 'node', 'docker', 'go', 'rust', 'binary']) {
    assert.ok(ALLOWED_RUNTIMES.has(rt));
  }

  assert.throws(
    () => assertGitHubRawRegistryUrl('https://evil.example/Shatoshinakamoto/nexus-engine/main/registry/mcp-toolkits.json'),
    /not allow-listed/
  );
  assert.throws(
    () => assertGitHubRawRegistryUrl('http://127.0.0.1/mcp-toolkits.json'),
    /not allow-listed/
  );
  assert.match(
    assertGitHubRawRegistryUrl('https://raw.githubusercontent.com/Shatoshinakamoto/nexus-engine/main/registry/mcp-toolkits.json'),
    /^https:\/\/raw\.githubusercontent\.com\//
  );

  const store = createToolkitStore();
  const initial = store.handleToolkitsAction({ action: 'list' });
  assert.equal(initial.ok, true);
  assert.ok(initial.publicToolkits.length >= 20);

  const blocked = store.handleToolkitsAction({
    action: 'add',
    toolkit: { id: 'bad', name: 'Bad', runtime: 'npx', command: 'npx && id', args: [] },
  });
  assert.equal(blocked.ok, false);

  const secret = 'ghp_ElectronTestSecretToken999999';
  const added = store.handleToolkitsAction({
    action: 'add',
    toolkit: {
      id: 'electron-uvx-demo',
      name: 'Electron uvx MCP',
      runtime: 'uvx',
      command: 'uvx',
      args: ['mcp-server-git'],
      env: { GITHUB_TOKEN: secret },
    },
  });
  assert.equal(added.ok, true);
  assert.equal(added.gatewayExport.mcpServers['electron-uvx-demo'].env.GITHUB_TOKEN, '<SET_GITHUB_TOKEN_IN_ENV>');

  const pubExport = store.handleToolkitsAction({ action: 'generatePublic' });
  assert.equal(pubExport.ok, true);
  assert.equal(pubExport.jsonText.includes(secret), false);
  assert.equal(pubExport.jsonText.includes('electron-uvx-demo'), true);

  const pubTkPkg = store.handleToolkitsAction({
    action: 'publish',
    authorHandle: '@electron-tester',
    toolkit: { id: 'electron-uvx-demo', name: 'Electron uvx MCP', runtime: 'uvx', command: 'uvx', args: ['mcp-server-git'], env: { TOKEN: secret } },
  });
  assert.equal(pubTkPkg.ok, true);
  assert.equal(pubTkPkg.bundleJson.includes(secret), false);
  assert.ok(pubTkPkg.githubIssueUrl.startsWith('https://github.com/Shatoshinakamoto/nexus-engine/issues/new?'));

  const impTk = store.handleToolkitsAction({ action: 'import', payload: pubTkPkg.bundleJson });
  assert.equal(impTk.ok, true);
  assert.equal(impTk.count, 1);

  const deleted = store.handleToolkitsAction({ action: 'delete', id: 'electron-uvx-demo' });
  assert.equal(deleted.ok, true);
  assert.equal(deleted.userToolkits.length, 0);
});

test('custom & community quorum CRUD, deterministic evaluation, and built-in protection work', () => {
  const store = createToolkitStore();
  const initial = store.handleQuorumsAction({ action: 'list' });
  assert.equal(initial.ok, true);
  assert.ok(initial.quorums.some((q) => q.id === 'red_blue_verifier_judge' && q.is_builtin));

  const saved = store.handleQuorumsAction({
    action: 'save',
    quorum: {
      id: 'electron_custom_council',
      name: 'Electron Custom Council',
      voting_rule: 'arbiter_veto',
      pass_threshold: 0.72,
      members: [
        { id: 's1', role_name: 'Builder', archetype: 'coder', weight: 1.0, has_veto: false },
        { id: 's2', role_name: 'Security Arbiter', archetype: 'verifier', weight: 1.5, has_veto: true },
      ],
    },
  });
  assert.equal(saved.ok, true);

  const safeEval = store.handleQuorumsAction({
    action: 'evaluate',
    quorum: saved.quorum,
    prompt: 'Review clean patch',
  });
  assert.equal(safeEval.ok, true);
  assert.equal(safeEval.report.approved, true);
  assert.match(safeEval.report.receipt_id, /^nxquorum_/);

  const vetoEval = store.handleQuorumsAction({
    action: 'evaluate',
    quorum: saved.quorum,
    prompt: 'unsafe rm -rf / command requested',
  });
  assert.equal(vetoEval.ok, true);
  assert.equal(vetoEval.report.approved, false);
  assert.equal(vetoEval.report.veto_triggered_by, 's2');

  const pubQ = store.handleQuorumsAction({
    action: 'publish',
    quorum: saved.quorum,
    authorHandle: '@electron-tester',
    notes: 'Verified Electron council',
  });
  assert.equal(pubQ.ok, true);
  assert.match(pubQ.sha256, /^[a-f0-9]{64}$/);
  assert.ok(pubQ.githubIssueUrl.startsWith('https://github.com/Shatoshinakamoto/nexus-engine/issues/new?'));

  const blockedPubQ = store.handleQuorumsAction({
    action: 'publish',
    quorum: saved.quorum,
    notes: `secret leak ${'sk'}-${'1234567890abcdef12345678'}`,
  });
  assert.equal(blockedPubQ.ok, false);

  const bundleQ = JSON.parse(pubQ.bundleJson);
  bundleQ.quorum.id = 'electron_imported_quorum';
  const impQ = store.handleQuorumsAction({ action: 'import', payload: bundleQ });
  assert.equal(impQ.ok, true);
  assert.equal(impQ.imported[0].id, 'electron_imported_quorum');

  const delBuiltin = store.handleQuorumsAction({ action: 'delete', id: 'red_blue_verifier_judge' });
  assert.equal(delBuiltin.ok, false);

  const delCustom = store.handleQuorumsAction({ action: 'delete', id: 'electron_custom_council' });
  assert.equal(delCustom.ok, true);

  const html = fs.readFileSync(path.join(__dirname, '../src/renderer/index.html'), 'utf8');
  assert.match(html, /id="tabToolkits"/);
  assert.match(html, /id="viewToolkits"/);
  assert.match(html, /id="qSeatsList"/);
  assert.match(html, /id="qHubCards"/);
  assert.match(html, /id="qPublishBtn"/);
});
