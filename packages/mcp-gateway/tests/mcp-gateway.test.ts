// =============================================================================
// File: packages/mcp-gateway/tests/mcp-gateway.test.ts
// Purpose: Unit and security test suite for @nexus-engine/mcp-gateway (`F-11`, `F-25`).
// =============================================================================

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  SecretRedactor,
  RateLimiter,
  AllowListEnforcer,
  compileToolCard,
  computeDeterministicEmbedding,
  inferSideEffectLevel,
  buildOneLinePurpose,
  SqliteStore,
  McpHostPool,
  buildStdioEnv,
} from '../src/index.js';

describe('SecretRedactor (CWE-532, OWASP ASVS V8.3)', () => {
  it('should redact sk- API keys and bearer tokens', () => {
    const raw = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 and sk-1234567890abcdef1234567890';
    const redacted = SecretRedactor.redactString(raw);
    assert.match(redacted, /Bearer \[REDACTED_TOKEN\]/);
    assert.match(redacted, /\[REDACTED_API_KEY\]/);
    assert.doesNotMatch(redacted, /sk-1234567890abcdef/);
  });

  it('should redact AWS access keys and password fields', () => {
    const raw = ['AKIA', 'IOSFODNN7EXAMPLE'].join('') + ' and password: "SuperSecretPassword123!"';
    const redacted = SecretRedactor.redactString(raw);
    assert.match(redacted, /\[REDACTED_AWS_KEY\]/);
    assert.match(redacted, /\[REDACTED_SECRET\]/);
    assert.doesNotMatch(redacted, /SuperSecretPassword123!/);
  });

  it('should recursively redact objects and arrays', () => {
    const payload = {
      user: 'alice',
      password: 'mypassword',
      tokens: ['Bearer abcdef1234567890', 'safe-token'],
      nested: {
        api_key: 'sk-abcdef1234567890123456',
      },
    };
    const sanitized = SecretRedactor.redactObject(payload);
    assert.equal(sanitized.user, 'alice');
    assert.equal(sanitized.password, '[REDACTED_CREDENTIAL]');
    assert.match(sanitized.tokens[0]!, /\[REDACTED_TOKEN\]/);
    assert.equal(sanitized.nested.api_key, '[REDACTED_CREDENTIAL]');
  });
});

describe('RateLimiter (CWE-400)', () => {
  it('should enforce request limits within sliding window', () => {
    const limiter = new RateLimiter(3, 1000);
    const now = Date.now();

    assert.equal(limiter.checkLimit('srv1', now).allowed, true);
    assert.equal(limiter.checkLimit('srv1', now + 10).allowed, true);
    assert.equal(limiter.checkLimit('srv1', now + 20).allowed, true);

    // 4th request must be rejected
    const blocked = limiter.checkLimit('srv1', now + 30);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.remaining, 0);

    // After window expires, requests should be permitted again
    assert.equal(limiter.checkLimit('srv1', now + 1100).allowed, true);
  });
});

describe('Stdio MCP environment isolation (CWE-200)', () => {
  it('should not inherit parent credentials or runtime injection variables', () => {
    const childEnv = buildStdioEnv(
      { NEXUS_SERVER_MODE: 'restricted' },
      {
        PATH: '/usr/bin',
        HOME: '/home/test',
        OPENAI_API_KEY: 'parent-secret',
        AWS_SECRET_ACCESS_KEY: 'parent-aws-secret',
        NODE_OPTIONS: '--require /tmp/injected.js',
      },
    );

    assert.equal(childEnv.PATH, '/usr/bin');
    assert.equal(childEnv.HOME, '/home/test');
    assert.equal(childEnv.NEXUS_SERVER_MODE, 'restricted');
    assert.equal('OPENAI_API_KEY' in childEnv, false);
    assert.equal('AWS_SECRET_ACCESS_KEY' in childEnv, false);
    assert.equal('NODE_OPTIONS' in childEnv, false);
  });

  it('should reject malformed environment override names', () => {
    assert.throws(() => buildStdioEnv({ 'BAD=KEY': 'value' }), /Invalid stdio MCP environment/);
  });
});

describe('AllowListEnforcer (CWE-284, CWE-863)', () => {
  it('should deny every server when no server allow-list is configured', () => {
    const enforcer = new AllowListEnforcer();

    assert.equal(enforcer.isServerAllowed('github'), false);
    assert.equal(enforcer.isToolAllowed('github', 'read_file'), false);
  });

  it('should keep the MCP host pool closed until a server is explicitly approved', () => {
    const pool = new McpHostPool();

    assert.throws(
      () => pool.registerServer('untrusted', { type: 'stdio', command: 'node' }),
      /not authorized by allow-list/
    );
  });

  it('should allow tools only inside explicitly approved servers', () => {
    const enforcer = new AllowListEnforcer(['github']);

    assert.equal(enforcer.isServerAllowed('github'), true);
    assert.equal(enforcer.isServerAllowed('malicious_srv'), false);
    assert.equal(enforcer.isToolAllowed('github', 'read_file'), true);
    assert.equal(enforcer.isToolAllowed('malicious_srv', 'read_file'), false);
  });

  it('should deny unlisted servers and tools', () => {
    const enforcer = new AllowListEnforcer(['github', 'fs'], ['github:read_file', 'fs:list_dir']);

    assert.equal(enforcer.isServerAllowed('github'), true);
    assert.equal(enforcer.isServerAllowed('malicious_srv'), false);

    assert.equal(enforcer.isToolAllowed('github', 'read_file'), true);
    assert.equal(enforcer.isToolAllowed('github', 'delete_repo'), false);
    assert.equal(enforcer.isToolAllowed('malicious_srv', 'list_dir'), false);
  });
});

describe('ToolCard Compiler (F-11, CWE-20)', () => {
  it('should compile an MCP tool definition into a valid ToolCard', () => {
    const rawTool = {
      name: 'fs_read_file',
      description: 'Reads the entire contents of a file from disk losslessly.',
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'File path' },
          encoding: { type: 'string', description: 'Encoding' },
        },
        required: ['path'],
      },
    };

    const card = compileToolCard('filesystem', rawTool);

    assert.equal(card.id, 'filesystem:fs_read_file');
    assert.equal(card.server_name, 'filesystem');
    assert.equal(card.tool_name, 'fs_read_file');
    assert.equal(card.side_effect_level, 'readonly');
    assert.equal(card.compact_signature, 'fs_read_file(path: string, [encoding]: string): object');

    // Verify word count <= 15
    const words = card.one_line_purpose.split(/\s+/);
    assert.ok(words.length <= 15, `Purpose exceeds 15 words: ${card.one_line_purpose}`);

    // Verify embedding length (64 floats = 256 bytes)
    assert.equal(card.embedding.byteLength, 256);
  });

  it('should infer destructive side-effect level accurately', () => {
    assert.equal(inferSideEffectLevel('db_drop_table', 'Permanently drop table'), 'destructive');
    assert.equal(inferSideEffectLevel('git_status', 'Check repository status'), 'readonly');
    assert.equal(inferSideEffectLevel('http_post', 'Post data to endpoint'), 'write');
  });

  it('should compute deterministic normalized L2 embeddings', () => {
    const v1 = computeDeterministicEmbedding('file read filesystem');
    const v2 = computeDeterministicEmbedding('file read filesystem');
    assert.deepEqual(Array.from(v1), Array.from(v2));

    // Verify L2 norm is ~1.0
    let normSq = 0;
    for (let i = 0; i < v1.length; i++) {
      normSq += v1[i]! * v1[i]!;
    }
    assert.ok(Math.abs(Math.sqrt(normSq) - 1.0) < 1e-4);
  });
});

describe('SqliteStore & Hybrid Router (F-03, F-12, CWE-89)', () => {
  it('scopes graph edges as well as nodes, including legacy cross-session edges', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-graph-test-'));
    const dbPath = path.join(dir, 'state.db');
    const store = new SqliteStore(dbPath);
    const seed = new DatabaseSync(dbPath);
    try {
      seed.exec(`
        INSERT INTO task_nodes VALUES ('a1','a','Goal','active','a goal',NULL);
        INSERT INTO task_nodes VALUES ('a2','a','Subgoal','active','a subgoal',NULL);
        INSERT INTO task_nodes VALUES ('b1','b','Goal','active','b goal',NULL);
        INSERT INTO task_nodes VALUES ('b2','b','Subgoal','active','b subgoal',NULL);
        INSERT INTO task_edges VALUES ('a2','a1','depends_on');
        INSERT INTO task_edges VALUES ('b2','b1','depends_on');
        INSERT INTO task_edges VALUES ('a2','b1','depends_on');
      `);
      const scoped = store.getTaskGraph('a');
      assert.deepEqual(scoped.nodes.map((n) => n.id), ['a1', 'a2']);
      assert.equal(scoped.edges.length, 1);
      assert.equal(scoped.edges[0]?.source_id, 'a2');
      assert.equal(scoped.edges[0]?.target_id, 'a1');
      assert.equal(store.getTaskGraph('b').edges.length, 1);
      assert.equal(store.getTaskGraph('').nodes.length, 0);
      assert.equal(store.getTaskGraph('').edges.length, 0);
      assert.equal(store.getTaskGraph().edges.length, 3); // Explicit all-session operator view.
    } finally {
      seed.close();
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('should store and retrieve ToolCards and compute state summary', () => {
    const store = new SqliteStore(':memory:');

    const card1 = compileToolCard('github', {
      name: 'git_status',
      description: 'Show working tree status and branch info',
      inputSchema: { type: 'object' },
    });

    const card2 = compileToolCard('filesystem', {
      name: 'fs_read_file',
      description: 'Read contents of a file',
      inputSchema: { type: 'object' },
    });

    store.upsertToolCard(card1);
    store.upsertToolCard(card2);

    const fetched = store.getToolCard('github:git_status');
    assert.ok(fetched);
    assert.equal(fetched.tool_name, 'git_status');

    const summary = store.getStateSummary();
    assert.equal(summary.toolCards, 2);

    // Hybrid routing
    const routed = store.routeTools('git repository branch', 2);
    assert.ok(routed.length > 0);
    assert.equal(routed[0]?.card.tool_name, 'git_status');

    store.close();
  });

  it('preserves foreign keys when updating existing artifacts and matches Rust underscore tokenization', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-fk-test-'));
    const dbPath = path.join(dir, 'state.db');
    const store = new SqliteStore(dbPath);
    try {
      store.insertArtifact({
        id: 'art-fk-1',
        tool_name: 'fs_read',
        args_hash: 'h1',
        raw_payload: Buffer.from('v1'),
        byte_size: 2,
        structure_map: '{"kind":"text"}',
        created_at: 1_700_000_000_000,
        ttl: null,
      });
      // Attach episodic memory pointing at art-fk-1 via FK constraint
      const rawDb = new DatabaseSync(dbPath);
      rawDb.exec(`
        INSERT INTO episodic_memories (id, session_id, entry_type, content, source_artifact_id, confidence, created_at)
        VALUES ('mem-1', 'sess-1', 'artifact', 'summary note', 'art-fk-1', 0.9, 1700000000000);
      `);
      rawDb.close();

      // Re-inserting art-fk-1 must use ON CONFLICT DO UPDATE (must not fail FK constraint)
      store.insertArtifact({
        id: 'art-fk-1',
        tool_name: 'fs_read',
        args_hash: 'h1',
        raw_payload: Buffer.from('v2-updated'),
        byte_size: 10,
        structure_map: '{"kind":"text"}',
        created_at: 1_700_000_000_100,
        ttl: 5000,
      });
      assert.equal(store.getArtifact('art-fk-1')?.raw_payload.toString('utf8'), 'v2-updated');

      // Tokenization split parity with crates/nexus-store (underscores separate tokens)
      const splitVec = computeDeterministicEmbedding('read_file');
      const spacedVec = computeDeterministicEmbedding('read file');
      assert.deepEqual(Array.from(splitVec), Array.from(spacedVec));
    } finally {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Security Hardening Regressions (CWE-400, CWE-532, CWE-918)', () => {
  it('redacts GitHub PATs, Slack tokens, URL credentials, and query params without clobbering query delimiters', () => {
    const raw = 'https://alice:secretpass@api.example.com/hook?token=tok123&next=/ok xoxb-' + '1234567890-abcdef github_pat_1234567890abcdef';
    const redacted = SecretRedactor.redactString(raw);
    assert.doesNotMatch(redacted, /secretpass|tok123|1234567890-abcdef|github_pat_1234567890abcdef/);
    assert.match(redacted, /https:\/\/\[REDACTED\]:\[REDACTED\]@api\.example\.com\/hook\?token=\[REDACTED_SECRET\]&next=\/ok/);
  });

  it('bounds RateLimiter key buckets and enforces SSE loopback SSRF checks', () => {
    const limiter = new RateLimiter(5, 1000, 3);
    assert.equal(limiter.checkLimit('k1', 100).allowed, true);
    assert.equal(limiter.checkLimit('k2', 100).allowed, true);
    assert.equal(limiter.checkLimit('k3', 100).allowed, true);
    assert.equal(limiter.checkLimit('k4', 100).allowed, true);
    // Bucket k1 was evicted after maxKeys=3 cap; internal key set remains bounded.
    assert.equal((limiter as unknown as { timestamps: Map<string, number[]> }).timestamps.size <= 3, true);

    const pool = new McpHostPool(undefined, { allowedServers: ['remote_sse'] });
    assert.throws(
      () => pool.registerServer('remote_sse', { type: 'sse', url: 'http://169.254.169.254/latest/meta-data' }),
      /loopback host/i,
    );
    pool.registerServer('remote_sse', { type: 'sse', url: 'http://127.0.0.1:9000/sse' });
  });
});
