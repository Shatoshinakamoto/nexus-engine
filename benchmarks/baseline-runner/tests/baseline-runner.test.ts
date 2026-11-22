// =============================================================================
// File: benchmarks/baseline-runner/tests/baseline-runner.test.ts
// Purpose: Unit and verification tests for the Comparative Baseline Runner (`F-02`, `F-26`).
// @security NIST SP 800-53, OWASP ASVS L2, CWE-20: Test verification for benchmark runner
// =============================================================================

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runComparativeBenchmark, estimateTokens } from '../src/runner.js';
import { BENCHMARK_MCP_TOOLS } from '../src/tools.js';

describe('Benchmark MCP Tool Catalogue (F-02)', () => {
  it('should define exactly 20 realistic MCP tools with complete schemas', () => {
    assert.equal(BENCHMARK_MCP_TOOLS.length, 20);
    for (const tool of BENCHMARK_MCP_TOOLS) {
      assert.ok(tool.name, 'Tool must have a name');
      assert.ok(tool.description, `Tool ${tool.name} must have a description`);
      assert.ok(tool.inputSchema, `Tool ${tool.name} must have an inputSchema`);
      assert.equal(tool.inputSchema.type, 'object');
    }
  });

  it('should calculate realistic token estimates', () => {
    assert.equal(estimateTokens(''), 0);
    assert.ok(estimateTokens('Hello world') > 0);
  });
});

describe('Comparative Baseline Verification (F-02)', () => {
  it('rejects live mode instead of returning synthetic performance', async () => {
    await assert.rejects(runComparativeBenchmark('live'), /not implemented/i);
  });

  it('CLI live mode exits nonzero and preserves an existing output file', () => {
    const temp = mkdtempSync(path.join(os.tmpdir(), 'nexus-benchmark-test-'));
    try {
      const output = path.join(temp, 'report.json');
      writeFileSync(output, 'previous-report');
      const entry = fileURLToPath(new URL('../src/index.ts', import.meta.url));
      const result = spawnSync(process.execPath, ['--import', 'tsx', entry, '--mode', 'live', '--output', output], {
        cwd: process.cwd(), encoding: 'utf8', timeout: 15000,
      });
      assert.equal(result.error, undefined);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /live comparative benchmark is not implemented/i);
      assert.equal(readFileSync(output, 'utf8'), 'previous-report');
      const missingOutput = path.join(temp, 'missing.json');
      const second = spawnSync(process.execPath, ['--import', 'tsx', entry, '--mode', 'live', '--output', missingOutput], {
        cwd: process.cwd(), encoding: 'utf8', timeout: 15000,
      });
      assert.equal(second.error, undefined);
      assert.notEqual(second.status, 0);
      assert.match(second.stderr, /live comparative benchmark is not implemented/i);
      assert.equal(existsSync(missingOutput), false);
    } finally {
      rmSync(temp, { recursive: true, force: true });
    }
  });

  it('should run multi-step benchmark and pass all verification constraints', async () => {
    const report = await runComparativeBenchmark('mock');

    assert.equal(report.mode, 'mock');
    assert.equal(report.measurement_kind, 'simulation');
    assert.match(report.measurement_note, /not live measurements/);
    assert.equal(report.total_tools, 20);
    assert.equal(report.tasks_executed, 3);

    // Mandatory Verification 1: Tool schema token reduction >= 90%
    assert.ok(
      report.metrics.schema_token_reduction_pct >= 90.0,
      `Schema token reduction was ${report.metrics.schema_token_reduction_pct}%, expected >= 90%`
    );
    assert.equal(report.verifications.schema_reduction_ge_90, true);

    // Mandatory Verification 2: Data Airlock payload token reduction > 85%
    assert.ok(
      report.metrics.airlock_payload_reduction_pct > 85.0,
      `Airlock payload reduction was ${report.metrics.airlock_payload_reduction_pct}%, expected > 85%`
    );
    assert.equal(report.verifications.airlock_reduction_gt_85, true);

    // Mandatory Verification 3: Cache hit on repeated readonly call
    assert.equal(report.verifications.cache_hit_verified, true);
    assert.ok(report.metrics.cache_hit_rate_pct > 0);

    // Mandatory Verification 4: Failure memory blocks redundant loops
    assert.equal(report.verifications.loop_prevention_verified, true);
    assert.equal(report.metrics.redundant_calls_nexus, 0);
    assert.ok(report.metrics.redundant_calls_vanilla > 0);

    // Final assert
    assert.equal(report.verifications.all_passed, true);
    assert.ok(
      report.metrics.avg_schema_tokens_per_turn_nexus > 0 &&
        report.metrics.avg_schema_tokens_per_turn_nexus < report.metrics.avg_schema_tokens_per_turn_vanilla * 0.1,
    );
  });

  it('CLI mock mode creates nested parent directories and writes output atomically', () => {
    const temp = mkdtempSync(path.join(os.tmpdir(), 'nexus-benchmark-out-'));
    try {
      const output = path.join(temp, 'nested', 'dir', 'mock-report.json');
      const entry = fileURLToPath(new URL('../src/index.ts', import.meta.url));
      const result = spawnSync(process.execPath, ['--import', 'tsx', entry, '--mode', 'mock', '--output', output], {
        cwd: process.cwd(), encoding: 'utf8', timeout: 15000,
      });
      assert.equal(result.error, undefined);
      assert.equal(result.status, 0, result.stderr);
      const parsed = JSON.parse(readFileSync(output, 'utf8'));
      assert.equal(parsed.verifications.all_passed, true);
    } finally {
      rmSync(temp, { recursive: true, force: true });
    }
  });
});
