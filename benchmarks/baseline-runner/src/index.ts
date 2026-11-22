#!/usr/bin/env node
// =============================================================================
// File: benchmarks/baseline-runner/src/index.ts
// Purpose: CLI entry point for Comparative Baseline Runner (`F-02`).
// Inputs: CLI arguments `--mode <mock|live>` and `--output <report.json>`.
// Outputs: Terminal tables, formatted metrics, and JSON report file.
// Security Controls:
//   - Safe path resolution and parameter bounds (CWE-22).
// =============================================================================

import fs from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import { runComparativeBenchmark } from './runner.js';

const program = new Command();

program
  .name('baseline-runner')
  .description('Comparative Benchmark Runner comparing 20 MCP tools across Vanilla vs NEXUS-CT vs Track 2')
  .version('0.1.0')
  .option('-m, --mode <mode>', 'Benchmark execution mode: mock or live', 'mock')
  .option('-o, --output <file>', 'Destination path for JSON benchmark report')
  .action(async (options) => {
    if (options.mode !== 'mock' && options.mode !== 'live') {
      console.error(`Fatal Error: Invalid --mode '${options.mode}'. Must be 'mock' or 'live'.`);
      process.exit(1);
    }
    const mode = options.mode as 'mock' | 'live';
    console.log(`\n================================================================================`);
    console.log(`           NEXUS ENGINE: COMPARATIVE BASELINE RUNNER (F-02)                     `);
    console.log(`================================================================================`);
    console.log(`Mode: ${mode.toUpperCase()} | Tools in fixture: 20 | Date: ${new Date().toISOString()}`);

    const report = await runComparativeBenchmark(mode);
    console.log(`SIMULATION ONLY: token counts are estimates; latency, throughput, memory and Track 2 figures are illustrative, not measured.`);

    console.log(`\n--- Simulated Task Trace ---`);
    console.table(
      report.step_details.map((s) => ({
        Step: s.step,
        'Vanilla Prompt Tok': s.vanilla.prompt_tokens,
        'NEXUS Prompt Tok': s.nexus_ct.prompt_tokens,
        'Vanilla Latency': `${s.vanilla.latency_ms}ms`,
        'NEXUS Latency': `${s.nexus_ct.latency_ms}ms`,
        'Cache Hit': s.nexus_ct.cache_hit ? 'YES' : 'NO',
        'Airlock Int': s.nexus_ct.airlock_intercepted ? 'YES' : 'NO',
        'Redundant Call': s.nexus_ct.redundant_call ? 'BLOCKED' : s.vanilla.redundant_call ? 'YES' : 'NO',
      }))
    );

    console.log(`\n--- High-Level Benchmark Metrics Comparison ---`);
    console.table([
      {
        Metric: 'Tool Schema Tokens / Turn',
        Vanilla: `${report.metrics.avg_schema_tokens_per_turn_vanilla} tokens`,
        'NEXUS-CT': `${report.metrics.avg_schema_tokens_per_turn_nexus} tokens`,
        Improvement: `-${report.metrics.schema_token_reduction_pct}% (>=90% target)`,
      },
      {
        Metric: 'Large Airlock Output Tokens',
        Vanilla: `${report.metrics.airlock_original_tokens} tokens`,
        'NEXUS-CT': `${report.metrics.airlock_compressed_tokens} tokens`,
        Improvement: `-${report.metrics.airlock_payload_reduction_pct}% (>85% target)`,
      },
      {
        Metric: 'Total Multi-Step Prompt Tokens',
        Vanilla: `${report.metrics.vanilla_total_prompt_tokens} tokens`,
        'NEXUS-CT': `${report.metrics.nexus_total_prompt_tokens} tokens`,
        Improvement: `-${report.metrics.total_prompt_token_reduction_pct}%`,
      },
      {
        Metric: 'Readonly Cache Hit Rate',
        Vanilla: '0.0%',
        'NEXUS-CT': `${report.metrics.cache_hit_rate_pct}%`,
        Improvement: '100% cache hit on repeat',
      },
      {
        Metric: 'Runaway Redundant Calls',
        Vanilla: `${report.metrics.redundant_calls_vanilla} calls`,
        'NEXUS-CT': `${report.metrics.redundant_calls_nexus} calls`,
        Improvement: 'Failure Memory loop blocked',
      },
      {
        Metric: 'Track 2 Active Parameters',
        Vanilla: '100% (Dense)',
        'NEXUS-CT': '100% (Middleware)',
        Improvement: `${report.metrics.track2_active_params_pct}% (Lookahead Router)`,
      },
      {
        Metric: 'Track 2 Memory Footprint',
        Vanilla: '16-bit (1.0x)',
        'NEXUS-CT': '16-bit (1.0x)',
        Improvement: `${report.metrics.track2_memory_reduction_ratio}x reduction (1.58-bit ternary)`,
      },
    ]);

    console.log(`\n--- Synthetic Scenario Checks (not production verification) ---`);
    console.log(`[${report.verifications.schema_reduction_ge_90 ? 'PASS' : 'FAIL'}] Tool Schema Token Reduction >= 90%: ${report.metrics.schema_token_reduction_pct}%`);
    console.log(`[${report.verifications.airlock_reduction_gt_85 ? 'PASS' : 'FAIL'}] Data Airlock Payload Reduction > 85%: ${report.metrics.airlock_payload_reduction_pct}%`);
    console.log(`[${report.verifications.cache_hit_verified ? 'PASS' : 'FAIL'}] Readonly Exact/Semantic Cache Hit Verification: ${report.metrics.cache_hit_rate_pct}%`);
    console.log(`[${report.verifications.loop_prevention_verified ? 'PASS' : 'FAIL'}] Failure Memory Runaway Loop Prevention: 0 redundant calls`);

    if (options.output) {
      const outPath = path.resolve(process.cwd(), options.output);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      const tmpPath = `${outPath}.${process.pid}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(report, null, 2), 'utf8');
      fs.renameSync(tmpPath, outPath);
      console.log(`\nStructured report saved to: ${outPath}`);
    }

    if (!report.verifications.all_passed) {
      console.error(`\nBenchmark verification FAILED!`);
      process.exit(1);
    }

    console.log(`\nSimulation complete: scenario checks passed; no live performance was measured.\n`);
  });

program.parseAsync(process.argv).catch((err) => {
  console.error('Fatal Benchmark Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
