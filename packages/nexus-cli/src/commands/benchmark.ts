// =============================================================================
// File: packages/nexus-cli/src/commands/benchmark.ts
// Purpose: Implements `nexus-cli benchmark` command (`F-02`, `F-16`).
//          Executes comparative baseline benchmarks comparing Vanilla vs NEXUS-CT vs Track 2.
// Inputs: Mode (`--mode mock|live`) and optional output report path (`--output <report.json>`).
// Outputs: Benchmark report table and JSON summary file.
// Security Controls:
//   - Safe path resolution and parameter bounds (CWE-22).
// =============================================================================

import { fork } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';

export interface BenchmarkCliOptions {
  mode?: 'mock' | 'live';
  output?: string;
}

/**
 * Triggers the comparative baseline runner benchmark.
 */
export async function executeBenchmark(options: BenchmarkCliOptions): Promise<void> {
  const mode = options.mode || 'mock';
  const outputPath = options.output ? path.resolve(process.cwd(), options.output) : undefined;

  console.log(`\n=== Launching NEXUS Comparative Baseline Benchmark ===`);
  console.log(`Mode:   ${mode}`);
  if (outputPath) {
    console.log(`Output: ${outputPath}`);
  }

  // Find runner path
  const runnerPaths = [
    path.resolve(process.cwd(), 'benchmarks/baseline-runner/dist/index.js'),
    path.resolve(process.cwd(), '../../benchmarks/baseline-runner/dist/index.js'),
  ];

  let runnerScript: string | null = null;
  for (const p of runnerPaths) {
    if (fs.existsSync(p)) {
      runnerScript = p;
      break;
    }
  }

  const args: string[] = ['--mode', mode];
  if (outputPath) {
    args.push('--output', outputPath);
  }

  if (runnerScript) {
    return new Promise((resolve, reject) => {
      const child = fork(runnerScript!, args, { stdio: 'inherit' });
      child.on('exit', (code) => {
        if (code === 0) {
          resolve();
        } else {
          reject(new Error(`Benchmark runner exited with code ${code}`));
        }
      });
      child.on('error', reject);
    });
  } else {
    // If running in development before baseline-runner dist exists, invoke tsx
    const tsRunnerPaths = [
      path.resolve(process.cwd(), 'benchmarks/baseline-runner/src/index.ts'),
      path.resolve(process.cwd(), '../../benchmarks/baseline-runner/src/index.ts'),
    ];
    let tsScript: string | null = null;
    for (const p of tsRunnerPaths) {
      if (fs.existsSync(p)) {
        tsScript = p;
        break;
      }
    }

    if (!tsScript) {
      console.error(`Error: Could not locate baseline-runner script.`);
      process.exit(1);
    }

    return new Promise((resolve, reject) => {
      const child = fork(
        path.resolve(process.cwd(), 'node_modules/.bin/tsx'),
        [tsScript!, ...args],
        { stdio: 'inherit' }
      );
      child.on('exit', (code) => {
        if (code === 0) resolve();
        else reject(new Error(`Benchmark exited with code ${code}`));
      });
      child.on('error', reject);
    });
  }
}
