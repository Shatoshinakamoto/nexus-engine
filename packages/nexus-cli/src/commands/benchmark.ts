// CLI entry points for real local HTTP measurements and an opt-in synthetic demo.
// Child processes use argument arrays, never a shell; Python validates endpoints.
// @security NIST SP 800-53 SI-10, OWASP ASVS L2 V5.3.8, CWE-78.

import { spawn } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

export interface BenchmarkCliOptions {
  mode?: string;
  output?: string;
  endpoint?: string[];
  prompt?: string;
  promptStdin?: boolean;
  expected?: string;
  tokens?: string;
  seed?: string;
  warmups?: string;
  repetitions?: string;
  timeout?: string;
  requestDeadline?: string;
  includeText?: boolean;
  requireStableCatalog?: boolean;
  requireResponseModel?: boolean;
  overwrite?: boolean;
}

// Both src/commands and dist/commands have the same depth inside the checkout.
// Do not resolve executable code relative to the caller's working directory.
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');

function parseEndpoint(spec: string): [string, string, string] {
  const first = spec.indexOf(',');
  const second = spec.indexOf(',', first + 1);
  if (first <= 0 || second <= first + 1 || second === spec.length - 1) {
    throw new Error('Each --endpoint must be NAME,ORIGIN,MODEL');
  }
  return [spec.slice(0, first), spec.slice(first + 1, second), spec.slice(second + 1)];
}

function runChild(executable: string, args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, { cwd: repoRoot, stdio: 'inherit', shell: false });
    // When the CLI receives a termination signal, forward it to the benchmark.
    // A partial report remains if the subprocess had already claimed the path.
    const interrupt = () => { child.kill('SIGINT'); };
    const terminate = () => { child.kill('SIGTERM'); };
    process.once('SIGINT', interrupt);
    process.once('SIGTERM', terminate);
    let settled = false;
    const finish = (error?: Error) => {
      if (settled) return;
      settled = true;
      process.removeListener('SIGINT', interrupt);
      process.removeListener('SIGTERM', terminate);
      if (error) reject(error); else resolve();
    };
    child.once('error', (error) => finish(error));
    child.once('close', (code, signal) => {
      if (code === 0) finish();
      else finish(new Error(`Benchmark exited unsuccessfully (${signal ? `signal ${signal}` : `code ${code}`})`));
    });
  });
}

/** Run real HTTP measurements by default; the comparative mock is explicit opt-in. */
export async function executeBenchmark(options: BenchmarkCliOptions): Promise<void> {
  const mode = options.mode ?? 'live';
  if (mode !== 'live' && mode !== 'mock') throw new Error('Benchmark mode must be live or mock');
  const output = options.output ? path.resolve(process.cwd(), options.output) : undefined;
  const endpoints = options.endpoint ?? [];
  const hasLiveOptions = endpoints.length > 0 || options.prompt !== undefined || options.promptStdin ||
    options.expected !== undefined || options.tokens !== undefined || options.seed !== undefined ||
    options.warmups !== undefined || options.repetitions !== undefined || options.timeout !== undefined ||
    options.requestDeadline !== undefined || options.includeText || options.requireStableCatalog || options.requireResponseModel || options.overwrite;

  if (mode === 'mock') {
    if (hasLiveOptions) throw new Error('HTTP measurement options cannot be used with --mode mock');
    const runner = path.join(repoRoot, 'benchmarks/baseline-runner/dist/index.js');
    if (!fs.existsSync(runner)) throw new Error('Synthetic baseline runner is not built; run npm run build first');
    console.log('Running explicitly requested synthetic demonstration; results are not measurements.');
    const args = [runner, '--mode', 'mock'];
    if (output) args.push('--output', output);
    await runChild(process.execPath, args);
    return;
  }

  if (!output) throw new Error('Live benchmark requires --output');
  if (endpoints.length === 0 || endpoints.length > 8) throw new Error('Supply 1 to 8 --endpoint NAME,ORIGIN,MODEL options');
  if ((options.prompt !== undefined) === Boolean(options.promptStdin)) {
    throw new Error('Supply exactly one of --prompt or --prompt-stdin');
  }
  const script = path.join(repoRoot, 'scripts/benchmark-http.py');
  if (!fs.existsSync(script)) throw new Error('HTTP benchmark script is missing from this checkout');
  const args = [script];
  for (const endpoint of endpoints) args.push('--endpoint', ...parseEndpoint(endpoint));
  if (options.promptStdin) args.push('--prompt-stdin');
  else args.push('--prompt', options.prompt!);
  for (const [key, value] of [
    ['--expected', options.expected], ['--tokens', options.tokens], ['--seed', options.seed],
    ['--warmups', options.warmups], ['--repetitions', options.repetitions], ['--timeout', options.timeout],
    ['--request-deadline', options.requestDeadline],
  ] as Array<[string, string | undefined]>) {
    if (value !== undefined) args.push(key, value);
  }
  if (options.includeText) args.push('--include-text');
  if (options.requireStableCatalog) args.push('--require-stable-catalog');
  if (options.requireResponseModel) args.push('--require-response-model');
  if (!options.overwrite) args.push('--no-clobber');
  args.push('--output', output);
  console.log('Running local HTTP measurements; no model identity, quality, GPU or speedup guarantee.');
  const python = process.env.NEXUS_PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  await runChild(python, args);
}
