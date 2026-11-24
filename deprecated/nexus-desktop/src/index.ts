#!/usr/bin/env node
// =============================================================================
// File: deprecated/nexus-desktop/src/index.ts
// Purpose: CLI entry point launching the NexusEngineLLM Desktop Studio
//          loopback web server (`127.0.0.1:11438` by default) (Feature F-27).
// Inputs/Outputs: Parses CLI flags and environment variables; starts HTTP server.
// Trust Boundaries: Local OS CLI arguments / environment -> Loopback server config.
// Security Controls:
//   - CWE-20, OWASP ASVS L2 V5.1: Strict allow-list CLI flag parser rejecting
//     unknown flags or invalid port numbers.
//   - NIST SP 800-53 SC-7, CWE-918: Delegates loopback host & URL validation
//     to `startDesktopServer`.
// Dependencies: Node.js built-ins + `./server.js` (zero external CLI deps).
// =============================================================================

import { startDesktopServer } from './server.js';
import type { DesktopServerOptions } from './types.js';

const USAGE = `NexusEngineLLM Desktop Studio Server

Usage:
  nexus-desktop [options]

Options:
  --host <ip>            Loopback bind host (default: 127.0.0.1, env: NEXUS_DESKTOP_HOST)
  --port <port>          Loopback TCP port (default: 11438, env: NEXUS_DESKTOP_PORT)
  --proxy-url <url>      Loopback nexus-proxy URL (default: http://127.0.0.1:11435)
  --runtime-url <url>    Loopback nexus-runtime URL (default: http://127.0.0.1:11436)
  --ollama-url <url>     Loopback Ollama URL (default: http://127.0.0.1:11434)
  --models-dir <path>    Local directory for .nexus models (env: NEXUS_MODELS_DIR)
  --data-dir <path>      Settings persistence directory (env: NEXUS_DESKTOP_DATA_DIR)
  -h, --help             Show this help message
`;

/**
 * Parses CLI arguments and environment defaults into `DesktopServerOptions`.
 *
 * @param argv Argument list (typically `process.argv.slice(2)`).
 * @param env Environment variable map (typically `process.env`).
 * @returns Parsed options or `null` when `--help` was requested.
 * @throws Error on unknown flags or invalid port integers.
 *
 * Security: Strict allow-listed option parser prevents unexpected flag injection (`CWE-20`).
 */
export function parseCliArgs(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env
): DesktopServerOptions | null {
  const options: DesktopServerOptions = {};

  if (env['NEXUS_DESKTOP_HOST']) {
    options.host = env['NEXUS_DESKTOP_HOST'];
  }
  if (env['NEXUS_DESKTOP_PORT']) {
    const parsedPort = Number(env['NEXUS_DESKTOP_PORT']);
    if (!Number.isInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
      throw new Error(`Invalid NEXUS_DESKTOP_PORT: '${env['NEXUS_DESKTOP_PORT']}'`);
    }
    options.port = parsedPort;
  }
  if (env['NEXUS_PROXY_URL']) {
    options.proxyUrl = env['NEXUS_PROXY_URL'];
  }
  if (env['NEXUS_RUNTIME_URL']) {
    options.runtimeUrl = env['NEXUS_RUNTIME_URL'];
  }
  if (env['NEXUS_OLLAMA_URL']) {
    options.ollamaUrl = env['NEXUS_OLLAMA_URL'];
  }
  if (env['NEXUS_MODELS_DIR']) {
    options.modelsDir = env['NEXUS_MODELS_DIR'];
  }
  if (env['NEXUS_DESKTOP_DATA_DIR']) {
    options.dataDir = env['NEXUS_DESKTOP_DATA_DIR'];
  }

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      return null;
    }
    const next = argv[i + 1];
    // SECURITY: Require explicit value for every parameterized flag (CWE-20).
    const requireValue = (flagName: string): string => {
      if (next === undefined || next.startsWith('--')) {
        throw new Error(`Flag '${flagName}' requires a value`);
      }
      i += 1;
      return next;
    };

    switch (arg) {
      case '--host':
        options.host = requireValue('--host');
        break;
      case '--port': {
        const rawPort = requireValue('--port');
        const parsedPort = Number(rawPort);
        if (!Number.isInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
          throw new Error(`Invalid --port value: '${rawPort}' (expected integer 0..65535)`);
        }
        options.port = parsedPort;
        break;
      }
      case '--proxy-url':
        options.proxyUrl = requireValue('--proxy-url');
        break;
      case '--runtime-url':
        options.runtimeUrl = requireValue('--runtime-url');
        break;
      case '--ollama-url':
        options.ollamaUrl = requireValue('--ollama-url');
        break;
      case '--models-dir':
        options.modelsDir = requireValue('--models-dir');
        break;
      case '--data-dir':
        options.dataDir = requireValue('--data-dir');
        break;
      default:
        throw new Error(`Unknown CLI argument: '${String(arg)}'`);
    }
  }

  return options;
}

async function main(): Promise<void> {
  const options = parseCliArgs(process.argv.slice(2));
  if (options === null) {
    process.stdout.write(USAGE);
    return;
  }

  const running = await startDesktopServer(options);
  process.stdout.write(
    [
      '========================================================================',
      '  NexusEngineLLM Desktop Studio (Loopback Local UI)',
      '========================================================================',
      `  Studio UI:      ${running.url}`,
      `  NEXUS Proxy:    ${running.config.proxyUrl.origin}`,
      `  NEXUS Runtime:  ${running.config.runtimeUrl.origin}`,
      `  Local Ollama:   ${running.config.ollamaUrl.origin}`,
      `  Models Dir:     ${running.config.modelsDir}`,
      '  Security:       Loopback-only (NIST SC-7), Strict CSP, SSRF Guarded',
      '========================================================================',
      '',
    ].join('\n')
  );

  const shutdown = (): void => {
    void running.close().finally(() => {
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('index.js') || process.argv[1].endsWith('index.ts'));

if (isDirectExecution) {
  main().catch((err) => {
    process.stderr.write(
      `NexusEngineLLM Desktop Studio Error: ${err instanceof Error ? err.message : String(err)}\n`
    );
    process.exit(1);
  });
}
