// =============================================================================
// File: deprecated/nexus-desktop/tests/nexus-desktop.test.ts
// Purpose: Unit and live HTTP integration test suite for NexusEngineLLM Desktop
//          Studio server, hardware profiler, SSRF/path-traversal/command-injection
//          defenses, SSE reverse proxy, model aggregator, converter, and
//          benchmark endpoints (Feature F-27).
// Inputs/Outputs: Spawns ephemeral loopback HTTP mock backends and Studio server
//                 instances (`port: 0`) and asserts protocol & security behavior.
// Trust Boundaries: Untrusted HTTP requests -> Studio Server -> Mock Loopback Services.
// Security Controls Verified:
//   - NIST SP 800-53 SC-7: Loopback-only host binding validation.
//   - OWASP ASVS L2 V14.4: Strict CSP, X-Content-Type-Options, X-Frame-Options.
//   - CWE-22 / CWE-59: Raw path traversal & symlink escape rejection.
//   - CWE-918: SSRF non-loopback upstream URL rejection.
//   - CWE-78 / CWE-88: Allow-listed CLI arguments and flag-injection rejection.
// Dependencies: Node.js built-ins (`node:test`, `node:assert/strict`, `node:http`).
// =============================================================================

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  computeAllModesAutoMatrix,
  computeAutoConfiguredProfile,
  computeTierRecommendation,
  detectCpuCapabilities,
  detectGpuCapabilities,
  detectHardwareProfile,
  detectStorageProfile,
} from '../src/hardware.js';
import {
  STRICT_CSP_HEADER,
  createDesktopServer,
  resolveSafeStaticPath,
  scrubSensitiveText,
  startDesktopServer,
  validateLoopbackHost,
  validateLoopbackUrl,
} from '../src/server.js';
import {
  prepareQuorumPublishPackage,
  prepareToolkitPublishPackage,
  syncRegistryFromGitHubRaw,
} from '../src/mcp-toolkits.js';
import { parseCliArgs } from '../src/index.js';

/** Issues a raw `node:http` request without normalizing `..` segments in `rawPath`. */
async function rawHttpGet(
  host: string,
  port: number,
  rawPath: string
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, path: rawPath, method: 'GET' }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

/** Starts a lightweight loopback HTTP server on an ephemeral port for integration testing. */
async function startMockBackend(
  handler: http.RequestListener
): Promise<{ url: string; close: () => Promise<void> }> {
  const srv = http.createServer(handler);
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        srv.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

describe('Security Validators & CLI Parsing (NIST SC-7, CWE-918, CWE-22, CWE-20)', () => {
  it('accepts strictly loopback hosts and rejects wildcard or external hosts', () => {
    assert.equal(validateLoopbackHost('127.0.0.1'), '127.0.0.1');
    assert.equal(validateLoopbackHost('localhost'), 'localhost');
    assert.equal(validateLoopbackHost('::1'), '::1');

    // SECURITY: Ensure non-loopback binds fail closed (NIST SC-7).
    assert.throws(() => validateLoopbackHost('0.0.0.0'), /SC-7|loopback/i);
    assert.throws(() => validateLoopbackHost('192.168.1.50'), /SC-7|loopback/i);
    assert.throws(() => validateLoopbackHost('example.com'), /SC-7|loopback/i);
  });

  it('rejects non-loopback upstream URLs, bad schemes, and embedded credentials (CWE-918)', () => {
    const valid = validateLoopbackUrl('http://127.0.0.1:11435', 'proxyUrl');
    assert.equal(valid.origin, 'http://127.0.0.1:11435');

    assert.throws(
      () => validateLoopbackUrl('http://169.254.169.254/latest/meta-data/', 'proxyUrl'),
      /CWE-918/
    );
    assert.throws(() => validateLoopbackUrl('https://evil.example.com:11435', 'proxyUrl'), /CWE-918/);
    assert.throws(() => validateLoopbackUrl('file:///etc/passwd', 'proxyUrl'), /CWE-918/);
    assert.throws(
      () => validateLoopbackUrl('http://user:pass@127.0.0.1:11435', 'proxyUrl'),
      /CWE-918/
    );

    assert.throws(
      () => createDesktopServer({ proxyUrl: 'http://169.254.169.254:80' }),
      /CWE-918/
    );
    assert.throws(() => createDesktopServer({ host: '0.0.0.0' }), /SC-7/);
  });

  it('rejects symlink escapes out of static public directory (CWE-22, CWE-59)', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-desktop-symlink-'));
    try {
      const pubDir = path.join(tmpBase, 'public');
      const secretFile = path.join(tmpBase, 'secret.txt');
      fs.mkdirSync(pubDir, { recursive: true });
      fs.writeFileSync(path.join(pubDir, 'index.html'), '<h1>ok</h1>', 'utf8');
      fs.writeFileSync(secretFile, 'TOP_SECRET', 'utf8');
      fs.symlinkSync(secretFile, path.join(pubDir, 'escape.txt'));

      const okRes = resolveSafeStaticPath(pubDir, '/');
      assert.equal(okRes.status, 'ok');

      const escapeRes = resolveSafeStaticPath(pubDir, '/escape.txt');
      assert.equal(escapeRes.status, 'forbidden');

      const dotDotRes = resolveSafeStaticPath(pubDir, '/../secret.txt');
      assert.equal(dotDotRes.status, 'forbidden');
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('parses CLI flags and env vars strictly while rejecting unknown arguments', () => {
    const parsed = parseCliArgs(
      ['--port', '11499', '--proxy-url', 'http://localhost:11435'],
      { NEXUS_DESKTOP_HOST: '127.0.0.1' }
    );
    assert.ok(parsed);
    assert.equal(parsed.host, '127.0.0.1');
    assert.equal(parsed.port, 11499);
    assert.equal(parsed.proxyUrl, 'http://localhost:11435');

    assert.equal(parseCliArgs(['--help']), null);
    assert.throws(() => parseCliArgs(['--unknown-flag', 'x']), /Unknown CLI argument/);
    assert.throws(() => parseCliArgs(['--port', '99999']), /Invalid --port/);
  });
});

describe('Hardware Profiler & Tier Recommendation', () => {
  it('detects real host CPU and RAM telemetry', () => {
    const hw = detectHardwareProfile();
    assert.ok(hw.cpuModel.length > 0);
    assert.ok(hw.cpuCores >= 1);
    assert.ok(hw.totalMemoryBytes > 0);
    assert.ok(hw.freeMemoryBytes >= 0);
    assert.ok(hw.freeMemoryBytes <= hw.totalMemoryBytes);
    assert.ok(hw.tierRecommendation.maxPinnedRamBytes <= hw.totalMemoryBytes);
    assert.ok(['edge-compact', 'workstation-balanced', 'desktop-high-memory', 'server-unbounded'].includes(hw.tierRecommendation.profile));
  });

  it('selects accurate NEXUS tier profiles across memory classes', () => {
    const gib = 1024 ** 3;
    assert.equal(computeTierRecommendation(4 * gib, 2 * gib, 4).profile, 'edge-compact');
    assert.equal(computeTierRecommendation(16 * gib, 10 * gib, 8).profile, 'workstation-balanced');
    assert.equal(computeTierRecommendation(32 * gib, 24 * gib, 16).profile, 'desktop-high-memory');
    assert.equal(computeTierRecommendation(128 * gib, 96 * gib, 32).profile, 'server-unbounded');
  });
});

describe('Desktop Studio Server HTTP & SSE Integration (F-27)', () => {
  let mockProxy: { url: string; close: () => Promise<void> };
  let mockRuntime: { url: string; close: () => Promise<void> };
  let mockOllama: { url: string; close: () => Promise<void> };
  let desktop: Awaited<ReturnType<typeof startDesktopServer>>;
  let tempModelsDir: string;
  let desktopPort: number;
  const benchmarkRequests: Array<Record<string, unknown>> = [];
  let slowStarted: (() => void) | undefined;
  let slowClosed: (() => void) | undefined;
  let releaseSlow: (() => void) | undefined;
  let catalogReads = 0;
  let catalogDrift = false;

  before(async () => {
    tempModelsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-desktop-models-'));
    fs.writeFileSync(path.join(tempModelsDir, 'demo-ternary.nexus'), Buffer.from('NEXUS\x00\x01\x00demo'));

    // Mock nexus-proxy (:11435) supporting /health, JSON chat, and SSE streaming with telemetry headers
    mockProxy = await startMockBackend((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', service: 'nexus-proxy' }));
        return;
      }
      if (req.url === '/v1/chat/completions' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { stream?: boolean };
          if (parsed.stream) {
            res.writeHead(200, {
              'Content-Type': 'text/event-stream; charset=utf-8',
              'Cache-Control': 'no-cache',
              'X-Nexus-Prefix-Hash': 'abc123prefixhash',
              'X-Nexus-Original-Tokens': '1200',
              'X-Nexus-Packed-Tokens': '180',
              'X-Nexus-Tokens-Saved': '1020',
            });
            res.write(
              `data: ${JSON.stringify({ choices: [{ delta: { content: 'Hello ' } }] })}\n\n`
            );
            res.write(
              `data: ${JSON.stringify({ choices: [{ delta: { content: 'from NEXUS SSE!' } }] })}\n\n`
            );
            res.write('data: [DONE]\n\n');
            res.end();
          } else {
            res.writeHead(200, {
              'Content-Type': 'application/json',
              'X-Nexus-Prefix-Hash': 'abc123prefixhash',
            });
            res.end(
              JSON.stringify({
                choices: [{ message: { role: 'assistant', content: 'Non-stream reply' } }],
              })
            );
          }
        });
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'mock proxy route not found' }));
    });

    // Mock nexus-runtime (:11436)
    mockRuntime = await startMockBackend((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', service: 'nexus-runtime' }));
        return;
      }
      if (req.url === '/nexus/models/list') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            models: [
              {
                id: 'qwen2.5-ternary-v1',
                architecture: 'dense-transformer-ternary',
                quantization: '1.58-bit',
                size_bytes: 524288000,
              },
            ],
          })
        );
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
    });

    // Mock ollama (:11434)
    mockOllama = await startMockBackend((req, res) => {
      if (req.url === '/api/chat' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
          benchmarkRequests.push(body);
          const reply = () => {
            if (body.model === 'broken') {
              res.writeHead(503);
              res.end();
              return;
            }
            res.writeHead(200, {
              'Content-Type': 'application/x-ndjson',
              ...(body.model === 'labeled-mock' ? { 'x-nexus-execution-mode': 'mock' } : {}),
            });
            res.write(`${JSON.stringify({ model: body.model, message: { content: 'fixture output' }, done: false })}\n`);
            res.end(`${JSON.stringify({ model: body.model === 'response-mismatch' ? 'wrong' : body.model, done: true, eval_count: 2, prompt_eval_count: 5 })}\n`);
          };
          if (body.model === 'slow-model') {
            res.once('close', () => slowClosed?.());
            releaseSlow = reply;
            slowStarted?.();
          } else {
            reply();
          }
        });
        return;
      }
      if (req.url === '/api/tags') {
        catalogReads += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            models: [
              {
                name: 'llama3.2:latest',
                size: 2019393189,
                modified_at: '2026-11-18T12:00:00Z',
                details: { format: 'gguf', family: 'llama', quantization_level: 'Q4_K_M' },
              },
              {
                name: 'fixture-model', model: 'fixture-model',
                digest: (catalogDrift && catalogReads > 1 ? 'b' : 'a').repeat(64),
                details: { format: 'fixture' },
              },
            ],
          })
        );
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
    });

    desktop = await startDesktopServer({
      host: '127.0.0.1',
      port: 0,
      proxyUrl: mockProxy.url,
      runtimeUrl: mockRuntime.url,
      ollamaUrl: mockOllama.url,
      modelsDir: tempModelsDir,
    });

    const addr = desktop.server.address();
    assert.ok(addr && typeof addr === 'object');
    desktopPort = addr.port;
  });

  after(async () => {
    await desktop.close();
    await Promise.all([mockProxy.close(), mockRuntime.close(), mockOllama.close()]);
    fs.rmSync(tempModelsDir, { recursive: true, force: true });
  });

  it('serves Studio UI static assets with strict CSP & OWASP security headers', async () => {
    const res = await fetch(`${desktop.url}/`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-security-policy'), STRICT_CSP_HEADER);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    const html = await res.text();
    assert.match(html, /NexusEngineLLM Desktop Studio/);
    assert.match(html, /panel-chat/);
    assert.match(html, /panel-models/);
    assert.match(html, /panel-mcp/);
    assert.match(html, /panel-benchmarks/);
    assert.match(html, /id="bench-deadline"/);
    assert.match(html, /id="bench-catalog-check"/);
    assert.match(html, /id="mcp-public-registry-card"/);
    assert.match(html, /id="mcp-custom-builder-card"/);
    assert.match(html, /id="mcp-toolkit-add-form"/);
    assert.match(html, /id="fm-quorum-studio-card"/);
    assert.match(html, /id="qhub-section"/);
    assert.match(html, /id="qhub-cards-grid"/);
    assert.match(html, /id="qstudio-publish-card"/);
    assert.match(html, /id="btn-qstudio-publish"/);
    assert.match(html, /id="btn-qstudio-preset-adversarial"/);
    assert.match(html, /id="btn-tk-publish"/);
    assert.match(html, /id="qstudio-topology-svg-wrap"/);
    assert.match(html, /id="qstudio-members-builder"/);

    const cssRes = await fetch(`${desktop.url}/styles.css`);
    assert.equal(cssRes.status, 200);
    assert.match(cssRes.headers.get('content-type') ?? '', /text\/css/);

    const jsRes = await fetch(`${desktop.url}/app.js`);
    assert.equal(jsRes.status, 200);
    assert.match(jsRes.headers.get('content-type') ?? '', /application\/javascript/);
    const jsSource = await jsRes.text();
    assert.equal(/\.innerHTML\s*=/.test(jsSource), false, 'app.js must strictly avoid innerHTML (CWE-79)');
  });

  it('blocks raw and percent-encoded path traversal requests (CWE-22)', async () => {
    const traversalPaths = [
      '/../package.json',
      '/%2e%2e/package.json',
      '/..%2fpackage.json',
      '/public/../../package.json',
    ];
    for (const p of traversalPaths) {
      const resp = await rawHttpGet('127.0.0.1', desktopPort, p);
      assert.ok(
        resp.statusCode === 403 || resp.statusCode === 404,
        `Expected 403/404 for ${p}, got ${resp.statusCode}`
      );
      assert.doesNotMatch(resp.body, /@nexus-engine\/nexus-desktop/);
    }
  });

  it('reports live backend connectivity on GET /api/desktop/health', async () => {
    const res = await fetch(`${desktop.url}/api/desktop/health`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      status: string;
      service: string;
      services: {
        nexusProxy: { online: boolean };
        nexusRuntime: { online: boolean };
        ollama: { online: boolean };
      };
    };
    assert.equal(body.status, 'ok');
    assert.equal(body.service, 'nexus-desktop');
    assert.equal(body.services.nexusProxy.online, true);
    assert.equal(body.services.nexusRuntime.online, true);
    assert.equal(body.services.ollama.online, true);
  });

  it('returns real host hardware profile on GET /api/desktop/hardware', async () => {
    const res = await fetch(`${desktop.url}/api/desktop/hardware`);
    assert.equal(res.status, 200);
    const hw = (await res.json()) as {
      cpuCores: number;
      totalMemoryBytes: number;
      tierRecommendation: { profile: string; maxPinnedRamMb: number };
    };
    assert.ok(hw.cpuCores >= 1);
    assert.ok(hw.totalMemoryBytes > 0);
    assert.ok(hw.tierRecommendation.maxPinnedRamMb >= 0);
  });

  it('aggregates Ollama, nexus-runtime, and local .nexus files on GET /api/desktop/models', async () => {
    const res = await fetch(`${desktop.url}/api/desktop/models`);
    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      models: Array<{ id: string; name: string; source: string }>;
      sources: { ollamaOnline: boolean; runtimeOnline: boolean; localFilesScanned: number };
    };
    assert.equal(data.sources.ollamaOnline, true);
    assert.equal(data.sources.runtimeOnline, true);
    assert.equal(data.sources.localFilesScanned, 1);

    const sources = new Set(data.models.map((m) => m.source));
    assert.ok(sources.has('ollama'));
    assert.ok(sources.has('nexus-runtime'));
    assert.ok(sources.has('local-file'));
    assert.ok(data.models.some((m) => m.name === 'llama3.2:latest'));
    assert.ok(data.models.some((m) => m.name === 'qwen2.5-ternary-v1'));
    assert.ok(data.models.some((m) => m.name === 'demo-ternary'));
  });

  it('forwards /api/proxy/* JSON and SSE streaming responses with NEXUS telemetry headers', async () => {
    // 1. SSE streaming pass-through
    const sseRes = await fetch(`${desktop.url}/api/proxy/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'llama3.2:latest',
        messages: [{ role: 'user', content: 'hi' }],
        stream: true,
      }),
    });
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get('content-type') ?? '', /text\/event-stream/);
    assert.equal(sseRes.headers.get('x-nexus-prefix-hash'), 'abc123prefixhash');
    assert.equal(sseRes.headers.get('x-nexus-tokens-saved'), '1020');
    const sseText = await sseRes.text();
    assert.match(sseText, /Hello /);
    assert.match(sseText, /from NEXUS SSE!/);
    assert.match(sseText, /\[DONE\]/);

    // 2. Non-streaming JSON pass-through
    const jsonRes = await fetch(`${desktop.url}/api/proxy/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'llama3.2:latest',
        messages: [{ role: 'user', content: 'hi' }],
        stream: false,
      }),
    });
    assert.equal(jsonRes.status, 200);
    const jsonBody = (await jsonRes.json()) as {
      choices: Array<{ message: { content: string } }>;
    };
    assert.equal(jsonBody.choices[0]?.message.content, 'Non-stream reply');
  });

  it('enforces allow-list validation on POST /api/desktop/convert (CWE-78, CWE-22)', async () => {
    // Reject flag injection in source
    const flagRes = await fetch(`${desktop.url}/api/desktop/convert`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: '--evil-flag', policy: 'ternary-hybrid' }),
    });
    assert.equal(flagRes.status, 400);

    // Reject disallowed quantization policy
    const policyRes = await fetch(`${desktop.url}/api/desktop/convert`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: 'llama3.2:latest', policy: 'rm -rf /' }),
    });
    assert.equal(policyRes.status, 400);

    // Reject path traversal in outputName
    const outRes = await fetch(`${desktop.url}/api/desktop/convert`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source: 'llama3.2:latest',
        outputName: '../escape.nexus',
        policy: 'ternary-hybrid',
      }),
    });
    assert.equal(outRes.status, 400);

    // Valid dry-run returns structured command & target outputPath
    const dryRes = await fetch(`${desktop.url}/api/desktop/convert`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source: 'llama3.2:latest',
        sourceKind: 'ollama',
        outputName: 'llama3.2-ternary.nexus',
        policy: 'ternary-hybrid',
        groupSize: 128,
        dryRun: true,
      }),
    });
    assert.ok(dryRes.status === 200 || dryRes.status === 503);
    const dryBody = (await dryRes.json()) as { command: string[]; outputPath: string };
    assert.ok(Array.isArray(dryBody.command));
    assert.ok(dryBody.command.includes('compile'));
    assert.ok(dryBody.outputPath.endsWith('llama3.2-ternary.nexus'));
  });

  it('validates mode and executes mock benchmark on POST /api/desktop/benchmark', async () => {
    const badRes = await fetch(`${desktop.url}/api/desktop/benchmark`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'invalid;id' }),
    });
    assert.equal(badRes.status, 400);

    const liveRes = await fetch(`${desktop.url}/api/desktop/benchmark`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'live' }),
    });
    assert.equal(liveRes.status, 400);
    const liveBody = (await liveRes.json()) as { ok: boolean; report: unknown; error: string };
    assert.equal(liveBody.ok, false);
    assert.equal(liveBody.report, null);
    assert.match(liveBody.error, /invalid/i);

    const benchRes = await fetch(`${desktop.url}/api/desktop/benchmark`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'mock' }),
    });
    assert.equal(benchRes.status, 200);
    const benchBody = (await benchRes.json()) as {
      ok: boolean;
      mode: string;
      report: { verifications?: { all_passed?: boolean }; total_tools?: number; measurement_kind?: string } | null;
    };
    assert.equal(benchBody.ok, true);
    assert.equal(benchBody.mode, 'mock');
    assert.ok(benchBody.report);
    assert.equal(benchBody.report.measurement_kind, 'simulation');
    assert.equal(benchBody.report.verifications?.all_passed, true);
  });

  it('measures live HTTP requests through a fixture and exposes honest failures', async () => {
    // The backend is a fixture: these tests verify transport and reporting, not model performance.
    benchmarkRequests.length = 0;
    const payload = { mode: 'live', endpoints: [{ service: 'ollama', model: 'fixture-model' }],
      prompt: 'private test prompt', tokens: 10, warmups: 0, repetitions: 2 };
    const request = (body: unknown, extraHeaders: Record<string, string> = {}) => fetch(`${desktop.url}/api/desktop/benchmark`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...extraHeaders }, body: JSON.stringify(body),
    });
    const result = await request(payload);
    assert.equal(result.status, 200);
    const body = (await result.json()) as { ok: boolean; report: any };
    assert.equal(body.ok, true);
    assert.equal(body.report.measurement_kind, 'http_endpoint_measurement');
    assert.equal(body.report.status, 'completed');
    assert.equal(body.report.endpoints[0].summary.trials_completed, 2);
    assert.equal(body.report.endpoints[0].trials[0].generated_tokens_reported, 2);
    assert.equal(benchmarkRequests.length, 2);
    assert.equal((benchmarkRequests[0].messages as Array<{ content: string }>)[0].content, payload.prompt);
    assert.ok(!JSON.stringify(body.report).includes(payload.prompt));
    assert.ok(!JSON.stringify(body.report).includes('fixture output'));

    const badService = await request({ ...payload, endpoints: [{ service: 'http://evil.example', model: 'x' }] });
    assert.equal(badService.status, 400);
    const badModel = await request({ ...payload, endpoints: [{ service: 'ollama', model: '--help' }] });
    assert.equal(badModel.status, 400);
    const duplicated = await request({ ...payload, endpoints: [payload.endpoints[0], payload.endpoints[0]] });
    assert.equal(duplicated.status, 400);
    const crossOrigin = await request(payload, { Origin: 'http://evil.example' });
    assert.equal(crossOrigin.status, 403);
    const wrongHost = await new Promise<number>((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: desktopPort, path: '/api/desktop/benchmark',
        method: 'POST', headers: { Host: 'evil.example', 'Content-Type': 'application/json' } },
        (res) => { res.resume(); resolve(res.statusCode ?? 0); });
      req.on('error', reject);
      req.end(JSON.stringify(payload));
    });
    assert.equal(wrongHost, 403);

    for (const model of ['broken', 'labeled-mock']) {
      const failed = await request({ ...payload, endpoints: [{ service: 'ollama', model }], repetitions: 1 });
      assert.equal(failed.status, 502);
      const response = (await failed.json()) as { ok: boolean; report: any };
      assert.equal(response.ok, false);
      assert.equal(response.report.status, 'incomplete_or_failed');
      assert.equal(response.report.endpoints[0].summary.trials_failed, 1);
    }
  });

  it('passes opt-in catalog and deadline settings through Studio and exposes drift', async () => {
    benchmarkRequests.length = 0;
    catalogReads = 0;
    catalogDrift = false;
    const payload = { mode: 'live', endpoints: [{ service: 'ollama', model: 'fixture-model' }],
      prompt: 'private input', warmups: 0, repetitions: 1, tokens: 4,
      requireStableCatalog: true, requireResponseModel: true, requestDeadlineSeconds: 3 };
    const invoke = (value: unknown) => fetch(`${desktop.url}/api/desktop/benchmark`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value),
    });
    const ok = await invoke(payload);
    assert.equal(ok.status, 200);
    const body = await ok.json() as { report: any };
    assert.equal(body.report.workload.require_stable_catalog, true);
    assert.equal(body.report.workload.require_response_model, true);
    assert.equal(body.report.endpoints[0].summary.response_model_check_passed, true);
    assert.equal(body.report.workload.request_deadline_seconds, 3);
    assert.equal(body.report.endpoints[0].catalog_check.state, 'stable_reported');
    assert.ok(body.report.endpoints[0].trials[0].supervisor_wall_seconds > 0);
    assert.equal(catalogReads, 2);
    assert.equal(benchmarkRequests.length, 1);
    assert.ok(!JSON.stringify(body.report).includes(payload.prompt));

    catalogReads = 0;
    const noDeadline = await invoke({ ...payload, requestDeadlineSeconds: undefined });
    assert.equal(noDeadline.status, 200);
    const direct = await noDeadline.json() as { report: any };
    assert.equal(direct.report.workload.request_deadline_seconds, null);
    assert.equal(direct.report.endpoints[0].catalog_check.state, 'stable_reported');
    assert.equal(direct.report.endpoints[0].trials[0].supervisor_wall_seconds, undefined);

    catalogReads = 0;
    catalogDrift = true;
    const failed = await invoke(payload);
    assert.equal(failed.status, 502);
    const changed = await failed.json() as { report: any };
    assert.equal(changed.report.status, 'incomplete_or_failed');
    assert.equal(changed.report.endpoints[0].catalog_check.state, 'changed_reported');
    assert.equal(changed.report.endpoints[0].summary.catalog_check_passed, false);
    assert.equal(catalogReads, 2);
    catalogDrift = false;

    catalogReads = 0;
    const previousRequests = benchmarkRequests.length;
    const absent = await invoke({ ...payload, endpoints: [{ service: 'ollama', model: 'absent' }] });
    assert.equal(absent.status, 502);
    const missing = await absent.json() as { report: any };
    assert.equal(missing.report.endpoints[0].catalog_check.state, 'check_failed');
    assert.equal(missing.report.endpoints[0].summary.trials_skipped, 1);
    assert.equal(benchmarkRequests.length, previousRequests);
    assert.equal(catalogReads, 1);

    const mismatch = await invoke({ ...payload, requireStableCatalog: false,
      endpoints: [{ service: 'ollama', model: 'response-mismatch' }] });
    assert.equal(mismatch.status, 502);
    const mismatchBody = await mismatch.json() as { report: any };
    assert.equal(mismatchBody.report.status, 'incomplete_or_failed');
    assert.equal(mismatchBody.report.endpoints[0].summary.response_model_check_passed, false);
    assert.equal(mismatchBody.report.endpoints[0].trials[0].response_model_check, 'mismatch_or_missing');
    const counts = { requests: benchmarkRequests.length, catalog: catalogReads };
    for (const bad of [null, 0, 0.09, 3601, '3', {}, true]) {
      const response = await invoke({ ...payload, requestDeadlineSeconds: bad });
      assert.equal(response.status, 400, `deadline ${JSON.stringify(bad)}`);
    }
    for (const bad of [null, 0, 'true', {}, []]) {
      const response = await invoke({ ...payload, requireStableCatalog: bad });
      assert.equal(response.status, 400, `catalog option ${JSON.stringify(bad)}`);
    }
    for (const bad of [null, 0, 'true', {}, []]) {
      assert.equal((await invoke({ ...payload, requireResponseModel: bad })).status, 400);
    }
    assert.equal((await invoke({ mode: 'mock', requestDeadlineSeconds: 1 })).status, 400);
    assert.equal((await invoke({ mode: 'mock', requireStableCatalog: false })).status, 400);
    assert.equal((await invoke({ mode: 'mock', requireResponseModel: false })).status, 400);
    assert.equal(benchmarkRequests.length, counts.requests);
    assert.equal(catalogReads, counts.catalog);
  });

  it('surfaces request deadline failures without claiming upstream inference stopped', async () => {
    const started = new Promise<void>((resolve) => { slowStarted = resolve; });
    const closed = new Promise<void>((resolve) => { slowClosed = resolve; });
    try {
      const responsePromise = fetch(`${desktop.url}/api/desktop/benchmark`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'live', endpoints: [{ service: 'ollama', model: 'slow-model' }],
          prompt: 'test', warmups: 0, repetitions: 1, tokens: 2, requestDeadlineSeconds: 1 }),
      });
      await Promise.race([started, new Promise<never>((_, reject) => {
        const timer = setTimeout(() => reject(new Error('fixture timed out')), 5000); timer.unref();
      })]);
      const response = await responsePromise;
      assert.equal(response.status, 502);
      const body = await response.json() as { report: any };
      assert.equal(body.report.status, 'incomplete_or_failed');
      assert.equal(body.report.endpoints[0].trials[0].error, 'request_deadline_exceeded');
      assert.equal(body.report.endpoints[0].trials[0].timing_scope, 'worker_supervisor');
      await Promise.race([closed, new Promise<never>((_, reject) => {
        const timer = setTimeout(() => reject(new Error('worker connection not closed')), 5000); timer.unref();
      })]);
    } finally {
      releaseSlow?.();
      releaseSlow = undefined;
      slowStarted = undefined;
      slowClosed = undefined;
    }
  });

  it('limits concurrent live benchmarks and releases the slot after completion', async () => {
    const started = new Promise<void>((resolve) => { slowStarted = resolve; });
    const payload = { mode: 'live', endpoints: [{ service: 'ollama', model: 'slow-model' }],
      prompt: 'test', warmups: 0, repetitions: 1, tokens: 2 };
    const invoke = () => fetch(`${desktop.url}/api/desktop/benchmark`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    });
    const first = invoke();
    try {
      await Promise.race([started, new Promise<never>((_, reject) => {
        const timer = setTimeout(() => reject(new Error('fixture timed out')), 5000);
        timer.unref();
      })]);
      const second = await invoke();
      assert.equal(second.status, 429);
    } finally {
      releaseSlow?.();
      slowStarted = undefined;
      releaseSlow = undefined;
    }
    assert.equal((await first).status, 200);
    const next = await fetch(`${desktop.url}/api/desktop/benchmark`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, endpoints: [{ service: 'ollama', model: 'fixture-model' }] }),
    });
    assert.equal(next.status, 200);
  });

  it('terminates the benchmark subprocess on client cancellation and releases its slot', async () => {
    const started = new Promise<void>((resolve) => { slowStarted = resolve; });
    const closed = new Promise<void>((resolve) => { slowClosed = resolve; });
    const controller = new AbortController();
    const payload = { mode: 'live', endpoints: [{ service: 'ollama', model: 'slow-model' }],
      prompt: 'test', warmups: 0, repetitions: 1, tokens: 2, requestDeadlineSeconds: 20 };
    const first = fetch(`${desktop.url}/api/desktop/benchmark`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload), signal: controller.signal,
    }).catch((error: Error) => error);
    try {
      await Promise.race([started, new Promise<never>((_, reject) => {
        const timer = setTimeout(() => reject(new Error('fixture timed out')), 5000);
        timer.unref();
      })]);
      controller.abort();
      const aborted = await first;
      assert.ok(aborted instanceof Error);
      if (process.platform !== 'win32') {
        await Promise.race([closed, new Promise<never>((_, reject) => {
          const timer = setTimeout(() => reject(new Error('worker connection not closed on cancellation')), 5000); timer.unref();
        })]);
      }
      releaseSlow?.();
      releaseSlow = undefined;
      const deadline = Date.now() + 5000;
      let status = 429;
      while (status === 429 && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 50));
        const response = await fetch(`${desktop.url}/api/desktop/benchmark`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ...payload, endpoints: [{ service: 'ollama', model: 'fixture-model' }] }),
        });
        status = response.status;
      }
      assert.equal(status, 200);
    } finally {
      controller.abort();
      releaseSlow?.();
      slowStarted = undefined;
      slowClosed = undefined;
      releaseSlow = undefined;
    }
  });

  it('forwards /api/runtime/* and /api/ollama/* routes and returns 502 when a local backend is offline', async () => {
    const rtRes = await fetch(`${desktop.url}/api/runtime/nexus/models/list`);
    assert.equal(rtRes.status, 200);
    const rtJson = (await rtRes.json()) as { models: Array<{ id: string }> };
    assert.equal(rtJson.models[0]?.id, 'qwen2.5-ternary-v1');

    const olRes = await fetch(`${desktop.url}/api/ollama/api/tags`);
    assert.equal(olRes.status, 200);
    const olJson = (await olRes.json()) as { models: Array<{ name: string }> };
    assert.equal(olJson.models[0]?.name, 'llama3.2:latest');

    // Start a temporary server pointing at an unbound loopback port to verify graceful 502 handling
    const offlineServer = await startDesktopServer({
      host: '127.0.0.1',
      port: 0,
      proxyUrl: 'http://127.0.0.1:1',
      runtimeUrl: 'http://127.0.0.1:1',
      ollamaUrl: 'http://127.0.0.1:1',
      probeTimeoutMs: 300,
    });
    try {
      const badGw = await fetch(`${offlineServer.url}/api/proxy/health`);
      assert.equal(badGw.status, 502);
      const errBody = (await badGw.json()) as { error: string; upstream: string };
      assert.match(errBody.error, /unavailable/i);
    } finally {
      await offlineServer.close();
    }
  });

  it('serves Dual-Mode Wiki, Interactive Tutorials, Developer API Catalog, and next-gen UI tabs', async () => {
    const wikiRes = await fetch(`${desktop.url}/api/desktop/wiki`);
    assert.equal(wikiRes.status, 200);
    const wiki = (await wikiRes.json()) as {
      version: string;
      articles: Array<{
        id: string;
        title: string;
        simplified: { eli_summary: string; analogy: string; key_takeaways: string[] };
        in_depth: { architecture_summary: string; math_and_invariants: string[]; source_modules: string[] };
      }>;
      tutorials: Array<{ id: string; title: string; steps: string[]; target_tab: string }>;
    };
    assert.ok(wiki.articles.length >= 9);
    assert.ok(wiki.tutorials.length >= 6);
    assert.ok(wiki.articles.some((a) => a.id === 'configurable-safeguards'));
    assert.ok(wiki.tutorials.some((t) => t.id === 'tut-6-safeguards'));
    for (const article of wiki.articles) {
      assert.ok(article.simplified.eli_summary.length > 20, `simplified summary missing on ${article.id}`);
      assert.ok(article.simplified.analogy.length > 10, `analogy missing on ${article.id}`);
      assert.ok(article.in_depth.architecture_summary.length > 20, `in_depth summary missing on ${article.id}`);
      assert.ok(article.in_depth.math_and_invariants.length >= 1, `math invariants missing on ${article.id}`);
    }
    for (const tut of wiki.tutorials) {
      assert.ok(tut.steps.length >= 3, `tutorial steps missing on ${tut.id}`);
    }

    const catalogRes = await fetch(`${desktop.url}/api/desktop/api-catalog`);
    assert.equal(catalogRes.status, 200);
    const catalog = (await catalogRes.json()) as {
      version: string;
      families: string[];
      endpoints: Array<{
        id: string;
        family: string;
        method: string;
        path: string;
        studio_proxy_path: string;
        capabilities_covered: string;
      }>;
    };
    assert.ok(catalog.families.length >= 10);
    assert.ok(catalog.endpoints.length >= 22);
    assert.ok(catalog.endpoints.some((e) => e.path.startsWith('/v1/nexus/distributed/')));
    assert.ok(catalog.endpoints.some((e) => e.path.startsWith('/v1/nexus/sweeps/')));
    assert.ok(catalog.endpoints.some((e) => e.path === '/v1/nexus/slices/configure'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/v1/nexus/safeguards'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/v1/nexus/safeguards/profile'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/v1/nexus/safeguards/toggle'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/v1/nexus/safeguards/evaluate'));

    const htmlRes = await fetch(`${desktop.url}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('id="panel-fourth-mode"'));
    assert.ok(html.includes('id="fm-sg-card"'));
    assert.ok(html.includes('id="fm-sg-list"'));
    assert.ok(html.includes('id="panel-wiki"'));
    assert.ok(html.includes('id="panel-api-docs"'));
    assert.ok(html.includes('id="panel-settings"'));
    assert.ok(html.includes('id="chat-xray-panel"'));
    assert.ok(html.includes('id="cmdk-overlay"'));
    assert.ok(html.includes('id="toast-region"'));
    assert.ok(html.includes('id="onboarding-banner"'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/nexus/packer/preview'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/nexus/state/prune'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/v1/nexus/sweeps/step'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/api/desktop/settings'));
    assert.ok(catalog.endpoints.some((e) => e.path === '/api/desktop/diagnostics'));
  });

  it('discovers .nxm v2 models alongside .nexus files and scrubs secrets reliably', () => {
    const scrubbed = scrubSensitiveText(
      'Authorization: Bearer secret_tok_abc123 api_key=sk-1234567890abcdef http://127.0.0.1:11435?token=mysecret'
    );
    assert.ok(!scrubbed.includes('secret_tok_abc123'));
    assert.ok(!scrubbed.includes('sk-1234567890abcdef'));
    assert.ok(!scrubbed.includes('mysecret'));
    assert.ok(scrubbed.includes('[REDACTED]'));
  });

  it('persists loopback settings, rejects non-loopback SSRF, exposes .nxm models, controls services fail-closed, and exports diagnostics', async () => {
    const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-studio-ctrl-'));
    const modelsDir = path.join(isolatedDir, 'models');
    fs.mkdirSync(modelsDir, { recursive: true });
    fs.writeFileSync(path.join(modelsDir, 'demo-selfgrow.nxm'), 'NXM2DEMO');
    fs.writeFileSync(path.join(modelsDir, 'demo-base.nexus'), 'NEXUSDEMO');

    // Empty fake repoRoot with no compiled target binaries to test fail-closed binary check
    const fakeRepoRoot = path.join(isolatedDir, 'repo');
    fs.mkdirSync(fakeRepoRoot, { recursive: true });

    let srv = await startDesktopServer({
      host: '127.0.0.1',
      port: 0,
      dataDir: isolatedDir,
      modelsDir,
      repoRoot: fakeRepoRoot,
      probeTimeoutMs: 300,
    });

    try {
      // 1. Check .nxm discovery
      const modelsRes = await fetch(`${srv.url}/api/desktop/models`);
      assert.equal(modelsRes.status, 200);
      const modelsJson = (await modelsRes.json()) as {
        models: Array<{ name: string; format: string; capabilities: string[] }>;
        sources: { localFilesScanned: number };
      };
      assert.equal(modelsJson.sources.localFilesScanned, 2);
      const nxm = modelsJson.models.find((m) => m.format === 'nxm-v2');
      assert.ok(nxm);
      assert.ok(nxm.capabilities.includes('self-growing'));

      // 2. Reject non-loopback URL & path traversal on POST /api/desktop/settings
      const ssrfRes = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ proxyUrl: 'https://evil.example.com:11435' }),
      });
      assert.equal(ssrfRes.status, 400);

      const travRes = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dbPath: '../../etc/passwd' }),
      });
      assert.equal(travRes.status, 400);

      // 3. Persist valid settings
      const saveRes = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          proxyUrl: 'http://127.0.0.1:21435',
          tokenBudget: 4096,
          theme: 'contrast',
          compactMode: true,
          activePreset: 'workstation-32gb',
        }),
      });
      assert.equal(saveRes.status, 200);
      const saved = (await saveRes.json()) as { ok: boolean; settings: { proxyUrl: string; theme: string } };
      assert.equal(saved.ok, true);
      assert.equal(saved.settings.proxyUrl, 'http://127.0.0.1:21435');
      assert.equal(saved.settings.theme, 'contrast');

      // 4. Supervised daemon validation (invalid service rejected, missing binary -> 422 fail-closed)
      const badSvcRes = await fetch(`${srv.url}/api/desktop/services/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ service: 'bash', action: 'start' }),
      });
      assert.equal(badSvcRes.status, 400);

      const missingBinRes = await fetch(`${srv.url}/api/desktop/services/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ service: 'nexus-proxy', action: 'start', mockOllama: true }),
      });
      assert.equal(missingBinRes.status, 422);

      // 5. Diagnostics export
      const diagRes = await fetch(`${srv.url}/api/desktop/diagnostics`);
      assert.equal(diagRes.status, 200);
      const diag = (await diagRes.json()) as {
        ok: boolean;
        localModelsCount: number;
        settings: { tokenBudget: number };
      };
      assert.equal(diag.ok, true);
      assert.equal(diag.localModelsCount, 2);
      assert.equal(diag.settings.tokenBudget, 4096);
    } finally {
      await srv.close();
    }

    // 6. Verify settings reloaded on server restart when dataDir is reused
    const restarted = await startDesktopServer({
      host: '127.0.0.1',
      port: 0,
      dataDir: isolatedDir,
      probeTimeoutMs: 300,
    });
    try {
      assert.equal(restarted.config.proxyUrl.origin, 'http://127.0.0.1:21435');
    } finally {
      await restarted.close();
      fs.rmSync(isolatedDir, { recursive: true, force: true });
    }
  });

  it('builds valid nexus-ollama compile args with ternary-all & verifyDigest, reports externalOnline/restartRequired, and exposes v2.3.0 API catalog + Studio DOM controls', async () => {
    const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-studio-v2-'));
    const modelsDir = path.join(isolatedDir, 'models');
    fs.mkdirSync(modelsDir, { recursive: true });
    fs.writeFileSync(path.join(modelsDir, 'sample-v2.nxm'), Buffer.alloc(64));

    const srv = await startDesktopServer({
      host: '127.0.0.1',
      port: 0,
      dataDir: isolatedDir,
      modelsDir,
      probeTimeoutMs: 300,
    });

    try {
      const convRes = await fetch(`${srv.url}/api/desktop/convert`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source: 'qwen2.5:7b',
          outputName: 'qwen-all.nexus',
          policy: 'ternary-all',
          groupSize: 64,
          verifyDigest: true,
          dryRun: true,
        }),
      });
      assert.ok(convRes.status === 200 || convRes.status === 503);
      const conv = (await convRes.json()) as { command: string[]; outputPath: string };
      assert.equal(conv.command[1], 'compile');
      assert.equal(conv.command[2], 'qwen2.5:7b');
      assert.ok(!conv.command.includes('--input'));
      assert.ok(!conv.command.includes('--source-kind'));
      assert.ok(conv.command.includes('ternary-all'));
      assert.ok(conv.command.includes('--verify-digest'));
      assert.ok(conv.outputPath.endsWith('qwen-all.nexus'));

      const svcRes = await fetch(`${srv.url}/api/desktop/services`);
      assert.equal(svcRes.status, 200);
      const svcBody = (await svcRes.json()) as {
        services: Record<string, { externalOnline?: boolean; restartRequired?: boolean }>;
      };
      assert.equal(typeof svcBody.services['nexus-proxy']?.externalOnline, 'boolean');
      assert.equal(typeof svcBody.services['nexus-proxy']?.restartRequired, 'boolean');

      const catRes = await fetch(`${srv.url}/api/desktop/api-catalog`);
      assert.equal(catRes.status, 200);
      const cat = (await catRes.json()) as {
        version: string;
        endpoints: Array<{ id: string; path: string }>;
      };
      assert.equal(cat.version, '2.9.0');
      assert.equal(new Set(cat.endpoints.map((e) => e.id)).size, cat.endpoints.length);
      const paths = new Set(cat.endpoints.map((e) => e.path));
      assert.ok(paths.has('/nexus/state/details'));
      assert.ok(paths.has('/nexus/config'));
      assert.ok(paths.has('/nexus/config/reset'));
      assert.ok(paths.has('/nexus/workflows/execute'));
      assert.ok(paths.has('/nexus/memories'));
      assert.ok(paths.has('/nexus/memories/delete'));
      assert.ok(paths.has('/nexus/failures'));
      assert.ok(paths.has('/nexus/failures/clear'));
      assert.ok(paths.has('/v1/nexus/state/commits'));
      assert.ok(paths.has('/v1/nexus/state/persist'));
      assert.ok(paths.has('/v1/nexus/distributed/clusters'));
      assert.ok(paths.has('/v1/nexus/safeguards'));
      assert.ok(paths.has('/v1/nexus/safeguards/profile'));
      assert.ok(paths.has('/v1/nexus/safeguards/toggle'));
      assert.ok(paths.has('/v1/nexus/safeguards/evaluate'));
      assert.ok(paths.has('/v1/nexus/auto-configure'));
      assert.ok(paths.has('/v1/nexus/runtime/config'));
      assert.ok(paths.has('/v1/nexus/runtime/config/reset'));
      assert.ok(paths.has('/v1/nexus/tune-for-device'));
      assert.ok(paths.has('/api/desktop/auto-configure'));
      assert.ok(paths.has('/api/desktop/tune-for-device'));
      assert.ok(paths.has('/api/desktop/backend-config'));
      assert.ok(paths.has('/api/desktop/backend-config/reset'));
      assert.ok(paths.has('/api/desktop/services/logs/clear'));

      const htmlText = fs.readFileSync(path.join(srv.config.publicDir, 'index.html'), 'utf8');
      assert.match(htmlText, /id="chat-temp"/);
      assert.match(htmlText, /id="btn-chat-export-md"/);
      assert.match(htmlText, /id="sidebar-theme-select"/);
      assert.match(htmlText, /id="sidebar-mode-ribbon"/);
      assert.match(htmlText, /id="pipeline-flow-svg-wrap"/);
      assert.match(htmlText, /id="accent-btn-cyan"/);
      assert.match(htmlText, /id="chat-auto-run-bar"/);
      assert.match(htmlText, /id="models-auto-run-bar"/);
      assert.match(htmlText, /id="fm-auto-run-bar"/);
      assert.match(htmlText, /id="hw-auto-matrix-tbody"/);
      assert.match(htmlText, /id="device-tuner-card"/);
      assert.match(htmlText, /id="tuner-verdict-banner"/);
      assert.match(htmlText, /id="context-scaling-svg-wrap"/);
      assert.match(htmlText, /id="settings-auto-config-card"/);
      assert.match(htmlText, /id="dev-control-plane-card"/);
      assert.match(htmlText, /id="dev-episodic-budget"/);
      assert.match(htmlText, /id="dev-rep-penalty"/);
      assert.match(htmlText, /id="dev-system-override"/);
      assert.match(htmlText, /id="btn-dev-apply-live"/);
      assert.match(htmlText, /id="btn-dev-reset-live"/);
      assert.match(htmlText, /id="dev-config-diff-box"/);
      assert.match(htmlText, /id="workflow-form"/);
      assert.match(htmlText, /id="task-update-form"/);
      assert.match(htmlText, /id="memory-form"/);
      assert.match(htmlText, /id="btn-failures-clear"/);
      assert.match(htmlText, /id="btn-airlock-file-ingest"/);
      assert.match(htmlText, /id="btn-fm-state-persist"/);
      assert.match(htmlText, /id="btn-fm-ds-append"/);
      assert.match(htmlText, /id="btn-fm-sla-tune"/);
      assert.match(htmlText, /id="fm-sg-card"/);
      assert.match(htmlText, /id="fm-sg-list"/);
      assert.match(htmlText, /id="btn-fm-sg-apply-profile"/);
      assert.match(htmlText, /id="btn-fm-sg-eval"/);
      assert.match(htmlText, /id="settings-poll-interval"/);
      assert.match(htmlText, /id="set-fs-root"/);
      assert.match(htmlText, /id="set-mock-tools"/);
      assert.match(htmlText, /id="set-allow-write-tools"/);
      assert.match(htmlText, /id="sup-log-filter"/);
      assert.match(htmlText, /id="btn-clear-logs-proxy"/);
      assert.match(htmlText, /id="btn-clear-logs-runtime"/);
      assert.match(htmlText, /id="btn-ui-mode-simple"/);
      assert.match(htmlText, /id="btn-ui-mode-advanced"/);
      assert.match(htmlText, /id="layout-preset-select"/);
      assert.match(htmlText, /id="btn-layout-customize"/);
      assert.match(htmlText, /id="settings-ui-mode"/);
      assert.match(htmlText, /data-ui-mode="simple"/);
      assert.doesNotMatch(htmlText, /\$M \\times #B\$/);

      const appJsText = fs.readFileSync(path.join(srv.config.publicDir, 'app.js'), 'utf8');
      assert.match(appJsText, /coreB \* bytesPerB \+ m \* deltaB \* bytesPerB/);
      assert.doesNotMatch(appJsText, /\.innerHTML\s*=/);
      assert.match(appJsText, /EXTERNAL_SOURCE/);
      assert.doesNotMatch(appJsText, /HumanAuthored/);
      assert.match(appJsText, /syncSidebarPortLabels/);
      assert.match(appJsText, /loadChatSessionsFromStorage/);
      assert.match(appJsText, /DEFAULT_SAFEGUARD_CATALOG/);
      assert.match(appJsText, /setUiDisplayMode/);
      assert.match(appJsText, /initStudioUiModeAndLayout/);
      assert.match(appJsText, /pentesting_offensive_security/);
    } finally {
      await srv.close();
      fs.rmSync(isolatedDir, { recursive: true, force: true });
    }
  });

  it('enforces CSRF same-origin guards, collapses // SSRF proxy pivots, resets modelsDir cleanly, persists sandbox flags, and clears daemon logs', async () => {
    const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-studio-v23-'));
    const customModelsDir = path.join(isolatedDir, 'custom-models');
    fs.mkdirSync(customModelsDir, { recursive: true });
    const receivedPaths: string[] = [];
    const upstream = http.createServer((req, res) => {
      receivedPaths.push(req.url ?? '');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, url: req.url }));
    });
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (upstream.address() as { port: number }).port;

    const srv = await startDesktopServer({
      host: '127.0.0.1',
      port: 0,
      dataDir: isolatedDir,
      proxyUrl: `http://127.0.0.1:${upstreamPort}`,
      probeTimeoutMs: 400,
    });

    try {
      // 1. CSRF cross-origin POST blocked across mutating /api/desktop/* endpoints
      const csrfSettings = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
        },
        body: JSON.stringify({ tokenBudget: 1024 }),
      });
      assert.equal(csrfSettings.status, 403);

      const csrfLogs = await fetch(`${srv.url}/api/desktop/services/logs/clear`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
        },
        body: JSON.stringify({ service: 'nexus-proxy' }),
      });
      assert.equal(csrfLogs.status, 403);

      // 2. Protocol-relative //evil.example.com suffix stays pinned strictly to loopback upstream origin
      const ssrfPivotRes = await fetch(`${srv.url}/api/proxy//evil.example.com/health`);
      assert.equal(ssrfPivotRes.status, 200);
      assert.deepEqual(receivedPaths, ['/evil.example.com/health']);

      // 3. Sandbox settings persistence & reset of modelsDir back to factory default
      const saveSandbox = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          modelsDir: customModelsDir,
          mockTools: true,
          allowWriteTools: true,
          telemetryPollMs: 5000,
        }),
      });
      assert.equal(saveSandbox.status, 200);
      const savedBody = (await saveSandbox.json()) as {
        ok: boolean;
        settings: { modelsDir: string; mockTools: boolean; allowWriteTools: boolean; telemetryPollMs: number };
      };
      assert.equal(savedBody.settings.mockTools, true);
      assert.equal(savedBody.settings.allowWriteTools, true);
      assert.equal(savedBody.settings.telemetryPollMs, 5000);
      assert.equal(srv.config.modelsDir, customModelsDir);

      const resetRes = await fetch(`${srv.url}/api/desktop/settings/reset`, { method: 'POST' });
      assert.equal(resetRes.status, 200);
      const resetBody = (await resetRes.json()) as {
        ok: boolean;
        settings: { modelsDir: string; mockTools: boolean; allowWriteTools: boolean };
      };
      assert.notEqual(srv.config.modelsDir, customModelsDir);
      assert.equal(resetBody.settings.mockTools, false);
      assert.equal(resetBody.settings.allowWriteTools, false);

      // 4. Supervised daemon log clear endpoint & input validation
      const badClear = await fetch(`${srv.url}/api/desktop/services/logs/clear`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ service: 'invalid-svc' }),
      });
      assert.equal(badClear.status, 400);

      const okClear = await fetch(`${srv.url}/api/desktop/services/logs/clear`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ service: 'nexus-proxy' }),
      });
      assert.equal(okClear.status, 200);
      const clearBody = (await okClear.json()) as {
        ok: boolean;
        services: Record<string, { logs: string[] }>;
      };
      assert.equal(clearBody.ok, true);
      assert.equal(clearBody.services['nexus-proxy']?.logs.length, 0);
    } finally {
      await srv.close();
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
      fs.rmSync(isolatedDir, { recursive: true, force: true });
    }
  });
});

describe('NexusDesktop v2.4 Universal Auto-Configurator, Storage/GPU Telemetry, Themes & Dev Control Plane', () => {
  it('detects storage/CPU/GPU capabilities and computes deterministic 4-mode x Low-Ultra profiles', () => {
    const storage = detectStorageProfile(process.cwd());
    assert.ok(storage.mountPoint.length > 0);
    assert.ok(storage.totalBytes > 0);
    assert.ok(storage.estimatedReadMbS > 0);
    assert.ok(['nvme', 'sata_ssd', 'hdd', 'ramdisk', 'unknown'].includes(storage.storageType));

    const cpu = detectCpuCapabilities('Mock AVX2 CPU', 16, 3600, process.arch);
    assert.equal(cpu.logicalCores, 16);
    assert.ok(cpu.simdSupport.length > 0);

    const gpu = detectGpuCapabilities();
    assert.equal(typeof gpu.wgpuAvailable, 'boolean');
    assert.ok(gpu.backendHint.length > 0);

    const hw = detectHardwareProfile(process.cwd());
    assert.ok(hw.storage);
    assert.ok(hw.gpu);
    assert.ok(hw.cpuCapabilities);
    assert.ok(Array.isArray(hw.autoMatrix));
    assert.equal(hw.autoMatrix.length, 16);

    // Compare NVMe vs HDD + GPU vs CPU-only scaling across modes
    const syntheticNvme = {
      ...hw,
      cpuCores: 16,
      totalMemoryBytes: 64 * 1024 ** 3,
      freeMemoryBytes: 48 * 1024 ** 3,
      totalMemoryGb: 64,
      freeMemoryGb: 48,
      storage: { ...hw.storage, storageType: 'nvme' as const, rotational: false, estimatedReadMbS: 3500 },
      gpu: { wgpuAvailable: true, adapterHint: 'Mock GPU', backendHint: 'Vulkan', vramEstimateMb: 8192, note: 'mock' },
    };
    const syntheticHdd = {
      ...hw,
      cpuCores: 4,
      totalMemoryBytes: 8 * 1024 ** 3,
      freeMemoryBytes: 4 * 1024 ** 3,
      totalMemoryGb: 8,
      freeMemoryGb: 4,
      storage: { ...hw.storage, storageType: 'hdd' as const, rotational: true, estimatedReadMbS: 140 },
      gpu: { wgpuAvailable: false, adapterHint: 'None', backendHint: 'CPU SIMD', vramEstimateMb: 0, note: 'cpu' },
    };

    const nvmeUltraFourth = computeAutoConfiguredProfile(syntheticNvme, 'fourth_mode', 'ultra', 600);
    const hddLowFourth = computeAutoConfiguredProfile(syntheticHdd, 'fourth_mode', 'low', 600);
    assert.ok(nvmeUltraFourth.tokenBudget > hddLowFourth.tokenBudget);
    assert.ok(nvmeUltraFourth.fourthModeConcurrencyM >= hddLowFourth.fourthModeConcurrencyM);
    assert.ok(nvmeUltraFourth.lookaheadHorizonK > hddLowFourth.lookaheadHorizonK);
    assert.ok(nvmeUltraFourth.gpuOffloadPct > hddLowFourth.gpuOffloadPct);

    const matrix = computeAllModesAutoMatrix(syntheticNvme, 70);
    assert.equal(matrix.length, 16);
    assert.equal(new Set(matrix.map((m) => `${m.modelMode}:${m.qualityTier}`)).size, 16);
  });

  it('serves /api/desktop/auto-configure, /api/desktop/backend-config, 6 themes, 5 accents, and pushes live to proxy & runtime', async () => {
    const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-studio-v24-'));
    const proxyCalls: Array<{ method: string; url: string; body: Record<string, unknown> | null }> = [];
    const runtimeCalls: Array<{ method: string; url: string; body: Record<string, unknown> | null }> = [];
    let currentProxyCfg: Record<string, unknown> = { token_budget: 2048, airlock_threshold: 250 };
    let currentRuntimeCfg: Record<string, unknown> = { context_tokens: 4096, concurrency_m: 4 };

    const readReqJson = (req: http.IncomingMessage): Promise<Record<string, unknown> | null> =>
      new Promise((resolve) => {
        const chunks: Buffer[] = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8').trim();
          resolve(text ? (JSON.parse(text) as Record<string, unknown>) : null);
        });
      });

    const mockProxy = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      const body = await readReqJson(req);
      proxyCalls.push({ method: req.method ?? 'GET', url, body });
      if (url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', service: 'nexus-proxy' }));
        return;
      }
      if (url === '/nexus/config') {
        if (req.method === 'POST' && body) currentProxyCfg = { ...currentProxyCfg, ...body };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(currentProxyCfg));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });

    const mockRuntime = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      const body = await readReqJson(req);
      runtimeCalls.push({ method: req.method ?? 'GET', url, body });
      if (url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', service: 'nexus-runtime' }));
        return;
      }
      if (url === '/v1/nexus/runtime/config' || url === '/v1/nexus/auto-configure') {
        if (req.method === 'POST' && body) currentRuntimeCfg = { ...currentRuntimeCfg, ...body };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(currentRuntimeCfg));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });

    await new Promise<void>((r) => mockProxy.listen(0, '127.0.0.1', () => r()));
    await new Promise<void>((r) => mockRuntime.listen(0, '127.0.0.1', () => r()));
    const proxyPort = (mockProxy.address() as { port: number }).port;
    const runtimePort = (mockRuntime.address() as { port: number }).port;

    const srv = await startDesktopServer({
      port: 0,
      host: '127.0.0.1',
      modelsDir: isolatedDir,
      settingsFile: path.join(isolatedDir, 'settings.json'),
      proxyUrl: `http://127.0.0.1:${proxyPort}`,
      runtimeUrl: `http://127.0.0.1:${runtimePort}`,
    });

    try {
      // 1. Validate themes, accents & uiScale persistence & bad theme rejection
      const badTheme = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ theme: 'invalid-theme' }),
      });
      assert.equal(badTheme.status, 400);

      for (const theme of ['dark', 'midnight', 'emerald', 'nord', 'contrast', 'light']) {
        const res = await fetch(`${srv.url}/api/desktop/settings`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ theme, accentColor: 'emerald', uiScale: 110 }),
        });
        assert.equal(res.status, 200);
        const body = (await res.json()) as { settings: { theme: string; accentColor: string; uiScale: number } };
        assert.equal(body.settings.theme, theme);
        assert.equal(body.settings.accentColor, 'emerald');
        assert.equal(body.settings.uiScale, 110);
      }

      // Verify uiMode ('simple' / 'advanced') & layoutConfig persistence + bounds rejection
      const initSettingsRes = await fetch(`${srv.url}/api/desktop/settings`);
      const initSettings = (await initSettingsRes.json()) as { settings: { uiMode: string; layoutConfig: unknown } };
      assert.equal(initSettings.settings.uiMode, 'simple');
      assert.equal(initSettings.settings.layoutConfig, null);

      const badUiModeRes = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ uiMode: 'invalid_mode' }),
      });
      assert.equal(badUiModeRes.status, 400);

      const oversizedLayoutRes = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ layoutConfig: { blob: 'x'.repeat(20000) } }),
      });
      assert.equal(oversizedLayoutRes.status, 400);

      const advLayout = {
        simple: { preset: 'focus', tabOrder: ['chat', 'models'], hiddenCards: [], wideCards: ['fm-quorum-studio-card'] },
        advanced: { preset: 'ops', tabOrder: ['benchmarks', 'settings'], hiddenCards: [], wideCards: ['dev-control-plane-card'] },
      };
      const advModeRes = await fetch(`${srv.url}/api/desktop/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ uiMode: 'advanced', layoutConfig: advLayout }),
      });
      assert.equal(advModeRes.status, 200);
      const advModeBody = (await advModeRes.json()) as {
        settings: { uiMode: string; layoutConfig: { simple?: { preset?: string }; advanced?: { preset?: string } } };
      };
      assert.equal(advModeBody.settings.uiMode, 'advanced');
      assert.equal(advModeBody.settings.layoutConfig?.simple?.preset, 'focus');
      assert.equal(advModeBody.settings.layoutConfig?.advanced?.preset, 'ops');

      // 2. Test all 4 modes x 4 tiers through POST /api/desktop/auto-configure & verify live sync
      for (const modelMode of ['standard_proxy', 'native_nexus', 'mamba_hybrid', 'fourth_mode']) {
        for (const qualityTier of ['low', 'medium', 'high', 'ultra']) {
          const autoRes = await fetch(`${srv.url}/api/desktop/auto-configure`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ modelMode, qualityTier, modelSizeB: 70, apply: true }),
          });
          assert.equal(autoRes.status, 200);
          const autoBody = (await autoRes.json()) as {
            ok: boolean;
            applied: boolean;
            matrix: unknown[];
            recommended: { modelMode: string; qualityTier: string };
            sync: { proxySynced: boolean; runtimeSynced: boolean };
          };
          assert.equal(autoBody.ok, true);
          assert.equal(autoBody.applied, true);
          assert.equal(autoBody.matrix.length, 16);
          assert.equal(autoBody.recommended.modelMode, modelMode);
          assert.equal(autoBody.recommended.qualityTier, qualityTier);
          assert.equal(autoBody.sync.proxySynced, true);
          assert.equal(autoBody.sync.runtimeSynced, true);
        }
      }

      assert.ok(proxyCalls.some((c) => c.method === 'POST' && c.url === '/nexus/config'));
      assert.ok(runtimeCalls.some((c) => c.method === 'POST' && c.url === '/v1/nexus/auto-configure'));
      assert.ok(runtimeCalls.some((c) => c.method === 'POST' && c.url === '/v1/nexus/runtime/config'));

      // 3. Test GET & POST /api/desktop/backend-config custom developer overrides
      const getBg = await fetch(`${srv.url}/api/desktop/backend-config`);
      assert.equal(getBg.status, 200);
      const getBgBody = (await getBg.json()) as {
        live: { proxyOnline: boolean; runtimeOnline: boolean };
        matrix: unknown[];
      };
      assert.equal(getBgBody.live.proxyOnline, true);
      assert.equal(getBgBody.live.runtimeOnline, true);
      assert.equal(getBgBody.matrix.length, 16);

      const postBg = await fetch(`${srv.url}/api/desktop/backend-config`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tokenBudget: 6144,
          workingMemoryMaxWords: 720,
          contextTokens: 16384,
          fourthModeConcurrencyM: 6,
          fourthModeSliceB: 1.5,
          zeroSkippingEnabled: true,
        }),
      });
      assert.equal(postBg.status, 200);
      const postBgBody = (await postBg.json()) as {
        ok: boolean;
        settings: {
          activeQualityTier: string;
          tokenBudget: number;
          contextTokens: number;
          fourthModeConcurrencyM: number;
        };
        sync: { proxySynced: boolean; runtimeSynced: boolean };
      };
      assert.equal(postBgBody.ok, true);
      assert.equal(postBgBody.settings.activeQualityTier, 'custom');
      assert.equal(postBgBody.settings.tokenBudget, 6144);
      assert.equal(postBgBody.settings.contextTokens, 16384);
      assert.equal(postBgBody.settings.fourthModeConcurrencyM, 6);
      assert.equal(postBgBody.sync.proxySynced, true);
      assert.equal(postBgBody.sync.runtimeSynced, true);

      // 4. Test N9/M9 /api/desktop/tune-for-device (rejects 600B @ 100 tok/s honestly & accepts feasible 0.5B)
      const impossibleTune = await fetch(`${srv.url}/api/desktop/tune-for-device`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          modelSizeB: 600,
          targetTps: 100,
          minContextTokens: 4096,
          maxRamBudgetMb: 4096,
          apply: true,
        }),
      });
      assert.equal(impossibleTune.status, 200);
      const impossibleBody = (await impossibleTune.json()) as {
        ok: boolean;
        applied: boolean;
        plan: { verdict: string; is_theoretical_roofline: boolean; bottlenecks: string[] };
      };
      assert.equal(impossibleBody.ok, true);
      assert.equal(impossibleBody.applied, false);
      assert.equal(impossibleBody.plan.verdict, 'NOT_FEASIBLE_ON_THIS_PROFILE');
      assert.equal(impossibleBody.plan.is_theoretical_roofline, true);
      assert.ok(impossibleBody.plan.bottlenecks.length > 0);

      const feasibleTune = await fetch(`${srv.url}/api/desktop/tune-for-device`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          modelSizeB: 0.5,
          targetTps: 5,
          minContextTokens: 2048,
          preferredMode: 'mamba_hybrid',
          apply: true,
        }),
      });
      assert.equal(feasibleTune.status, 200);
      const feasibleBody = (await feasibleTune.json()) as {
        ok: boolean;
        applied: boolean;
        plan: { verdict: string; recommended: { feasible: boolean } | null };
      };
      assert.equal(feasibleBody.ok, true);
      assert.equal(feasibleBody.applied, true);
      assert.equal(feasibleBody.plan.verdict, 'FEASIBLE');

      // 5. Test POST /api/desktop/backend-config/reset propagates to proxy & runtime reset endpoints
      const resetRes = await fetch(`${srv.url}/api/desktop/backend-config/reset`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(resetRes.status, 200);
      const resetBody = (await resetRes.json()) as {
        ok: boolean;
        reset: boolean;
        settings: { tokenBudget: number; episodicRecallBudgetTokens: number };
        sync: { proxyReset: boolean; runtimeReset: boolean };
      };
      assert.equal(resetBody.ok, true);
      assert.equal(resetBody.reset, true);
      assert.equal(resetBody.settings.tokenBudget, 2048);
      assert.equal(resetBody.settings.episodicRecallBudgetTokens, 256);
      assert.equal(resetBody.sync.proxyReset, true);
      assert.equal(resetBody.sync.runtimeReset, true);
      assert.ok(proxyCalls.some((c) => c.method === 'POST' && c.url === '/nexus/config/reset'));
      assert.ok(runtimeCalls.some((c) => c.method === 'POST' && c.url === '/v1/nexus/runtime/config/reset'));
    } finally {
      await srv.close();
      await new Promise<void>((r) => mockProxy.close(() => r()));
      await new Promise<void>((r) => mockRuntime.close(() => r()));
      fs.rmSync(isolatedDir, { recursive: true, force: true });
    }
  });
});

describe('Multi-Runtime MCP Toolkits, Public Registry & Custom Quorums', () => {
  it('supports public registry browsing, secret-scrubbed generation, shell-injection blocking, stdio JSON-RPC probing, SSRF guard, and custom quorum deliberation', async () => {
    const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-toolkits-quorums-'));
    const dataDir = path.join(isolatedDir, 'data');
    const modelsDir = path.join(isolatedDir, 'models');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(modelsDir, { recursive: true });

    // Write a tiny newline-delimited JSON-RPC stdio MCP server fixture using Node.js.
    const fixtureScript = path.join(isolatedDir, 'mock-mcp-stdio.mjs');
    fs.writeFileSync(
      fixtureScript,
      `import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try { req = JSON.parse(trimmed); } catch { return; }
  if (req.id === 1 && req.method === 'initialize') {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-03-26', capabilities: { tools: {} } } }) + '\\n');
  } else if (req.id === 2 && req.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      result: {
        tools: [
          { name: 'fixture_inspect_repo', description: 'Inspect local repository safely' },
          { name: 'fixture_search_symbols', description: 'Search AST symbols' }
        ]
      }
    }) + '\\n');
  }
});
`,
      'utf8'
    );

    const mockProxy = await startMockBackend((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, status: 'ok' }));
    });
    const mockRuntime = await startMockBackend((_req, res) => {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'offline-test' }));
    });
    const mockOllama = await startMockBackend((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ models: [] }));
    });

    const srv = await startDesktopServer({
      host: '127.0.0.1',
      port: 0,
      proxyUrl: mockProxy.url,
      runtimeUrl: mockRuntime.url,
      ollamaUrl: mockOllama.url,
      modelsDir,
      dataDir,
    });

    try {
      // 1. Public catalog loads 20+ popular MCP toolkits across runtimes (npx, uvx, npm, python, docker, binary).
      const pubRes = await fetch(`${srv.url}/api/desktop/mcp/public-catalog`);
      assert.equal(pubRes.status, 200);
      const pubBody = (await pubRes.json()) as {
        ok: boolean;
        count: number;
        runtimeSummary: Record<string, boolean>;
        toolkits: Array<{ id: string; runtime: string }>;
      };
      assert.equal(pubBody.ok, true);
      assert.ok(pubBody.count >= 20, `expected >= 20 public toolkits, got ${pubBody.count}`);
      assert.equal(typeof pubBody.runtimeSummary['node'], 'boolean');
      assert.equal(typeof pubBody.runtimeSummary['docker'], 'boolean');
      assert.ok(pubBody.toolkits.some((t) => t.runtime === 'npx'));
      assert.ok(pubBody.toolkits.some((t) => t.runtime === 'uvx'));
      assert.ok(pubBody.toolkits.some((t) => t.runtime === 'docker'));
      assert.ok(pubBody.toolkits.some((t) => t.runtime === 'binary'));

      // 2. Shell metacharacters must be rejected (`CWE-78`).
      const evilRes = await fetch(`${srv.url}/api/desktop/mcp/toolkits`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: 'evil-toolkit',
          name: 'Evil Toolkit',
          runtime: 'npx',
          command: 'npx; rm -rf /',
          args: ['-y', '@acme/mcp'],
          default_side_effect_level: 'readonly',
        }),
      });
      assert.equal(evilRes.status, 400);

      // 3. Add a custom Node stdio toolkit carrying a secret env value & verify public registry export strips env values.
      const secretVal = 'ghp_SecretToken9999999999';
      const addRes = await fetch(`${srv.url}/api/desktop/mcp/toolkits`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: 'fixture-node-mcp',
          name: 'Fixture Node MCP Server',
          runtime: 'node',
          command: process.execPath,
          args: [fixtureScript],
          env: { API_TOKEN: secretVal },
          default_side_effect_level: 'readonly',
          description: 'Fixture MCP server over stdio JSON-RPC',
        }),
      });
      assert.equal(addRes.status, 200);
      const addBody = (await addRes.json()) as {
        ok: boolean;
        count: number;
        toolkit: { id: string; runtime: string };
        gatewayExport: {
          NEXUS_MCP_SERVERS: Array<{ name: string }>;
          mcpServers: Record<string, { env?: Record<string, string> }>;
        };
      };
      assert.equal(addBody.ok, true);
      assert.equal(addBody.toolkit.id, 'fixture-node-mcp');
      assert.equal(addBody.gatewayExport.NEXUS_MCP_SERVERS[0]?.name, 'fixture-node-mcp');
      assert.equal(addBody.gatewayExport.mcpServers['fixture-node-mcp']?.env?.['API_TOKEN'], '<SET_API_TOKEN_IN_ENV>');

      const listRes = await fetch(`${srv.url}/api/desktop/mcp/toolkits`);
      assert.equal(listRes.status, 200);
      const listBody = (await listRes.json()) as { ok: boolean; count: number; toolkits: Array<{ id: string }> };
      assert.equal(listBody.ok, true);
      assert.equal(listBody.count, 1);
      assert.equal(listBody.toolkits[0]?.id, 'fixture-node-mcp');

      // Generate public registry JSON & ensure secret env values are completely scrubbed.
      const genRes = await fetch(`${srv.url}/api/desktop/mcp/public-catalog/generate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(genRes.status, 200);
      const genBody = (await genRes.json()) as { ok: boolean; customCount: number; jsonText: string };
      assert.equal(genBody.ok, true);
      assert.equal(genBody.customCount, 1);
      assert.equal(genBody.jsonText.includes(secretVal), false);
      assert.equal(genBody.jsonText.includes('fixture-node-mcp'), true);

      // 4. Probe the live stdio MCP fixture server (initialize + tools/list).
      const probeRes = await fetch(`${srv.url}/api/desktop/mcp/toolkits/probe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: 'fixture-node-mcp' }),
      });
      assert.equal(probeRes.status, 200);
      const probeBody = (await probeRes.json()) as {
        ok: boolean;
        probe: { ok: boolean; protocol_version?: string; discovered_tools: Array<{ name: string }> };
      };
      assert.equal(probeBody.ok, true);
      assert.equal(probeBody.probe.ok, true);
      assert.equal(probeBody.probe.protocol_version, '2025-03-26');
      assert.ok(probeBody.probe.discovered_tools.some((t) => t.name === 'fixture_inspect_repo'));

      // 5. Delete custom toolkit cleanly.
      const delRes = await fetch(`${srv.url}/api/desktop/mcp/toolkits?id=fixture-node-mcp`, {
        method: 'DELETE',
      });
      assert.equal(delRes.status, 200);
      const delBody = (await delRes.json()) as { ok: boolean; deleted: string; count: number };
      assert.equal(delBody.deleted, 'fixture-node-mcp');
      assert.equal(delBody.count, 0);

      // 6. SSRF guard on GitHub raw sync rejects malformed repo/branch attempts (`CWE-918`).
      await assert.rejects(
        () => syncRegistryFromGitHubRaw('mcp-toolkits', dataDir, 'http://169.254.169.254/latest', 'main'),
        /invalid GitHub repository slug/i
      );
      await assert.rejects(
        () => syncRegistryFromGitHubRaw('mcp-toolkits', dataDir, 'Shatoshinakamoto/nexus-engine', 'main/../../etc/passwd'),
        /invalid GitHub branch/i
      );

      // 7. Custom & Community Quorums CRUD + offline deliberation + built-in protection.
      const qListRes = await fetch(`${srv.url}/api/desktop/quorums`);
      assert.equal(qListRes.status, 200);
      const qListBody = (await qListRes.json()) as {
        ok: boolean;
        count: number;
        quorums: Array<{ id: string; is_builtin: boolean }>;
      };
      assert.equal(qListBody.ok, true);
      assert.ok(qListBody.count >= 8);
      assert.ok(qListBody.quorums.some((q) => q.id === 'red_blue_verifier_judge' && q.is_builtin));

      const createQRes = await fetch(`${srv.url}/api/desktop/quorums`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: 'studio_sec_council',
          name: 'Studio Security Council',
          author: 'test-operator',
          version: '1.0.0',
          description: '3-seat security review council with arbiter veto',
          voting_rule: 'arbiter_veto',
          pass_threshold: 0.72,
          min_concurrency_m: 3,
          default_slice_size_b: 7.0,
          tags: ['security', 'custom'],
          members: [
            { id: 'm1', role_name: 'Red Prober', archetype: 'adversarial', slice_size_b_hint: 7, weight: 1.0, has_veto: false, temperature_bias: 0.25, instructions: 'Audit input sanitization' },
            { id: 'm2', role_name: 'Patch Builder', archetype: 'architect', slice_size_b_hint: 7, weight: 1.2, has_veto: false, temperature_bias: 0.15, instructions: 'Design minimal fix' },
            { id: 'm3', role_name: 'CISO Gate', archetype: 'verifier', slice_size_b_hint: 7, weight: 1.5, has_veto: true, temperature_bias: 0.05, instructions: 'Veto unsafe fixes' },
          ],
        }),
      });
      assert.equal(createQRes.status, 200);
      const createQBody = (await createQRes.json()) as { ok: boolean; quorum: { id: string; members: unknown[] } };
      assert.equal(createQBody.ok, true);
      assert.equal(createQBody.quorum.id, 'studio_sec_council');
      assert.equal(createQBody.quorum.members.length, 3);

      // Evaluate with veto member low score -> rejected by veto.
      const vetoFailRes = await fetch(`${srv.url}/api/desktop/quorums/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          quorum_id: 'studio_sec_council',
          prompt: 'Verify gateway sanitizer rule',
          candidate_scores: { m1: 0.92, m2: 0.91, m3: 0.35 },
        }),
      });
      assert.equal(vetoFailRes.status, 200);
      const vetoFailBody = (await vetoFailRes.json()) as {
        ok: boolean;
        report: { approved: boolean; veto_triggered_by: string | null; receipt_id: string };
      };
      assert.equal(vetoFailBody.ok, true);
      assert.equal(vetoFailBody.report.approved, false);
      assert.equal(vetoFailBody.report.veto_triggered_by, 'm3');
      assert.match(vetoFailBody.report.receipt_id, /^nxquorum_/);

      // Evaluate with high scores -> passed.
      const vetoPassRes = await fetch(`${srv.url}/api/desktop/quorums/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          quorum_id: 'studio_sec_council',
          prompt: 'Verify gateway sanitizer rule',
          candidate_scores: { m1: 0.85, m2: 0.9, m3: 0.88 },
        }),
      });
      assert.equal(vetoPassRes.status, 200);
      const vetoPassBody = (await vetoPassRes.json()) as { ok: boolean; report: { approved: boolean; veto_triggered_by: string | null } };
      assert.equal(vetoPassBody.report.approved, true);
      assert.equal(vetoPassBody.report.veto_triggered_by, null);

      // Enriched metadata checks on GET /api/desktop/quorums.
      const qListBody2Res = await fetch(`${srv.url}/api/desktop/quorums`);
      const qListBody2 = (await qListBody2Res.json()) as {
        ok: boolean;
        counts: { total: number; builtin: number; community: number; custom: number };
        tags: string[];
        ghStatus: { installed: boolean; authenticated: boolean };
        quorums: Array<{ id: string; estimated_active_ram_mb: number; host_fit: boolean }>;
      };
      assert.equal(qListBody2.ok, true);
      assert.ok(qListBody2.counts.total >= 8);
      assert.ok(Array.isArray(qListBody2.tags) && qListBody2.tags.length > 0);
      assert.equal(typeof qListBody2.ghStatus.installed, 'boolean');
      assert.ok(qListBody2.quorums.every((q) => typeof q.estimated_active_ram_mb === 'number' && typeof q.host_fit === 'boolean'));

      // 8. Community Quorum Publish -> portable .nxquorum.json bundle + CWE-798 secret guard.
      const pubQRes = await fetch(`${srv.url}/api/desktop/quorums/publish`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          quorum_id: 'studio_sec_council',
          authorHandle: '@community-tester',
          notes: 'Hardened CISO veto council ready for community hub',
          targetRepo: 'Shatoshinakamoto/nexus-engine',
          targetBranch: 'main',
        }),
      });
      assert.equal(pubQRes.status, 200);
      const pubQBody = (await pubQRes.json()) as {
        ok: boolean;
        kind: string;
        sha256: string;
        bundleJson: string;
        submissionMarkdown: string;
        githubIssueUrl: string;
        githubForkEditUrl: string;
      };
      assert.equal(pubQBody.ok, true);
      assert.equal(pubQBody.kind, 'quorum');
      assert.match(pubQBody.sha256, /^[a-f0-9]{64}$/);
      assert.ok(pubQBody.githubIssueUrl.startsWith('https://github.com/Shatoshinakamoto/nexus-engine/issues/new?'));
      assert.ok(pubQBody.submissionMarkdown.includes('@community-tester'));
      const parsedQBundle = JSON.parse(pubQBody.bundleJson) as { kind: string; verification_receipt_id: string };
      assert.equal(parsedQBundle.kind, 'nexus-community-quorum-bundle');
      assert.match(parsedQBundle.verification_receipt_id, /^nxquorum_/);

      // Secret leak in publish notes must fail closed (CWE-798).
      const leakQRes = await fetch(`${srv.url}/api/desktop/quorums/publish`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          quorum_id: 'studio_sec_council',
          notes: `oops ${'ghp'}_${'1234567890abcdef1234567890abcdef1234'} leaked`,
        }),
      });
      assert.equal(leakQRes.status, 400);

      // Import a community .nxquorum.json bundle & block secrets inside instructions.
      const importBadRes = await fetch(`${srv.url}/api/desktop/quorums/import`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          payload: {
            kind: 'nexus-community-quorum-bundle',
            quorum: {
              id: 'bad_secret_quorum',
              name: 'Bad Quorum',
              voting_rule: 'majority',
              members: [{ id: 's1', role_name: 'Bad', instructions: `use ${'sk'}-${'1234567890abcdef1234567890abcdef'}` }],
            },
          },
        }),
      });
      assert.equal(importBadRes.status, 400);

      const bundleObj = JSON.parse(pubQBody.bundleJson) as { quorum: Record<string, unknown> };
      bundleObj.quorum['id'] = 'imported_community_triad';
      const importGoodRes = await fetch(`${srv.url}/api/desktop/quorums/import`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload: bundleObj }),
      });
      assert.equal(importGoodRes.status, 200);
      const importGoodBody = (await importGoodRes.json()) as { ok: boolean; count: number; imported: Array<{ id: string }> };
      assert.equal(importGoodBody.ok, true);
      assert.equal(importGoodBody.count, 1);
      assert.equal(importGoodBody.imported[0]?.id, 'imported_community_triad');

      // 9. Public MCP Toolkit import + secret-scrubbed publish.
      const pubTkRes = await fetch(`${srv.url}/api/desktop/mcp/toolkits/publish`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          authorHandle: '@mcp-author',
          toolkit: {
            id: 'community_uvx_ripgrep',
            name: 'Community Ripgrep MCP',
            runtime: 'uvx',
            command: 'uvx',
            args: ['mcp-ripgrep'],
            default_side_effect_level: 'readonly',
            env: { SECRET_API_KEY: 'super-secret-value-never-exported' },
          },
        }),
      });
      assert.equal(pubTkRes.status, 200);
      const pubTkBody = (await pubTkRes.json()) as {
        ok: boolean;
        kind: string;
        bundleJson: string;
        githubIssueUrl: string;
      };
      assert.equal(pubTkBody.ok, true);
      assert.equal(pubTkBody.kind, 'toolkit');
      assert.ok(pubTkBody.githubIssueUrl.startsWith('https://github.com/Shatoshinakamoto/nexus-engine/issues/new?'));
      assert.ok(!pubTkBody.bundleJson.includes('super-secret-value-never-exported'));

      const importTkRes = await fetch(`${srv.url}/api/desktop/mcp/toolkits/import`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload: JSON.parse(pubTkBody.bundleJson) }),
      });
      assert.equal(importTkRes.status, 200);
      const importTkBody = (await importTkRes.json()) as { ok: boolean; count: number; imported: Array<{ id: string }> };
      assert.equal(importTkBody.ok, true);
      assert.equal(importTkBody.imported[0]?.id, 'community_uvx_ripgrep');

      // 10. Isolated local registry staging via generate-registry.mjs --merge && --check.
      const stageTmp = fs.mkdtempSync(path.join(isolatedDir, 'stage-repo-'));
      fs.mkdirSync(path.join(stageTmp, 'scripts'), { recursive: true });
      fs.mkdirSync(path.join(stageTmp, 'registry'), { recursive: true });
      const repoRoot = path.resolve(process.cwd(), '../..');
      fs.copyFileSync(path.join(repoRoot, 'scripts', 'generate-registry.mjs'), path.join(stageTmp, 'scripts', 'generate-registry.mjs'));
      fs.copyFileSync(path.join(repoRoot, 'registry', 'mcp-toolkits.json'), path.join(stageTmp, 'registry', 'mcp-toolkits.json'));
      fs.copyFileSync(path.join(repoRoot, 'registry', 'community-quorums.json'), path.join(stageTmp, 'registry', 'community-quorums.json'));
      fs.copyFileSync(path.join(repoRoot, 'registry', 'README.md'), path.join(stageTmp, 'registry', 'README.md'));

      const stagedQ = prepareQuorumPublishPackage({
        quorum: bundleObj.quorum,
        authorHandle: '@stage-tester',
        stageToRepo: true,
        repoRoot,
        dataDir,
        publishRepoRootOverride: stageTmp,
      });
      assert.equal(stagedQ['stagedToRepo'], true);
      assert.equal(stagedQ['stageError'], null);
      const mergedQuorumsJson = JSON.parse(fs.readFileSync(path.join(stageTmp, 'registry', 'community-quorums.json'), 'utf8')) as {
        quorums: Array<{ id: string }>;
      };
      assert.ok(mergedQuorumsJson.quorums.some((q) => q.id === 'imported_community_triad'));

      const stagedTk = prepareToolkitPublishPackage({
        toolkit: (JSON.parse(pubTkBody.bundleJson) as { toolkit: Record<string, unknown> }).toolkit,
        authorHandle: '@stage-tester',
        stageToRepo: true,
        repoRoot,
        dataDir,
        publishRepoRootOverride: stageTmp,
      });
      assert.equal(stagedTk['stagedToRepo'], true);
      const mergedTkJson = JSON.parse(fs.readFileSync(path.join(stageTmp, 'registry', 'mcp-toolkits.json'), 'utf8')) as {
        toolkits: Array<{ id: string }>;
      };
      assert.ok(mergedTkJson.toolkits.some((t) => t.id === 'community_uvx_ripgrep'));

      // Refuse deleting built-in core quorum.
      const delBuiltinRes = await fetch(`${srv.url}/api/desktop/quorums?id=red_blue_verifier_judge`, {
        method: 'DELETE',
      });
      assert.equal(delBuiltinRes.status, 400);

      // Delete custom quorums cleanly.
      const delCustomQRes = await fetch(`${srv.url}/api/desktop/quorums?id=studio_sec_council`, {
        method: 'DELETE',
      });
      assert.equal(delCustomQRes.status, 200);
      const delCustomQBody = (await delCustomQRes.json()) as { ok: boolean; deleted: string };
      assert.equal(delCustomQBody.deleted, 'studio_sec_council');
      await fetch(`${srv.url}/api/desktop/quorums?id=imported_community_triad`, { method: 'DELETE' });
    } finally {
      await srv.close();
      await Promise.all([mockProxy.close(), mockRuntime.close(), mockOllama.close()]);
      fs.rmSync(isolatedDir, { recursive: true, force: true });
    }
  });
});

describe('Autonomous 1B-Token Governor, P2P Audit Sweep & Unified Model UI', () => {
  it('supports target CPU/GPU/RAM governor, 1B-token Mamba spatial partitioning, policy pool randomization, P2P SSRF validation, and updated UI DOM', async () => {
    const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-gov-test-'));
    const dataDir = path.join(isolatedDir, 'data');
    const modelsDir = path.join(isolatedDir, 'models');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(modelsDir, { recursive: true });
    const mockProxy = await startMockBackend((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
    });
    const mockRuntime = await startMockBackend((_req, res) => {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'offline-test' }));
    });
    const mockOllama = await startMockBackend((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ models: [] }));
    });

    const srv = await startDesktopServer({
      host: '127.0.0.1',
      port: 0,
      proxyUrl: mockProxy.url,
      runtimeUrl: mockRuntime.url,
      ollamaUrl: mockOllama.url,
      dataDir,
      modelsDir,
    });

    try {
      // 1. Save Autonomous Governor config with 1B context & 5 policies (offline deterministic fallback).
      const saveCfgRes = await fetch(`${srv.url}/api/desktop/governor/config`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: true,
          model_id: 'nexus-universal-600b',
          total_model_b: 600,
          target_cpu_pct: 70,
          target_gpu_pct: 75,
          target_ram_mb: 800,
          project_context_tokens: 1_000_000_000,
          mamba_spatial_graph_enabled: true,
          overload_auto_trigger: true,
          anti_hallucination_guard: true,
          allowed_policies: [
            'random_uniform',
            'random_weighted_hotspot',
            'random_stratified_bucket',
            'random_paired_antithetic',
            'incremental_round_robin',
          ],
        }),
      });
      assert.equal(saveCfgRes.status, 200);

      // 2. Reject SSRF metadata/credential URLs when registering P2P peers (CWE-918).
      const badPeerRes = await fetch(`${srv.url}/api/desktop/sweep/peers`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          peer_id: 'evil-peer',
          endpoint_url: 'http://169.254.169.254/latest/meta-data',
          trust_tier: 'public',
        }),
      });
      assert.equal(badPeerRes.status, 400);

      for (const p of [
        { peer_id: 'peer-coord', endpoint_url: 'http://127.0.0.1:11436', trust_tier: 'private', slice_size_b: 1.0, concurrency_m: 4 },
        { peer_id: 'peer-teammate', endpoint_url: 'https://teammate.lan:8443', trust_tier: 'trusted', slice_size_b: 1.0, concurrency_m: 4 },
      ]) {
        const addPeerRes = await fetch(`${srv.url}/api/desktop/sweep/peers`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(p),
        });
        assert.equal(addPeerRes.status, 200);
      }

      // 3. Evaluate overload & verify bounded active RAM + 1B context Mamba partitioning + policy selection.
      const evalRes = await fetch(`${srv.url}/api/desktop/governor/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          observed_cpu_pct: 94,
          observed_gpu_pct: 91,
          observed_ram_mb: 1200,
          active_context_tokens: 1_000_000_000,
          model_growth_delta_b: 50,
          turn_nonce: 5,
        }),
      });
      assert.equal(evalRes.status, 200);
      const evalBody = (await evalRes.json()) as {
        ok: boolean;
        decision: {
          overload_detected: boolean;
          context_tokens_requested: number;
          context_window_partitions: number;
          mamba_spatial_graph_active: boolean;
          mamba_spatial_state_mb: number;
          p2p_peer_offload_active: boolean;
          selected_policy: string;
          effective_allocation: { total_active_ram_mb: number };
          receipt_id: string;
        };
      };
      assert.equal(evalBody.ok, true);
      assert.equal(evalBody.decision.overload_detected, true);
      assert.equal(evalBody.decision.context_tokens_requested, 1_000_000_000);
      assert.ok(evalBody.decision.context_window_partitions >= 7600);
      assert.equal(evalBody.decision.mamba_spatial_graph_active, true);
      assert.ok(evalBody.decision.mamba_spatial_state_mb < 256);
      assert.ok(evalBody.decision.effective_allocation.total_active_ram_mb <= 800);
      assert.equal(evalBody.decision.p2p_peer_offload_active, true);
      assert.ok(evalBody.decision.receipt_id.startsWith('nxbal_'));

      // 4. Plan collaborative P2P Full Audit Sweep and verify 2x speedup.
      const planRes = await fetch(`${srv.url}/api/desktop/sweep/plan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ total_model_b: 600, context_tokens: 1_000_000_000, unit_quantum_b: 1.0 }),
      });
      assert.equal(planRes.status, 200);
      const planBody = (await planRes.json()) as { online_peers_count: number; speedup_factor: number };
      assert.equal(planBody.online_peers_count, 2);
      assert.equal(planBody.speedup_factor, 2);

      // 5. Verify HTML & Knowledge Wiki / API catalog include new unified & governor surfaces.
      const htmlRes = await fetch(`${srv.url}/`);
      const html = await htmlRes.text();
      assert.ok(html.includes('id="fm-governor-card"'));
      assert.ok(html.includes('id="fm-p2p-sweep-card"'));
      assert.ok(html.includes('Sliced Execution &amp; P2P Swarm'));
      assert.ok(html.includes('id="btn-format-verify-selfcheck"'));

      const wikiRes = await fetch(`${srv.url}/api/desktop/wiki`);
      const wiki = (await wikiRes.json()) as { articles: Array<{ id: string }>; tutorials: Array<{ id: string }> };
      assert.ok(wiki.articles.some((a) => a.id === 'autonomous-1b-context-slicer'));
      assert.ok(wiki.articles.some((a) => a.id === 'unified-nxm-and-p2p-orchestration'));
      assert.ok(wiki.tutorials.some((t) => t.id === 'tut-12-autonomous-governor-policy-pool'));
      assert.ok(wiki.tutorials.some((t) => t.id === 'tut-13-p2p-audit-sweep-network'));

      // 6. Path traversal rejection on /api/desktop/format/verify (CWE-22).
      const badFmtRes = await fetch(`${srv.url}/api/desktop/format/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ model: '../secret.nxm' }),
      });
      assert.equal(badFmtRes.status, 400);
    } finally {
      await srv.close();
      await Promise.all([mockProxy.close(), mockRuntime.close(), mockOllama.close()]);
      fs.rmSync(isolatedDir, { recursive: true, force: true });
    }
  });
});




