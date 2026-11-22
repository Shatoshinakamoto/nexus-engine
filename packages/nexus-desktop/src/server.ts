// =============================================================================
// File: packages/nexus-desktop/src/server.ts
// Purpose: Loopback-only NexusEngineLLM Desktop Studio HTTP server, static UI
//          host, SSRF-guarded local reverse proxy (with SSE streaming), model
//          aggregator, safe `.nexus` converter bridge, and benchmark runner
//          endpoint (Feature F-27).
// Inputs/Outputs: Accepts loopback HTTP requests on `127.0.0.1:11438` (default)
//                 and returns static Studio assets, JSON telemetry, or streamed
//                 proxied responses from local NEXUS/Ollama services.
// Trust Boundaries: Browser UI <-> Loopback Studio Server <-> Local Backends
//                   (`nexus-proxy`, `nexus-runtime`, `ollama`) & Local CLIs.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection): Loopback-only bind validation.
//   - OWASP ASVS L2 V14.4: Strict CSP, `X-Content-Type-Options: nosniff`, and
//     `X-Frame-Options: DENY` headers on every HTTP response.
//   - CWE-918 (SSRF): Local reverse proxy forwards strictly to pre-validated
//     loopback URLs (`127.0.0.1`, `localhost`, `::1`) without redirect follow.
//   - CWE-22 (Path Traversal): Raw URL traversal rejection + canonical
//     `realpathSync` containment checks for static assets and `.nexus` files.
//   - CWE-78 / CWE-88 (Command & Argument Injection): CLI execution uses
//     `execFile` with `shell: false`, strict allow-lists, and flag guards.
//   - CWE-400 (Resource Exhaustion): Request body size limits and timeouts.
// Dependencies: Node.js built-ins only (`node:http`, `node:https`, `node:fs`,
//               `node:path`, `node:os`, `node:child_process`, `node:url`).
// =============================================================================

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile, spawn, type ChildProcess, type ExecFileException } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { detectHardwareProfile } from './hardware.js';
import { getDeveloperApiCatalog, getStudioWikiData } from './knowledge.js';
import type {
  BenchmarkMode,
  BenchmarkRequest,
  BenchmarkRunResponse,
  ConvertRequest,
  ConvertResponse,
  DesktopHealthResponse,
  DesktopServerOptions,
  DesktopSettings,
  DiagnosticsExportResponse,
  DiscoveredModel,
  ManagedServiceName,
  ManagedServiceStatus,
  ModelSourceKind,
  ModelsResponse,
  ProfilePresetName,
  QuantPolicy,
  ResolvedDesktopConfig,
  ServiceControlAction,
  ServiceControlRequest,
  ServiceProbeResult,
  ServicesStatusResponse,
  StudioTheme,
} from './types.js';

const execFileAsync = promisify(execFile);

const PACKAGE_VERSION = '0.1.0';
const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 11438;
const DEFAULT_PROXY_URL = 'http://127.0.0.1:11435';
const DEFAULT_RUNTIME_URL = 'http://127.0.0.1:11436';
const DEFAULT_OLLAMA_URL = 'http://127.0.0.1:11434';
const DEFAULT_PROBE_TIMEOUT_MS = 2500;
const DEFAULT_MAX_BODY_BYTES = 16 * 1024 * 1024; // 16 MiB (supports vision uploads)

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const ALLOWED_QUANT_POLICIES = new Set<QuantPolicy>([
  'ternary-hybrid',
  'ternary-all',
  'q8_0',
  'q4_0',
  'f16',
]);
const ALLOWED_SOURCE_KINDS = new Set<ModelSourceKind>([
  'auto',
  'ollama',
  'gguf',
  'safetensors',
  'mamba',
]);
const ALLOWED_GROUP_SIZES = new Set<number>([32, 64, 128, 256]);
const ALLOWED_BENCHMARK_MODES = new Set<BenchmarkMode>(['mock', 'live']);

// SECURITY: Strict Content-Security-Policy prevents inline script execution
// and external script/connect exfiltration (CWE-79, OWASP ASVS L2 V14.4).
export const STRICT_CSP_HEADER =
  "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'";

const STATIC_MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

const CURRENT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_PACKAGE_ROOT = path.resolve(CURRENT_DIR, '..');
const DEFAULT_REPO_ROOT = path.resolve(DEFAULT_PACKAGE_ROOT, '..', '..');

/**
 * Validates that a bind host is strictly a loopback address.
 *
 * @param host Candidate IP or hostname string.
 * @returns Normalized loopback host string.
 * @throws Error if host is non-loopback (e.g., `0.0.0.0` or external IP).
 *
 * Security: Enforces loopback-only binding (`NIST SP 800-53 SC-7`, `CWE-918`).
 */
export function validateLoopbackHost(host: string): string {
  const normalized = host.trim().toLowerCase();
  // SECURITY: Reject wildcard (0.0.0.0 / ::) or remote interfaces (NIST SC-7).
  if (normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '::1') {
    return normalized;
  }
  throw new Error(
    `Security violation (NIST SC-7): desktop server host must be a loopback address (127.0.0.1, localhost, or ::1); received '${host}'`
  );
}

/**
 * Validates that an upstream service URL strictly targets a loopback endpoint.
 *
 * @param rawUrl Candidate upstream URL string.
 * @param label Human-readable service name for diagnostics.
 * @returns Validated `URL` instance with trailing slash normalized away.
 * @throws Error if URL is malformed, uses non-HTTP(S) scheme, contains
 *               embedded credentials, or resolves to a non-loopback host.
 *
 * Security: Defends against Server-Side Request Forgery (`CWE-918`, `OWASP ASVS V5.1`).
 */
export function validateLoopbackUrl(rawUrl: string, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL for ${label}: '${rawUrl}'`);
  }

  // SECURITY: Restrict protocol to HTTP/HTTPS only (CWE-918).
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(
      `Security violation (CWE-918): ${label} must use http: or https: protocol; received '${parsed.protocol}'`
    );
  }

  // SECURITY: Reject embedded credentials in URLs (CWE-522 / CWE-918).
  if (parsed.username || parsed.password) {
    throw new Error(
      `Security violation (CWE-918): ${label} URL must not contain embedded credentials`
    );
  }

  const hostLower = parsed.hostname.toLowerCase();
  // SECURITY: Strict loopback host allow-list prevents SSRF to metadata or LAN hosts (CWE-918).
  if (!ALLOWED_LOOPBACK_HOSTS.has(hostLower)) {
    throw new Error(
      `Security violation (CWE-918): ${label} must target a loopback host (127.0.0.1, localhost, ::1); received '${parsed.hostname}'`
    );
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error(`Invalid port in ${label} URL: '${parsed.port}'`);
    }
  }

  return parsed;
}

/**
 * Resolves and validates complete server configuration from options and defaults.
 *
 * @param options Partial caller-supplied `DesktopServerOptions`.
 * @returns Validated `ResolvedDesktopConfig`.
 * @throws Error on invalid host, port, or non-loopback upstream URL.
 *
 * Security: Fails closed before any socket or filesystem access (`NIST SC-7`, `CWE-918`).
 */
export function resolveDesktopConfig(options: DesktopServerOptions = {}): ResolvedDesktopConfig {
  const host = validateLoopbackHost(options.host ?? DEFAULT_HOST);
  const port = options.port ?? DEFAULT_PORT;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid desktop server port: ${String(port)} (expected 0..65535)`);
  }

  const repoRoot = path.resolve(options.repoRoot ?? DEFAULT_REPO_ROOT);
  const publicDir = path.resolve(options.publicDir ?? path.join(DEFAULT_PACKAGE_ROOT, 'public'));
  const homeDir = os.homedir();
  const defaultDataDir = homeDir ? path.join(homeDir, '.nexus-studio') : path.join(repoRoot, '.nexus-studio');
  const dataDir = path.resolve(options.dataDir ?? defaultDataDir);
  const settingsFile = path.join(dataDir, 'studio-settings.json');

  let persisted: Partial<DesktopSettings> = {};
  try {
    if (fs.existsSync(settingsFile)) {
      const raw = JSON.parse(fs.readFileSync(settingsFile, 'utf8')) as Record<string, unknown>;
      if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
        persisted = raw as Partial<DesktopSettings>;
      }
    }
  } catch {
    persisted = {};
  }

  const resolvePersistedLoopback = (optVal: string | undefined, savedVal: unknown, fallback: string, label: string): URL => {
    if (optVal !== undefined) {
      return validateLoopbackUrl(optVal, label);
    }
    if (typeof savedVal === 'string' && savedVal.trim().length > 0) {
      try {
        return validateLoopbackUrl(savedVal.trim(), label);
      } catch {
        // Ignore corrupted/non-loopback persisted value safely and fall back to default.
      }
    }
    return validateLoopbackUrl(fallback, label);
  };

  const proxyUrl = resolvePersistedLoopback(options.proxyUrl, persisted.proxyUrl, DEFAULT_PROXY_URL, 'proxyUrl');
  const runtimeUrl = resolvePersistedLoopback(options.runtimeUrl, persisted.runtimeUrl, DEFAULT_RUNTIME_URL, 'runtimeUrl');
  const ollamaUrl = resolvePersistedLoopback(options.ollamaUrl, persisted.ollamaUrl, DEFAULT_OLLAMA_URL, 'ollamaUrl');

  let modelsDir = path.resolve(options.modelsDir ?? path.join(repoRoot, 'models'));
  if (
    options.modelsDir === undefined &&
    typeof persisted.modelsDir === 'string' &&
    persisted.modelsDir.trim().length > 0 &&
    !persisted.modelsDir.includes('..') &&
    !/[\0\r\n]/.test(persisted.modelsDir)
  ) {
    modelsDir = path.resolve(persisted.modelsDir.trim());
  }

  const probeTimeoutMs = options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  if (!Number.isFinite(probeTimeoutMs) || probeTimeoutMs < 100 || probeTimeoutMs > 30_000) {
    throw new Error(`Invalid probeTimeoutMs: ${String(probeTimeoutMs)}`);
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isFinite(maxBodyBytes) || maxBodyBytes < 1024 || maxBodyBytes > 64 * 1024 * 1024) {
    throw new Error(`Invalid maxBodyBytes: ${String(maxBodyBytes)}`);
  }

  return {
    host,
    port,
    proxyUrl,
    runtimeUrl,
    ollamaUrl,
    modelsDir,
    publicDir,
    repoRoot,
    probeTimeoutMs,
    maxBodyBytes,
    dataDir,
    settingsFile,
  };
}

/**
 * Applies mandatory OWASP ASVS L2 security headers to every HTTP response.
 *
 * @param res Node `http.ServerResponse`.
 *
 * Security: Enforces strict CSP, MIME sniffing protection, clickjacking defense,
 * and privacy headers (`OWASP ASVS L2 V14.4`, `CWE-79`, `CWE-1021`).
 */
export function applySecurityHeaders(res: http.ServerResponse): void {
  // SECURITY: Defense-in-depth browser headers (OWASP ASVS L2 V14.4).
  res.setHeader('Content-Security-Policy', STRICT_CSP_HEADER);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

/**
 * Detects raw path traversal attempts in an un-normalized HTTP request path.
 *
 * @param rawPath Raw `req.url` pathname segment before `new URL()` normalization.
 * @returns `true` if traversal or control characters are present.
 *
 * Security: Inspects the raw wire path before URL normalization can collapse
 * `/../` segments (`CWE-22`).
 */
export function hasPathTraversalAttempt(rawPath: string): boolean {
  const pathOnly = rawPath.split('?')[0] ?? '';
  const lower = pathOnly.toLowerCase();
  // SECURITY: Reject raw or percent-encoded dot-dot segments, backslashes, and null bytes (CWE-22).
  if (
    pathOnly.includes('\0') ||
    lower.includes('%00') ||
    pathOnly.includes('\\') ||
    lower.includes('%5c') ||
    lower.includes('%2e%2e') ||
    lower.includes('.%2e') ||
    lower.includes('%2e.')
  ) {
    return true;
  }

  const rawSegments = pathOnly.split('/');
  for (const seg of rawSegments) {
    if (seg === '..') {
      return true;
    }
  }

  try {
    const decoded = decodeURIComponent(pathOnly);
    if (decoded.includes('\0') || decoded.includes('\\')) {
      return true;
    }
    for (const seg of decoded.split('/')) {
      if (seg === '..') {
        return true;
      }
    }
  } catch {
    return true;
  }

  return false;
}

/**
 * Resolves a requested static asset path strictly within `publicDir`.
 *
 * @param publicDir Absolute path to the static asset root directory.
 * @param rawRequestPath Raw request URL path (e.g., `/`, `/app.js`).
 * @returns Canonical filesystem path inside `publicDir`, or `null` if rejected
 *          as traversal/symlink escape or non-existent.
 *
 * Security: Prevents directory traversal and symlink escape (`CWE-22`, `CWE-59`).
 */
export function resolveSafeStaticPath(
  publicDir: string,
  rawRequestPath: string
): { status: 'ok'; filePath: string } | { status: 'forbidden' } | { status: 'not_found' } {
  if (hasPathTraversalAttempt(rawRequestPath)) {
    return { status: 'forbidden' };
  }

  const pathOnly = (rawRequestPath.split('?')[0] ?? '/').trim();
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(pathOnly);
  } catch {
    return { status: 'forbidden' };
  }

  const normalizedRel = decodedPath === '/' || decodedPath === '' ? 'index.html' : decodedPath.replace(/^\/+/, '');

  let realPublicDir: string;
  try {
    realPublicDir = fs.realpathSync(publicDir);
  } catch {
    return { status: 'not_found' };
  }

  const candidate = path.resolve(realPublicDir, normalizedRel);
  const rootPrefix = realPublicDir.endsWith(path.sep) ? realPublicDir : `${realPublicDir}${path.sep}`;

  // SECURITY: Lexical containment verification prior to filesystem access (CWE-22).
  if (candidate !== realPublicDir && !candidate.startsWith(rootPrefix)) {
    return { status: 'forbidden' };
  }

  if (!fs.existsSync(candidate)) {
    return { status: 'not_found' };
  }

  let realCandidate: string;
  try {
    realCandidate = fs.realpathSync(candidate);
  } catch {
    return { status: 'not_found' };
  }

  // SECURITY: Canonical realpath containment prevents symlink escapes out of public/ (CWE-22, CWE-59).
  if (realCandidate !== realPublicDir && !realCandidate.startsWith(rootPrefix)) {
    return { status: 'forbidden' };
  }

  const stat = fs.statSync(realCandidate);
  if (!stat.isFile()) {
    return { status: 'not_found' };
  }

  return { status: 'ok', filePath: realCandidate };
}

/** Sends a JSON response with mandatory security headers. */
function sendJson(res: http.ServerResponse, statusCode: number, body: unknown): void {
  applySecurityHeaders(res);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

/** Reads a bounded JSON request body from an incoming HTTP request (`CWE-400`). */
async function readJsonBody<T>(req: http.IncomingMessage, maxBytes: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;

    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      // SECURITY: Enforce request body ceiling to prevent memory exhaustion (CWE-400).
      if (total > maxBytes) {
        req.destroy();
        reject(new Error(`Request body exceeded maximum allowed size of ${maxBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({} as T);
        return;
      }
      try {
        resolve(JSON.parse(raw) as T);
      } catch {
        reject(new Error('Invalid JSON request payload'));
      }
    });

    req.on('error', (err) => {
      reject(err);
    });
  });
}

/** Performs a short bounded GET probe against a pre-validated loopback service URL. */
async function probeLoopbackService(
  name: ServiceProbeResult['name'],
  baseUrl: URL,
  probePath: string,
  timeoutMs: number
): Promise<ServiceProbeResult> {
  const start = performance.now();
  const target = new URL(probePath, baseUrl);
  const client = target.protocol === 'https:' ? https : http;

  return new Promise<ServiceProbeResult>((resolve) => {
    const req = client.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || (target.protocol === 'https:' ? 443 : 80),
        path: `${target.pathname}${target.search}`,
        method: 'GET',
        timeout: timeoutMs,
        headers: {
          Accept: 'application/json',
        },
      },
      (upstreamRes) => {
        const chunks: Buffer[] = [];
        let size = 0;
        upstreamRes.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size <= 256 * 1024) {
            chunks.push(chunk);
          }
        });
        upstreamRes.on('end', () => {
          const latencyMs = Number((performance.now() - start).toFixed(1));
          const statusCode = upstreamRes.statusCode ?? null;
          const online = statusCode !== null && statusCode >= 200 && statusCode < 400;
          let details: Record<string, unknown> | null = null;
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
              details = parsed as Record<string, unknown>;
            }
          } catch {
            details = null;
          }
          resolve({
            name,
            url: baseUrl.origin,
            online,
            latencyMs,
            statusCode,
            error: online ? null : `HTTP ${statusCode ?? 'unknown'}`,
            details,
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy();
      resolve({
        name,
        url: baseUrl.origin,
        online: false,
        latencyMs: Number((performance.now() - start).toFixed(1)),
        statusCode: null,
        error: `Connection timed out after ${timeoutMs}ms`,
        details: null,
      });
    });

    req.on('error', (err) => {
      resolve({
        name,
        url: baseUrl.origin,
        online: false,
        latencyMs: Number((performance.now() - start).toFixed(1)),
        statusCode: null,
        error: err.message,
        details: null,
      });
    });

    req.end();
  });
}

/** Scans the configured local models directory safely for `.nexus` and `.nxm` artifacts (`CWE-22`). */
function scanLocalNexusModels(modelsDir: string): { models: DiscoveredModel[]; scannedCount: number } {
  if (!fs.existsSync(modelsDir)) {
    return { models: [], scannedCount: 0 };
  }

  let realModelsDir: string;
  try {
    realModelsDir = fs.realpathSync(modelsDir);
  } catch {
    return { models: [], scannedCount: 0 };
  }

  const rootPrefix = realModelsDir.endsWith(path.sep) ? realModelsDir : `${realModelsDir}${path.sep}`;
  const models: DiscoveredModel[] = [];
  let scannedCount = 0;

  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(realModelsDir, { withFileTypes: true });
  } catch {
    return { models: [], scannedCount: 0 };
  }

  for (const entry of entries) {
    const lower = entry.name.toLowerCase();
    const isNxm = lower.endsWith('.nxm');
    const isNexus = lower.endsWith('.nexus');
    if (!isNxm && !isNexus) {
      continue;
    }
    const candidate = path.join(realModelsDir, entry.name);
    let realPath: string;
    try {
      realPath = fs.realpathSync(candidate);
    } catch {
      continue;
    }
    // SECURITY: Skip symlinks pointing outside modelsDir (CWE-22, CWE-59).
    if (!realPath.startsWith(rootPrefix)) {
      continue;
    }
    let stat: fs.Stats;
    try {
      stat = fs.statSync(realPath);
    } catch {
      continue;
    }
    if (!stat.isFile()) {
      continue;
    }
    scannedCount += 1;
    models.push({
      id: `local:${entry.name}`,
      name: entry.name.replace(/\.(nexus|nxm)$/i, ''),
      source: 'local-file',
      format: isNxm ? 'nxm-v2' : 'nexus-v1',
      sizeBytes: stat.size,
      modifiedAt: stat.mtime.toISOString(),
      path: realPath,
      architecture: isNxm ? 'fourth-mode-cell-major' : 'unified-nexus',
      quantization: 'ternary-hybrid',
      capabilities: isNxm
        ? ['text', 'mmap-streaming', 'self-growing', 'cell-major']
        : ['text', 'mmap-streaming'],
    });
  }

  return { models, scannedCount };
}

/** Aggregates models across Ollama, `nexus-runtime`, and local `.nexus` directory. */
async function aggregateModels(config: ResolvedDesktopConfig): Promise<ModelsResponse> {
  const [ollamaProbe, runtimeNexusProbe, runtimeOpenAiProbe] = await Promise.all([
    probeLoopbackService('ollama', config.ollamaUrl, '/api/tags', config.probeTimeoutMs),
    probeLoopbackService('nexus-runtime', config.runtimeUrl, '/nexus/models/list', config.probeTimeoutMs),
    probeLoopbackService('nexus-runtime', config.runtimeUrl, '/v1/models', config.probeTimeoutMs),
  ]);

  const discovered: DiscoveredModel[] = [];
  const seenIds = new Set<string>();

  // 1. Ollama `/api/tags` models
  if (ollamaProbe.online && ollamaProbe.details && Array.isArray(ollamaProbe.details['models'])) {
    for (const raw of ollamaProbe.details['models']) {
      if (!raw || typeof raw !== 'object') {
        continue;
      }
      const item = raw as Record<string, unknown>;
      const name = typeof item['name'] === 'string' ? item['name'] : typeof item['model'] === 'string' ? item['model'] : null;
      if (!name) {
        continue;
      }
      const id = `ollama:${name}`;
      if (seenIds.has(id)) {
        continue;
      }
      seenIds.add(id);
      const detailsObj =
        item['details'] && typeof item['details'] === 'object'
          ? (item['details'] as Record<string, unknown>)
          : null;
      const format = detailsObj && typeof detailsObj['format'] === 'string' ? detailsObj['format'] : 'gguf';
      const quantization =
        detailsObj && typeof detailsObj['quantization_level'] === 'string'
          ? detailsObj['quantization_level']
          : null;
      const architecture =
        detailsObj && typeof detailsObj['family'] === 'string' ? detailsObj['family'] : null;
      const capabilities = ['text'];
      if (/vision|vl|llava|gemma3|minicpm-v|moondream/i.test(name)) {
        capabilities.push('vision');
      }
      discovered.push({
        id,
        name,
        source: 'ollama',
        format,
        sizeBytes: typeof item['size'] === 'number' ? item['size'] : null,
        modifiedAt: typeof item['modified_at'] === 'string' ? item['modified_at'] : null,
        path: null,
        architecture,
        quantization,
        capabilities,
      });
    }
  }

  // 2. Native `nexus-runtime` models (`/nexus/models/list` and `/v1/models`)
  const runtimeRawList: unknown[] = [];
  if (runtimeNexusProbe.online && runtimeNexusProbe.details) {
    if (Array.isArray(runtimeNexusProbe.details['models'])) {
      runtimeRawList.push(...runtimeNexusProbe.details['models']);
    }
  }
  if (runtimeOpenAiProbe.online && runtimeOpenAiProbe.details) {
    if (Array.isArray(runtimeOpenAiProbe.details['data'])) {
      runtimeRawList.push(...runtimeOpenAiProbe.details['data']);
    }
  }

  for (const raw of runtimeRawList) {
    if (!raw || typeof raw !== 'object') {
      continue;
    }
    const item = raw as Record<string, unknown>;
    const name =
      typeof item['id'] === 'string'
        ? item['id']
        : typeof item['name'] === 'string'
          ? item['name']
          : null;
    if (!name) {
      continue;
    }
    const id = `runtime:${name}`;
    if (seenIds.has(id)) {
      continue;
    }
    seenIds.add(id);
    discovered.push({
      id,
      name,
      source: 'nexus-runtime',
      format: 'nexus-v1',
      sizeBytes: typeof item['size_bytes'] === 'number' ? item['size_bytes'] : null,
      modifiedAt: null,
      path: typeof item['path'] === 'string' ? item['path'] : null,
      architecture: typeof item['architecture'] === 'string' ? item['architecture'] : 'nexus-unified',
      quantization: typeof item['quantization'] === 'string' ? item['quantization'] : '1.58-bit ternary',
      capabilities: ['text', 'native-nexus', 'streaming'],
    });
  }

  // 3. Local `.nexus` model files in `config.modelsDir`
  const localScan = scanLocalNexusModels(config.modelsDir);
  for (const localModel of localScan.models) {
    if (!seenIds.has(localModel.id)) {
      seenIds.add(localModel.id);
      discovered.push(localModel);
    }
  }

  return {
    models: discovered,
    sources: {
      ollamaOnline: ollamaProbe.online,
      runtimeOnline: runtimeNexusProbe.online || runtimeOpenAiProbe.online,
      localFilesScanned: localScan.scannedCount,
    },
    modelsDir: config.modelsDir,
    timestamp: new Date().toISOString(),
  };
}

/**
 * Forwards an incoming HTTP request to a pre-validated loopback backend,
 * preserving streaming SSE / NDJSON chunks and NEXUS telemetry headers.
 *
 * Security:
 * - Only forwards to pre-validated loopback `targetBase` (`CWE-918`).
 * - Rejects path traversal in the forwarded suffix (`CWE-22`).
 * - Enforces request body ceiling (`CWE-400`).
 * - Does not follow upstream HTTP redirects (`CWE-918`).
 */
function proxyToLoopbackBackend(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  targetBase: URL,
  rawSuffixPath: string,
  maxBodyBytes: number,
  upstreamLabel: string
): void {
  if (hasPathTraversalAttempt(rawSuffixPath)) {
    sendJson(res, 403, { error: 'Forbidden: path traversal rejected (CWE-22)' });
    return;
  }

  const normalizedSuffix = rawSuffixPath.startsWith('/') ? rawSuffixPath : `/${rawSuffixPath}`;
  const targetUrl = new URL(normalizedSuffix, targetBase);

  // SECURITY: Re-verify target hostname remains strictly loopback (CWE-918).
  if (!ALLOWED_LOOPBACK_HOSTS.has(targetUrl.hostname.toLowerCase())) {
    sendJson(res, 403, { error: 'Forbidden: non-loopback upstream rejected (CWE-918)' });
    return;
  }

  const client = targetUrl.protocol === 'https:' ? https : http;
  const forwardHeaders: Record<string, string> = {};
  const allowedReqHeaders = [
    'accept',
    'content-type',
    'content-length',
    'x-nexus-session-id',
    'x-idempotency-key',
    'last-event-id',
  ];
  for (const key of allowedReqHeaders) {
    const val = req.headers[key];
    if (typeof val === 'string' && val.length <= 4096) {
      forwardHeaders[key] = val;
    }
  }
  forwardHeaders['host'] = targetUrl.host;

  const upstreamReq = client.request(
    {
      protocol: targetUrl.protocol,
      hostname: targetUrl.hostname,
      port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
      path: `${targetUrl.pathname}${targetUrl.search}`,
      method: req.method ?? 'GET',
      headers: forwardHeaders,
    },
    (upstreamRes) => {
      applySecurityHeaders(res);
      res.statusCode = upstreamRes.statusCode ?? 502;

      const contentType = upstreamRes.headers['content-type'];
      if (typeof contentType === 'string') {
        res.setHeader('Content-Type', contentType);
      }

      const isStream =
        typeof contentType === 'string' &&
        (contentType.includes('text/event-stream') || contentType.includes('application/x-ndjson'));

      if (isStream) {
        res.setHeader('Cache-Control', 'no-cache');
        res.setHeader('Connection', 'keep-alive');
        res.setHeader('X-Accel-Buffering', 'no');
      } else if (typeof upstreamRes.headers['cache-control'] === 'string') {
        res.setHeader('Cache-Control', upstreamRes.headers['cache-control']);
      }

      // Forward NEXUS telemetry headers (e.g., X-Nexus-Prefix-Hash, X-Nexus-Tokens-Saved).
      for (const [headerName, headerVal] of Object.entries(upstreamRes.headers)) {
        if (headerName.toLowerCase().startsWith('x-nexus-') && typeof headerVal === 'string') {
          res.setHeader(headerName, headerVal);
        }
      }

      // Flush headers immediately so SSE events stream incrementally without buffering.
      res.flushHeaders();
      upstreamRes.pipe(res);
    }
  );

  upstreamReq.on('error', (err) => {
    if (!res.headersSent) {
      sendJson(res, 502, {
        error: `Local backend '${upstreamLabel}' is unavailable`,
        upstream: targetBase.origin,
        detail: err.message,
        hint: `Start '${upstreamLabel}' on ${targetBase.origin} and retry.`,
      });
    } else {
      res.end();
    }
  });

  res.on('close', () => {
    if (!res.writableEnded && !upstreamReq.destroyed) {
      upstreamReq.destroy();
    }
  });

  // Stream incoming request body while enforcing maxBodyBytes (`CWE-400`).
  let bytesReceived = 0;
  req.on('data', (chunk: Buffer) => {
    bytesReceived += chunk.length;
    if (bytesReceived > maxBodyBytes) {
      upstreamReq.destroy();
      req.destroy();
      if (!res.headersSent) {
        sendJson(res, 413, {
          error: `Payload too large (max ${maxBodyBytes} bytes)`,
        });
      }
      return;
    }
    upstreamReq.write(chunk);
  });

  req.on('end', () => {
    upstreamReq.end();
  });

  req.on('error', () => {
    upstreamReq.destroy();
  });
}

/** Locates a compiled Rust binary under `<repoRoot>/target/{release,debug}/<name>`. */
function findCompiledBinary(repoRoot: string, binaryName: string): string | null {
  const exeName = process.platform === 'win32' ? `${binaryName}.exe` : binaryName;
  const candidates = [
    path.join(repoRoot, 'target', 'release', exeName),
    path.join(repoRoot, 'target', 'debug', exeName),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

/** Handles `POST /api/desktop/convert` with strict allow-lists and `execFile(shell: false)`. */
async function handleConvertRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  config: ResolvedDesktopConfig
): Promise<void> {
  let payload: ConvertRequest;
  try {
    payload = await readJsonBody<ConvertRequest>(req, 1024 * 1024);
  } catch (err) {
    sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
    return;
  }

  const source = typeof payload.source === 'string' ? payload.source.trim() : '';
  // SECURITY: Reject empty, oversized, control-char, traversal, or flag-like sources (CWE-20, CWE-78, CWE-88).
  if (
    !source ||
    source.length > 512 ||
    source.startsWith('-') ||
    /[\0\r\n]/.test(source) ||
    source.includes('..')
  ) {
    sendJson(res, 400, {
      ok: false,
      error:
        'Invalid model source: must be a non-empty tag or path (<=512 chars), without "..", control characters, or leading "-".',
    });
    return;
  }

  const sourceKind: ModelSourceKind = payload.sourceKind ?? 'auto';
  if (!ALLOWED_SOURCE_KINDS.has(sourceKind)) {
    sendJson(res, 400, {
      ok: false,
      error: `Invalid sourceKind '${String(sourceKind)}'. Allowed: auto, ollama, gguf, safetensors, mamba.`,
    });
    return;
  }

  const policy: QuantPolicy = payload.policy ?? 'ternary-hybrid';
  if (!ALLOWED_QUANT_POLICIES.has(policy)) {
    sendJson(res, 400, {
      ok: false,
      error: `Invalid policy '${String(policy)}'. Allowed: ternary-hybrid, ternary-all, q8_0, q4_0, f16.`,
    });
    return;
  }

  const groupSize = payload.groupSize ?? 128;
  if (typeof groupSize !== 'number' || !ALLOWED_GROUP_SIZES.has(groupSize)) {
    sendJson(res, 400, {
      ok: false,
      error: `Invalid groupSize '${String(groupSize)}'. Allowed: 32, 64, 128, 256.`,
    });
    return;
  }

  const rawOutputName =
    typeof payload.outputName === 'string' && payload.outputName.trim().length > 0
      ? payload.outputName.trim()
      : `${source.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 64) || 'model'}.nexus`;

  // SECURITY: Restrict output filename strictly to safe basename inside config.modelsDir (CWE-22).
  if (
    !/^[a-zA-Z0-9._-]{1,128}$/.test(rawOutputName) ||
    rawOutputName.startsWith('-') ||
    rawOutputName.includes('..')
  ) {
    sendJson(res, 400, {
      ok: false,
      error:
        'Invalid outputName: only alphanumeric characters, ".", "_", and "-" are allowed (no directory separators or "..").',
    });
    return;
  }

  const safeOutputFilename = rawOutputName.endsWith('.nexus')
    ? rawOutputName
    : `${rawOutputName}.nexus`;
  const outputPath = path.resolve(config.modelsDir, safeOutputFilename);
  const modelsDirResolved = path.resolve(config.modelsDir);
  const modelsPrefix = modelsDirResolved.endsWith(path.sep)
    ? modelsDirResolved
    : `${modelsDirResolved}${path.sep}`;
  if (!outputPath.startsWith(modelsPrefix)) {
    sendJson(res, 403, { ok: false, error: 'Forbidden: output path escapes models directory (CWE-22)' });
    return;
  }

  const dryRun = Boolean(payload.dryRun);
  const binaryPath = findCompiledBinary(config.repoRoot, 'nexus-ollama');
  const cliArgs = [
    'compile',
    source,
    '--output',
    outputPath,
    '--policy',
    policy,
    '--group-size',
    String(groupSize),
  ];
  if (payload.verifyDigest === true) {
    cliArgs.push('--verify-digest');
  }

  const commandDisplay = [binaryPath ?? 'nexus-ollama', ...cliArgs];

  if (dryRun || !binaryPath) {
    const response: ConvertResponse = {
      ok: dryRun,
      dryRun,
      binaryFound: binaryPath !== null,
      binaryPath,
      command: commandDisplay,
      outputPath,
      exitCode: null,
      stdout: '',
      stderr: '',
      parsedMetrics: null,
      error: binaryPath
        ? null
        : 'Compiled `nexus-ollama` binary was not found in target/release or target/debug.',
      hint: binaryPath
        ? 'Dry-run validated. Uncheck Dry Run to execute conversion.'
        : 'Build the Track 2 compiler first with: cargo build --release -p nexus-ollama',
    };
    sendJson(res, binaryPath ? 200 : 503, response);
    return;
  }

  fs.mkdirSync(modelsDirResolved, { recursive: true });

  try {
    // SECURITY: Invoke binary directly via execFile with shell: false (CWE-78).
    const { stdout, stderr } = await execFileAsync(binaryPath, cliArgs, {
      cwd: config.repoRoot,
      shell: false,
      timeout: 120_000,
      maxBuffer: 10 * 1024 * 1024,
    });

    let parsedMetrics: Record<string, unknown> | null = null;
    try {
      const trimmed = stdout.trim();
      if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
        parsedMetrics = JSON.parse(trimmed) as Record<string, unknown>;
      }
    } catch {
      parsedMetrics = null;
    }

    const response: ConvertResponse = {
      ok: true,
      dryRun: false,
      binaryFound: true,
      binaryPath,
      command: commandDisplay,
      outputPath,
      exitCode: 0,
      stdout,
      stderr,
      parsedMetrics,
      error: null,
      hint: null,
    };
    sendJson(res, 200, response);
  } catch (err) {
    const execErr = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    const response: ConvertResponse = {
      ok: false,
      dryRun: false,
      binaryFound: true,
      binaryPath,
      command: commandDisplay,
      outputPath,
      exitCode: typeof execErr.code === 'number' ? execErr.code : 1,
      stdout: typeof execErr.stdout === 'string' ? execErr.stdout : '',
      stderr: typeof execErr.stderr === 'string' ? execErr.stderr : '',
      parsedMetrics: null,
      error: execErr.message ?? 'Conversion process failed',
      hint: 'Verify the input path/tag exists and inspect stderr output.',
    };
    sendJson(res, 500, response);
  }
}

/** Local-only guard for the resource-intensive live benchmark route. Loopback is not authentication. */
function benchmarkRequestIsSameOrigin(req: http.IncomingMessage): boolean {
  try {
    const host = req.headers.host;
    if (!host || /[\s/@?#]/.test(host)) return false;
    const target = new URL(`http://${host}`);
    if (!ALLOWED_LOOPBACK_HOSTS.has(target.hostname.toLowerCase()) ||
        Number(target.port || 80) !== req.socket.localPort) return false;
    const origin = req.headers.origin;
    if (origin === undefined) return true; // Local non-browser API clients.
    const parsed = new URL(origin);
    return parsed.origin === target.origin && origin === parsed.origin;
  } catch {
    return false;
  }
}

/** Run the HTTP measurement command, with a fixed process and configured endpoints only. */
async function handleLiveBenchmark(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  config: ResolvedDesktopConfig,
  payload: BenchmarkRequest,
): Promise<void> {
  if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
    sendJson(res, 403, { ok: false, mode: 'live', report: null, error: 'Same-origin JSON request required.' });
    return;
  }
  const endpoints = payload.endpoints;
  const prompt = payload.prompt;
  const tokens = payload.tokens ?? 64;
  const warmups = payload.warmups ?? 1;
  const repetitions = payload.repetitions ?? 3;
  const requestDeadline = payload.requestDeadlineSeconds;
  const requireStableCatalog = payload.requireStableCatalog;
  const requireResponseModel = payload.requireResponseModel;
  const allowed = new Map<string, URL>([
    ['ollama', config.ollamaUrl], ['proxy', config.proxyUrl], ['runtime', config.runtimeUrl],
  ]);
  if (!Array.isArray(endpoints) || endpoints.length < 1 || endpoints.length > 3 ||
      typeof prompt !== 'string' || !prompt.trim() || Buffer.byteLength(prompt, 'utf8') > 8192 ||
      !Number.isInteger(tokens) || tokens < 1 || tokens > 512 ||
      !Number.isInteger(warmups) || warmups < 0 || warmups > 2 ||
      !Number.isInteger(repetitions) || repetitions < 1 || repetitions > 5 ||
      (requestDeadline !== undefined && (typeof requestDeadline !== 'number' ||
        !Number.isFinite(requestDeadline) || requestDeadline < 0.1 || requestDeadline > 3600)) ||
      (requireStableCatalog !== undefined && typeof requireStableCatalog !== 'boolean') ||
      (requireResponseModel !== undefined && typeof requireResponseModel !== 'boolean')) {
    sendJson(res, 400, { ok: false, mode: 'live', report: null, error: 'Invalid endpoints, prompt, or benchmark limits.' });
    return;
  }
  const names = new Set<string>();
  for (const item of endpoints) {
    if (!item || typeof item !== 'object' || !allowed.has(item.service) || names.has(item.service) ||
        typeof item.model !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$/.test(item.model)) {
      sendJson(res, 400, { ok: false, mode: 'live', report: null, error: 'Invalid or duplicate service or model identifier.' });
      return;
    }
    names.add(item.service);
  }
  const runner = path.join(config.repoRoot, 'scripts', 'benchmark-http.py');
  if (!fs.existsSync(runner)) {
    sendJson(res, 503, { ok: false, mode: 'live', report: null, error: 'HTTP benchmark script not found.' });
    return;
  }
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-http-benchmark-'));
  const reportFile = path.join(tempDir, 'report.json');
  const args = [runner, '--prompt-stdin', '--tokens', String(tokens), '--warmups', String(warmups),
    '--repetitions', String(repetitions), '--timeout', '300', '--output', reportFile];
  if (requestDeadline !== undefined) args.push('--request-deadline', String(requestDeadline));
  if (requireStableCatalog) args.push('--require-stable-catalog');
  if (requireResponseModel) args.push('--require-response-model');
  for (const item of endpoints) {
    args.push('--endpoint', item.service, allowed.get(item.service)!.origin, item.model);
  }
  const start = performance.now();
  try {
    if (res.destroyed || req.aborted) return;
    const outcome = await new Promise<{ error: ExecFileException | null; stderr: string }>((resolve) => {
      const python = process.platform === 'win32' ? 'python' : 'python3';
      const child = execFile(python, args, {
        cwd: config.repoRoot, shell: false, timeout: 30 * 60 * 1000, maxBuffer: 1024 * 1024,
      }, (error, _stdout, stderr) => resolve({ error, stderr }));
      // Prompt never appears in process arguments or temporary files.
      child.stdin?.on('error', () => {});
      child.stdin?.end(prompt, 'utf8');
      res.once('close', () => { if (!res.writableEnded) child.kill(); });
      if (res.destroyed || req.aborted) child.kill();
    });
    if (res.destroyed) return;
    let report: Record<string, unknown> | null = null;
    if (fs.existsSync(reportFile) && fs.statSync(reportFile).size <= 16 * 1024 * 1024) {
      try { report = JSON.parse(fs.readFileSync(reportFile, 'utf8')) as Record<string, unknown>; } catch { /* incomplete file */ }
    }
    if (report?.measurement_kind !== 'http_endpoint_measurement') report = null;
    const ok = !outcome.error && report?.status === 'completed';
    const error = ok ? null : outcome.error?.code === 'ENOENT'
      ? 'Python 3 is required to run the HTTP benchmark.'
      : report ? 'HTTP benchmark failed or was interrupted; inspect the partial report.'
      : 'HTTP benchmark could not produce a report.';
    sendJson(res, ok ? 200 : outcome.error?.code === 'ENOENT' ? 503 : 502, {
      ok, mode: 'live', durationMs: Number((performance.now() - start).toFixed(1)), report, error,
    });
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

/** Handles `POST /api/desktop/benchmark` invoking `benchmarks/baseline-runner` safely (`CWE-78`). */
async function handleBenchmarkRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  config: ResolvedDesktopConfig,
  liveLock: { active: boolean },
): Promise<void> {
  let payload: BenchmarkRequest;
  try {
    payload = await readJsonBody<BenchmarkRequest>(req, 64 * 1024);
  } catch (err) {
    sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
    return;
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    sendJson(res, 400, { ok: false, error: 'Expected a JSON object.' });
    return;
  }
  const mode: BenchmarkMode = payload.mode ?? 'mock';
  // SECURITY: Strict mode allow-list prevents arbitrary argument injection (CWE-20, CWE-78).
  if (!ALLOWED_BENCHMARK_MODES.has(mode)) {
    sendJson(res, 400, {
      ok: false,
      error: `Invalid benchmark mode '${String(mode)}'. Allowed values: 'mock', 'live'.`,
    });
    return;
  }

  if (mode === 'live') {
    if (liveLock.active) {
      sendJson(res, 429, { ok: false, mode, report: null, error: 'A live benchmark is already running.' });
      return;
    }
    liveLock.active = true;
    try {
      await handleLiveBenchmark(req, res, config, payload);
    } finally {
      liveLock.active = false;
    }
    return;
  }

  if (payload.requestDeadlineSeconds !== undefined || payload.requireStableCatalog !== undefined || payload.requireResponseModel !== undefined) {
    sendJson(res, 400, { ok: false, mode, report: null, error: 'Catalog, response model and request deadline options require live mode.' });
    return;
  }
  const model = typeof payload.model === 'string' ? payload.model.trim() : '';
  if (model.length > 0 && !/^[a-zA-Z0-9._:/-]{1,128}$/.test(model)) {
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid model identifier format.',
    });
    return;
  }

  const runnerPath = path.resolve(config.repoRoot, 'benchmarks', 'baseline-runner', 'dist', 'index.js');
  if (!fs.existsSync(runnerPath)) {
    sendJson(res, 503, {
      ok: false,
      mode,
      runnerPath,
      durationMs: 0,
      report: null,
      stdout: '',
      stderr: '',
      error: 'Benchmark runner is not built yet. Run: npm run build --workspace @nexus-engine/baseline-runner',
    } satisfies BenchmarkRunResponse);
    return;
  }

  const start = performance.now();
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-desktop-bench-'));
  const reportFile = path.join(tempDir, 'report.json');

  const args = [runnerPath, '--mode', mode, '--output', reportFile];

  try {
    // SECURITY: Invoke Node directly via execFile with shell: false (CWE-78).
    const { stdout, stderr } = await execFileAsync(process.execPath, args, {
      cwd: config.repoRoot,
      shell: false,
      timeout: 120_000,
      maxBuffer: 10 * 1024 * 1024,
    });

    let report: Record<string, unknown> | null = null;
    if (fs.existsSync(reportFile)) {
      report = JSON.parse(fs.readFileSync(reportFile, 'utf8')) as Record<string, unknown>;
    }

    const response: BenchmarkRunResponse = {
      ok: report !== null,
      mode,
      runnerPath,
      durationMs: Number((performance.now() - start).toFixed(1)),
      report,
      stdout,
      stderr,
      error: report ? null : 'Benchmark completed without generating JSON report file',
    };
    sendJson(res, 200, response);
  } catch (err) {
    const execErr = err as { stdout?: string; stderr?: string; message?: string };
    const response: BenchmarkRunResponse = {
      ok: false,
      mode,
      runnerPath,
      durationMs: Number((performance.now() - start).toFixed(1)),
      report: null,
      stdout: typeof execErr.stdout === 'string' ? execErr.stdout : '',
      stderr: typeof execErr.stderr === 'string' ? execErr.stderr : '',
      error: execErr.message ?? 'Benchmark execution failed',
    };
    sendJson(res, 500, response);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

const ALLOWED_THEMES = new Set<StudioTheme>(['dark', 'contrast', 'light']);
const ALLOWED_PRESETS = new Set<ProfilePresetName>([
  'custom',
  'fast-8gb',
  'workstation-32gb',
  'swarm-coordinator',
]);
const ALLOWED_MANAGED_SERVICES = new Set<ManagedServiceName>(['nexus-proxy', 'nexus-runtime']);
const ALLOWED_SERVICE_ACTIONS = new Set<ServiceControlAction>(['start', 'stop', 'restart']);
const MAX_SUPERVISOR_LOG_LINES = 200;

/** Scrubs bearer tokens, API keys, and query secrets from strings exported by logs/diagnostics (`CWE-532`). */
export function scrubSensitiveText(raw: string): string {
  return raw
    .replace(/(Bearer\s+)[A-Za-z0-9._\-+/=]+/gi, '$1[REDACTED]')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|xox[baprs]-[A-Za-z0-9-]+)\b/g, '[REDACTED]')
    .replace(/((?:api[_-]?key|token|secret|password|auth(?:orization)?)\s*[=:]\s*)([^\s,;'"&]+)/gi, '$1[REDACTED]')
    .replace(/([?&](?:token|key|api_key|secret|password)=)([^&\s]+)/gi, '$1[REDACTED]');
}

function validateSafePathInput(rawPath: string, label: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.length > 512 || /[\0\r\n]/.test(trimmed) || trimmed.includes('..') || trimmed.startsWith('-')) {
    throw new Error(
      `Invalid ${label}: must be a non-empty path (<=512 chars) without "..", NUL/newlines, or leading "-".`
    );
  }
  return path.resolve(trimmed);
}

function buildDefaultSettings(config: ResolvedDesktopConfig): DesktopSettings {
  return {
    proxyUrl: config.proxyUrl.origin,
    runtimeUrl: config.runtimeUrl.origin,
    ollamaUrl: config.ollamaUrl.origin,
    modelsDir: config.modelsDir,
    dbPath: path.join(config.dataDir, 'nexus_state.db'),
    ramBudgetMb: null,
    tokenBudget: 2048,
    airlockThreshold: 250,
    topKTools: 5,
    mockOllama: false,
    theme: 'dark',
    compactMode: false,
    activePreset: 'custom',
    updatedAt: null,
  };
}

function loadOrDefaultSettings(config: ResolvedDesktopConfig, defaults: DesktopSettings): DesktopSettings {
  const settings: DesktopSettings = { ...defaults };
  try {
    if (!fs.existsSync(config.settingsFile)) {
      return settings;
    }
    const parsed = JSON.parse(fs.readFileSync(config.settingsFile, 'utf8')) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return settings;
    }
    if (typeof parsed['dbPath'] === 'string') {
      try {
        settings.dbPath = validateSafePathInput(parsed['dbPath'], 'dbPath');
      } catch {
        // Keep safe default
      }
    }
    if (typeof parsed['ramBudgetMb'] === 'number' && Number.isFinite(parsed['ramBudgetMb']) && parsed['ramBudgetMb'] >= 256 && parsed['ramBudgetMb'] <= 2097152) {
      settings.ramBudgetMb = Math.round(parsed['ramBudgetMb']);
    }
    if (typeof parsed['tokenBudget'] === 'number' && Number.isFinite(parsed['tokenBudget']) && parsed['tokenBudget'] >= 64 && parsed['tokenBudget'] <= 8192) {
      settings.tokenBudget = Math.round(parsed['tokenBudget']);
    }
    if (typeof parsed['airlockThreshold'] === 'number' && Number.isFinite(parsed['airlockThreshold']) && parsed['airlockThreshold'] >= 50 && parsed['airlockThreshold'] <= 4096) {
      settings.airlockThreshold = Math.round(parsed['airlockThreshold']);
    }
    if (typeof parsed['topKTools'] === 'number' && Number.isFinite(parsed['topKTools']) && parsed['topKTools'] >= 1 && parsed['topKTools'] <= 25) {
      settings.topKTools = Math.round(parsed['topKTools']);
    }
    if (typeof parsed['mockOllama'] === 'boolean') {
      settings.mockOllama = parsed['mockOllama'];
    }
    if (typeof parsed['theme'] === 'string' && ALLOWED_THEMES.has(parsed['theme'] as StudioTheme)) {
      settings.theme = parsed['theme'] as StudioTheme;
    }
    if (typeof parsed['compactMode'] === 'boolean') {
      settings.compactMode = parsed['compactMode'];
    }
    if (typeof parsed['activePreset'] === 'string' && ALLOWED_PRESETS.has(parsed['activePreset'] as ProfilePresetName)) {
      settings.activePreset = parsed['activePreset'] as ProfilePresetName;
    }
    if (typeof parsed['updatedAt'] === 'string') {
      settings.updatedAt = parsed['updatedAt'];
    }
  } catch {
    return settings;
  }
  return settings;
}

function persistSettingsAtomic(config: ResolvedDesktopConfig, settings: DesktopSettings): void {
  fs.mkdirSync(config.dataDir, { recursive: true });
  const tmpFile = `${config.settingsFile}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpFile, JSON.stringify(settings, null, 2), 'utf8');
  fs.renameSync(tmpFile, config.settingsFile);
}

interface InternalManagedProcess {
  service: ManagedServiceName;
  child: ChildProcess | null;
  startedAt: string | null;
  exitCode: number | null;
  lastError: string | null;
  mockOllama: boolean;
  settingsChangedSinceLaunch: boolean;
  logs: string[];
}

class ServiceSupervisor {
  private readonly states: Record<ManagedServiceName, InternalManagedProcess> = {
    'nexus-proxy': {
      service: 'nexus-proxy',
      child: null,
      startedAt: null,
      exitCode: null,
      lastError: null,
      mockOllama: false,
      settingsChangedSinceLaunch: false,
      logs: [],
    },
    'nexus-runtime': {
      service: 'nexus-runtime',
      child: null,
      startedAt: null,
      exitCode: null,
      lastError: null,
      mockOllama: false,
      settingsChangedSinceLaunch: false,
      logs: [],
    },
  };

  constructor(private readonly config: ResolvedDesktopConfig) {}

  markSettingsChanged(service: ManagedServiceName): void {
    const entry = this.states[service];
    const running = entry.child !== null && entry.child.exitCode === null && !entry.child.killed;
    if (running) {
      entry.settingsChangedSinceLaunch = true;
    }
  }

  private appendLog(entry: InternalManagedProcess, streamName: 'stdout' | 'stderr', chunk: string): void {
    const lines = chunk.split(/\r?\n/);
    for (const line of lines) {
      const cleaned = scrubSensitiveText(line.trimEnd());
      if (!cleaned) {
        continue;
      }
      entry.logs.push(`[${streamName}] ${cleaned}`);
      if (entry.logs.length > MAX_SUPERVISOR_LOG_LINES) {
        entry.logs.shift();
      }
    }
  }

  getStatus(service: ManagedServiceName, externalOnline = false): ManagedServiceStatus {
    const entry = this.states[service];
    const binaryPath = findCompiledBinary(this.config.repoRoot, service);
    const running = entry.child !== null && entry.child.exitCode === null && !entry.child.killed;
    return {
      service,
      managed: entry.child !== null || entry.startedAt !== null,
      running,
      externalOnline: running ? false : externalOnline,
      restartRequired: running && entry.settingsChangedSinceLaunch,
      pid: running ? (entry.child?.pid ?? null) : null,
      binaryFound: binaryPath !== null,
      binaryPath,
      mockOllama: entry.mockOllama,
      startedAt: entry.startedAt,
      exitCode: entry.exitCode,
      lastError: entry.lastError ? scrubSensitiveText(entry.lastError) : null,
      logs: [...entry.logs],
    };
  }

  getAllStatuses(): Record<ManagedServiceName, ManagedServiceStatus> {
    return {
      'nexus-proxy': this.getStatus('nexus-proxy'),
      'nexus-runtime': this.getStatus('nexus-runtime'),
    };
  }

  async getAllStatusesProbed(): Promise<Record<ManagedServiceName, ManagedServiceStatus>> {
    const proxyRunning =
      this.states['nexus-proxy'].child !== null &&
      this.states['nexus-proxy'].child.exitCode === null &&
      !this.states['nexus-proxy'].child.killed;
    const runtimeRunning =
      this.states['nexus-runtime'].child !== null &&
      this.states['nexus-runtime'].child.exitCode === null &&
      !this.states['nexus-runtime'].child.killed;

    const [proxyProbe, runtimeProbe] = await Promise.all([
      proxyRunning
        ? Promise.resolve(null)
        : probeLoopbackService('nexus-proxy', this.config.proxyUrl, '/health', this.config.probeTimeoutMs),
      runtimeRunning
        ? Promise.resolve(null)
        : probeLoopbackService('nexus-runtime', this.config.runtimeUrl, '/health', this.config.probeTimeoutMs),
    ]);

    return {
      'nexus-proxy': this.getStatus('nexus-proxy', Boolean(proxyProbe?.online)),
      'nexus-runtime': this.getStatus('nexus-runtime', Boolean(runtimeProbe?.online)),
    };
  }

  async stopService(service: ManagedServiceName): Promise<ManagedServiceStatus> {
    const entry = this.states[service];
    const child = entry.child;
    if (!child || child.exitCode !== null) {
      entry.child = null;
      return this.getStatus(service);
    }

    await new Promise<void>((resolve) => {
      let settled = false;
      const done = (): void => {
        if (!settled) {
          settled = true;
          clearTimeout(forceTimer);
          resolve();
        }
      };
      child.once('exit', () => done());
      const forceTimer = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {
          // Process already gone
        }
        done();
      }, 600);
      try {
        child.kill('SIGTERM');
      } catch {
        done();
      }
    });

    entry.child = null;
    entry.settingsChangedSinceLaunch = false;
    this.appendLog(entry, 'stderr', `Stopped ${service} cleanly.`);
    return this.getStatus(service);
  }

  async control(
    service: ManagedServiceName,
    action: ServiceControlAction,
    settings: DesktopSettings,
    overrideMock?: boolean
  ): Promise<{ ok: boolean; status: ManagedServiceStatus; error: string | null }> {
    if (action === 'stop') {
      const status = await this.stopService(service);
      return { ok: true, status, error: null };
    }

    const entry = this.states[service];
    if (action === 'restart') {
      await this.stopService(service);
    } else if (entry.child && entry.child.exitCode === null) {
      return { ok: true, status: this.getStatus(service), error: null };
    }

    const binaryPath = findCompiledBinary(this.config.repoRoot, service);
    if (!binaryPath) {
      const msg = `Compiled binary '${service}' not found under target/{release,debug}. Run 'cargo build --release -p ${service}'.`;
      entry.lastError = msg;
      this.appendLog(entry, 'stderr', msg);
      return { ok: false, status: this.getStatus(service), error: msg };
    }

    const useMock = overrideMock !== undefined ? overrideMock : settings.mockOllama;
    const args: string[] = [];

    if (service === 'nexus-proxy') {
      const targetUrl = validateLoopbackUrl(this.config.proxyUrl.origin, 'proxyUrl');
      const ollamaUrl = validateLoopbackUrl(this.config.ollamaUrl.origin, 'ollamaUrl');
      const host = targetUrl.hostname === '::1' || targetUrl.hostname === '[::1]' ? '::1' : targetUrl.hostname;
      const port = targetUrl.port || '11435';
      const dbPath = validateSafePathInput(settings.dbPath, 'dbPath');
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
      args.push(
        '--host',
        host,
        '--port',
        port,
        '--ollama-url',
        ollamaUrl.origin,
        '--db-path',
        dbPath,
        '--token-budget',
        String(settings.tokenBudget),
        '--airlock-threshold',
        String(settings.airlockThreshold),
        '--top-k-tools',
        String(settings.topKTools)
      );
      if (useMock) {
        args.push('--mock-ollama');
      }
    } else {
      const targetUrl = validateLoopbackUrl(this.config.runtimeUrl.origin, 'runtimeUrl');
      const host = targetUrl.hostname === '::1' || targetUrl.hostname === '[::1]' ? '::1' : targetUrl.hostname;
      const port = targetUrl.port || '11436';
      const modelsDir = validateSafePathInput(settings.modelsDir, 'modelsDir');
      fs.mkdirSync(modelsDir, { recursive: true });
      args.push('serve', '--host', host, '--port', port, '--models-dir', modelsDir);
      if (settings.ramBudgetMb !== null && Number.isFinite(settings.ramBudgetMb)) {
        args.push('--ram-budget-mb', String(settings.ramBudgetMb));
      }
    }

    entry.logs = [];
    entry.lastError = null;
    entry.exitCode = null;
    entry.mockOllama = useMock;
    entry.settingsChangedSinceLaunch = false;
    entry.startedAt = new Date().toISOString();
    this.appendLog(entry, 'stdout', `Launching ${path.basename(binaryPath)} ${args.join(' ')}`);

    // SECURITY: Always execute with `shell: false` and allow-listed static flags (CWE-78).
    const child = spawn(binaryPath, args, {
      cwd: this.config.repoRoot,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...process.env,
        NEXUS_MOCK_OLLAMA: useMock ? '1' : '0',
      },
    });
    entry.child = child;

    child.stdout?.on('data', (buf: Buffer) => {
      this.appendLog(entry, 'stdout', buf.toString('utf8'));
    });
    child.stderr?.on('data', (buf: Buffer) => {
      this.appendLog(entry, 'stderr', buf.toString('utf8'));
    });
    child.on('error', (err) => {
      entry.lastError = err.message;
      this.appendLog(entry, 'stderr', `Process error: ${err.message}`);
      entry.child = null;
    });
    child.on('exit', (code) => {
      entry.exitCode = code;
      if (code !== null && code !== 0) {
        entry.lastError = `Process exited with non-zero status ${code}`;
      }
      entry.child = null;
    });

    await new Promise((resolve) => setTimeout(resolve, 150));
    const status = this.getStatus(service);
    if (!status.running && status.exitCode !== null && status.exitCode !== 0) {
      return {
        ok: false,
        status,
        error: status.lastError ?? `${service} exited with code ${status.exitCode}`,
      };
    }
    return { ok: true, status, error: null };
  }

  async stopAll(): Promise<void> {
    await Promise.all([this.stopService('nexus-proxy'), this.stopService('nexus-runtime')]);
  }
}

/**
 * Creates the configured NexusEngineLLM Desktop Studio HTTP server without
 * yet calling `.listen()`.
 *
 * @param options Optional server configuration overrides.
 * @returns Object containing the `http.Server`, validated `ResolvedDesktopConfig`, and `stopManagedServices`.
 * @throws Error if any security validation fails (e.g., non-loopback URL/host).
 *
 * Security: Enforces loopback-only configuration, strict CSP, path traversal
 * protection, and SSRF allow-list validation across all routes.
 */
export function createDesktopServer(options: DesktopServerOptions = {}): {
  server: http.Server;
  config: ResolvedDesktopConfig;
  stopManagedServices: () => Promise<void>;
} {
  const config = resolveDesktopConfig(options);
  const defaultSettings = buildDefaultSettings(config);
  let activeSettings = loadOrDefaultSettings(config, defaultSettings);
  const supervisor = new ServiceSupervisor(config);
  const liveBenchmarkLock = { active: false };

  const server = http.createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase();
      const rawUrl = req.url ?? '/';

      // SECURITY: Reject raw path traversal patterns before URL parsing normalizes them (CWE-22).
      if (hasPathTraversalAttempt(rawUrl)) {
        sendJson(res, 403, { error: 'Forbidden: path traversal rejected (CWE-22)' });
        return;
      }

      let pathname: string;
      let search: string;
      try {
        const parsed = new URL(rawUrl, `http://${config.host}`);
        pathname = parsed.pathname;
        search = parsed.search;
      } catch {
        sendJson(res, 400, { error: 'Malformed request URL' });
        return;
      }

      // 1. Desktop Studio Control Plane APIs
      if (pathname === '/api/desktop/health' && method === 'GET') {
        const [nexusProxy, nexusRuntime, ollama] = await Promise.all([
          probeLoopbackService('nexus-proxy', config.proxyUrl, '/health', config.probeTimeoutMs),
          probeLoopbackService('nexus-runtime', config.runtimeUrl, '/health', config.probeTimeoutMs),
          probeLoopbackService('ollama', config.ollamaUrl, '/api/tags', config.probeTimeoutMs),
        ]);
        const addr = server.address();
        const activePort = typeof addr === 'object' && addr !== null ? addr.port : config.port;
        const health: DesktopHealthResponse = {
          status: 'ok',
          service: 'nexus-desktop',
          version: PACKAGE_VERSION,
          timestamp: new Date().toISOString(),
          bind: {
            host: config.host,
            port: activePort,
          },
          services: {
            nexusProxy,
            nexusRuntime,
            ollama,
          },
        };
        sendJson(res, 200, health);
        return;
      }

      if (pathname === '/api/desktop/hardware' && method === 'GET') {
        sendJson(res, 200, detectHardwareProfile());
        return;
      }

      if (pathname === '/api/desktop/models' && method === 'GET') {
        const models = await aggregateModels(config);
        sendJson(res, 200, models);
        return;
      }

      if (pathname === '/api/desktop/convert' && method === 'POST') {
        await handleConvertRequest(req, res, config);
        return;
      }

      if (pathname === '/api/desktop/benchmark' && method === 'POST') {
        await handleBenchmarkRequest(req, res, config, liveBenchmarkLock);
        return;
      }

      if (pathname === '/api/desktop/wiki' && method === 'GET') {
        sendJson(res, 200, getStudioWikiData());
        return;
      }

      if (pathname === '/api/desktop/api-catalog' && method === 'GET') {
        sendJson(res, 200, getDeveloperApiCatalog());
        return;
      }

      if (pathname === '/api/desktop/settings' && method === 'GET') {
        sendJson(res, 200, {
          ok: true,
          settingsFile: config.settingsFile,
          settings: activeSettings,
        });
        return;
      }

      if (pathname === '/api/desktop/settings' && method === 'POST') {
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 256 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          const nextSettings: DesktopSettings = { ...activeSettings };
          if (typeof body['proxyUrl'] === 'string') {
            nextSettings.proxyUrl = validateLoopbackUrl(body['proxyUrl'], 'proxyUrl').origin;
          }
          if (typeof body['runtimeUrl'] === 'string') {
            nextSettings.runtimeUrl = validateLoopbackUrl(body['runtimeUrl'], 'runtimeUrl').origin;
          }
          if (typeof body['ollamaUrl'] === 'string') {
            nextSettings.ollamaUrl = validateLoopbackUrl(body['ollamaUrl'], 'ollamaUrl').origin;
          }
          if (typeof body['modelsDir'] === 'string') {
            nextSettings.modelsDir = validateSafePathInput(body['modelsDir'], 'modelsDir');
          }
          if (typeof body['dbPath'] === 'string') {
            nextSettings.dbPath = validateSafePathInput(body['dbPath'], 'dbPath');
          }
          if (body['ramBudgetMb'] === null) {
            nextSettings.ramBudgetMb = null;
          } else if (body['ramBudgetMb'] !== undefined) {
            const val = Number(body['ramBudgetMb']);
            if (!Number.isFinite(val) || val < 256 || val > 2_097_152) {
              throw new Error('ramBudgetMb must be null or between 256 and 2097152 MiB');
            }
            nextSettings.ramBudgetMb = Math.round(val);
          }
          if (body['tokenBudget'] !== undefined) {
            const val = Number(body['tokenBudget']);
            if (!Number.isFinite(val) || val < 64 || val > 8192) {
              throw new Error('tokenBudget must be between 64 and 8192');
            }
            nextSettings.tokenBudget = Math.round(val);
          }
          if (body['airlockThreshold'] !== undefined) {
            const val = Number(body['airlockThreshold']);
            if (!Number.isFinite(val) || val < 50 || val > 4096) {
              throw new Error('airlockThreshold must be between 50 and 4096');
            }
            nextSettings.airlockThreshold = Math.round(val);
          }
          if (body['topKTools'] !== undefined) {
            const val = Number(body['topKTools']);
            if (!Number.isFinite(val) || val < 1 || val > 25) {
              throw new Error('topKTools must be between 1 and 25');
            }
            nextSettings.topKTools = Math.round(val);
          }
          if (typeof body['mockOllama'] === 'boolean') {
            nextSettings.mockOllama = body['mockOllama'];
          }
          if (typeof body['compactMode'] === 'boolean') {
            nextSettings.compactMode = body['compactMode'];
          }
          if (typeof body['theme'] === 'string') {
            if (!ALLOWED_THEMES.has(body['theme'] as StudioTheme)) {
              throw new Error(`Invalid theme '${body['theme']}'. Allowed: dark, contrast, light`);
            }
            nextSettings.theme = body['theme'] as StudioTheme;
          }
          if (typeof body['activePreset'] === 'string') {
            if (!ALLOWED_PRESETS.has(body['activePreset'] as ProfilePresetName)) {
              throw new Error(`Invalid preset '${body['activePreset']}'`);
            }
            nextSettings.activePreset = body['activePreset'] as ProfilePresetName;
          }

          nextSettings.updatedAt = new Date().toISOString();
          persistSettingsAtomic(config, nextSettings);

          // Hot-reload active loopback endpoints and paths immediately in config.
          const proxySettingsChanged =
            nextSettings.proxyUrl !== activeSettings.proxyUrl ||
            nextSettings.ollamaUrl !== activeSettings.ollamaUrl ||
            nextSettings.dbPath !== activeSettings.dbPath ||
            nextSettings.tokenBudget !== activeSettings.tokenBudget ||
            nextSettings.airlockThreshold !== activeSettings.airlockThreshold ||
            nextSettings.topKTools !== activeSettings.topKTools ||
            nextSettings.mockOllama !== activeSettings.mockOllama;
          const runtimeSettingsChanged =
            nextSettings.runtimeUrl !== activeSettings.runtimeUrl ||
            nextSettings.modelsDir !== activeSettings.modelsDir ||
            nextSettings.ramBudgetMb !== activeSettings.ramBudgetMb;

          config.proxyUrl = validateLoopbackUrl(nextSettings.proxyUrl, 'proxyUrl');
          config.runtimeUrl = validateLoopbackUrl(nextSettings.runtimeUrl, 'runtimeUrl');
          config.ollamaUrl = validateLoopbackUrl(nextSettings.ollamaUrl, 'ollamaUrl');
          config.modelsDir = nextSettings.modelsDir;
          activeSettings = nextSettings;

          if (proxySettingsChanged) {
            supervisor.markSettingsChanged('nexus-proxy');
          }
          if (runtimeSettingsChanged) {
            supervisor.markSettingsChanged('nexus-runtime');
          }

          sendJson(res, 200, {
            ok: true,
            settingsFile: config.settingsFile,
            settings: activeSettings,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Invalid settings' });
        }
        return;
      }

      if (pathname === '/api/desktop/settings/reset' && method === 'POST') {
        const freshConfig = resolveDesktopConfig({
          ...options,
          proxyUrl: options.proxyUrl ?? DEFAULT_PROXY_URL,
          runtimeUrl: options.runtimeUrl ?? DEFAULT_RUNTIME_URL,
          ollamaUrl: options.ollamaUrl ?? DEFAULT_OLLAMA_URL,
        });
        const resetSettings = {
          ...buildDefaultSettings(freshConfig),
          updatedAt: new Date().toISOString(),
        };
        const proxySettingsChanged =
          resetSettings.proxyUrl !== activeSettings.proxyUrl ||
          resetSettings.ollamaUrl !== activeSettings.ollamaUrl ||
          resetSettings.dbPath !== activeSettings.dbPath ||
          resetSettings.tokenBudget !== activeSettings.tokenBudget ||
          resetSettings.airlockThreshold !== activeSettings.airlockThreshold ||
          resetSettings.topKTools !== activeSettings.topKTools ||
          resetSettings.mockOllama !== activeSettings.mockOllama;
        const runtimeSettingsChanged =
          resetSettings.runtimeUrl !== activeSettings.runtimeUrl ||
          resetSettings.modelsDir !== activeSettings.modelsDir ||
          resetSettings.ramBudgetMb !== activeSettings.ramBudgetMb;

        persistSettingsAtomic(config, resetSettings);
        config.proxyUrl = freshConfig.proxyUrl;
        config.runtimeUrl = freshConfig.runtimeUrl;
        config.ollamaUrl = freshConfig.ollamaUrl;
        config.modelsDir = freshConfig.modelsDir;
        activeSettings = resetSettings;
        if (proxySettingsChanged) {
          supervisor.markSettingsChanged('nexus-proxy');
        }
        if (runtimeSettingsChanged) {
          supervisor.markSettingsChanged('nexus-runtime');
        }
        sendJson(res, 200, {
          ok: true,
          settingsFile: config.settingsFile,
          settings: activeSettings,
        });
        return;
      }

      if (pathname === '/api/desktop/services' && method === 'GET') {
        const payload: ServicesStatusResponse = {
          ok: true,
          timestamp: new Date().toISOString(),
          services: await supervisor.getAllStatusesProbed(),
        };
        sendJson(res, 200, payload);
        return;
      }

      if (pathname === '/api/desktop/services/control' && method === 'POST') {
        let body: ServiceControlRequest;
        try {
          body = await readJsonBody<ServiceControlRequest>(req, 64 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        if (!ALLOWED_MANAGED_SERVICES.has(body.service)) {
          sendJson(res, 400, {
            ok: false,
            error: `Invalid service '${String(body.service)}'. Allowed: nexus-proxy, nexus-runtime.`,
          });
          return;
        }
        if (!ALLOWED_SERVICE_ACTIONS.has(body.action)) {
          sendJson(res, 400, {
            ok: false,
            error: `Invalid action '${String(body.action)}'. Allowed: start, stop, restart.`,
          });
          return;
        }
        try {
          const outcome = await supervisor.control(
            body.service,
            body.action,
            activeSettings,
            typeof body.mockOllama === 'boolean' ? body.mockOllama : undefined
          );
          const services = await supervisor.getAllStatusesProbed();
          sendJson(res, outcome.ok ? 200 : 422, {
            ok: outcome.ok,
            error: outcome.error,
            status: outcome.status,
            services,
          });
        } catch (err) {
          sendJson(res, 400, {
            ok: false,
            error: err instanceof Error ? err.message : 'Service control failed',
          });
        }
        return;
      }

      if (pathname === '/api/desktop/diagnostics' && method === 'GET') {
        const [nexusProxy, nexusRuntime, ollama, proxyDetailsProbe, runtimeSweepsProbe, managedServices] =
          await Promise.all([
            probeLoopbackService('nexus-proxy', config.proxyUrl, '/health', config.probeTimeoutMs),
            probeLoopbackService('nexus-runtime', config.runtimeUrl, '/health', config.probeTimeoutMs),
            probeLoopbackService('ollama', config.ollamaUrl, '/api/tags', config.probeTimeoutMs),
            probeLoopbackService('nexus-proxy', config.proxyUrl, '/nexus/state/details', config.probeTimeoutMs),
            probeLoopbackService('nexus-runtime', config.runtimeUrl, '/v1/nexus/sweeps/certificates', config.probeTimeoutMs),
            supervisor.getAllStatusesProbed(),
          ]);
        const addr = server.address();
        const activePort = typeof addr === 'object' && addr !== null ? addr.port : config.port;
        const localScan = scanLocalNexusModels(config.modelsDir);
        const scrubbedSettings: DesktopSettings = {
          ...activeSettings,
          proxyUrl: scrubSensitiveText(activeSettings.proxyUrl),
          runtimeUrl: scrubSensitiveText(activeSettings.runtimeUrl),
          ollamaUrl: scrubSensitiveText(activeSettings.ollamaUrl),
          modelsDir: scrubSensitiveText(activeSettings.modelsDir),
          dbPath: scrubSensitiveText(activeSettings.dbPath),
        };
        const bundle: DiagnosticsExportResponse = {
          ok: true,
          generatedAt: new Date().toISOString(),
          service: 'nexus-desktop',
          version: PACKAGE_VERSION,
          bind: { host: config.host, port: activePort },
          settings: scrubbedSettings,
          hardware: detectHardwareProfile(),
          probes: { nexusProxy, nexusRuntime, ollama },
          managedServices,
          localModelsCount: localScan.scannedCount,
          proxyStateDetails: proxyDetailsProbe.online ? proxyDetailsProbe.details : null,
          runtimeSweeps: runtimeSweepsProbe.online ? runtimeSweepsProbe.details : null,
        };
        sendJson(res, 200, bundle);
        return;
      }

      // 2. Same-Origin SSRF-Guarded Loopback Proxy Endpoints
      if (pathname.startsWith('/api/proxy/')) {
        const suffix = `${pathname.slice('/api/proxy'.length)}${search}`;
        proxyToLoopbackBackend(req, res, config.proxyUrl, suffix, config.maxBodyBytes, 'nexus-proxy');
        return;
      }

      if (pathname.startsWith('/api/runtime/')) {
        const suffix = `${pathname.slice('/api/runtime'.length)}${search}`;
        proxyToLoopbackBackend(
          req,
          res,
          config.runtimeUrl,
          suffix,
          config.maxBodyBytes,
          'nexus-runtime'
        );
        return;
      }

      if (pathname.startsWith('/api/ollama/')) {
        const suffix = `${pathname.slice('/api/ollama'.length)}${search}`;
        proxyToLoopbackBackend(req, res, config.ollamaUrl, suffix, config.maxBodyBytes, 'ollama');
        return;
      }

      if (pathname.startsWith('/api/')) {
        sendJson(res, 404, { error: 'API route not found' });
        return;
      }

      // 3. Static Studio Web-UI Asset Serving (`public/`)
      if (method !== 'GET' && method !== 'HEAD') {
        sendJson(res, 405, { error: 'Method Not Allowed' });
        return;
      }

      const resolved = resolveSafeStaticPath(config.publicDir, rawUrl);
      if (resolved.status === 'forbidden') {
        sendJson(res, 403, { error: 'Forbidden: path traversal rejected (CWE-22)' });
        return;
      }
      if (resolved.status === 'not_found') {
        sendJson(res, 404, { error: 'Asset not found' });
        return;
      }

      const ext = path.extname(resolved.filePath).toLowerCase();
      const mimeType = STATIC_MIME_TYPES[ext] ?? 'application/octet-stream';
      const data = fs.readFileSync(resolved.filePath);

      applySecurityHeaders(res);
      res.statusCode = 200;
      res.setHeader('Content-Type', mimeType);
      res.setHeader('Content-Length', String(data.byteLength));
      res.setHeader('Cache-Control', 'no-cache');
      if (method === 'HEAD') {
        res.end();
      } else {
        res.end(data);
      }
    })().catch(() => {
      if (!res.headersSent) {
        // SECURITY: Never expose internal stack traces to HTTP clients (CWE-209).
        sendJson(res, 500, { error: 'Internal server error' });
      }
    });
  });

  server.on('close', () => {
    void supervisor.stopAll();
  });

  return {
    server,
    config,
    stopManagedServices: () => supervisor.stopAll(),
  };
}

/**
 * Creates and starts the NexusEngineLLM Desktop Studio HTTP server bound
 * strictly to loopback.
 *
 * @param options Optional server configuration overrides.
 * @returns Running server handle with resolved `url` and graceful `close()`.
 *
 * Security: Binds exclusively to `127.0.0.1` / `localhost` / `::1` (`NIST SC-7`).
 */
export async function startDesktopServer(options: DesktopServerOptions = {}): Promise<{
  server: http.Server;
  config: ResolvedDesktopConfig;
  url: string;
  close: () => Promise<void>;
}> {
  const { server, config, stopManagedServices } = createDesktopServer(options);

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.port, config.host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr !== null ? addr.port : config.port;
  const hostFormatted = config.host.includes(':') ? `[${config.host}]` : config.host;
  const url = `http://${hostFormatted}:${actualPort}`;

  const close = async (): Promise<void> => {
    await stopManagedServices();
    await new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      });
    });
  };

  return { server, config, url, close };
}
