// =============================================================================
// File: deprecated/nexus-desktop/src/server.ts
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
import crypto from 'node:crypto';
import { execFile, spawn, type ChildProcess, type ExecFileException } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  computeAllModesAutoMatrix,
  computeAutoConfiguredProfile,
  detectHardwareProfile,
  evaluateDeviceTune,
} from './hardware.js';
import { getDeveloperApiCatalog, getStudioWikiData } from './knowledge.js';
import {
  buildGatewayExport,
  buildPublicRegistryDocument,
  checkGhCliStatus,
  checkLocalBinaryReady,
  estimateQuorumActiveRamMb,
  evaluateQuorumOffline,
  importCommunityQuorums,
  importCommunityToolkits,
  loadLocalCustomQuorums,
  loadPublicQuorumsCatalog,
  loadPublicToolkitsCatalog,
  loadUserToolkits,
  prepareQuorumPublishPackage,
  prepareToolkitPublishPackage,
  probeStdioMcpToolkit,
  saveLocalCustomQuorums,
  saveUserToolkits,
  syncRegistryFromGitHubRaw,
  validateQuorumInput,
  validateToolkitInput,
  type CustomQuorumDefinition,
  type McpToolkitEntry,
} from './mcp-toolkits.js';
import type {
  AccentColor,
  AutoConfiguredModeProfile,
  BenchmarkMode,
  BenchmarkRequest,
  BenchmarkRunResponse,
  ConvertRequest,
  ConvertResponse,
  DesktopHealthResponse,
  DesktopServerOptions,
  DesktopSettings,
  DeviceTunePlan,
  DiagnosticsExportResponse,
  DiscoveredModel,
  ManagedServiceName,
  ManagedServiceStatus,
  ModelExecutionMode,
  ModelSourceKind,
  ModelsResponse,
  ProfilePresetName,
  QualityTier,
  QuantPolicy,
  ResolvedDesktopConfig,
  ServiceControlAction,
  ServiceControlRequest,
  ServiceProbeResult,
  ServicesStatusResponse,
  StudioTheme,
  UiScale,
} from './types.js';

const execFileAsync = promisify(execFile);

const PACKAGE_VERSION = '0.1.0';
const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 11438;
const DEFAULT_PROXY_URL = 'http://127.0.0.1:11435';
const DEFAULT_RUNTIME_URL = 'http://127.0.0.1:11436';
const DEFAULT_OLLAMA_URL = 'http://127.0.0.1:11434';
const DEFAULT_PROBE_TIMEOUT_MS = 2500;
const DEFAULT_CONVERT_TIMEOUT_MS = 10 * 60 * 1000;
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

  let modelsDir = path.resolve(repoRoot, options.modelsDir ?? path.join(repoRoot, 'models'));
  if (
    options.modelsDir === undefined &&
    typeof persisted.modelsDir === 'string' &&
    persisted.modelsDir.trim().length > 0 &&
    !persisted.modelsDir.includes('..') &&
    !/[\0\r\n]/.test(persisted.modelsDir)
  ) {
    modelsDir = path.resolve(repoRoot, persisted.modelsDir.trim());
  }

  const probeTimeoutMs = options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  if (!Number.isFinite(probeTimeoutMs) || probeTimeoutMs < 100 || probeTimeoutMs > 30_000) {
    throw new Error(`Invalid probeTimeoutMs: ${String(probeTimeoutMs)}`);
  }

  const envConvertMs = Number(process.env['NEXUS_CONVERT_TIMEOUT_MS'] ?? '');
  const convertTimeoutMs =
    options.convertTimeoutMs ??
    (Number.isFinite(envConvertMs) && envConvertMs >= 1000 ? envConvertMs : DEFAULT_CONVERT_TIMEOUT_MS);
  if (!Number.isFinite(convertTimeoutMs) || convertTimeoutMs < 1000 || convertTimeoutMs > 3_600_000) {
    throw new Error(`Invalid convertTimeoutMs: ${String(convertTimeoutMs)}`);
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
    convertTimeoutMs,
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
      architecture: isNxm ? 'universal-nxm-v2 (dual safetensors-nx + cell-major)' : 'unified-nexus',
      quantization: 'ternary-hybrid',
      capabilities: isNxm
        ? ['text', 'mmap-streaming', 'self-growing', 'cell-major', 'safetensors-nx', '1.58-bit-ternary', 'sliced-execution']
        : ['text', 'mmap-streaming', 'native-nexus', '1.58-bit-ternary', 'mamba-ssm', 'sliced-execution'],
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
    const format =
      typeof item['format'] === 'string'
        ? item['format']
        : name.toLowerCase().endsWith('.nxm')
          ? 'nxm-v2'
          : 'nexus-v1';
    const sizeBytes =
      typeof item['file_size_bytes'] === 'number'
        ? item['file_size_bytes']
        : typeof item['size_bytes'] === 'number'
          ? item['size_bytes']
          : null;
    const architecture =
      typeof item['architecture_kind'] === 'string'
        ? item['architecture_kind']
        : typeof item['architecture'] === 'string'
          ? item['architecture']
          : typeof item['family'] === 'string'
            ? item['family']
            : 'nexus-unified';
    const quantization =
      typeof item['quant_policy'] === 'string'
        ? item['quant_policy']
        : typeof item['quantization'] === 'string'
          ? item['quantization']
          : format === 'nxm-v2'
            ? 'ternary-cell-major'
            : '1.58-bit ternary';
    const capabilities =
      format === 'nxm-v2'
        ? ['text', 'native-nexus', 'self-growing', 'cell-major', 'safetensors-nx', '1.58-bit-ternary', 'sliced-execution']
        : ['text', 'native-nexus', 'streaming', '1.58-bit-ternary', 'sliced-execution'];

    const existing = discovered.find((m) => m.id === id);
    if (existing) {
      if (existing.sizeBytes === null && sizeBytes !== null) existing.sizeBytes = sizeBytes;
      if (existing.architecture === 'nexus-unified' && architecture !== 'nexus-unified') existing.architecture = architecture;
      if (existing.quantization === '1.58-bit ternary' && quantization !== '1.58-bit ternary') existing.quantization = quantization;
      continue;
    }
    seenIds.add(id);
    discovered.push({
      id,
      name,
      source: 'nexus-runtime',
      format,
      sizeBytes,
      modifiedAt: null,
      path: typeof item['path'] === 'string' ? item['path'] : null,
      architecture,
      quantization,
      capabilities,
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
 * - Rejects path traversal and `//` protocol-relative pivots in the forwarded suffix (`CWE-22`, `CWE-918`).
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

  // SECURITY: Strip multiple leading slashes (`//evil.example`) to block protocol-relative URL pivots (CWE-918).
  const collapsedSuffix = `/${rawSuffixPath.replace(/^\/+/, '')}`;
  let targetUrl: URL;
  try {
    targetUrl = new URL(collapsedSuffix, targetBase.origin);
  } catch {
    sendJson(res, 400, { error: 'Invalid proxy target path' });
    return;
  }

  // SECURITY: Enforce exact loopback origin match and reject embedded credentials (CWE-918).
  if (
    targetUrl.origin !== targetBase.origin ||
    targetUrl.username ||
    targetUrl.password ||
    !ALLOWED_LOOPBACK_HOSTS.has(targetUrl.hostname.toLowerCase())
  ) {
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

  let activeUpstreamRes: http.IncomingMessage | null = null;
  const upstreamTimeoutMs = /^\/(?:api\/(?:chat|generate|embed)|v1\/chat\/completions)/.test(targetUrl.pathname)
    ? 300_000
    : 30_000;

  const upstreamReq = client.request(
    {
      protocol: targetUrl.protocol,
      hostname: targetUrl.hostname,
      port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
      path: `${targetUrl.pathname}${targetUrl.search}`,
      method: req.method ?? 'GET',
      timeout: upstreamTimeoutMs,
      headers: forwardHeaders,
    },
    (upstreamRes) => {
      activeUpstreamRes = upstreamRes;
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
        if (headerName.toLowerCase().startsWith('x-nexus-') && headerVal !== undefined) {
          res.setHeader(headerName, headerVal);
        }
      }

      upstreamRes.on('error', () => {
        if (!res.writableEnded) {
          res.end();
        }
      });

      // Flush headers immediately so SSE events stream incrementally without buffering.
      res.flushHeaders();
      upstreamRes.pipe(res);
    }
  );

  upstreamReq.on('timeout', () => {
    upstreamReq.destroy(new Error(`Upstream '${upstreamLabel}' timed out after ${upstreamTimeoutMs}ms`));
  });

  upstreamReq.on('error', (err) => {
    if (!res.headersSent) {
      sendJson(res, 502, {
        error: `Local backend '${upstreamLabel}' is unavailable`,
        upstream: targetBase.origin,
        detail: scrubSensitiveText(err.message),
        hint: `Start '${upstreamLabel}' on ${targetBase.origin} and retry.`,
      });
    } else if (!res.writableEnded) {
      res.end();
    }
  });

  res.on('close', () => {
    if (!res.writableEnded) {
      if (!upstreamReq.destroyed) upstreamReq.destroy();
      if (activeUpstreamRes && !activeUpstreamRes.destroyed) activeUpstreamRes.destroy();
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
  if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
    sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
    return;
  }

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

  const safeOutputFilename = /\.(?:nexus|nxm)$/i.test(rawOutputName)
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

  // Resolve relative local file/directory source against repoRoot when present (keep Ollama tags verbatim).
  let resolvedSource = source;
  if (sourceKind !== 'ollama' && !path.isAbsolute(source) && !source.includes(':')) {
    const repoCandidate = path.resolve(config.repoRoot, source);
    if (fs.existsSync(repoCandidate)) {
      resolvedSource = repoCandidate;
    }
  }

  const dryRun = Boolean(payload.dryRun);
  const binaryPath = findCompiledBinary(config.repoRoot, 'nexus-ollama');
  const cliArgs = [
    'compile',
    resolvedSource,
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
      timeout: config.convertTimeoutMs,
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
      stdout: scrubSensitiveText(stdout),
      stderr: scrubSensitiveText(stderr),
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
      stdout: typeof execErr.stdout === 'string' ? scrubSensitiveText(execErr.stdout) : '',
      stderr: typeof execErr.stderr === 'string' ? scrubSensitiveText(execErr.stderr) : '',
      parsedMetrics: null,
      error: scrubSensitiveText(execErr.message ?? 'Conversion process failed'),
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
      if (report && model) {
        report['requested_model'] = model;
      }
    }

    const response: BenchmarkRunResponse = {
      ok: report !== null,
      mode,
      runnerPath,
      durationMs: Number((performance.now() - start).toFixed(1)),
      report,
      stdout: scrubSensitiveText(stdout),
      stderr: scrubSensitiveText(stderr),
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
      stdout: typeof execErr.stdout === 'string' ? scrubSensitiveText(execErr.stdout) : '',
      stderr: typeof execErr.stderr === 'string' ? scrubSensitiveText(execErr.stderr) : '',
      error: scrubSensitiveText(execErr.message ?? 'Benchmark execution failed'),
    };
    sendJson(res, 500, response);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

const ALLOWED_THEMES = new Set<StudioTheme>([
  'dark',
  'midnight',
  'emerald',
  'nord',
  'contrast',
  'light',
]);
const ALLOWED_ACCENTS = new Set<AccentColor>(['cyan', 'violet', 'emerald', 'amber', 'rose']);
const ALLOWED_UI_SCALES = new Set<UiScale>([90, 100, 110]);
const ALLOWED_MODES = new Set<ModelExecutionMode>([
  'standard_proxy',
  'native_nexus',
  'mamba_hybrid',
  'fourth_mode',
]);
const ALLOWED_QUALITY_TIERS = new Set<QualityTier | 'custom'>([
  'low',
  'medium',
  'high',
  'ultra',
  'custom',
]);
const ALLOWED_BACKENDS = new Set<DesktopSettings['computeBackend']>([
  'auto',
  'cpu',
  'simd',
  'wgpu',
]);
const ALLOWED_KV_DTYPES = new Set<DesktopSettings['kvCacheDtype']>([
  'fp16',
  'q8_0',
  'q4_0',
  'zero_ssm',
]);
const ALLOWED_QUORUMS = new Set<DesktopSettings['fourthModeQuorumMode']>([
  'red_blue_verifier_judge',
  'parallel_sweep',
  'consensus_quorum',
]);
const ALLOWED_SWEEPS = new Set<DesktopSettings['fourthModeSweepPolicy']>([
  'incremental_turns',
  'exhaustive_sweep',
]);
const ALLOWED_PRESETS = new Set<ProfilePresetName>([
  'custom',
  'fast-8gb',
  'workstation-32gb',
  'swarm-coordinator',
]);
const ALLOWED_MANAGED_SERVICES = new Set<ManagedServiceName>(['nexus-proxy', 'nexus-runtime']);
const ALLOWED_SERVICE_ACTIONS = new Set<ServiceControlAction>(['start', 'stop', 'restart']);
const MAX_SUPERVISOR_LOG_LINES = 200;

/** Scrubs bearer tokens, Basic auth, PEM private keys, API keys, URL userinfo, and query secrets (`CWE-532`). */
export function scrubSensitiveText(raw: string): string {
  return raw
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi, '[REDACTED_PRIVATE_KEY]')
    .replace(/(Bearer\s+|Basic\s+)[A-Za-z0-9._\-+/=]+/gi, '$1[REDACTED]')
    .replace(/(https?:\/\/)([^\s/@:]+):([^\s/@]+)@/gi, '$1[REDACTED]:[REDACTED]@')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|hf_[A-Za-z0-9_]{8,}|AIza[A-Za-z0-9_-]{12,}|xox[baprs]-[A-Za-z0-9-]+)\b/g, '[REDACTED]')
    .replace(/((?:api[_-]?key|token|secret|password|auth(?:orization)?)\s*[=:]\s*)([^\s,;'"&]+)/gi, '$1[REDACTED]')
    .replace(/([?&](?:token|key|api_key|secret|password)=)([^&\s]+)/gi, '$1[REDACTED]');
}

/** Recursively scrubs sensitive tokens across nested diagnostic JSON values (`CWE-532`). */
function scrubSensitiveJson<T>(value: T): T {
  if (typeof value === 'string') {
    return scrubSensitiveText(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubSensitiveJson(item)) as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubSensitiveJson(v);
    }
    return out as T;
  }
  return value;
}

function validateSafePathInput(rawPath: string, label: string, baseDir?: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.length > 512 || /[\0\r\n]/.test(trimmed) || trimmed.includes('..') || trimmed.startsWith('-')) {
    throw new Error(
      `Invalid ${label}: must be a non-empty path (<=512 chars) without "..", NUL/newlines, or leading "-".`
    );
  }
  return baseDir ? path.resolve(baseDir, trimmed) : path.resolve(trimmed);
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
    mockTools: false,
    fsRoot: null,
    allowWriteTools: false,
    telemetryPollMs: 15_000,
    theme: 'dark',
    accentColor: 'cyan',
    uiScale: 100,
    compactMode: false,
    uiMode: 'simple',
    layoutConfig: null,
    activePreset: 'custom',
    activeModelMode: 'native_nexus',
    activeQualityTier: 'medium',
    // nexus-proxy middleware tuning
    workingMemoryMaxWords: 450,
    episodicRecallBudgetTokens: 256,
    systemInstructionsOverride: null,
    semanticCacheEnabled: true,
    semanticCacheThreshold: 0.9,
    readonlyCacheTtlMs: 300_000,
    failureLoopGuard: true,
    strictSchemaValidation: true,
    requireFactProvenance: true,
    visionDedupEnabled: true,
    computeBackend: 'auto',
    kvCacheDtype: 'q8_0',
    numThreads: 4,
    contextTokens: 4096,
    batchSize: 128,
    gpuOffloadPct: 50,
    lookaheadHorizonK: 4,
    defaultTemp: 0.65,
    defaultTopK: 40,
    defaultTopP: 0.92,
    defaultMaxTokens: 512,
    defaultRepetitionPenalty: 1.1,
    speculativeDecoding: false,
    zeroSkippingEnabled: true,
    modelSizeBHint: 8,
    defaultQuantPolicy: 'ternary-hybrid',
    defaultGroupSize: 128,
    fourthModeSliceB: 1.0,
    fourthModeConcurrencyM: 4,
    fourthModeCoreTrunkB: 0.5,
    fourthModeQuorumMode: 'red_blue_verifier_judge',
    fourthModeSweepPolicy: 'incremental_turns',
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
        settings.dbPath = validateSafePathInput(parsed['dbPath'], 'dbPath', config.repoRoot);
      } catch {
        // Keep safe default
      }
    }
    if (typeof parsed['ramBudgetMb'] === 'number' && Number.isFinite(parsed['ramBudgetMb']) && parsed['ramBudgetMb'] >= 256 && parsed['ramBudgetMb'] <= 2_097_152) {
      settings.ramBudgetMb = Math.round(parsed['ramBudgetMb']);
    }
    if (typeof parsed['tokenBudget'] === 'number' && Number.isFinite(parsed['tokenBudget']) && parsed['tokenBudget'] >= 64 && parsed['tokenBudget'] <= 32_768) {
      settings.tokenBudget = Math.round(parsed['tokenBudget']);
    }
    if (typeof parsed['airlockThreshold'] === 'number' && Number.isFinite(parsed['airlockThreshold']) && parsed['airlockThreshold'] >= 50 && parsed['airlockThreshold'] <= 8_192) {
      settings.airlockThreshold = Math.round(parsed['airlockThreshold']);
    }
    if (typeof parsed['topKTools'] === 'number' && Number.isFinite(parsed['topKTools']) && parsed['topKTools'] >= 1 && parsed['topKTools'] <= 50) {
      settings.topKTools = Math.round(parsed['topKTools']);
    }
    if (typeof parsed['mockOllama'] === 'boolean') {
      settings.mockOllama = parsed['mockOllama'];
    }
    if (typeof parsed['mockTools'] === 'boolean') {
      settings.mockTools = parsed['mockTools'];
    }
    if (typeof parsed['fsRoot'] === 'string' && parsed['fsRoot'].trim().length > 0) {
      try {
        settings.fsRoot = validateSafePathInput(parsed['fsRoot'], 'fsRoot', config.repoRoot);
      } catch {
        settings.fsRoot = null;
      }
    }
    if (typeof parsed['allowWriteTools'] === 'boolean') {
      settings.allowWriteTools = parsed['allowWriteTools'];
    }
    if (typeof parsed['telemetryPollMs'] === 'number' && Number.isFinite(parsed['telemetryPollMs']) && parsed['telemetryPollMs'] >= 1000 && parsed['telemetryPollMs'] <= 300_000) {
      settings.telemetryPollMs = Math.round(parsed['telemetryPollMs']);
    }
    if (typeof parsed['theme'] === 'string' && ALLOWED_THEMES.has(parsed['theme'] as StudioTheme)) {
      settings.theme = parsed['theme'] as StudioTheme;
    }
    if (typeof parsed['accentColor'] === 'string' && ALLOWED_ACCENTS.has(parsed['accentColor'] as AccentColor)) {
      settings.accentColor = parsed['accentColor'] as AccentColor;
    }
    if (typeof parsed['uiScale'] === 'number' && ALLOWED_UI_SCALES.has(parsed['uiScale'] as UiScale)) {
      settings.uiScale = parsed['uiScale'] as UiScale;
    }
    if (typeof parsed['compactMode'] === 'boolean') {
      settings.compactMode = parsed['compactMode'];
    }
    if (parsed['uiMode'] === 'simple' || parsed['uiMode'] === 'advanced') {
      settings.uiMode = parsed['uiMode'];
    }
    if (parsed['layoutConfig'] && typeof parsed['layoutConfig'] === 'object' && !Array.isArray(parsed['layoutConfig'])) {
      const rawJson = JSON.stringify(parsed['layoutConfig']);
      if (Buffer.byteLength(rawJson, 'utf8') <= 16_384) {
        settings.layoutConfig = parsed['layoutConfig'] as Record<string, unknown>;
      }
    }
    if (typeof parsed['activePreset'] === 'string' && ALLOWED_PRESETS.has(parsed['activePreset'] as ProfilePresetName)) {
      settings.activePreset = parsed['activePreset'] as ProfilePresetName;
    }
    if (typeof parsed['activeModelMode'] === 'string' && ALLOWED_MODES.has(parsed['activeModelMode'] as ModelExecutionMode)) {
      settings.activeModelMode = parsed['activeModelMode'] as ModelExecutionMode;
    }
    if (typeof parsed['activeQualityTier'] === 'string' && ALLOWED_QUALITY_TIERS.has(parsed['activeQualityTier'] as QualityTier | 'custom')) {
      settings.activeQualityTier = parsed['activeQualityTier'] as QualityTier | 'custom';
    }
    if (typeof parsed['workingMemoryMaxWords'] === 'number' && Number.isFinite(parsed['workingMemoryMaxWords']) && parsed['workingMemoryMaxWords'] >= 100 && parsed['workingMemoryMaxWords'] <= 4096) {
      settings.workingMemoryMaxWords = Math.round(parsed['workingMemoryMaxWords']);
    }
    if (typeof parsed['episodicRecallBudgetTokens'] === 'number' && Number.isFinite(parsed['episodicRecallBudgetTokens']) && parsed['episodicRecallBudgetTokens'] >= 32 && parsed['episodicRecallBudgetTokens'] <= 8192) {
      settings.episodicRecallBudgetTokens = Math.round(parsed['episodicRecallBudgetTokens']);
    }
    if (typeof parsed['systemInstructionsOverride'] === 'string') {
      const trimmed = parsed['systemInstructionsOverride'].trim();
      settings.systemInstructionsOverride = trimmed ? trimmed.slice(0, 16384) : null;
    }
    if (typeof parsed['semanticCacheEnabled'] === 'boolean') settings.semanticCacheEnabled = parsed['semanticCacheEnabled'];
    if (typeof parsed['semanticCacheThreshold'] === 'number' && Number.isFinite(parsed['semanticCacheThreshold']) && parsed['semanticCacheThreshold'] >= 0.5 && parsed['semanticCacheThreshold'] <= 1.0) {
      settings.semanticCacheThreshold = Number(parsed['semanticCacheThreshold']);
    }
    if (typeof parsed['readonlyCacheTtlMs'] === 'number' && Number.isFinite(parsed['readonlyCacheTtlMs']) && parsed['readonlyCacheTtlMs'] >= 0 && parsed['readonlyCacheTtlMs'] <= 86_400_000) {
      settings.readonlyCacheTtlMs = Math.round(parsed['readonlyCacheTtlMs']);
    }
    if (typeof parsed['failureLoopGuard'] === 'boolean') settings.failureLoopGuard = parsed['failureLoopGuard'];
    if (typeof parsed['strictSchemaValidation'] === 'boolean') settings.strictSchemaValidation = parsed['strictSchemaValidation'];
    if (typeof parsed['requireFactProvenance'] === 'boolean') settings.requireFactProvenance = parsed['requireFactProvenance'];
    if (typeof parsed['visionDedupEnabled'] === 'boolean') settings.visionDedupEnabled = parsed['visionDedupEnabled'];
    if (typeof parsed['computeBackend'] === 'string' && ALLOWED_BACKENDS.has(parsed['computeBackend'] as DesktopSettings['computeBackend'])) {
      settings.computeBackend = parsed['computeBackend'] as DesktopSettings['computeBackend'];
    }
    if (typeof parsed['kvCacheDtype'] === 'string' && ALLOWED_KV_DTYPES.has(parsed['kvCacheDtype'] as DesktopSettings['kvCacheDtype'])) {
      settings.kvCacheDtype = parsed['kvCacheDtype'] as DesktopSettings['kvCacheDtype'];
    }
    if (typeof parsed['numThreads'] === 'number' && Number.isFinite(parsed['numThreads']) && parsed['numThreads'] >= 1 && parsed['numThreads'] <= 512) {
      settings.numThreads = Math.round(parsed['numThreads']);
    }
    if (typeof parsed['contextTokens'] === 'number' && Number.isFinite(parsed['contextTokens']) && parsed['contextTokens'] >= 256 && parsed['contextTokens'] <= 1_048_576) {
      settings.contextTokens = Math.round(parsed['contextTokens']);
    }
    if (typeof parsed['batchSize'] === 'number' && Number.isFinite(parsed['batchSize']) && parsed['batchSize'] >= 1 && parsed['batchSize'] <= 8192) {
      settings.batchSize = Math.round(parsed['batchSize']);
    }
    if (typeof parsed['gpuOffloadPct'] === 'number' && Number.isFinite(parsed['gpuOffloadPct']) && parsed['gpuOffloadPct'] >= 0 && parsed['gpuOffloadPct'] <= 100) {
      settings.gpuOffloadPct = Math.round(parsed['gpuOffloadPct']);
    }
    if (typeof parsed['lookaheadHorizonK'] === 'number' && Number.isFinite(parsed['lookaheadHorizonK']) && parsed['lookaheadHorizonK'] >= 1 && parsed['lookaheadHorizonK'] <= 64) {
      settings.lookaheadHorizonK = Math.round(parsed['lookaheadHorizonK']);
    }
    if (typeof parsed['defaultTemp'] === 'number' && Number.isFinite(parsed['defaultTemp']) && parsed['defaultTemp'] >= 0 && parsed['defaultTemp'] <= 5) {
      settings.defaultTemp = Number(parsed['defaultTemp']);
    }
    if (typeof parsed['defaultTopK'] === 'number' && Number.isFinite(parsed['defaultTopK']) && parsed['defaultTopK'] >= 1 && parsed['defaultTopK'] <= 2048) {
      settings.defaultTopK = Math.round(parsed['defaultTopK']);
    }
    if (typeof parsed['defaultTopP'] === 'number' && Number.isFinite(parsed['defaultTopP']) && parsed['defaultTopP'] >= 0.01 && parsed['defaultTopP'] <= 1.0) {
      settings.defaultTopP = Number(parsed['defaultTopP']);
    }
    if (typeof parsed['defaultMaxTokens'] === 'number' && Number.isFinite(parsed['defaultMaxTokens']) && parsed['defaultMaxTokens'] >= 1 && parsed['defaultMaxTokens'] <= 65536) {
      settings.defaultMaxTokens = Math.round(parsed['defaultMaxTokens']);
    }
    if (typeof parsed['defaultRepetitionPenalty'] === 'number' && Number.isFinite(parsed['defaultRepetitionPenalty']) && parsed['defaultRepetitionPenalty'] >= 0.5 && parsed['defaultRepetitionPenalty'] <= 3.0) {
      settings.defaultRepetitionPenalty = Number(parsed['defaultRepetitionPenalty']);
    }
    if (typeof parsed['speculativeDecoding'] === 'boolean') settings.speculativeDecoding = parsed['speculativeDecoding'];
    if (typeof parsed['zeroSkippingEnabled'] === 'boolean') settings.zeroSkippingEnabled = parsed['zeroSkippingEnabled'];
    if (typeof parsed['modelSizeBHint'] === 'number' && Number.isFinite(parsed['modelSizeBHint']) && parsed['modelSizeBHint'] > 0 && parsed['modelSizeBHint'] <= 1_000_000) {
      settings.modelSizeBHint = Number(parsed['modelSizeBHint']);
    }
    if (typeof parsed['defaultQuantPolicy'] === 'string' && ALLOWED_QUANT_POLICIES.has(parsed['defaultQuantPolicy'] as QuantPolicy)) {
      settings.defaultQuantPolicy = parsed['defaultQuantPolicy'] as QuantPolicy;
    }
    if (typeof parsed['defaultGroupSize'] === 'number' && ALLOWED_GROUP_SIZES.has(parsed['defaultGroupSize'])) {
      settings.defaultGroupSize = parsed['defaultGroupSize'] as 32 | 64 | 128 | 256;
    }
    if (typeof parsed['fourthModeSliceB'] === 'number' && Number.isFinite(parsed['fourthModeSliceB']) && parsed['fourthModeSliceB'] > 0 && parsed['fourthModeSliceB'] <= 100) {
      settings.fourthModeSliceB = Number(parsed['fourthModeSliceB']);
    }
    if (typeof parsed['fourthModeConcurrencyM'] === 'number' && Number.isFinite(parsed['fourthModeConcurrencyM']) && parsed['fourthModeConcurrencyM'] >= 1 && parsed['fourthModeConcurrencyM'] <= 64) {
      settings.fourthModeConcurrencyM = Math.round(parsed['fourthModeConcurrencyM']);
    }
    if (typeof parsed['fourthModeCoreTrunkB'] === 'number' && Number.isFinite(parsed['fourthModeCoreTrunkB']) && parsed['fourthModeCoreTrunkB'] > 0 && parsed['fourthModeCoreTrunkB'] <= 20) {
      settings.fourthModeCoreTrunkB = Number(parsed['fourthModeCoreTrunkB']);
    }
    if (
      typeof parsed['fourthModeQuorumMode'] === 'string' &&
      (ALLOWED_QUORUMS.has(parsed['fourthModeQuorumMode']) || /^[a-z0-9][a-z0-9_-]{1,63}$/.test(parsed['fourthModeQuorumMode']))
    ) {
      settings.fourthModeQuorumMode = parsed['fourthModeQuorumMode'];
    }
    if (typeof parsed['fourthModeSweepPolicy'] === 'string' && ALLOWED_SWEEPS.has(parsed['fourthModeSweepPolicy'] as DesktopSettings['fourthModeSweepPolicy'])) {
      settings.fourthModeSweepPolicy = parsed['fourthModeSweepPolicy'] as DesktopSettings['fourthModeSweepPolicy'];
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

function applyAutoProfileToSettings(
  current: DesktopSettings,
  rec: AutoConfiguredModeProfile,
  modelSizeB?: number
): DesktopSettings {
  return {
    ...current,
    activeModelMode: rec.modelMode,
    activeQualityTier: rec.qualityTier,
    ramBudgetMb: rec.ramBudgetMb,
    tokenBudget: rec.tokenBudget,
    airlockThreshold: rec.airlockThreshold,
    topKTools: rec.topKTools,
    workingMemoryMaxWords: rec.workingMemoryMaxWords,
    episodicRecallBudgetTokens: rec.episodicRecallBudgetTokens,
    semanticCacheEnabled: rec.semanticCacheEnabled,
    semanticCacheThreshold: rec.semanticCacheThreshold,
    visionDedupEnabled: rec.visionDedupEnabled,
    computeBackend: rec.computeBackend,
    kvCacheDtype: rec.kvCacheDtype,
    numThreads: rec.numThreads,
    contextTokens: rec.contextTokens,
    batchSize: rec.batchSize,
    gpuOffloadPct: rec.gpuOffloadPct,
    lookaheadHorizonK: rec.lookaheadHorizonK,
    defaultTemp: rec.defaultTemp,
    defaultTopK: rec.defaultTopK,
    defaultTopP: rec.defaultTopP,
    defaultMaxTokens: rec.maxTokens,
    speculativeDecoding: rec.speculativeDecoding,
    zeroSkippingEnabled: rec.zeroSkippingEnabled,
    modelSizeBHint:
      typeof modelSizeB === 'number' && Number.isFinite(modelSizeB) && modelSizeB > 0
        ? modelSizeB
        : current.modelSizeBHint,
    defaultQuantPolicy: rec.quantPolicy,
    defaultGroupSize: rec.defaultGroupSize,
    fourthModeSliceB: rec.fourthModeSliceB,
    fourthModeConcurrencyM: rec.fourthModeConcurrencyM,
    fourthModeCoreTrunkB: rec.fourthModeCoreTrunkB,
    fourthModeQuorumMode: rec.fourthModeQuorumMode,
    fourthModeSweepPolicy: rec.fourthModeSweepPolicy,
  };
}

function applySettingsPatch(
  current: DesktopSettings,
  body: Record<string, unknown>,
  config: ResolvedDesktopConfig
): DesktopSettings {
  const nextSettings: DesktopSettings = { ...current };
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
    nextSettings.modelsDir = validateSafePathInput(body['modelsDir'], 'modelsDir', config.repoRoot);
  }
  if (typeof body['dbPath'] === 'string') {
    nextSettings.dbPath = validateSafePathInput(body['dbPath'], 'dbPath', config.repoRoot);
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
    if (!Number.isFinite(val) || val < 64 || val > 32_768) {
      throw new Error('tokenBudget must be between 64 and 32768');
    }
    nextSettings.tokenBudget = Math.round(val);
  }
  if (body['airlockThreshold'] !== undefined) {
    const val = Number(body['airlockThreshold']);
    if (!Number.isFinite(val) || val < 50 || val > 8_192) {
      throw new Error('airlockThreshold must be between 50 and 8192');
    }
    nextSettings.airlockThreshold = Math.round(val);
  }
  if (body['topKTools'] !== undefined) {
    const val = Number(body['topKTools']);
    if (!Number.isFinite(val) || val < 1 || val > 50) {
      throw new Error('topKTools must be between 1 and 50');
    }
    nextSettings.topKTools = Math.round(val);
  }
  if (typeof body['mockOllama'] === 'boolean') nextSettings.mockOllama = body['mockOllama'];
  if (typeof body['mockTools'] === 'boolean') nextSettings.mockTools = body['mockTools'];
  if (body['fsRoot'] === null || body['fsRoot'] === '') {
    nextSettings.fsRoot = null;
  } else if (typeof body['fsRoot'] === 'string') {
    const candidateRoot = validateSafePathInput(body['fsRoot'], 'fsRoot', config.repoRoot);
    if (!fs.existsSync(candidateRoot) || !fs.statSync(candidateRoot).isDirectory()) {
      throw new Error(`Invalid fsRoot: directory does not exist '${candidateRoot}'`);
    }
    nextSettings.fsRoot = candidateRoot;
  }
  if (typeof body['allowWriteTools'] === 'boolean') nextSettings.allowWriteTools = body['allowWriteTools'];
  if (body['telemetryPollMs'] !== undefined) {
    const val = Number(body['telemetryPollMs']);
    if (!Number.isFinite(val) || val < 1000 || val > 300_000) {
      throw new Error('telemetryPollMs must be between 1000 and 300000 ms');
    }
    nextSettings.telemetryPollMs = Math.round(val);
  }
  if (typeof body['compactMode'] === 'boolean') nextSettings.compactMode = body['compactMode'];
  if (body['uiMode'] !== undefined) {
    if (body['uiMode'] !== 'simple' && body['uiMode'] !== 'advanced') {
      throw new Error("uiMode must be 'simple' or 'advanced'");
    }
    nextSettings.uiMode = body['uiMode'];
  }
  if (body['layoutConfig'] !== undefined) {
    if (body['layoutConfig'] === null) {
      nextSettings.layoutConfig = null;
    } else if (typeof body['layoutConfig'] === 'object' && !Array.isArray(body['layoutConfig'])) {
      const serialized = JSON.stringify(body['layoutConfig']);
      if (Buffer.byteLength(serialized, 'utf8') > 16_384) {
        throw new Error('layoutConfig exceeds 16 KiB limit');
      }
      nextSettings.layoutConfig = JSON.parse(serialized) as Record<string, unknown>;
    } else {
      throw new Error('layoutConfig must be an object or null');
    }
  }
  if (typeof body['theme'] === 'string') {
    if (!ALLOWED_THEMES.has(body['theme'] as StudioTheme)) {
      throw new Error(`Invalid theme '${body['theme']}'. Allowed: dark, midnight, emerald, nord, contrast, light`);
    }
    nextSettings.theme = body['theme'] as StudioTheme;
  }
  if (typeof body['accentColor'] === 'string') {
    if (!ALLOWED_ACCENTS.has(body['accentColor'] as AccentColor)) {
      throw new Error(`Invalid accentColor '${body['accentColor']}'.`);
    }
    nextSettings.accentColor = body['accentColor'] as AccentColor;
  }
  if (body['uiScale'] !== undefined) {
    const scaleVal = Number(body['uiScale']);
    if (!ALLOWED_UI_SCALES.has(scaleVal as UiScale)) {
      throw new Error('uiScale must be 90, 100, or 110');
    }
    nextSettings.uiScale = scaleVal as UiScale;
  }
  if (typeof body['activePreset'] === 'string') {
    if (!ALLOWED_PRESETS.has(body['activePreset'] as ProfilePresetName)) {
      throw new Error(`Invalid preset '${body['activePreset']}'`);
    }
    nextSettings.activePreset = body['activePreset'] as ProfilePresetName;
  }
  if (typeof body['activeModelMode'] === 'string') {
    if (!ALLOWED_MODES.has(body['activeModelMode'] as ModelExecutionMode)) {
      throw new Error(`Invalid activeModelMode '${body['activeModelMode']}'`);
    }
    nextSettings.activeModelMode = body['activeModelMode'] as ModelExecutionMode;
  }
  if (typeof body['activeQualityTier'] === 'string') {
    if (!ALLOWED_QUALITY_TIERS.has(body['activeQualityTier'] as QualityTier | 'custom')) {
      throw new Error(`Invalid activeQualityTier '${body['activeQualityTier']}'`);
    }
    nextSettings.activeQualityTier = body['activeQualityTier'] as QualityTier | 'custom';
  }
  if (body['workingMemoryMaxWords'] !== undefined) {
    const val = Number(body['workingMemoryMaxWords']);
    if (!Number.isFinite(val) || val < 100 || val > 4096) throw new Error('workingMemoryMaxWords must be 100..4096');
    nextSettings.workingMemoryMaxWords = Math.round(val);
  }
  if (body['episodicRecallBudgetTokens'] !== undefined) {
    const val = Number(body['episodicRecallBudgetTokens']);
    if (!Number.isFinite(val) || val < 32 || val > 8192) throw new Error('episodicRecallBudgetTokens must be 32..8192');
    nextSettings.episodicRecallBudgetTokens = Math.round(val);
  }
  if (body['systemInstructionsOverride'] !== undefined) {
    if (body['systemInstructionsOverride'] === null || body['systemInstructionsOverride'] === '') {
      nextSettings.systemInstructionsOverride = null;
    } else if (typeof body['systemInstructionsOverride'] === 'string') {
      const trimmed = body['systemInstructionsOverride'].trim();
      if (trimmed.length > 16384) throw new Error('systemInstructionsOverride exceeds 16384 characters');
      nextSettings.systemInstructionsOverride = trimmed.length > 0 ? trimmed : null;
    } else {
      throw new Error('systemInstructionsOverride must be string or null');
    }
  }
  if (typeof body['semanticCacheEnabled'] === 'boolean') nextSettings.semanticCacheEnabled = body['semanticCacheEnabled'];
  if (body['semanticCacheThreshold'] !== undefined) {
    const val = Number(body['semanticCacheThreshold']);
    if (!Number.isFinite(val) || val < 0.5 || val > 1.0) throw new Error('semanticCacheThreshold must be 0.50..1.00');
    nextSettings.semanticCacheThreshold = Number(val);
  }
  if (body['readonlyCacheTtlMs'] !== undefined) {
    const val = Number(body['readonlyCacheTtlMs']);
    if (!Number.isFinite(val) || val < 0 || val > 86_400_000) throw new Error('readonlyCacheTtlMs must be 0..86400000');
    nextSettings.readonlyCacheTtlMs = Math.round(val);
  }
  if (typeof body['failureLoopGuard'] === 'boolean') nextSettings.failureLoopGuard = body['failureLoopGuard'];
  if (typeof body['strictSchemaValidation'] === 'boolean') nextSettings.strictSchemaValidation = body['strictSchemaValidation'];
  if (typeof body['requireFactProvenance'] === 'boolean') nextSettings.requireFactProvenance = body['requireFactProvenance'];
  if (typeof body['visionDedupEnabled'] === 'boolean') nextSettings.visionDedupEnabled = body['visionDedupEnabled'];
  if (typeof body['computeBackend'] === 'string') {
    if (!ALLOWED_BACKENDS.has(body['computeBackend'] as DesktopSettings['computeBackend'])) {
      throw new Error(`Invalid computeBackend '${body['computeBackend']}'`);
    }
    nextSettings.computeBackend = body['computeBackend'] as DesktopSettings['computeBackend'];
  }
  if (typeof body['kvCacheDtype'] === 'string') {
    if (!ALLOWED_KV_DTYPES.has(body['kvCacheDtype'] as DesktopSettings['kvCacheDtype'])) {
      throw new Error(`Invalid kvCacheDtype '${body['kvCacheDtype']}'`);
    }
    nextSettings.kvCacheDtype = body['kvCacheDtype'] as DesktopSettings['kvCacheDtype'];
  }
  if (body['numThreads'] !== undefined) {
    const val = Number(body['numThreads']);
    if (!Number.isFinite(val) || val < 1 || val > 512) throw new Error('numThreads must be 1..512');
    nextSettings.numThreads = Math.round(val);
  }
  if (body['contextTokens'] !== undefined) {
    const val = Number(body['contextTokens']);
    if (!Number.isFinite(val) || val < 256 || val > 1_048_576) throw new Error('contextTokens must be 256..1048576');
    nextSettings.contextTokens = Math.round(val);
  }
  if (body['batchSize'] !== undefined) {
    const val = Number(body['batchSize']);
    if (!Number.isFinite(val) || val < 1 || val > 8192) throw new Error('batchSize must be 1..8192');
    nextSettings.batchSize = Math.round(val);
  }
  if (body['gpuOffloadPct'] !== undefined) {
    const val = Number(body['gpuOffloadPct']);
    if (!Number.isFinite(val) || val < 0 || val > 100) throw new Error('gpuOffloadPct must be 0..100');
    nextSettings.gpuOffloadPct = Math.round(val);
  }
  if (body['lookaheadHorizonK'] !== undefined) {
    const val = Number(body['lookaheadHorizonK']);
    if (!Number.isFinite(val) || val < 1 || val > 64) throw new Error('lookaheadHorizonK must be 1..64');
    nextSettings.lookaheadHorizonK = Math.round(val);
  }
  if (body['defaultTemp'] !== undefined) {
    const val = Number(body['defaultTemp']);
    if (!Number.isFinite(val) || val < 0 || val > 5) throw new Error('defaultTemp must be 0..5.0');
    nextSettings.defaultTemp = Number(val);
  }
  if (body['defaultTopK'] !== undefined) {
    const val = Number(body['defaultTopK']);
    if (!Number.isFinite(val) || val < 1 || val > 2048) throw new Error('defaultTopK must be 1..2048');
    nextSettings.defaultTopK = Math.round(val);
  }
  if (body['defaultTopP'] !== undefined) {
    const val = Number(body['defaultTopP']);
    if (!Number.isFinite(val) || val < 0.01 || val > 1.0) throw new Error('defaultTopP must be 0.01..1.0');
    nextSettings.defaultTopP = Number(val);
  }
  if (body['defaultMaxTokens'] !== undefined) {
    const val = Number(body['defaultMaxTokens']);
    if (!Number.isFinite(val) || val < 1 || val > 65536) throw new Error('defaultMaxTokens must be 1..65536');
    nextSettings.defaultMaxTokens = Math.round(val);
  }
  if (body['defaultRepetitionPenalty'] !== undefined) {
    const val = Number(body['defaultRepetitionPenalty']);
    if (!Number.isFinite(val) || val < 0.5 || val > 3.0) throw new Error('defaultRepetitionPenalty must be 0.5..3.0');
    nextSettings.defaultRepetitionPenalty = Number(val);
  }
  if (typeof body['speculativeDecoding'] === 'boolean') nextSettings.speculativeDecoding = body['speculativeDecoding'];
  if (typeof body['zeroSkippingEnabled'] === 'boolean') nextSettings.zeroSkippingEnabled = body['zeroSkippingEnabled'];
  if (body['modelSizeBHint'] !== undefined) {
    const val = Number(body['modelSizeBHint']);
    if (!Number.isFinite(val) || val <= 0 || val > 1_000_000) throw new Error('modelSizeBHint must be in (0, 1000000]');
    nextSettings.modelSizeBHint = Number(val);
  }
  if (typeof body['defaultQuantPolicy'] === 'string') {
    if (!ALLOWED_QUANT_POLICIES.has(body['defaultQuantPolicy'] as QuantPolicy)) {
      throw new Error(`Invalid defaultQuantPolicy '${body['defaultQuantPolicy']}'`);
    }
    nextSettings.defaultQuantPolicy = body['defaultQuantPolicy'] as QuantPolicy;
  }
  if (body['defaultGroupSize'] !== undefined) {
    const val = Number(body['defaultGroupSize']);
    if (!ALLOWED_GROUP_SIZES.has(val)) throw new Error('defaultGroupSize must be 32, 64, 128, or 256');
    nextSettings.defaultGroupSize = val as 32 | 64 | 128 | 256;
  }
  if (body['fourthModeSliceB'] !== undefined) {
    const val = Number(body['fourthModeSliceB']);
    if (!Number.isFinite(val) || val <= 0 || val > 100) throw new Error('fourthModeSliceB must be in (0, 100]');
    nextSettings.fourthModeSliceB = Number(val);
  }
  if (body['fourthModeConcurrencyM'] !== undefined) {
    const val = Number(body['fourthModeConcurrencyM']);
    if (!Number.isFinite(val) || val < 1 || val > 64) throw new Error('fourthModeConcurrencyM must be 1..64');
    nextSettings.fourthModeConcurrencyM = Math.round(val);
  }
  if (body['fourthModeCoreTrunkB'] !== undefined) {
    const val = Number(body['fourthModeCoreTrunkB']);
    if (!Number.isFinite(val) || val <= 0 || val > 20) throw new Error('fourthModeCoreTrunkB must be in (0, 20]');
    nextSettings.fourthModeCoreTrunkB = Number(val);
  }
  if (typeof body['fourthModeQuorumMode'] === 'string') {
    const qSlug = body['fourthModeQuorumMode'].trim();
    if (!ALLOWED_QUORUMS.has(qSlug) && !/^[a-z0-9][a-z0-9_-]{1,63}$/.test(qSlug)) {
      throw new Error(`Invalid fourthModeQuorumMode '${body['fourthModeQuorumMode']}'`);
    }
    nextSettings.fourthModeQuorumMode = qSlug;
  }
  if (typeof body['fourthModeSweepPolicy'] === 'string') {
    if (!ALLOWED_SWEEPS.has(body['fourthModeSweepPolicy'] as DesktopSettings['fourthModeSweepPolicy'])) {
      throw new Error(`Invalid fourthModeSweepPolicy '${body['fourthModeSweepPolicy']}'`);
    }
    nextSettings.fourthModeSweepPolicy = body['fourthModeSweepPolicy'] as DesktopSettings['fourthModeSweepPolicy'];
  }
  return nextSettings;
}

async function loopbackJsonRequest(
  baseUrl: URL,
  endpointPath: string,
  method: 'GET' | 'POST' | 'DELETE',
  payload: Record<string, unknown> | null,
  timeoutMs: number
): Promise<{ online: boolean; statusCode: number | null; body: Record<string, unknown> | null }> {
  const safeBase = validateLoopbackUrl(baseUrl.origin, 'loopbackTarget');
  const transport = safeBase.protocol === 'https:' ? https : http;
  const serialized = payload ? JSON.stringify(payload) : null;
  return new Promise((resolve) => {
    const req = transport.request(
      {
        protocol: safeBase.protocol,
        hostname: safeBase.hostname,
        port: safeBase.port,
        path: endpointPath,
        method,
        timeout: timeoutMs,
        headers: serialized
          ? {
              'Content-Type': 'application/json',
              'Content-Length': String(Buffer.byteLength(serialized)),
            }
          : { Accept: 'application/json' },
      },
      (upstreamRes) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        upstreamRes.on('data', (c: Buffer) => {
          bytes += c.byteLength;
          if (bytes <= 512 * 1024) {
            chunks.push(c);
          }
        });
        upstreamRes.on('end', () => {
          const status = upstreamRes.statusCode ?? null;
          let parsed: Record<string, unknown> | null = null;
          try {
            const p = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
            if (p && typeof p === 'object' && !Array.isArray(p)) {
              parsed = p as Record<string, unknown>;
            }
          } catch {
            parsed = null;
          }
          resolve({
            online: status !== null && status >= 200 && status < 300,
            statusCode: status,
            body: parsed,
          });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy();
      resolve({ online: false, statusCode: null, body: null });
    });
    req.on('error', () => {
      resolve({ online: false, statusCode: null, body: null });
    });
    if (serialized) {
      req.write(serialized);
    }
    req.end();
  });
}

async function pushLiveBackendTuning(
  config: ResolvedDesktopConfig,
  settings: DesktopSettings
): Promise<{
  proxySynced: boolean;
  runtimeSynced: boolean;
}> {
  const proxyPayload = {
    token_budget: settings.tokenBudget,
    airlock_threshold: settings.airlockThreshold,
    top_k_tools: settings.topKTools,
    working_memory_max_words: settings.workingMemoryMaxWords,
    episodic_recall_budget_tokens: settings.episodicRecallBudgetTokens,
    system_instructions_override: settings.systemInstructionsOverride,
    semantic_cache_enabled: settings.semanticCacheEnabled,
    semantic_cache_threshold: settings.semanticCacheThreshold,
    readonly_cache_ttl_ms: settings.readonlyCacheTtlMs,
    failure_loop_guard: settings.failureLoopGuard,
    strict_schema_validation: settings.strictSchemaValidation,
    require_fact_provenance: settings.requireFactProvenance,
    vision_dedup_enabled: settings.visionDedupEnabled,
    active_model_mode: settings.activeModelMode,
    quality_tier: settings.activeQualityTier,
  };
  const runtimePayload = {
    active_mode: settings.activeModelMode,
    quality_tier: settings.activeQualityTier,
    compute_backend: settings.computeBackend,
    kv_cache_dtype: settings.kvCacheDtype,
    threads: settings.numThreads,
    context_tokens: settings.contextTokens,
    batch_size: settings.batchSize,
    ram_budget_mb: settings.ramBudgetMb ?? undefined,
    gpu_offload_pct: settings.gpuOffloadPct,
    mmap_lookahead_horizon_k: settings.lookaheadHorizonK,
    default_temperature: settings.defaultTemp,
    default_top_k: settings.defaultTopK,
    default_top_p: settings.defaultTopP,
    default_max_tokens: settings.defaultMaxTokens,
    default_repetition_penalty: settings.defaultRepetitionPenalty,
    speculative_decoding: settings.speculativeDecoding,
    zero_skipping_enabled: settings.zeroSkippingEnabled,
    model_size_b_hint: settings.modelSizeBHint,
  };
  const timeoutMs = Math.min(1200, config.probeTimeoutMs);
  const [proxyRes, runtimeRes] = await Promise.all([
    loopbackJsonRequest(config.proxyUrl, '/nexus/config', 'POST', proxyPayload, timeoutMs),
    loopbackJsonRequest(config.runtimeUrl, '/v1/nexus/runtime/config', 'POST', runtimePayload, timeoutMs),
  ]);
  return {
    proxySynced: proxyRes.online,
    runtimeSynced: runtimeRes.online,
  };
}

interface DesktopGovernorConfig {
  enabled: boolean;
  model_id: string;
  total_model_b: number;
  core_trunk_b: number;
  base_slice_size_b: number;
  base_concurrency_m: number;
  target_cpu_pct: number;
  target_gpu_pct: number;
  target_ram_mb: number;
  project_context_tokens: number;
  mamba_spatial_graph_enabled: boolean;
  overload_auto_trigger: boolean;
  anti_hallucination_guard: boolean;
  preferred_policy: string;
  allowed_policies: string[];
  allow_p2p_sweep_offload: boolean;
  quorum_mode: string;
  round_robin_cursor: number;
}

interface DesktopP2pSweepPeer {
  peer_id: string;
  display_name: string;
  endpoint_url: string;
  trust_tier: 'private' | 'trusted' | 'public';
  slice_size_b: number;
  concurrency_m: number;
  target_cpu_pct: number;
  target_gpu_pct: number;
  target_ram_mb: number;
  online: boolean;
  role: string;
}

const VALID_GOVERNOR_POLICIES = new Set([
  'exhaustive_sweep',
  'incremental_round_robin',
  'random_uniform',
  'random_weighted_hotspot',
  'random_stratified_bucket',
  'random_paired_antithetic',
  'adaptive_hybrid',
]);

const AVAILABLE_GOVERNOR_POLICIES = [
  { id: 'exhaustive_sweep', label: 'Full Audit Sweep (Exhaustive 100%)', is_randomized: false },
  { id: 'incremental_round_robin', label: 'Incremental Round-Robin Cursor', is_randomized: false },
  { id: 'random_uniform', label: 'Random Uniform Section', is_randomized: true },
  { id: 'random_weighted_hotspot', label: 'Random Weighted Hotspot', is_randomized: true },
  { id: 'random_stratified_bucket', label: 'Random Stratified Depth Band', is_randomized: true },
  { id: 'random_paired_antithetic', label: 'Random Paired Antithetic Mirror', is_randomized: true },
  { id: 'adaptive_hybrid', label: 'Adaptive Hybrid Pool Selector', is_randomized: false },
];

function defaultDesktopGovernorConfig(): DesktopGovernorConfig {
  return {
    enabled: true,
    model_id: 'nexus-universal-600b',
    total_model_b: 600,
    core_trunk_b: 0.5,
    base_slice_size_b: 1.0,
    base_concurrency_m: 4,
    target_cpu_pct: 75,
    target_gpu_pct: 80,
    target_ram_mb: 2048,
    project_context_tokens: 1_000_000,
    mamba_spatial_graph_enabled: true,
    overload_auto_trigger: true,
    anti_hallucination_guard: true,
    preferred_policy: 'adaptive_hybrid',
    allowed_policies: [
      'random_uniform',
      'random_weighted_hotspot',
      'random_stratified_bucket',
      'random_paired_antithetic',
      'incremental_round_robin',
    ],
    allow_p2p_sweep_offload: true,
    quorum_mode: 'red_blue_verifier_judge',
    round_robin_cursor: 0,
  };
}

function loadDesktopGovernorState(dataDir: string): {
  governorConfig: DesktopGovernorConfig;
  peers: DesktopP2pSweepPeer[];
} {
  const filePath = path.join(dataDir, 'governor-p2p-state.json');
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const govRaw = (parsed['governorConfig'] ?? {}) as Partial<DesktopGovernorConfig>;
    const merged: DesktopGovernorConfig = {
      ...defaultDesktopGovernorConfig(),
      ...govRaw,
      allowed_policies: Array.isArray(govRaw.allowed_policies)
        ? govRaw.allowed_policies.filter((p): p is string => typeof p === 'string' && VALID_GOVERNOR_POLICIES.has(p))
        : defaultDesktopGovernorConfig().allowed_policies,
    };
    const peers = Array.isArray(parsed['peers']) ? (parsed['peers'] as DesktopP2pSweepPeer[]) : [];
    return { governorConfig: merged, peers };
  } catch {
    return { governorConfig: defaultDesktopGovernorConfig(), peers: [] };
  }
}

function saveDesktopGovernorState(
  dataDir: string,
  state: { governorConfig: DesktopGovernorConfig; peers: DesktopP2pSweepPeer[] }
): void {
  fs.mkdirSync(dataDir, { recursive: true });
  const target = path.join(dataDir, 'governor-p2p-state.json');
  const tmp = path.join(dataDir, `.governor-p2p-state.${process.pid}.tmp`);
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), 'utf8');
  fs.renameSync(tmp, target);
}

function validateAndSanitizeGovernorConfig(raw: Record<string, unknown>, base: DesktopGovernorConfig): DesktopGovernorConfig {
  const num = (k: string, def: number, min: number, max: number): number => {
    const v = raw[k];
    if (typeof v !== 'number' || !Number.isFinite(v)) return def;
    return Math.min(max, Math.max(min, v));
  };
  const modelId = typeof raw['model_id'] === 'string' && raw['model_id'].trim() ? raw['model_id'].trim().slice(0, 160) : base.model_id;
  if (/[\0\r\n]/.test(modelId)) {
    throw new Error('Invalid control characters in model_id');
  }
  const preferredPolicy =
    typeof raw['preferred_policy'] === 'string' && VALID_GOVERNOR_POLICIES.has(raw['preferred_policy'])
      ? raw['preferred_policy']
      : base.preferred_policy;
  const rawAllowed = Array.isArray(raw['allowed_policies'])
    ? raw['allowed_policies'].filter((p): p is string => typeof p === 'string' && VALID_GOVERNOR_POLICIES.has(p))
    : base.allowed_policies;
  return {
    enabled: typeof raw['enabled'] === 'boolean' ? raw['enabled'] : base.enabled,
    model_id: modelId,
    total_model_b: num('total_model_b', base.total_model_b, 0.25, 50_000),
    core_trunk_b: num('core_trunk_b', base.core_trunk_b, 0.05, 8),
    base_slice_size_b: num('base_slice_size_b', base.base_slice_size_b, 0.1, 64),
    base_concurrency_m: Math.round(num('base_concurrency_m', base.base_concurrency_m, 1, 64)),
    target_cpu_pct: num('target_cpu_pct', base.target_cpu_pct, 5, 100),
    target_gpu_pct: num('target_gpu_pct', base.target_gpu_pct, 0, 100),
    target_ram_mb: num('target_ram_mb', base.target_ram_mb, 128, 2_097_152),
    project_context_tokens: Math.round(num('project_context_tokens', base.project_context_tokens, 1, 2_000_000_000)),
    mamba_spatial_graph_enabled:
      typeof raw['mamba_spatial_graph_enabled'] === 'boolean'
        ? raw['mamba_spatial_graph_enabled']
        : base.mamba_spatial_graph_enabled,
    overload_auto_trigger:
      typeof raw['overload_auto_trigger'] === 'boolean' ? raw['overload_auto_trigger'] : base.overload_auto_trigger,
    anti_hallucination_guard:
      typeof raw['anti_hallucination_guard'] === 'boolean'
        ? raw['anti_hallucination_guard']
        : base.anti_hallucination_guard,
    preferred_policy: preferredPolicy,
    allowed_policies: rawAllowed.length > 0 ? Array.from(new Set(rawAllowed)) : [preferredPolicy],
    allow_p2p_sweep_offload:
      typeof raw['allow_p2p_sweep_offload'] === 'boolean'
        ? raw['allow_p2p_sweep_offload']
        : base.allow_p2p_sweep_offload,
    quorum_mode: typeof raw['quorum_mode'] === 'string' && raw['quorum_mode'].trim() ? raw['quorum_mode'].trim().slice(0, 64) : base.quorum_mode,
    round_robin_cursor: Math.max(0, Math.round(num('round_robin_cursor', base.round_robin_cursor, 0, 200_000))),
  };
}

function validateAndNormalizeP2pPeer(raw: Record<string, unknown>): DesktopP2pSweepPeer {
  const peerId = typeof raw['peer_id'] === 'string' ? raw['peer_id'].trim() : '';
  if (!peerId || peerId.length > 64 || !/^[A-Za-z0-9._-]+$/.test(peerId)) {
    throw new Error('peer_id must be 1..=64 chars in [A-Za-z0-9._-]');
  }
  const ep = typeof raw['endpoint_url'] === 'string' ? raw['endpoint_url'].trim() : '';
  if (!ep || ep.length > 256 || /[\0\r\n]/.test(ep)) {
    throw new Error('Invalid P2P peer endpoint URL');
  }
  let parsed: URL;
  try {
    parsed = new URL(ep);
  } catch {
    throw new Error('P2P peer endpoint_url must be a valid URL');
  }
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
    throw new Error('P2P peer endpoint must use http/https without embedded credentials (CWE-918)');
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || host === '0.0.0.0' || host === '::' || host.startsWith('169.254.') || host === 'metadata.google.internal') {
    throw new Error(`Blocked P2P peer host '${host}' (CWE-918 metadata/wildcard guard)`);
  }
  const tierRaw = typeof raw['trust_tier'] === 'string' ? raw['trust_tier'] : 'trusted';
  if (tierRaw !== 'private' && tierRaw !== 'trusted' && tierRaw !== 'public') {
    throw new Error('trust_tier must be private, trusted, or public');
  }
  const num = (v: unknown, def: number, min: number, max: number) =>
    typeof v === 'number' && Number.isFinite(v) ? Math.min(max, Math.max(min, v)) : def;
  return {
    peer_id: peerId,
    display_name: typeof raw['display_name'] === 'string' && raw['display_name'].trim() ? raw['display_name'].trim().slice(0, 96) : peerId,
    endpoint_url: parsed.origin,
    trust_tier: tierRaw,
    slice_size_b: num(raw['slice_size_b'], 1.0, 0.1, 64),
    concurrency_m: Math.round(num(raw['concurrency_m'], 4, 1, 64)),
    target_cpu_pct: num(raw['target_cpu_pct'], 75, 5, 100),
    target_gpu_pct: num(raw['target_gpu_pct'], 80, 0, 100),
    target_ram_mb: num(raw['target_ram_mb'], 1024, 128, 2_097_152),
    online: raw['online'] === false ? false : true,
    role: typeof raw['role'] === 'string' && raw['role'].trim() ? raw['role'].trim().slice(0, 48) : 'audit_worker',
  };
}

function bParamsToTernaryMb(paramsB: number): number {
  return (paramsB * 1_000_000_000 * 2.25) / (8 * 1024 * 1024);
}

function evaluateGovernorLocally(
  cfg: DesktopGovernorConfig,
  sample: Record<string, unknown>,
  onlinePeerCount: number
): Record<string, unknown> {
  const num = (k: string, def: number, min: number, max: number) => {
    const v = sample[k];
    return typeof v === 'number' && Number.isFinite(v) ? Math.min(max, Math.max(min, v)) : def;
  };
  const observedCpu = num('observed_cpu_pct', 62, 0, 100);
  const observedGpu = num('observed_gpu_pct', 70, 0, 100);
  const observedRam = num('observed_ram_mb', 1024, 0, 2_097_152);
  const growthDelta = num('model_growth_delta_b', 0, 0, 10_000);
  if (growthDelta > 0) {
    cfg.total_model_b = Math.min(50_000, cfg.total_model_b + growthDelta);
  }
  const activeCtx = Math.round(num('active_context_tokens', cfg.project_context_tokens, 1, 2_000_000_000));
  cfg.project_context_tokens = Math.max(cfg.project_context_tokens, activeCtx);
  const turnNonce = Math.max(0, Math.round(num('turn_nonce', 1, 0, 1_000_000)));
  const promptText = typeof sample['prompt'] === 'string' ? sample['prompt'] : 'Audit sweep prompt';

  const calcRamMb = (sliceB: number, m: number, coreB: number): number => {
    const effCore = Math.min(coreB, sliceB);
    const trunkMb = bParamsToTernaryMb(effCore);
    const specMb = bParamsToTernaryMb(Math.max(0.05, sliceB - effCore));
    const ssmMb = m * 16;
    return Math.round((trunkMb + m * specMb + ssmMb) * 10) / 10;
  };

  const baseRam = calcRamMb(cfg.base_slice_size_b, cfg.base_concurrency_m, cfg.core_trunk_b);
  const reasons: string[] = [];
  if (observedCpu > cfg.target_cpu_pct) reasons.push(`cpu_usage (${observedCpu.toFixed(1)}% > ${cfg.target_cpu_pct.toFixed(1)}%)`);
  if (cfg.target_gpu_pct > 0 && observedGpu > cfg.target_gpu_pct) reasons.push(`gpu_usage (${observedGpu.toFixed(1)}% > ${cfg.target_gpu_pct.toFixed(1)}%)`);
  if (observedRam > cfg.target_ram_mb || baseRam > cfg.target_ram_mb) reasons.push(`ram_budget (${observedRam.toFixed(0)} MiB load / ${baseRam.toFixed(0)} MiB slice window > ${cfg.target_ram_mb.toFixed(0)} MiB)`);
  if (cfg.project_context_tokens >= 1_000_000) reasons.push(`massive_context_window (${cfg.project_context_tokens.toLocaleString()} tokens routed via Mamba spatial graph)`);
  if (growthDelta > 0) reasons.push(`runtime_model_growth (+${growthDelta.toFixed(2)}B -> ${cfg.total_model_b.toFixed(2)}B)`);

  const overloadDetected = reasons.length > 0;
  let effSliceB = Math.min(cfg.base_slice_size_b, cfg.total_model_b);
  let effM = cfg.base_concurrency_m;
  let effRam = baseRam;

  if (cfg.enabled && ((overloadDetected && cfg.overload_auto_trigger) || baseRam > cfg.target_ram_mb)) {
    const cpuRatio = observedCpu > cfg.target_cpu_pct && observedCpu > 1 ? Math.max(0.25, cfg.target_cpu_pct / observedCpu) : 1;
    const gpuRatio = cfg.target_gpu_pct > 0 && observedGpu > cfg.target_gpu_pct && observedGpu > 1 ? Math.max(0.25, cfg.target_gpu_pct / observedGpu) : 1;
    const maxM = Math.max(1, Math.floor(cfg.base_concurrency_m * Math.min(cpuRatio, gpuRatio)));
    let picked = false;
    for (const sb of [cfg.base_slice_size_b, 2.0, 1.0, 0.5, 0.25]) {
      const bnd = Math.max(0.1, Math.min(sb, cfg.total_model_b));
      let mTry = Math.min(maxM, cfg.base_concurrency_m);
      while (mTry >= 1) {
        const ram = calcRamMb(bnd, mTry, cfg.core_trunk_b);
        if (ram <= cfg.target_ram_mb) {
          effSliceB = bnd;
          effM = mTry;
          effRam = ram;
          picked = true;
          break;
        }
        if (mTry === 1) break;
        mTry = Math.max(1, Math.floor(mTry / 2));
      }
      if (picked) break;
    }
    if (!picked) {
      effSliceB = Math.min(0.25, cfg.total_model_b);
      effM = 1;
      effRam = calcRamMb(effSliceB, 1, cfg.core_trunk_b);
    }
  }

  const nSlices = Math.max(1, Math.ceil(cfg.total_model_b / effSliceB));
  const pool = cfg.allowed_policies.length > 0 ? cfg.allowed_policies : [cfg.preferred_policy];
  const digest = crypto.createHash('sha256').update(`NXBAL:${cfg.model_id}:${turnNonce}:${cfg.project_context_tokens}:${promptText}`).digest();
  const seed = digest.readUInt32LE(0);
  const selectedPolicy = pool[seed % pool.length]!;
  const indicesSet = new Set<number>();
  if (selectedPolicy === 'exhaustive_sweep') {
    for (let i = 0; i < Math.min(effM, nSlices); i += 1) indicesSet.add(i);
  } else if (selectedPolicy === 'incremental_round_robin') {
    const start = cfg.round_robin_cursor % nSlices;
    for (let off = 0; off < effM; off += 1) indicesSet.add((start + off) % nSlices);
    cfg.round_robin_cursor = (start + effM) % nSlices;
  } else if (selectedPolicy === 'random_paired_antithetic') {
    for (let step = 0; indicesSet.size < Math.min(effM, nSlices) && step < effM * 2; step += 1) {
      const p = (seed + step * 73) % nSlices;
      indicesSet.add(p);
      if (indicesSet.size < Math.min(effM, nSlices)) indicesSet.add(Math.max(0, nSlices - 1 - p));
    }
  } else {
    for (let step = 0; indicesSet.size < Math.min(effM, nSlices) && step < effM * 3; step += 1) {
      indicesSet.add((seed + step * 97 + turnNonce * 17) % nSlices);
    }
  }

  const ctxChunks = Math.max(1, Math.ceil(cfg.project_context_tokens / 131_072));
  const mambaMb = cfg.mamba_spatial_graph_enabled
    ? Math.round((effM * 16 + Math.min(64, (cfg.project_context_tokens / 1_000_000) * 0.04)) * 10) / 10
    : Math.min(1_048_576, Math.round(ctxChunks * 48));
  const p2pOffload = cfg.allow_p2p_sweep_offload && onlinePeerCount > 0 && (overloadDetected || selectedPolicy === 'exhaustive_sweep');

  return {
    overload_detected: overloadDetected,
    overload_reasons: reasons,
    autonomous_action: p2pOffload ? 'distributed_p2p_offload' : overloadDetected && cfg.overload_auto_trigger ? 'dynamically_resliced_and_balanced' : 'steady_state',
    selected_policy: selectedPolicy,
    chosen_from_pool: pool,
    effective_slice_config: {
      total_model_b: cfg.total_model_b,
      core_trunk_b: Math.min(cfg.core_trunk_b, effSliceB),
      slice_size_b: effSliceB,
      concurrency_m: effM,
      quorum_mode: effM >= 4 ? cfg.quorum_mode : effM >= 2 ? 'parallel_sweep' : 'single_slice',
    },
    effective_allocation: {
      total_active_ram_mb: effRam,
      total_slices_count: nSlices,
      steps_for_full_cycle: Math.ceil(nSlices / effM),
    },
    context_tokens_requested: cfg.project_context_tokens,
    context_window_partitions: ctxChunks,
    mamba_spatial_graph_active: cfg.mamba_spatial_graph_enabled,
    mamba_spatial_state_mb: mambaMb,
    active_slice_indices: Array.from(indicesSet).sort((a, b) => a - b),
    hallucination_risk_mitigation: `Executed '${selectedPolicy}' across ${indicesSet.size} slice(s) + ${ctxChunks.toLocaleString()} Mamba spatial windows.`,
    p2p_peer_offload_active: p2pOffload,
    recommended_peer_batches: Math.ceil(nSlices / ((onlinePeerCount + 1) * effM)),
    receipt_id: `nxbal_${digest.toString('hex').slice(0, 24)}`,
  };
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
  stdoutBuf: string;
  stderrBuf: string;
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
      stdoutBuf: '',
      stderrBuf: '',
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
      stdoutBuf: '',
      stderrBuf: '',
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

  clearLogs(service?: ManagedServiceName): void {
    const targets: ManagedServiceName[] = service ? [service] : ['nexus-proxy', 'nexus-runtime'];
    for (const svc of targets) {
      const entry = this.states[svc];
      if (entry) {
        entry.logs = [];
        entry.stdoutBuf = '';
        entry.stderrBuf = '';
      }
    }
  }

  private pushLogLine(entry: InternalManagedProcess, streamName: 'stdout' | 'stderr', rawLine: string): void {
    const cleaned = scrubSensitiveText(rawLine.trimEnd());
    if (!cleaned) {
      return;
    }
    entry.logs.push(`[${streamName}] ${cleaned}`);
    if (entry.logs.length > MAX_SUPERVISOR_LOG_LINES) {
      entry.logs.shift();
    }
  }

  private appendChunk(entry: InternalManagedProcess, streamName: 'stdout' | 'stderr', chunk: string): void {
    const combined = (streamName === 'stdout' ? entry.stdoutBuf : entry.stderrBuf) + chunk;
    const parts = combined.split(/\r?\n/);
    const remainder = parts.pop() ?? '';
    if (streamName === 'stdout') {
      entry.stdoutBuf = remainder;
    } else {
      entry.stderrBuf = remainder;
    }
    for (const line of parts) {
      this.pushLogLine(entry, streamName, line);
    }
  }

  private flushLogBuffers(entry: InternalManagedProcess): void {
    if (entry.stdoutBuf) {
      this.pushLogLine(entry, 'stdout', entry.stdoutBuf);
      entry.stdoutBuf = '';
    }
    if (entry.stderrBuf) {
      this.pushLogLine(entry, 'stderr', entry.stderrBuf);
      entry.stderrBuf = '';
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
      this.flushLogBuffers(entry);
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

    this.flushLogBuffers(entry);
    entry.child = null;
    entry.settingsChangedSinceLaunch = false;
    this.pushLogLine(entry, 'stderr', `Stopped ${service} cleanly.`);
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
      this.pushLogLine(entry, 'stderr', msg);
      return { ok: false, status: this.getStatus(service), error: msg };
    }

    const useMock = overrideMock !== undefined ? overrideMock : settings.mockOllama;
    const args: string[] = [];

    if (service === 'nexus-proxy') {
      const targetUrl = validateLoopbackUrl(this.config.proxyUrl.origin, 'proxyUrl');
      const ollamaUrl = validateLoopbackUrl(this.config.ollamaUrl.origin, 'ollamaUrl');
      const host = targetUrl.hostname === '::1' || targetUrl.hostname === '[::1]' ? '::1' : targetUrl.hostname;
      const port = targetUrl.port || '11435';
      const dbPath = validateSafePathInput(settings.dbPath, 'dbPath', this.config.repoRoot);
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
      const modelsDir = validateSafePathInput(settings.modelsDir, 'modelsDir', this.config.repoRoot);
      fs.mkdirSync(modelsDir, { recursive: true });
      args.push('serve', '--host', host, '--port', port, '--models-dir', modelsDir);
      if (settings.ramBudgetMb !== null && Number.isFinite(settings.ramBudgetMb)) {
        args.push('--ram-budget-mb', String(settings.ramBudgetMb));
      }
    }

    entry.logs = [];
    entry.stdoutBuf = '';
    entry.stderrBuf = '';
    entry.lastError = null;
    entry.exitCode = null;
    entry.mockOllama = useMock;
    entry.settingsChangedSinceLaunch = false;
    entry.startedAt = new Date().toISOString();
    this.pushLogLine(entry, 'stdout', `Launching ${path.basename(binaryPath)} ${args.join(' ')}`);

    const childEnv: NodeJS.ProcessEnv = {
      ...process.env,
      NEXUS_MOCK_OLLAMA: useMock ? '1' : '0',
    };
    if (service === 'nexus-proxy') {
      childEnv['NEXUS_MOCK_TOOLS'] = settings.mockTools ? '1' : '0';
      childEnv['NEXUS_ALLOW_WRITE_TOOLS'] = settings.allowWriteTools ? '1' : '0';
      if (settings.fsRoot) {
        childEnv['NEXUS_FS_ROOT'] = validateSafePathInput(settings.fsRoot, 'fsRoot', this.config.repoRoot);
      } else {
        delete childEnv['NEXUS_FS_ROOT'];
      }
    }

    // SECURITY: Always execute with `shell: false` and allow-listed static flags (CWE-78).
    const child = spawn(binaryPath, args, {
      cwd: this.config.repoRoot,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: childEnv,
    });
    entry.child = child;

    child.stdout?.on('data', (buf: Buffer) => {
      this.appendChunk(entry, 'stdout', buf.toString('utf8'));
    });
    child.stderr?.on('data', (buf: Buffer) => {
      this.appendChunk(entry, 'stderr', buf.toString('utf8'));
    });
    child.on('error', (err) => {
      this.flushLogBuffers(entry);
      entry.lastError = err.message;
      this.pushLogLine(entry, 'stderr', `Process error: ${err.message}`);
      entry.child = null;
    });
    child.on('exit', (code) => {
      this.flushLogBuffers(entry);
      entry.exitCode = code;
      if (code !== null && code !== 0) {
        entry.lastError = `Process exited with non-zero status ${code}`;
      }
      entry.child = null;
    });

    const probeTarget = service === 'nexus-proxy' ? this.config.proxyUrl : this.config.runtimeUrl;
    for (let attempt = 0; attempt < 8; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      if (!entry.child || entry.exitCode !== null) {
        break;
      }
      const ready = await probeLoopbackService(service, probeTarget, '/health', Math.min(250, this.config.probeTimeoutMs));
      if (ready.online) {
        await pushLiveBackendTuning(this.config, settings);
        break;
      }
    }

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
        const hostForBase =
          config.host.includes(':') && !config.host.startsWith('[') ? `[${config.host}]` : config.host;
        const parsed = new URL(rawUrl, `http://${hostForBase}`);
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
        sendJson(res, 200, detectHardwareProfile(config.modelsDir));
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
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 256 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          const nextSettings = applySettingsPatch(activeSettings, body, config);
          nextSettings.updatedAt = new Date().toISOString();
          persistSettingsAtomic(config, nextSettings);

          // Startup CLI/env flags still trigger restart advisory badge on managed child processes.
          const proxySettingsChanged =
            nextSettings.proxyUrl !== activeSettings.proxyUrl ||
            nextSettings.ollamaUrl !== activeSettings.ollamaUrl ||
            nextSettings.dbPath !== activeSettings.dbPath ||
            nextSettings.mockOllama !== activeSettings.mockOllama ||
            nextSettings.mockTools !== activeSettings.mockTools ||
            nextSettings.fsRoot !== activeSettings.fsRoot ||
            nextSettings.allowWriteTools !== activeSettings.allowWriteTools;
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

          const sync = await pushLiveBackendTuning(config, activeSettings);

          sendJson(res, 200, {
            ok: true,
            settingsFile: config.settingsFile,
            settings: activeSettings,
            sync,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Invalid settings' });
        }
        return;
      }

      if (pathname === '/api/desktop/settings/reset' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin request required (NIST SC-7).' });
          return;
        }
        const defaultModelsDir = options.modelsDir ?? path.join(config.repoRoot, 'models');
        const freshConfig = resolveDesktopConfig({
          ...options,
          proxyUrl: options.proxyUrl ?? DEFAULT_PROXY_URL,
          runtimeUrl: options.runtimeUrl ?? DEFAULT_RUNTIME_URL,
          ollamaUrl: options.ollamaUrl ?? DEFAULT_OLLAMA_URL,
          modelsDir: defaultModelsDir,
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
          resetSettings.mockOllama !== activeSettings.mockOllama ||
          resetSettings.mockTools !== activeSettings.mockTools ||
          resetSettings.fsRoot !== activeSettings.fsRoot ||
          resetSettings.allowWriteTools !== activeSettings.allowWriteTools;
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

      if (pathname === '/api/desktop/auto-configure' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 64 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          const modeRaw = typeof body['modelMode'] === 'string' ? body['modelMode'] : activeSettings.activeModelMode;
          const tierRaw = typeof body['qualityTier'] === 'string' ? body['qualityTier'] : 'medium';
          if (!ALLOWED_MODES.has(modeRaw as ModelExecutionMode)) {
            throw new Error(`Invalid modelMode '${modeRaw}'. Allowed: standard_proxy, native_nexus, mamba_hybrid, fourth_mode`);
          }
          if (!new Set<string>(['low', 'medium', 'high', 'ultra']).has(tierRaw)) {
            throw new Error(`Invalid qualityTier '${tierRaw}'. Allowed: low, medium, high, ultra`);
          }
          let modelSizeB: number | undefined;
          if (body['modelSizeB'] !== undefined && body['modelSizeB'] !== null) {
            const parsedSize = Number(body['modelSizeB']);
            if (!Number.isFinite(parsedSize) || parsedSize <= 0 || parsedSize > 1_000_000) {
              throw new Error('modelSizeB must be a finite positive number <= 1000000');
            }
            modelSizeB = parsedSize;
          }
          const apply = body['apply'] !== false;
          const hardware = detectHardwareProfile(config.modelsDir);
          const recommended = computeAutoConfiguredProfile(
            hardware,
            modeRaw as ModelExecutionMode,
            tierRaw as QualityTier,
            modelSizeB
          );
          const matrix = computeAllModesAutoMatrix(hardware, modelSizeB);

          let sync = { proxySynced: false, runtimeSynced: false };
          if (apply) {
            const nextSettings = applyAutoProfileToSettings(activeSettings, recommended, modelSizeB);
            nextSettings.updatedAt = new Date().toISOString();
            persistSettingsAtomic(config, nextSettings);
            activeSettings = nextSettings;
            // Also notify runtime auto-configure endpoint directly when online (in addition to general tuning push).
            const [syncRes] = await Promise.all([
              pushLiveBackendTuning(config, activeSettings),
              loopbackJsonRequest(
                config.runtimeUrl,
                '/v1/nexus/auto-configure',
                'POST',
                {
                  model_mode: recommended.modelMode,
                  quality_tier: recommended.qualityTier,
                  model_size_b: modelSizeB ?? activeSettings.modelSizeBHint,
                  apply: true,
                },
                Math.min(1200, config.probeTimeoutMs)
              ),
            ]);
            sync = syncRes;
          }

          sendJson(res, 200, {
            ok: true,
            applied: apply,
            hardware,
            recommended,
            matrix,
            settings: activeSettings,
            sync,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Auto-configure error' });
        }
        return;
      }

      if (pathname === '/api/desktop/backend-config' && method === 'GET') {
        const timeoutMs = Math.min(1200, config.probeTimeoutMs);
        const [proxyCfg, runtimeCfg] = await Promise.all([
          loopbackJsonRequest(config.proxyUrl, '/nexus/config', 'GET', null, timeoutMs),
          loopbackJsonRequest(config.runtimeUrl, '/v1/nexus/runtime/config', 'GET', null, timeoutMs),
        ]);
        const hardware = detectHardwareProfile(config.modelsDir);
        sendJson(res, 200, {
          ok: true,
          hardware,
          settings: activeSettings,
          live: {
            proxyOnline: proxyCfg.online,
            proxyConfig: proxyCfg.body,
            runtimeOnline: runtimeCfg.online,
            runtimeConfig: runtimeCfg.body,
          },
          matrix: computeAllModesAutoMatrix(hardware, activeSettings.modelSizeBHint),
        });
        return;
      }

      if (pathname === '/api/desktop/backend-config' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 256 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          const nextSettings = applySettingsPatch(activeSettings, body, config);
          if (body['activeQualityTier'] === undefined) {
            nextSettings.activeQualityTier = 'custom';
          }
          nextSettings.updatedAt = new Date().toISOString();
          persistSettingsAtomic(config, nextSettings);
          activeSettings = nextSettings;
          const sync = await pushLiveBackendTuning(config, activeSettings);
          sendJson(res, 200, {
            ok: true,
            settings: activeSettings,
            sync,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Invalid backend config' });
        }
        return;
      }

      if (pathname === '/api/desktop/backend-config/reset' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin POST request required (NIST SC-7).' });
          return;
        }
        const defaults = buildDefaultSettings(config);
        const resetSettings: DesktopSettings = {
          ...defaults,
          proxyUrl: activeSettings.proxyUrl,
          runtimeUrl: activeSettings.runtimeUrl,
          ollamaUrl: activeSettings.ollamaUrl,
          modelsDir: activeSettings.modelsDir,
          dbPath: activeSettings.dbPath,
          updatedAt: new Date().toISOString(),
        };
        persistSettingsAtomic(config, resetSettings);
        activeSettings = resetSettings;
        const timeoutMs = Math.min(1200, config.probeTimeoutMs);
        const [proxyResetRes, runtimeResetRes] = await Promise.all([
          loopbackJsonRequest(config.proxyUrl, '/nexus/config/reset', 'POST', {}, timeoutMs),
          loopbackJsonRequest(config.runtimeUrl, '/v1/nexus/runtime/config/reset', 'POST', {}, timeoutMs),
        ]);
        const sync = await pushLiveBackendTuning(config, activeSettings);
        sendJson(res, 200, {
          ok: true,
          reset: true,
          settings: activeSettings,
          sync: {
            proxyReset: proxyResetRes.online,
            runtimeReset: runtimeResetRes.online,
            proxySynced: sync.proxySynced,
            runtimeSynced: sync.runtimeSynced,
          },
        });
        return;
      }

      if (pathname === '/api/desktop/tune-for-device' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 64 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          const modelSizeB = Number(body['modelSizeB'] ?? body['model_size_b'] ?? 7);
          const targetTps = Number(body['targetTps'] ?? body['target_tps'] ?? 12);
          const minContextTokens = Math.round(Number(body['minContextTokens'] ?? body['min_context_tokens'] ?? 4096));
          if (!Number.isFinite(modelSizeB) || modelSizeB <= 0 || modelSizeB > 1_000_000) {
            throw new Error('modelSizeB must be finite in (0, 1000000]');
          }
          if (!Number.isFinite(targetTps) || targetTps <= 0 || targetTps > 1_000_000) {
            throw new Error('targetTps must be finite in (0, 1000000]');
          }
          if (!Number.isFinite(minContextTokens) || minContextTokens < 256 || minContextTokens > 1_048_576) {
            throw new Error('minContextTokens must be 256..1048576');
          }
          const preferredRaw = body['preferredMode'] ?? body['preferred_mode'];
          let preferredMode: ModelExecutionMode | undefined;
          if (typeof preferredRaw === 'string' && preferredRaw.length > 0) {
            if (!ALLOWED_MODES.has(preferredRaw as ModelExecutionMode)) {
              throw new Error(`Invalid preferredMode '${preferredRaw}'`);
            }
            preferredMode = preferredRaw as ModelExecutionMode;
          }
          let maxRamBudgetMb: number | undefined;
          const rawRam = body['maxRamBudgetMb'] ?? body['max_ram_budget_mb'];
          if (rawRam !== undefined && rawRam !== null && rawRam !== '') {
            const parsedRam = Number(rawRam);
            if (!Number.isFinite(parsedRam) || parsedRam < 256 || parsedRam > 16_777_216) {
              throw new Error('maxRamBudgetMb must be 256..16777216');
            }
            maxRamBudgetMb = Math.round(parsedRam);
          }
          const apply = body['apply'] === true;

          const hardware = detectHardwareProfile(config.modelsDir);
          const timeoutMs = Math.min(1800, config.probeTimeoutMs);
          const runtimeRes = await loopbackJsonRequest(
            config.runtimeUrl,
            '/v1/nexus/tune-for-device',
            'POST',
            {
              model_size_b: modelSizeB,
              target_tps: targetTps,
              min_context_tokens: minContextTokens,
              preferred_mode: preferredMode ?? null,
              max_ram_budget_mb: maxRamBudgetMb ?? null,
              apply,
            },
            timeoutMs
          );

          let source: 'nexus-runtime' | 'host-roofline' = 'host-roofline';
          let plan: DeviceTunePlan;
          if (
            runtimeRes.online &&
            runtimeRes.statusCode === 200 &&
            runtimeRes.body &&
            typeof runtimeRes.body === 'object' &&
            'plan' in runtimeRes.body &&
            (runtimeRes.body as Record<string, unknown>)['plan']
          ) {
            source = 'nexus-runtime';
            plan = (runtimeRes.body as { plan: DeviceTunePlan }).plan;
          } else {
            plan = evaluateDeviceTune(hardware, {
              modelSizeB,
              targetTps,
              minContextTokens,
              preferredMode,
              maxRamBudgetMb,
              apply,
            });
          }

          let applied = false;
          let sync = { proxySynced: false, runtimeSynced: false };
          if (apply && plan.feasible && plan.recommended) {
            const recProfile = computeAutoConfiguredProfile(
              hardware,
              plan.recommended.mode,
              plan.recommended.tier,
              modelSizeB
            );
            recProfile.contextTokens = Math.max(recProfile.contextTokens, minContextTokens);
            const nextSettings = applyAutoProfileToSettings(activeSettings, recProfile, modelSizeB);
            nextSettings.updatedAt = new Date().toISOString();
            persistSettingsAtomic(config, nextSettings);
            activeSettings = nextSettings;
            sync = await pushLiveBackendTuning(config, activeSettings);
            applied = true;
          }

          sendJson(res, 200, {
            ok: true,
            source,
            applied,
            hardware,
            plan,
            settings: activeSettings,
            sync,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Tune for device error' });
        }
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

      if (pathname === '/api/desktop/services/logs/clear' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin request required (NIST SC-7).' });
          return;
        }
        let body: { service?: string } = {};
        try {
          body = await readJsonBody<{ service?: string }>(req, 16 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        if (body.service !== undefined && !ALLOWED_MANAGED_SERVICES.has(body.service as ManagedServiceName)) {
          sendJson(res, 400, { ok: false, error: `Invalid service '${String(body.service)}'.` });
          return;
        }
        supervisor.clearLogs(body.service as ManagedServiceName | undefined);
        sendJson(res, 200, {
          ok: true,
          services: await supervisor.getAllStatusesProbed(),
        });
        return;
      }

      if (pathname === '/api/desktop/services/control' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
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
          fsRoot: activeSettings.fsRoot ? scrubSensitiveText(activeSettings.fsRoot) : null,
        };
        const bundle: DiagnosticsExportResponse = {
          ok: true,
          generatedAt: new Date().toISOString(),
          service: 'nexus-desktop',
          version: PACKAGE_VERSION,
          bind: { host: config.host, port: activePort },
          settings: scrubbedSettings,
          hardware: detectHardwareProfile(config.modelsDir),
          probes: scrubSensitiveJson({ nexusProxy, nexusRuntime, ollama }),
          managedServices,
          localModelsCount: localScan.scannedCount,
          proxyStateDetails: proxyDetailsProbe.online ? scrubSensitiveJson(proxyDetailsProbe.details) : null,
          runtimeSweeps: runtimeSweepsProbe.online ? scrubSensitiveJson(runtimeSweepsProbe.details) : null,
        };
        sendJson(res, 200, bundle);
        return;
      }

      // 1b. Multi-Runtime MCP Toolkit Registry, Stdio Probe, SQLite Sync & Public PR Generator
      if (pathname === '/api/desktop/mcp/public-catalog' && method === 'GET') {
        try {
          const cat = loadPublicToolkitsCatalog(config.repoRoot, config.dataDir);
          const runtimeSummary = {
            npx: checkLocalBinaryReady('npx'),
            uvx: checkLocalBinaryReady('uvx'),
            uv: checkLocalBinaryReady('uv'),
            npm: checkLocalBinaryReady('npm'),
            python3: checkLocalBinaryReady('python3'),
            node: checkLocalBinaryReady('node'),
            docker: checkLocalBinaryReady('docker'),
          };
          sendJson(res, 200, {
            ok: true,
            source: cat.source,
            rawUrl: cat.rawUrl,
            count: cat.toolkits.length,
            runtimeSummary,
            toolkits: cat.toolkits,
          });
        } catch (err) {
          sendJson(res, 500, { ok: false, error: err instanceof Error ? err.message : 'Failed loading public catalog' });
        }
        return;
      }

      if (pathname === '/api/desktop/mcp/public-catalog/sync' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown> = {};
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 32 * 1024);
        } catch {
          body = {};
        }
        try {
          const kind = body['kind'] === 'community-quorums' ? 'community-quorums' : 'mcp-toolkits';
          const repo = typeof body['repo'] === 'string' && body['repo'].trim() ? body['repo'].trim() : 'Shatoshinakamoto/nexus-engine';
          const branch = typeof body['branch'] === 'string' && body['branch'].trim() ? body['branch'].trim() : 'main';
          const synced = await syncRegistryFromGitHubRaw(kind, config.dataDir, repo, branch);
          sendJson(res, 200, { ...synced, kind });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'GitHub registry sync failed' });
        }
        return;
      }

      if (pathname === '/api/desktop/mcp/public-catalog/generate' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin request required (NIST SC-7).' });
          return;
        }
        try {
          const userList = loadUserToolkits(config.dataDir);
          const doc = buildPublicRegistryDocument(config.repoRoot, config.dataDir, userList);
          const jsonText = JSON.stringify(doc, null, 2) + '\n';
          const count = Array.isArray(doc['toolkits']) ? (doc['toolkits'] as unknown[]).length : 0;
          sendJson(res, 200, {
            ok: true,
            count,
            customCount: userList.length,
            targetFile: 'registry/mcp-toolkits.json',
            generatorCli: 'node scripts/generate-registry.mjs',
            document: doc,
            jsonText,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Failed generating public catalog' });
        }
        return;
      }

      if (pathname === '/api/desktop/mcp/toolkits' && method === 'GET') {
        const toolkits = loadUserToolkits(config.dataDir);
        const gatewayExport = buildGatewayExport(toolkits, true);
        sendJson(res, 200, { ok: true, count: toolkits.length, toolkits, gatewayExport });
        return;
      }

      if (pathname === '/api/desktop/mcp/toolkits' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 128 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          const entry = validateToolkitInput({ ...(body['toolkit'] && typeof body['toolkit'] === 'object' ? (body['toolkit'] as Record<string, unknown>) : body), is_custom: true });
          entry.runtime_available = checkLocalBinaryReady(entry.command);
          const existing = loadUserToolkits(config.dataDir);
          const idx = existing.findIndex((t) => t.id === entry.id);
          if (idx >= 0) existing[idx] = entry;
          else existing.push(entry);
          saveUserToolkits(config.dataDir, existing);

          let registeredSqliteCards = 0;
          if (body['registerSqlite'] === true) {
            const cliEntry = path.join(config.repoRoot, 'packages', 'nexus-cli', 'dist', 'index.js');
            if (fs.existsSync(cliEntry)) {
              const safeDb = validateSafePathInput(activeSettings.dbPath, 'dbPath', config.repoRoot);
              const tmpToolsFile = path.join(os.tmpdir(), `nexus-studio-tk-${process.pid}-${Date.now()}.json`);
              try {
                const payload = entry.sample_tools.map((t) => ({
                  name: t.name,
                  description: t.description,
                  side_effect_level: t.side_effect_level,
                  capability_tags: t.capability_tags,
                  inputSchema: { type: 'object', properties: {} },
                }));
                fs.writeFileSync(tmpToolsFile, JSON.stringify(payload, null, 2), 'utf8');
                await execFileAsync(process.execPath, [cliEntry, 'tools', 'register', '-f', tmpToolsFile, '-s', entry.id, '--db', safeDb], {
                  cwd: config.repoRoot,
                  timeout: 8000,
                });
                registeredSqliteCards = payload.length;
              } finally {
                try {
                  fs.unlinkSync(tmpToolsFile);
                } catch {
                  // Ignore cleanup
                }
              }
            }
          }

          sendJson(res, 200, {
            ok: true,
            toolkit: entry,
            count: existing.length,
            toolkits: existing,
            registeredSqliteCards,
            gatewayExport: buildGatewayExport(existing, true),
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Invalid toolkit configuration' });
        }
        return;
      }

      if (pathname === '/api/desktop/mcp/toolkits' && method === 'DELETE') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin request required (NIST SC-7).' });
          return;
        }
        let targetId = new URLSearchParams(search).get('id')?.trim() || '';
        if (!targetId) {
          try {
            const body = await readJsonBody<{ id?: string }>(req, 16 * 1024);
            targetId = String(body.id ?? '').trim();
          } catch {
            // Ignore empty body
          }
        }
        if (!targetId) {
          sendJson(res, 400, { ok: false, error: 'Missing toolkit id to remove' });
          return;
        }
        const existing = loadUserToolkits(config.dataDir);
        const filtered = existing.filter((t) => t.id !== targetId);
        if (filtered.length === existing.length) {
          sendJson(res, 404, { ok: false, error: `Toolkit '${targetId}' not found` });
          return;
        }
        saveUserToolkits(config.dataDir, filtered);
        sendJson(res, 200, {
          ok: true,
          deleted: targetId,
          count: filtered.length,
          toolkits: filtered,
          gatewayExport: buildGatewayExport(filtered, true),
        });
        return;
      }

      if (pathname === '/api/desktop/mcp/toolkits/probe' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 128 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          let targetEntry: McpToolkitEntry | undefined;
          if (typeof body['id'] === 'string' && !body['command']) {
            const id = body['id'].trim();
            targetEntry =
              loadUserToolkits(config.dataDir).find((t) => t.id === id) ||
              loadPublicToolkitsCatalog(config.repoRoot, config.dataDir).toolkits.find((t) => t.id === id);
          }
          if (!targetEntry) {
            targetEntry = validateToolkitInput(body);
          }
          const timeoutMs = Math.min(8000, Math.max(1000, Number(body['timeoutMs'] ?? 5000)));
          const probe = await probeStdioMcpToolkit(targetEntry, timeoutMs);
          sendJson(res, 200, { ok: true, toolkit: targetEntry, probe });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Probe failed' });
        }
        return;
      }

      // 1c. Community & Graphical Custom Quorums
      if (pathname === '/api/desktop/quorums' && method === 'GET') {
        const timeoutMs = Math.min(1800, config.probeTimeoutMs);
        const rt = await loopbackJsonRequest(config.runtimeUrl, '/v1/nexus/quorums', 'GET', null, timeoutMs);
        const publicList = loadPublicQuorumsCatalog(config.repoRoot, config.dataDir);
        const localCustom = loadLocalCustomQuorums(config.dataDir);
        const merged = new Map<string, CustomQuorumDefinition>();
        for (const q of publicList) merged.set(q.id, q);
        if (rt.online && rt.statusCode === 200 && rt.body && Array.isArray(rt.body['quorums'])) {
          for (const rawQ of rt.body['quorums'] as Array<Record<string, unknown>>) {
            try {
              const v = validateQuorumInput(rawQ);
              v.is_builtin = rawQ['is_builtin'] === true;
              v.is_community = rawQ['is_community'] === true;
              merged.set(v.id, v);
            } catch {
              // Skip invalid entry
            }
          }
        }
        for (const q of localCustom) {
          if (!merged.get(q.id)?.is_builtin) {
            merged.set(q.id, q);
          }
        }
        const hw = detectHardwareProfile(config.modelsDir);
        const hostFreeMb = Math.round(hw.freeMemoryBytes / (1024 * 1024));
        const list = Array.from(merged.values()).map((q) => {
          const estimatedRamMb = estimateQuorumActiveRamMb(q);
          return {
            ...q,
            estimated_active_ram_mb: estimatedRamMb,
            host_fit: estimatedRamMb <= hostFreeMb,
          };
        });
        const counts = {
          total: list.length,
          builtin: list.filter((q) => q.is_builtin).length,
          community: list.filter((q) => q.is_community && !q.is_builtin).length,
          custom: list.filter((q) => !q.is_builtin && !q.is_community).length,
        };
        const tags = Array.from(new Set(list.flatMap((q) => q.tags ?? []))).sort();
        const syncFile = path.join(config.dataDir, 'synced-community-quorums.json');
        let syncMeta: { synced: boolean; syncedAt: string | null } = { synced: false, syncedAt: null };
        if (fs.existsSync(syncFile)) {
          try {
            const st = fs.statSync(syncFile);
            syncMeta = { synced: true, syncedAt: st.mtime.toISOString() };
          } catch {
            syncMeta = { synced: true, syncedAt: null };
          }
        }
        sendJson(res, 200, {
          ok: true,
          source: rt.online && rt.statusCode === 200 ? 'nexus-runtime' : 'studio-catalog',
          count: list.length,
          counts,
          tags,
          hostFreeRamMb: hostFreeMb,
          ghStatus: checkGhCliStatus(),
          syncMeta,
          quorums: list,
        });
        return;
      }

      if (pathname === '/api/desktop/quorums' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 128 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          const payload = body['quorum'] && typeof body['quorum'] === 'object' ? (body['quorum'] as Record<string, unknown>) : body;
          const qDef = validateQuorumInput(payload);
          const builtins = loadPublicQuorumsCatalog(config.repoRoot, config.dataDir).filter((q) => q.is_builtin);
          if (builtins.some((b) => b.id === qDef.id)) {
            throw new Error(`Built-in core quorum '${qDef.id}' cannot be overwritten; save under a new custom id`);
          }
          const localCustom = loadLocalCustomQuorums(config.dataDir);
          const idx = localCustom.findIndex((item) => item.id === qDef.id);
          if (idx >= 0) localCustom[idx] = qDef;
          else localCustom.push(qDef);
          saveLocalCustomQuorums(config.dataDir, localCustom);

          const timeoutMs = Math.min(1800, config.probeTimeoutMs);
          const rt = await loopbackJsonRequest(
            config.runtimeUrl,
            '/v1/nexus/quorums',
            'POST',
            qDef as unknown as Record<string, unknown>,
            timeoutMs
          );
          if (rt.online && rt.statusCode && rt.statusCode >= 400) {
            throw new Error(String((rt.body as { error?: { message?: string } })?.error?.message ?? `nexus-runtime rejected quorum (${rt.statusCode})`));
          }

          sendJson(res, 200, {
            ok: true,
            runtimeSynced: rt.online && rt.statusCode === 200,
            quorum: qDef,
            publicExportEntry: {
              ...qDef,
              is_builtin: false,
              is_community: true,
            },
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Invalid custom quorum' });
        }
        return;
      }

      if (pathname === '/api/desktop/quorums' && method === 'DELETE') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin request required (NIST SC-7).' });
          return;
        }
        let targetId = new URLSearchParams(search).get('id')?.trim() || '';
        if (!targetId) {
          try {
            const body = await readJsonBody<{ id?: string }>(req, 16 * 1024);
            targetId = String(body.id ?? '').trim();
          } catch {
            // Ignore
          }
        }
        if (!targetId) {
          sendJson(res, 400, { ok: false, error: 'Missing quorum id' });
          return;
        }
        const builtins = loadPublicQuorumsCatalog(config.repoRoot, config.dataDir).filter((q) => q.is_builtin);
        if (builtins.some((b) => b.id === targetId)) {
          sendJson(res, 400, { ok: false, error: `Built-in core quorum '${targetId}' cannot be deleted` });
          return;
        }
        const existing = loadLocalCustomQuorums(config.dataDir);
        const remaining = existing.filter((q) => q.id !== targetId);
        saveLocalCustomQuorums(config.dataDir, remaining);
        const timeoutMs = Math.min(1800, config.probeTimeoutMs);
        const rt = await loopbackJsonRequest(
          config.runtimeUrl,
          `/v1/nexus/quorums/${encodeURIComponent(targetId)}`,
          'DELETE',
          null,
          timeoutMs
        );
        sendJson(res, 200, {
          ok: true,
          deleted: targetId,
          runtimeSynced: rt.online && rt.statusCode === 200,
        });
        return;
      }

      if (pathname === '/api/desktop/quorums/evaluate' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown>;
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 128 * 1024);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Bad request' });
          return;
        }
        try {
          const prompt = typeof body['prompt'] === 'string' && body['prompt'].trim() ? body['prompt'].trim() : 'Verify repository patch under active quorum policy';
          const coreB = Math.max(0.05, Number(body['core_trunk_b'] ?? activeSettings.fourthModeCoreTrunkB ?? 0.5));
          const candidateScores =
            body['candidate_scores'] && typeof body['candidate_scores'] === 'object' && !Array.isArray(body['candidate_scores'])
              ? (body['candidate_scores'] as Record<string, number>)
              : undefined;
          let inlineQuorum: CustomQuorumDefinition | undefined;
          if (body['quorum'] && typeof body['quorum'] === 'object') {
            inlineQuorum = validateQuorumInput(body['quorum'] as Record<string, unknown>);
          }
          const quorumId = typeof body['quorum_id'] === 'string' && body['quorum_id'].trim() ? body['quorum_id'].trim() : undefined;

          const timeoutMs = Math.min(1800, config.probeTimeoutMs);
          const rt = await loopbackJsonRequest(
            config.runtimeUrl,
            '/v1/nexus/quorums/evaluate',
            'POST',
            {
              quorum_id: quorumId ?? null,
              quorum: inlineQuorum ?? null,
              prompt,
              candidate_scores: candidateScores ?? null,
              core_trunk_b: coreB,
            },
            timeoutMs
          );
          if (rt.online && rt.statusCode === 200 && rt.body) {
            sendJson(res, 200, { ok: true, source: 'nexus-runtime', report: rt.body });
            return;
          }

          let targetDef = inlineQuorum;
          if (!targetDef) {
            const all = [
              ...loadPublicQuorumsCatalog(config.repoRoot, config.dataDir),
              ...loadLocalCustomQuorums(config.dataDir),
            ];
            targetDef = all.find((q) => q.id === (quorumId ?? 'red_blue_verifier_judge'));
          }
          if (!targetDef) {
            sendJson(res, 404, { ok: false, error: `Quorum '${quorumId}' not found` });
            return;
          }
          const report = evaluateQuorumOffline(targetDef, prompt, candidateScores, coreB);
          sendJson(res, 200, { ok: true, source: 'studio-offline-evaluator', report });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Quorum evaluation error' });
        }
        return;
      }

      if (pathname === '/api/desktop/quorums/sync' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin request required (NIST SC-7).' });
          return;
        }
        let body: Record<string, unknown> = {};
        try {
          body = await readJsonBody<Record<string, unknown>>(req, 32 * 1024);
        } catch {
          body = {};
        }
        try {
          const repo =
            typeof body['repo'] === 'string' && body['repo'].trim()
              ? body['repo'].trim()
              : 'Shatoshinakamoto/nexus-engine';
          const branch =
            typeof body['branch'] === 'string' && body['branch'].trim() ? body['branch'].trim() : 'main';
          const synced = await syncRegistryFromGitHubRaw('community-quorums', config.dataDir, repo, branch);
          sendJson(res, 200, { ...synced, kind: 'community-quorums' });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Community quorum sync failed' });
        }
        return;
      }

      if (pathname === '/api/desktop/quorums/import' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 600 * 1024);
          const rawInput = body['payload'] ?? body['bundle'] ?? body['json'] ?? body;
          const builtinIds = new Set(
            loadPublicQuorumsCatalog(config.repoRoot, config.dataDir)
              .filter((q) => q.is_builtin)
              .map((q) => q.id)
          );
          const result = importCommunityQuorums(rawInput, config.dataDir, builtinIds);
          sendJson(res, 200, {
            ok: true,
            count: result.imported.length,
            imported: result.imported,
            quorums: result.quorums,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Quorum import failed' });
        }
        return;
      }

      if (pathname === '/api/desktop/quorums/publish' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 256 * 1024);
          let targetObj: Record<string, unknown> | undefined;
          if (body['quorum'] && typeof body['quorum'] === 'object' && !Array.isArray(body['quorum'])) {
            targetObj = body['quorum'] as Record<string, unknown>;
          } else if (typeof body['quorum_id'] === 'string' && body['quorum_id'].trim()) {
            const qid = body['quorum_id'].trim();
            const found =
              loadLocalCustomQuorums(config.dataDir).find((q) => q.id === qid) ||
              loadPublicQuorumsCatalog(config.repoRoot, config.dataDir).find((q) => q.id === qid);
            if (!found) {
              sendJson(res, 404, { ok: false, error: `Quorum '${qid}' not found` });
              return;
            }
            targetObj = found as unknown as Record<string, unknown>;
          }
          if (!targetObj) {
            sendJson(res, 400, { ok: false, error: 'Provide quorum object or quorum_id to publish' });
            return;
          }
          const pkg = prepareQuorumPublishPackage({
            quorum: targetObj,
            authorHandle: typeof body['authorHandle'] === 'string' ? body['authorHandle'] : undefined,
            notes: typeof body['notes'] === 'string' ? body['notes'] : undefined,
            targetRepo: typeof body['targetRepo'] === 'string' ? body['targetRepo'] : undefined,
            targetBranch: typeof body['targetBranch'] === 'string' ? body['targetBranch'] : undefined,
            coreTrunkB: typeof body['coreTrunkB'] === 'number' ? body['coreTrunkB'] : undefined,
            stageToRepo: body['stageToRepo'] === true,
            createGhPr: body['createGhPr'] === true,
            repoRoot: config.repoRoot,
            dataDir: config.dataDir,
          });
          sendJson(res, 200, pkg);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Quorum publish failed' });
        }
        return;
      }

      if (pathname === '/api/desktop/mcp/toolkits/import' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 600 * 1024);
          const rawInput = body['payload'] ?? body['bundle'] ?? body['json'] ?? body;
          const result = importCommunityToolkits(rawInput, config.dataDir);
          sendJson(res, 200, {
            ok: true,
            count: result.imported.length,
            imported: result.imported,
            toolkits: result.toolkits,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Toolkit import failed' });
        }
        return;
      }

      if (pathname === '/api/desktop/mcp/toolkits/publish' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 256 * 1024);
          let targetObj: Record<string, unknown> | undefined;
          if (body['toolkit'] && typeof body['toolkit'] === 'object' && !Array.isArray(body['toolkit'])) {
            targetObj = body['toolkit'] as Record<string, unknown>;
          } else if (typeof body['toolkit_id'] === 'string' && body['toolkit_id'].trim()) {
            const tid = body['toolkit_id'].trim();
            const found =
              loadUserToolkits(config.dataDir).find((t) => t.id === tid) ||
              loadPublicToolkitsCatalog(config.repoRoot, config.dataDir).toolkits.find((t) => t.id === tid);
            if (!found) {
              sendJson(res, 404, { ok: false, error: `MCP toolkit '${tid}' not found` });
              return;
            }
            targetObj = found as unknown as Record<string, unknown>;
          }
          if (!targetObj) {
            sendJson(res, 400, { ok: false, error: 'Provide toolkit object or toolkit_id to publish' });
            return;
          }
          const pkg = prepareToolkitPublishPackage({
            toolkit: targetObj,
            authorHandle: typeof body['authorHandle'] === 'string' ? body['authorHandle'] : undefined,
            notes: typeof body['notes'] === 'string' ? body['notes'] : undefined,
            targetRepo: typeof body['targetRepo'] === 'string' ? body['targetRepo'] : undefined,
            targetBranch: typeof body['targetBranch'] === 'string' ? body['targetBranch'] : undefined,
            stageToRepo: body['stageToRepo'] === true,
            repoRoot: config.repoRoot,
            dataDir: config.dataDir,
          });
          sendJson(res, 200, pkg);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Toolkit publish failed' });
        }
        return;
      }

      if (pathname === '/api/desktop/governor/config' && method === 'GET') {
        const timeoutMs = Math.min(1200, config.probeTimeoutMs);
        const rt = await loopbackJsonRequest(config.runtimeUrl, '/v1/nexus/governor/config', 'GET', null, timeoutMs);
        const localState = loadDesktopGovernorState(config.dataDir);
        if (rt.online && rt.statusCode && rt.statusCode < 400 && rt.body) {
          sendJson(res, 200, {
            ...rt.body,
            source: 'live-runtime',
            runtimeOnline: true,
            available_policies: rt.body['available_policies'] ?? AVAILABLE_GOVERNOR_POLICIES,
          });
        } else {
          sendJson(res, 200, {
            ok: true,
            source: 'local-fallback',
            runtimeOnline: false,
            governor_config: localState.governorConfig,
            available_policies: AVAILABLE_GOVERNOR_POLICIES,
          });
        }
        return;
      }

      if (pathname === '/api/desktop/governor/config' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 256 * 1024);
          const localState = loadDesktopGovernorState(config.dataDir);
          const sanitized = validateAndSanitizeGovernorConfig(body, localState.governorConfig);
          saveDesktopGovernorState(config.dataDir, { ...localState, governorConfig: sanitized });
          const rt = await loopbackJsonRequest(
            config.runtimeUrl,
            '/v1/nexus/governor/config',
            'POST',
            sanitized as unknown as Record<string, unknown>,
            Math.min(1500, config.probeTimeoutMs)
          );
          if (rt.online && rt.statusCode && rt.statusCode >= 400) {
            sendJson(res, rt.statusCode, rt.body ?? { ok: false, error: 'Runtime rejected governor config' });
            return;
          }
          sendJson(res, 200, {
            ok: true,
            persisted: true,
            runtimeOnline: rt.online,
            source: rt.online ? 'live-runtime' : 'local-fallback',
            governor_config: rt.body?.['governor_config'] ?? sanitized,
            available_policies: AVAILABLE_GOVERNOR_POLICIES,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Invalid governor config' });
        }
        return;
      }

      if (pathname === '/api/desktop/governor/evaluate' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 256 * 1024);
          const localState = loadDesktopGovernorState(config.dataDir);
          const cfgInput =
            body['config'] && typeof body['config'] === 'object' && !Array.isArray(body['config'])
              ? validateAndSanitizeGovernorConfig(body['config'] as Record<string, unknown>, localState.governorConfig)
              : localState.governorConfig;
          const payload = { ...body, config: cfgInput };
          const rt = await loopbackJsonRequest(
            config.runtimeUrl,
            '/v1/nexus/governor/evaluate',
            'POST',
            payload,
            Math.min(2000, config.probeTimeoutMs)
          );
          if (rt.online && rt.statusCode && rt.statusCode < 400 && rt.body) {
            const nextCfg = (rt.body['governor_config'] as DesktopGovernorConfig | undefined) ?? cfgInput;
            saveDesktopGovernorState(config.dataDir, { ...localState, governorConfig: nextCfg });
            sendJson(res, 200, {
              ...rt.body,
              source: 'live-runtime',
              runtimeOnline: true,
            });
            return;
          }
          if (rt.online && rt.statusCode && rt.statusCode >= 400) {
            sendJson(res, rt.statusCode, rt.body ?? { ok: false, error: 'Runtime governor evaluate failed' });
            return;
          }
          const onlinePeers = localState.peers.filter((p) => p.online).length;
          const decision = evaluateGovernorLocally(cfgInput, body, onlinePeers);
          saveDesktopGovernorState(config.dataDir, { ...localState, governorConfig: cfgInput });
          sendJson(res, 200, {
            ok: true,
            persisted: true,
            runtimeOnline: false,
            source: 'local-fallback',
            governor_config: cfgInput,
            decision,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Governor evaluation failed' });
        }
        return;
      }

      if (pathname === '/api/desktop/sweep/peers' && method === 'GET') {
        const timeoutMs = Math.min(1200, config.probeTimeoutMs);
        const rt = await loopbackJsonRequest(config.runtimeUrl, '/v1/nexus/distributed/sweep/peers', 'GET', null, timeoutMs);
        const localState = loadDesktopGovernorState(config.dataDir);
        if (rt.online && rt.statusCode && rt.statusCode < 400 && rt.body) {
          sendJson(res, 200, { ...rt.body, source: 'live-runtime', runtimeOnline: true });
        } else {
          const onlineCount = localState.peers.filter((p) => p.online).length;
          sendJson(res, 200, {
            ok: true,
            source: 'local-fallback',
            runtimeOnline: false,
            count: localState.peers.length,
            online_count: onlineCount,
            peers: localState.peers,
          });
        }
        return;
      }

      if (pathname === '/api/desktop/sweep/peers' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 128 * 1024);
          const peer = validateAndNormalizeP2pPeer(body);
          const localState = loadDesktopGovernorState(config.dataDir);
          const nextPeers = [...localState.peers.filter((p) => p.peer_id !== peer.peer_id), peer].slice(0, 512);
          saveDesktopGovernorState(config.dataDir, { ...localState, peers: nextPeers });
          const rt = await loopbackJsonRequest(
            config.runtimeUrl,
            '/v1/nexus/distributed/sweep/peers',
            'POST',
            peer as unknown as Record<string, unknown>,
            Math.min(1500, config.probeTimeoutMs)
          );
          if (rt.online && rt.statusCode && rt.statusCode >= 400) {
            sendJson(res, rt.statusCode, rt.body ?? { ok: false, error: 'Runtime rejected P2P peer' });
            return;
          }
          sendJson(res, 200, {
            ok: true,
            persisted: true,
            runtimeOnline: rt.online,
            source: rt.online ? 'live-runtime' : 'local-fallback',
            peer,
            count: (rt.body?.['count'] as number | undefined) ?? nextPeers.length,
            online_count: (rt.body?.['online_count'] as number | undefined) ?? nextPeers.filter((p) => p.online).length,
            peers: (rt.body?.['peers'] as DesktopP2pSweepPeer[] | undefined) ?? nextPeers,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Invalid P2P peer' });
        }
        return;
      }

      if (pathname === '/api/desktop/sweep/peers' && method === 'DELETE') {
        if (!benchmarkRequestIsSameOrigin(req)) {
          sendJson(res, 403, { ok: false, error: 'Same-origin DELETE request required (NIST SC-7).' });
          return;
        }
        const targetId = (new URLSearchParams(search).get('id') ?? '').trim();
        if (!targetId || !/^[A-Za-z0-9._-]{1,64}$/.test(targetId)) {
          sendJson(res, 400, { ok: false, error: 'Specify valid peer id query parameter (?id=...)' });
          return;
        }
        const localState = loadDesktopGovernorState(config.dataDir);
        const nextPeers = localState.peers.filter((p) => p.peer_id !== targetId);
        saveDesktopGovernorState(config.dataDir, { ...localState, peers: nextPeers });
        const rt = await loopbackJsonRequest(
          config.runtimeUrl,
          `/v1/nexus/distributed/sweep/peers/${encodeURIComponent(targetId)}`,
          'DELETE',
          null,
          Math.min(1200, config.probeTimeoutMs)
        );
        sendJson(res, 200, {
          ok: true,
          deleted: true,
          peer_id: targetId,
          runtimeOnline: rt.online,
          count: nextPeers.length,
          peers: (rt.body?.['peers'] as DesktopP2pSweepPeer[] | undefined) ?? nextPeers,
        });
        return;
      }

      if (pathname === '/api/desktop/sweep/plan' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 256 * 1024);
          const localState = loadDesktopGovernorState(config.dataDir);
          const totalModelB =
            typeof body['total_model_b'] === 'number' && Number.isFinite(body['total_model_b'])
              ? Math.max(0.5, Math.min(50_000, body['total_model_b']))
              : localState.governorConfig.total_model_b;
          const contextTokens =
            typeof body['context_tokens'] === 'number' && Number.isFinite(body['context_tokens'])
              ? Math.max(1, Math.min(2_000_000_000, Math.round(body['context_tokens'])))
              : localState.governorConfig.project_context_tokens;
          const unitQuantumB =
            typeof body['unit_quantum_b'] === 'number' && Number.isFinite(body['unit_quantum_b'])
              ? Math.max(0.25, Math.min(64, body['unit_quantum_b']))
              : 1.0;
          const peersInput = Array.isArray(body['peers'])
            ? (body['peers'] as Record<string, unknown>[]).map(validateAndNormalizeP2pPeer)
            : localState.peers;
          const activePeers = peersInput.filter((p) => p.online);
          const rt = await loopbackJsonRequest(
            config.runtimeUrl,
            '/v1/nexus/distributed/sweep/plan',
            'POST',
            { total_model_b: totalModelB, context_tokens: contextTokens, unit_quantum_b: unitQuantumB, peers: peersInput },
            Math.min(2000, config.probeTimeoutMs)
          );
          if (rt.online && rt.statusCode && rt.statusCode < 400 && rt.body) {
            sendJson(res, 200, { ok: true, source: 'live-runtime', runtimeOnline: true, ...rt.body });
            return;
          }
          if (activePeers.length === 0) {
            sendJson(res, 400, { ok: false, error: 'Add at least one online P2P peer before computing a collaborative sweep plan.' });
            return;
          }
          const aggCap = activePeers.reduce((s, p) => s + p.concurrency_m * p.slice_size_b, 0);
          const fastestSolo = activePeers.reduce((m, p) => Math.max(m, p.concurrency_m * p.slice_size_b), 0.25);
          const totalSlices = Math.ceil(totalModelB / unitQuantumB);
          const networkWaves = Math.max(1, Math.ceil(totalModelB / aggCap));
          const soloSteps = Math.max(1, Math.ceil(totalModelB / fastestSolo));
          const ctxChunks = Math.max(1, Math.ceil(contextTokens / 131_072));
          sendJson(res, 200, {
            ok: true,
            source: 'local-fallback',
            runtimeOnline: false,
            session_id: `nxsweep_p2p_${crypto.createHash('sha256').update(`${totalModelB}:${contextTokens}:${activePeers.length}`).digest('hex').slice(0, 16)}`,
            total_model_b: totalModelB,
            context_tokens: contextTokens,
            online_peers_count: activePeers.length,
            aggregate_wave_capacity_b: Math.round(aggCap * 100) / 100,
            solo_steps_without_network: soloSteps,
            network_waves_required: networkWaves,
            speedup_factor: Math.round((soloSteps / networkWaves) * 100) / 100,
            context_chunks_total: ctxChunks,
            context_chunks_per_peer: Math.ceil(ctxChunks / activePeers.length),
            total_unit_slices: totalSlices,
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Failed to plan P2P sweep' });
        }
        return;
      }

      if (pathname === '/api/desktop/format/verify' && method === 'POST') {
        if (!benchmarkRequestIsSameOrigin(req) || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
          sendJson(res, 403, { ok: false, error: 'Same-origin JSON request required (NIST SC-7).' });
          return;
        }
        try {
          const body = await readJsonBody<Record<string, unknown>>(req, 128 * 1024);
          const rt = await loopbackJsonRequest(
            config.runtimeUrl,
            '/v1/nexus/format/verify',
            'POST',
            body,
            Math.min(5000, config.probeTimeoutMs * 2)
          );
          if (rt.online && rt.statusCode && rt.statusCode < 400 && rt.body) {
            sendJson(res, 200, { ...rt.body, source: 'live-runtime', runtimeOnline: true });
            return;
          }
          if (rt.online && rt.statusCode && rt.statusCode >= 400) {
            sendJson(res, rt.statusCode, rt.body ?? { ok: false, error: 'Format verify failed' });
            return;
          }
          const targetModel = typeof body['model'] === 'string' ? body['model'].trim() : '';
          if (targetModel) {
            if (targetModel.includes('..') || /[\\/\0\r\n]/.test(targetModel)) {
              sendJson(res, 400, { ok: false, error: 'Invalid model identifier (CWE-22)' });
              return;
            }
            const scan = scanLocalNexusModels(config.modelsDir).models.find(
              (m) => m.name === targetModel || m.name === targetModel.replace(/\.(nexus|nxm)$/i, '')
            );
            if (!scan || !scan.path) {
              sendJson(res, 404, { ok: false, error: `Model '${targetModel}' not found locally and nexus-runtime is offline.` });
              return;
            }
            const fd = fs.openSync(scan.path, 'r');
            try {
              const hdr = Buffer.alloc(64);
              const bytesRead = fs.readSync(fd, hdr, 0, 64, 0);
              const magicStr = hdr.subarray(0, 8).toString('latin1');
              const isNexus = magicStr.startsWith('NEXUS');
              const isNxm = magicStr.startsWith('NXM');
              sendJson(res, 200, {
                ok: isNexus || isNxm,
                source: 'local-fallback',
                runtimeOnline: false,
                mode: 'disk_header_inspect',
                model: scan.name,
                format: scan.format,
                file_size_bytes: scan.sizeBytes,
                header_bytes_checked: bytesRead,
                magic_valid: isNexus || isNxm,
                unified_capabilities: scan.capabilities,
              });
            } finally {
              fs.closeSync(fd);
            }
            return;
          }
          sendJson(res, 200, {
            ok: false,
            runtimeOnline: false,
            source: 'local-fallback',
            error: 'nexus-runtime (:11436) is offline; start nexus-runtime in Tab 08 (Settings) or pass an on-disk .nexus/.nxm model name to verify.',
          });
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Format verify failed' });
        }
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
