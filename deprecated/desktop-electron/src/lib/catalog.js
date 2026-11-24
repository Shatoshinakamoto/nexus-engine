/**
 * File: deprecated/desktop-electron/src/lib/catalog.js
 * Purpose: Catalogue of upstream model sources (Ollama, Hugging Face, the NEXUS
 *          ternary registry, Mamba/SSM) plus the pure helpers that build search
 *          URLs, normalise listings and describe a pull → convert plan.
 * Scope: F-30 (Desktop Command Center) - docs/features/desktop-app.md
 *
 * Security:
 *  - Egress hosts are an explicit allow-list; anything not listed is refused by
 *    the main process before a socket is opened.
 *  - URL builders encode the query, so a model name cannot inject a path.
 */

'use strict';

/** Canonical model formats the engine understands. */
const FORMATS = ['gguf', 'safetensors', 'pytorch', 'onnx', 'numpy', 'nexus-ternary', 'nexus-gguf', 'nxm-v2'];

const HF_API = 'https://huggingface.co/api/models';
const HF_HOSTS = ['huggingface.co', 'cdn-lfs.huggingface.co', 'cdn-lfs.hf.co'];

/**
 * `status` is deliberately honest:
 *  - live      : queryable today through an allow-listed host
 *  - link-only : browsable in the UI, opened in the system browser
 *  - planned   : placeholder entry, no endpoint yet
 */
const SOURCES = {
  ollama: {
    id: 'ollama',
    label: 'Ollama',
    status: 'live',
    kind: 'local-daemon + registry',
    hosts: ['127.0.0.1'],
    pull: 'local-daemon',
    formats: ['gguf'],
    note: 'Pulls use the local Ollama daemon (/api/pull); browsing opens ollama.com.',
    browseUrl: 'https://ollama.com/library',
  },
  huggingface: {
    id: 'huggingface',
    label: 'Hugging Face',
    status: 'live',
    kind: 'http api',
    hosts: HF_HOSTS,
    pull: 'http',
    formats: ['safetensors', 'gguf', 'pytorch'],
    note: 'Search uses the public /api/models endpoint; downloads go to the model cache.',
    browseUrl: 'https://huggingface.co/models',
  },
  mamba: {
    id: 'mamba',
    label: 'Mamba / SSM',
    status: 'experimental',
    kind: 'http api (filtered)',
    hosts: HF_HOSTS,
    pull: 'http',
    formats: ['safetensors'],
    note: 'Hugging Face models tagged mamba/ssm. Conversion to a state-space IR is not implemented yet.',
    browseUrl: 'https://huggingface.co/models?search=mamba',
  },
  ternary: {
    id: 'ternary',
    label: 'NEXUS ternary registry',
    status: 'planned',
    kind: 'registry (not deployed)',
    hosts: [],
    pull: 'none',
    formats: ['nexus-ternary'],
    note: 'Local .nexus files are discoverable today; a public registry is not deployed yet.',
    browseUrl: null,
  },
};

function listSources() {
  return Object.values(SOURCES).map(({ id, label, status, kind, formats, note, browseUrl }) => ({
    id,
    label,
    status,
    kind,
    formats,
    note,
    browseUrl,
  }));
}

function getSource(id) {
  const source = SOURCES[id];
  if (!source) throw new Error(`Unknown model source: ${String(id)}`);
  return source;
}

function assertHostAllowed(sourceId, url) {
  const source = getSource(sourceId);
  let host;
  try {
    host = new URL(url).hostname;
  } catch {
    throw new Error(`Malformed URL for source ${sourceId}`);
  }
  if (!source.hosts.includes(host)) {
    throw new Error(`Host ${host} is not allow-listed for source ${sourceId}`);
  }
  return true;
}

/** Build the search request the main process will perform. */
function searchRequest(sourceId, query, options = {}) {
  const source = getSource(sourceId);
  const q = String(query || '').trim();
  const limit = Math.min(Math.max(Number(options.limit) || 20, 1), 50);

  if (source.status === 'planned') {
    return { source: sourceId, available: false, reason: `${source.label} has no queryable endpoint yet`, url: null };
  }
  if (sourceId === 'ollama') {
    return {
      source: sourceId,
      available: false,
      reason: 'Ollama has no public JSON search API; use Browse to open ollama.com, or Pull with an exact name.',
      url: null,
      browseUrl: `${source.browseUrl}${q ? `?q=${encodeURIComponent(q)}` : ''}`,
    };
  }

  const params = new URLSearchParams({ limit: String(limit), search: q, full: 'false' });
  if (sourceId === 'mamba') params.set('filter', 'mamba');
  return {
    source: sourceId,
    available: true,
    reason: null,
    url: `${HF_API}?${params.toString()}`,
    method: 'GET',
    headers: { accept: 'application/json' },
  };
}

function safeNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

function formatsFromTags(tags) {
  const lower = (Array.isArray(tags) ? tags : []).map((t) => String(t).toLowerCase());
  const found = [];
  if (lower.includes('gguf')) found.push('gguf');
  if (lower.includes('safetensors')) found.push('safetensors');
  if (lower.includes('pytorch') || lower.includes('pytorch_model')) found.push('pytorch');
  if (lower.includes('onnx')) found.push('onnx');
  if (lower.some((t) => t === 'mamba' || t === 'ssm')) found.push('safetensors');
  return found.length ? [...new Set(found)] : ['safetensors'];
}

/** Normalise a Hugging Face /api/models payload. */
function normalizeHuggingFace(payload) {
  if (!Array.isArray(payload)) return [];
  return payload
    .filter((item) => item && typeof item.id === 'string')
    .map((item) => ({
      id: item.id,
      name: item.id.split('/').pop(),
      source: 'huggingface',
      downloads: safeNumber(item.downloads),
      likes: safeNumber(item.likes),
      updated: item.lastModified || null,
      formats: formatsFromTags(item.tags),
      tags: Array.isArray(item.tags) ? item.tags.slice(0, 8) : [],
      url: `https://huggingface.co/${item.id}`,
    }));
}

/** Normalise the local Ollama /api/tags payload. */
function normalizeOllama(payload) {
  const models = payload && Array.isArray(payload.models) ? payload.models : [];
  return models
    .filter((item) => item && typeof item.name === 'string')
    .map((item) => ({
      id: item.name,
      name: item.name.split(':')[0],
      tag: item.name.includes(':') ? item.name.split(':').slice(1).join(':') : 'latest',
      source: 'ollama',
      bytes: safeNumber(item.size),
      family: (item.details && item.details.family) || 'unknown',
      parameterSize: (item.details && item.details.parameter_size) || null,
      quantization: (item.details && item.details.quantization_level) || null,
      updated: item.modified_at || null,
      formats: ['gguf'],
    }));
}

function normalize(sourceId, payload) {
  getSource(sourceId);
  if (sourceId === 'huggingface' || sourceId === 'mamba') return normalizeHuggingFace(payload);
  if (sourceId === 'ollama') return normalizeOllama(payload);
  return [];
}

/**
 * Describe how a model gets from a source into the NEXUS runtime.
 * Steps are data, not actions: the main process executes them in order.
 */
function pullPlan(sourceId, ref, options = {}) {
  const source = getSource(sourceId);
  const target = options.targetFormat || 'nexus-ternary';
  if (!FORMATS.includes(target)) throw new Error(`Unknown target format: ${target}`);
  const name = String(ref || '').trim();
  if (!name) throw new Error('A model reference is required');

  const steps = [];
  if (source.pull === 'local-daemon') {
    steps.push({ step: 'pull', title: `Pull ${name} via Ollama`, transport: 'POST http://127.0.0.1:11434/api/pull' });
  } else if (source.pull === 'http') {
    steps.push({ step: 'pull', title: `Download ${name}`, transport: 'https', host: 'huggingface.co' });
  } else {
    steps.push({ step: 'blocked', title: `${source.label} has no pull transport`, transport: 'none' });
  }

  steps.push({ step: 'inspect', title: 'Inspect the container (IR header, tensors, topology)', transport: 'local fs' });
  if (target !== 'nexus-ternary' || source.status !== 'planned') {
    steps.push({ step: 'convert', title: `Convert to ${target}`, transport: 'local cpu' });
  }
  steps.push({ step: 'register', title: 'Register in the model registry', transport: 'local fs' });
  steps.push({ step: 'serve', title: 'Serve through nexus-proxy (/v1/chat/completions)', transport: 'loopback' });

  return {
    source: sourceId,
    ref: name,
    targetFormat: target,
    executable: source.pull !== 'none',
    steps,
  };
}

module.exports = {
  FORMATS,
  SOURCES,
  listSources,
  getSource,
  assertHostAllowed,
  searchRequest,
  normalizeHuggingFace,
  normalizeOllama,
  normalize,
  pullPlan,
};
