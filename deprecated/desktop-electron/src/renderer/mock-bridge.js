/**
 * File: deprecated/desktop-electron/src/renderer/mock-bridge.js
 * Purpose: Dev-only stand-in for the preload bridge so the renderer can be
 *          previewed in a normal browser (no Electron, no proxy).
 *          Loaded by preview.html only — never by index.html.
 * Security: no network access; everything below is local demo data.
 */

'use strict';

(() => {
  const listeners = new Map();

  const NODE_TYPES = {
    source: { label: 'Model source', accent: 'teal', fields: { model: { type: 'text', label: 'Model' }, format: { type: 'select', label: 'Format', options: ['gguf', 'safetensors', 'pytorch', 'onnx', 'numpy', 'raw', 'nexus-ternary', 'nxm-v2'], default: 'gguf' } } },
    router: { label: 'MoE router', accent: 'violet', fields: { experts: { type: 'range', label: 'Experts', min: 2, max: 64, step: 1, default: 8 }, topK: { type: 'range', label: 'Active experts (top-k)', min: 1, max: 16, step: 1, default: 2 }, temperature: { type: 'range', label: 'Routing temperature', min: 0, max: 2, step: 0.05, default: 1 }, balanceLoss: { type: 'checkbox', label: 'Load-balancing auxiliary loss', default: true } } },
    cluster: { label: 'Cluster shard', accent: 'blue', fields: { nodes: { type: 'range', label: 'Nodes', min: 1, max: 64, step: 1, default: 4 }, strategy: { type: 'select', label: 'Partition strategy', options: ['tensor', 'pipeline', 'data'], default: 'tensor' }, vramBudget: { type: 'range', label: 'VRAM per node (GB)', min: 1, max: 128, step: 1, default: 16 }, offload: { type: 'checkbox', label: 'Allow RAM offload', default: true } } },
    // NOT WIRED (UNX-GAP-21 / UNX-DOC-12): the `calibration` field is never sent to a
    // compiler call; label kept honest until the desktop redesign (UNX-DSK-08).
    convert: { label: 'Convert to NEXUS', accent: 'violet', fields: { target: { type: 'select', label: 'Target', options: ['nexus-ternary', 'nexus-gguf'], default: 'nexus-ternary' }, calibration: { type: 'select', label: 'Calibration (planned, not wired)', options: ['none', 'svd', 'absmean', 'absmean+svd'], default: 'absmean+svd' } } },
    runtime: { label: 'Runtime', accent: 'teal', fields: { backend: { type: 'select', label: 'Backend', options: ['auto', 'cpu', 'simd', 'wgpu'], default: 'simd' }, contextTokens: { type: 'range', label: 'Context tokens', min: 512, max: 131072, step: 512, default: 8192 }, kvCache: { type: 'select', label: 'KV cache', options: ['f16', 'q8', 'q4'], default: 'q8' }, speculative: { type: 'checkbox', label: 'Speculative decoding', default: false } } },
    sink: { label: 'OpenAI-compatible endpoint', accent: 'teal', fields: { port: { type: 'number', label: 'Port', min: 1, max: 65535, default: 11435 }, stream: { type: 'checkbox', label: 'Stream SSE responses', default: true } } },
  };

  const defaults = (type) => {
    const out = {};
    for (const [key, field] of Object.entries(NODE_TYPES[type].fields)) {
      out[key] = 'default' in field ? field.default : field.type === 'text' ? '' : field.type === 'number' ? field.min || 0 : '';
    }
    return out;
  };

  let graph = {
    name: 'demo-swarm',
    nodes: [
      { id: 'n1', type: 'source', label: 'Model source', params: { model: 'llama3.2:3b', format: 'gguf' }, position: { x: 40, y: 40 } },
      { id: 'n2', type: 'router', label: 'MoE router', params: { experts: 8, topK: 2, temperature: 1, balanceLoss: true }, position: { x: 290, y: 40 } },
      { id: 'n3', type: 'cluster', label: 'Cluster shard', params: { nodes: 4, strategy: 'tensor', vramBudget: 16, offload: true }, position: { x: 540, y: 40 } },
      { id: 'n4', type: 'runtime', label: 'Runtime', params: { backend: 'simd', contextTokens: 8192, kvCache: 'q8', speculative: false }, position: { x: 290, y: 200 } },
      { id: 'n5', type: 'sink', label: 'OpenAI-compatible endpoint', params: { port: 11435, stream: true }, position: { x: 540, y: 200 } },
    ],
    edges: [
      { id: 'e1', from: 'n1', to: 'n2' },
      { id: 'e2', from: 'n2', to: 'n3' },
      { id: 'e3', from: 'n3', to: 'n4' },
      { id: 'e4', from: 'n4', to: 'n5' },
    ],
  };
  let counter = 6;
  let edgeCounter = 5;

  const validate = () => {
    const issues = [];
    const hasSource = graph.nodes.some((n) => n.type === 'source');
    const hasSink = graph.nodes.some((n) => n.type === 'sink');
    if (!hasSource) issues.push({ level: 'error', code: 'no-source', message: 'Add at least one model source' });
    if (!hasSink) issues.push({ level: 'error', code: 'no-sink', message: 'Add an OpenAI-compatible endpoint' });
    for (const node of graph.nodes) {
      if (node.type === 'router' && node.params.topK > node.params.experts) {
        issues.push({ level: 'error', code: 'topk-exceeds-experts', nodeId: node.id, message: 'top-k cannot exceed the expert count' });
      }
    }
    return { ok: !issues.some((i) => i.level === 'error'), issues, stats: { nodes: graph.nodes.length, edges: graph.edges.length } };
  };

  const snapshot = () => ({ graph, validation: validate(), nodeTypes: NODE_TYPES, ok: true });

  const apply = (op) => {
    try {
      if (op.kind === 'add') {
        const id = `n${counter++}`;
        graph.nodes.push({
          id,
          type: op.type,
          label: NODE_TYPES[op.type].label,
          params: { ...defaults(op.type), ...(op.params || {}) },
          position: { x: 40 + ((counter - 2) % 3) * 250, y: 340 },
        });
      } else if (op.kind === 'update') {
        const node = graph.nodes.find((n) => n.id === op.id);
        if (!node) throw new Error(`Unknown node: ${op.id}`);
        node.params = { ...node.params, ...op.patch };
      } else if (op.kind === 'remove') {
        graph.nodes = graph.nodes.filter((n) => n.id !== op.id);
        graph.edges = graph.edges.filter((e) => e.from !== op.id && e.to !== op.id);
      } else if (op.kind === 'unlinkNode') {
        graph.edges = graph.edges.filter((e) => e.from !== op.id && e.to !== op.id);
      } else if (op.kind === 'disconnect') {
        graph.edges = graph.edges.filter((e) => e.id !== op.id && e.from !== op.id && e.to !== op.id);
      } else if (op.kind === 'reset') {
        graph = { name: String(op.name || 'untitled-swarm'), nodes: [], edges: [] };
      } else if (op.kind === 'connect') {
        graph.edges.push({ id: `e${edgeCounter++}`, from: op.from, to: op.to });
      } else if (op.kind === 'rename') {
        graph.name = op.name;
      }
      return snapshot();
    } catch (error) {
      return { ...snapshot(), ok: false, error: error.message };
    }
  };

  const MODELS = [
    { id: 'ollama/blobs/sha256-8934', name: 'llama3.2-3b-instruct-q4_k_m.gguf', path: '~/.ollama/models/blobs/sha256-8934', format: 'gguf', arch: 'llama', bytes: 2.0 * 1024 ** 3, convertible: true },
    { id: 'hub/qwen2.5-7b/model.safetensors', name: 'model.safetensors', path: '~/.cache/huggingface/hub/models--Qwen--Qwen2.5-7B/model.safetensors', format: 'safetensors', arch: 'qwen', bytes: 15.2 * 1024 ** 3, convertible: true },
    { id: 'nexus/llama3.2-3b.nexus', name: 'llama3.2-3b.nexus', path: '~/.cache/nexus/models/llama3.2-3b.nexus', format: 'nexus-ternary', arch: 'llama', bytes: 1.1 * 1024 ** 3, convertible: false },
    { id: 'nexus/fourth-mode-600b.nxm', name: 'fourth-mode-600b.nxm', path: '~/.cache/nexus/models/fourth-mode-600b.nxm', format: 'nxm-v2', arch: 'mamba', bytes: 42.0 * 1024 ** 3, convertible: false },
    { id: 'lmstudio/mamba-2.8b', name: 'mamba-2.8b.safetensors', path: '~/.lmstudio/models/state-spaces/mamba-2.8b/model.safetensors', format: 'safetensors', arch: 'mamba', bytes: 5.6 * 1024 ** 3, convertible: true },
  ];

  window.nexus = {
    call: async (action, body) => ({
      ok: true,
      headers: { 'x-nexus-preview': 'mock-bridge' },
      data: action === 'health'
        ? { status: 'ok', service: 'nexus-proxy', mock: true }
        : action === 'stateSummary'
          ? { sessions: 3, artifacts: 12, tool_cards: 20, cache_hits: 0.98 }
          : action === 'stateDetails'
            ? { database: { journal_mode: 'wal', page_count: 24 }, sessions: [] }
            : action === 'statePrune'
              ? { pruned_artifacts: 0, wal_checkpointed: true }
              : action === 'memoriesList'
                ? { count: 1, memories: [{ id: 'mem_demo_1', session_id: 'default-session', entry_type: 'fact', content: 'Verified loopback preview session', confidence: 0.95 }] }
                : action === 'failuresList'
                  ? { count: 0, failures: [] }
                  : action === 'failuresClear'
                    ? { cleared: 0 }
                    : action === 'ps'
                      ? { models: [{ name: 'llama3.2-3b.nexus', size: 1181116006 }] }
                      : action === 'openaiModels'
                        ? { object: 'list', data: [{ id: 'llama3.2-3b.nexus', object: 'model' }] }
                        : action === 'toolsList'
                          ? { count: 2, tools: ['filesystem:read_file', 'math:calculate'] }
                          : action === 'generate'
                            ? { model: body?.model || 'llama3.2', response: `Preview response for: ${body?.prompt || ''}`, done: true }
                            : action === 'configGet'
                              ? { ok: true, tuning: { token_budget: 2048, airlock_threshold: 250, top_k_tools: 5, working_memory_max_words: 450, episodic_recall_budget_tokens: 256, readonly_cache_ttl_ms: 300000, failure_loop_guard: true, active_model_mode: 'native_nexus', quality_tier: 'medium', vision_dedup_enabled: true } }
                              : action === 'configPost'
                                ? { ok: true, tuning: body }
                                : action === 'configReset'
                                  ? { ok: true, reset: true, tuning: { token_budget: 2048, airlock_threshold: 250, top_k_tools: 5, working_memory_max_words: 450, episodic_recall_budget_tokens: 256, readonly_cache_ttl_ms: 300000, failure_loop_guard: true, active_model_mode: 'native_nexus', quality_tier: 'medium', vision_dedup_enabled: true } }
                                  : { preview: true, action },
    }),
    start: async () => ({ state: 'running' }),
    stop: async () => ({ state: 'stopped' }),
    status: async () => ({ state: 'running', healthUrl: 'http://127.0.0.1:11435/health', logLimit: 400 }),
    logs: async () => [
      { stream: 'stdout', line: 'nexus-proxy listening on 127.0.0.1:11435' },
      { stream: 'stdout', line: 'airlock: 12 artifacts, 0 errors' },
    ],
    on: (event, handler) => {
      listeners.set(event, handler);
      return () => listeners.delete(event);
    },
    models: async () => {
      const byFormat = {};
      let bytes = 0;
      let convertible = 0;
      for (const model of MODELS) {
        byFormat[model.format] = (byFormat[model.format] || 0) + 1;
        bytes += model.bytes;
        if (model.convertible) convertible += 1;
      }
      return { models: MODELS, scanned: [{ root: '~/.ollama/models', exists: true }, { root: '~/models', exists: false }], errors: [], summary: { count: MODELS.length, bytes, convertible, byFormat } };
    },
    sources: async () => [
      { id: 'ollama', label: 'Ollama', status: 'live', kind: 'local-daemon + registry', formats: ['gguf'], note: 'Pulls use the local Ollama daemon (/api/pull); browsing opens ollama.com.', browseUrl: 'https://ollama.com/library' },
      { id: 'huggingface', label: 'Hugging Face', status: 'live', kind: 'http api', formats: ['safetensors', 'gguf'], note: 'Search uses the public /api/models endpoint; downloads go to the model cache.', browseUrl: 'https://huggingface.co/models' },
      { id: 'mamba', label: 'Mamba / SSM', status: 'experimental', kind: 'http api (filtered)', formats: ['safetensors'], note: 'Hugging Face models tagged mamba/ssm. Conversion to a state-space IR is not implemented yet.', browseUrl: 'https://huggingface.co/models?search=mamba' },
      { id: 'ternary', label: 'NEXUS ternary registry', status: 'planned', kind: 'registry (not deployed)', formats: ['nexus-ternary'], note: 'Local .nexus files are discoverable today; a public registry is not deployed yet.', browseUrl: null },
    ],
    search: async () => ({
      ok: true,
      items: [
        { id: 'Qwen/Qwen2.5-7B-Instruct-GGUF', formats: ['gguf'], downloads: 184203, url: 'https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF' },
        { id: 'microsoft/bitnet-b1.58-2B-4T-gguf', formats: ['gguf'], downloads: 26110, url: 'https://huggingface.co/microsoft/bitnet-b1.58-2B-4T-gguf' },
        { id: 'state-spaces/mamba-2.8b-hf', formats: ['safetensors'], downloads: 9412, url: 'https://huggingface.co/state-spaces/mamba-2.8b-hf' },
      ],
    }),
    plan: async (payload) => ({
      ok: true,
      plan: {
        source: payload.source,
        ref: payload.ref || 'llama3.2:3b',
        targetFormat: payload.target,
        executable: true,
        steps: [
          { step: 'pull', title: 'Acquire the weights', transport: payload.source === 'ollama' ? 'POST http://127.0.0.1:11434/api/pull' : 'https' },
          { step: 'inspect', title: 'Inspect the container (IR header, tensors, topology)', transport: 'local fs' },
          { step: 'convert', title: `Convert to ${payload.target}`, transport: 'local cpu' },
          { step: 'register', title: 'Register in the model registry', transport: 'local fs' },
          { step: 'serve', title: 'Serve through nexus-proxy (/v1/chat/completions)', transport: 'loopback' },
        ],
      },
    }),
    openExternal: async () => ({ ok: true }),
    toolkitsCatalog: async (payload = {}) => {
      if (!window.__mockToolkits) {
        window.__mockToolkits = {
          pub: [
            { id: 'mcp-filesystem', name: 'Filesystem Server', runtime: 'npx', command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '.'], default_side_effect_level: 'write', description: 'Sandboxed local file read/write MCP server' },
            { id: 'mcp-fetch', name: 'Web Fetch (uvx)', runtime: 'uvx', command: 'uvx', args: ['mcp-server-fetch'], default_side_effect_level: 'readonly', description: 'Convert web pages to Markdown cleanly' },
            { id: 'mcp-git', name: 'Git Inspector (uvx)', runtime: 'uvx', command: 'uvx', args: ['mcp-server-git'], default_side_effect_level: 'readonly', description: 'Read git log, status, diffs & branches' },
            { id: 'mcp-postgres', name: 'Postgres Docker MCP', runtime: 'docker', command: 'docker', args: ['run', '-i', '--rm', 'mcp/postgres'], default_side_effect_level: 'readonly', description: 'Containerized read-only schema & query server' },
            { id: 'mcp-sqlite-bin', name: 'Native SQLite Binary', runtime: 'binary', command: 'mcp-sqlite', args: ['--db', './nexus_state.db'], default_side_effect_level: 'readonly', description: 'Compiled Go/Rust native MCP stdio binary on PATH' },
          ],
          user: [],
        };
      }
      const st = window.__mockToolkits;
      if (payload.action === 'add' && payload.toolkit) {
        const tk = payload.toolkit;
        const idx = st.user.findIndex((u) => u.id === tk.id);
        if (idx >= 0) st.user[idx] = tk;
        else st.user.push(tk);
      } else if (payload.action === 'import') {
        const parsed = typeof payload.payload === 'string' ? JSON.parse(payload.payload) : payload.payload;
        const list = parsed?.toolkit ? [parsed.toolkit] : Array.isArray(parsed) ? parsed : [parsed];
        list.forEach((tk) => {
          const idx = st.user.findIndex((u) => u.id === tk.id);
          if (idx >= 0) st.user[idx] = tk;
          else st.user.push(tk);
        });
        return { ok: true, count: list.length, imported: list, userToolkits: [...st.user] };
      } else if (payload.action === 'publish') {
        const tk = payload.toolkit || st.pub[0];
        const md = `### Public MCP Toolkit Submission: ${tk.name} (\`${tk.id}\`)\n\n- Contributor: ${payload.authorHandle || '@preview'}\n- Runtime: \`${tk.runtime}\``;
        return {
          ok: true,
          kind: 'toolkit',
          toolkit: tk,
          sha256: 'preview_sha256_0001',
          bundleJson: JSON.stringify({ kind: 'nexus-public-mcp-toolkit-bundle', toolkit: tk }, null, 2),
          submissionMarkdown: md,
          githubIssueUrl: `https://github.com/${payload.targetRepo || 'Shatoshinakamoto/nexus-engine'}/issues/new?title=${encodeURIComponent(tk.name)}`,
        };
      } else if (payload.action === 'delete') {
        st.user = st.user.filter((u) => u.id !== payload.id);
      } else if (payload.action === 'generatePublic') {
        const doc = { schema_version: '1.0', repo: 'Shatoshinakamoto/nexus-engine', toolkits: [...st.pub, ...st.user] };
        return { ok: true, document: doc, jsonText: JSON.stringify(doc, null, 2) };
      }
      const mcpServers = {};
      st.user.forEach((tk) => { mcpServers[tk.id] = { command: tk.command, args: tk.args || [] }; });
      return { ok: true, publicToolkits: st.pub, userToolkits: [...st.user], gatewayExport: { mcpServers } };
    },
    quorumsManage: async (payload = {}) => {
      if (!window.__mockQuorums) {
        window.__mockQuorums = [
          {
            id: 'red_blue_verifier_judge',
            name: 'Red/Blue Verifier Judge (Core)',
            author: 'nexus-core',
            version: '1.0.0',
            is_builtin: true,
            voting_rule: 'arbiter_veto',
            pass_threshold: 0.72,
            tags: ['core', 'security'],
            description: 'Default 4-seat core quorum with arbiter verifier veto.',
            members: [
              { id: 'red', role_name: 'Red Adversary', archetype: 'adversarial', slice_size_b_hint: 1.0, weight: 1.0, has_veto: false },
              { id: 'blue', role_name: 'Blue Builder', archetype: 'architect', slice_size_b_hint: 1.0, weight: 1.2, has_veto: false },
              { id: 'ver', role_name: 'Verifier Gate', archetype: 'verifier', slice_size_b_hint: 1.0, weight: 1.5, has_veto: true },
              { id: 'judge', role_name: 'Final Judge', archetype: 'judge', slice_size_b_hint: 1.0, weight: 1.3, has_veto: false },
            ],
          },
          {
            id: 'security_red_team_council',
            name: 'Security Red-Team Audit Council',
            author: '@sec-community',
            version: '1.0.0',
            is_builtin: false,
            is_community: true,
            voting_rule: 'arbiter_veto',
            pass_threshold: 0.75,
            tags: ['appsec', 'pentest'],
            description: 'Community pentest & hardening quorum with CISO veto.',
            members: [
              { id: 'recon', role_name: 'Threat Modeler', archetype: 'adversarial', slice_size_b_hint: 1.0, weight: 1.0, has_veto: false },
              { id: 'patch', role_name: 'Hardening Engineer', archetype: 'coder', slice_size_b_hint: 1.0, weight: 1.2, has_veto: false },
              { id: 'ciso', role_name: 'CISO Gatekeeper', archetype: 'verifier', slice_size_b_hint: 1.0, weight: 1.5, has_veto: true },
            ],
          },
        ];
      }
      const list = window.__mockQuorums;
      if (payload.action === 'save' && payload.quorum) {
        const idx = list.findIndex((q) => q.id === payload.quorum.id);
        if (idx >= 0) list[idx] = payload.quorum;
        else list.push(payload.quorum);
      } else if (payload.action === 'import') {
        const parsed = typeof payload.payload === 'string' ? JSON.parse(payload.payload) : payload.payload;
        const arr = parsed?.quorum ? [parsed.quorum] : Array.isArray(parsed) ? parsed : [parsed];
        arr.forEach((q) => {
          const idx = list.findIndex((x) => x.id === q.id);
          if (idx >= 0) list[idx] = q;
          else list.push({ ...q, is_builtin: false, is_community: true });
        });
        return { ok: true, count: arr.length, imported: arr, quorums: [...list] };
      } else if (payload.action === 'publish' && payload.quorum) {
        const q = payload.quorum;
        const md = `### Community Quorum Submission: ${q.name} (\`${q.id}\`)\n\n- Author: ${payload.authorHandle || '@community'}\n- Rule: \`${q.voting_rule}\``;
        return {
          ok: true,
          kind: 'quorum',
          quorum: q,
          sha256: 'preview_quorum_sha256_0001',
          verification_receipt_id: 'nxquorum_preview_publish_01',
          bundleJson: JSON.stringify({ kind: 'nexus-community-quorum-bundle', quorum: q }, null, 2),
          submissionMarkdown: md,
          githubIssueUrl: `https://github.com/${payload.targetRepo || 'Shatoshinakamoto/nexus-engine'}/issues/new?title=${encodeURIComponent(q.name)}`,
        };
      } else if (payload.action === 'delete') {
        const found = list.find((q) => q.id === payload.id);
        if (found?.is_builtin) return { ok: false, error: 'Built-in quorum cannot be deleted' };
        window.__mockQuorums = list.filter((q) => q.id !== payload.id);
      } else if (payload.action === 'evaluate') {
        const def = payload.quorum || list[0];
        const risk = /unsafe|rm -rf|veto/i.test(String(payload.prompt || ''));
        return {
          ok: true,
          report: {
            quorum_id: def.id,
            approved: !risk,
            pass_ratio: risk ? 0.34 : 0.88,
            veto_triggered_by: risk ? (def.members?.find((m) => m.has_veto)?.id || 'ciso') : null,
            receipt_id: 'nxquorum_preview_mock_001',
            seats: def.members?.length || 0,
          },
        };
      }
      return { ok: true, quorums: [...window.__mockQuorums] };
    },
    graphGet: async () => snapshot(),
    graphApply: async (op) => apply(op),
  };

  // Kick a little life into the log pane so the preview looks alive.
  window.setTimeout(() => {
    const handler = listeners.get('supervisor:state');
    if (handler) handler('running');
  }, 250);
})();
