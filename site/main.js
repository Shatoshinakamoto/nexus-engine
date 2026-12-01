/* NEXUS Engine — site interactions (no dependencies). */
(() => {
  'use strict';

  // --- Simulated responders for interactive try-it panels & playground ----
  // These replay realistic response shapes for the documented routes so users
  // can see exactly what a request and response look like — without a live
  // engine. Values are illustrative; a running engine returns real data.
  const escHtml = (s) => String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  const jstr = (o, indent = 2) => escHtml(JSON.stringify(o, null, indent));

  window.__nexusTryit = {
    // Health check — GET /health
    health: () => {
      return {
        ok: true,
        body:
          '<span class="k">status</span>: <span class="s">"ok"</span>\n' +
          '<span class="k">service</span>: <span class="s">"nexus-proxy"</span>',
      };
    },
    // State summary — GET /nexus/state/summary
    state: () => {
      return {
        ok: true,
        body:
          '<span class="k">session</span>: <span class="s">"sess_demo"</span>\n' +
          '<span class="k">active</span>: <span class="s">3</span>\n' +
          '<span class="k">completed</span>: <span class="s">12</span>\n' +
          '<span class="k">failed</span>: <span class="s">1</span>\n' +
          '<span class="k">nodes</span>: <span class="s">15</span>  <span class="k">edges</span>: <span class="s">18</span>\n' +
          '<span class="k">memory_words</span>: <span class="s">480</span>',
      };
    },
    // Chat completion — POST /api/chat
    chat: () => {
      return {
        ok: true,
        body:
          '<span class="k">model</span>: <span class="s">"nexus-demo-7b"</span>\n' +
          '<span class="k">message</span>: { <span class="k">role</span>: <span class="s">"assistant"</span>, <span class="k">content</span>: <span class="s">"I am NEXUS Engine — local-first AI infrastructure (simulated response)."</span> }\n' +
          '<span class="k">done</span>: <span class="s">true</span>',
      };
    },
    // Tool routing — GET /nexus/tools/route?q=…
    route: (panel) => {
      const q = (panel.querySelector('[data-ti-input]') || {}).value || 'search';
      return {
        ok: true,
        body:
          '<span class="k">query</span>: <span class="s">' + escHtml(q) + '</span>\n' +
          '<span class="k">count</span>: <span class="s">3</span>\n' +
          '<span class="k">results</span>:\n' +
          '  [ <span class="k">id</span>: <span class="s">"fs:read_file"</span>, <span class="k">score</span>: <span class="s">0.91</span> ]\n' +
          '  [ <span class="k">id</span>: <span class="s">"web:fetch"</span>, <span class="k">score</span>: <span class="s">0.84</span> ]\n' +
          '  [ <span class="k">id</span>: <span class="s">"db:query"</span>, <span class="k">score</span>: <span class="s">0.77</span> ]',
      };
    },
    // Airlock ingest — POST /nexus/airlock/ingest
    airlock: (panel) => {
      return {
        ok: true,
        body:
          '<span class="k">ok</span>: <span class="s">true</span>\n' +
          '<span class="k">artifact_id</span>: <span class="s">"sha256:9f2c…e41a"</span>\n' +
          '<span class="k">tokens_saved</span>: <span class="s">2471</span>\n' +
          '<span class="k">concept_map</span>: <span class="s">"(~30-token structural map)"</span>',
      };
    },
    // Model convert — POST /nexus/models/convert
    convert: (panel) => {
      return {
        ok: true,
        body:
          '<span class="k">ok</span>: <span class="s">true</span>\n' +
          '<span class="k">input</span>: <span class="s">"model.safetensors"</span>\n' +
          '<span class="k">target</span>: <span class="s">".nxm"</span>\n' +
          '<span class="k">digest</span>: <span class="s">"sha256:7b1e…a90c"</span>\n' +
          '<span class="k">verified</span>: <span class="s">true</span>',
      };
    },
    // Direct load — GET /v1/nexus/direct-load
    directload: () => {
      return {
        ok: true,
        body:
          '<span class="k">enabled</span>: <span class="s">false</span>\n' +
          '<span class="k">note</span>: <span class="s">"NFL-1 direct loading is off; toggle via the management token."</span>',
      };
    },
    // Retrieval settings — GET /v1/nexus/retrieval/settings
    retrieval: () => {
      return {
        ok: true,
        body:
          '<span class="k">saved</span>: <span class="s">false</span>\n' +
          '<span class="k">sources</span>: [ <span class="s">"fts5"</span>, <span class="s">"vector"</span> ]\n' +
          '<span class="k">top_k</span>: <span class="s">5</span>\n' +
          '<span class="k">hybrid</span>: <span class="s">true</span>',
      };
    },
    // Supervisor — GET /v1/nexus/supervisor
    supervisor: () => {
      return {
        ok: true,
        body:
          '<span class="k">count</span>: <span class="s">2</span>\n' +
          '  [ <span class="k">name</span>: <span class="s">"ollama-upstream"</span>, <span class="k">state</span>: <span class="s">"running"</span> ]\n' +
          '  [ <span class="k">name</span>: <span class="s">"converter-helper"</span>, <span class="k">state</span>: <span class="s">"stopped"</span> ]',
      };
    },
    // Passive training — GET /v1/nexus/training/passive
    training: () => {
      return {
        ok: true,
        body:
          '<span class="k">scheduler</span>: <span class="s">"idle"</span>\n' +
          '<span class="k">policy</span>: <span class="s">"off"</span>\n' +
          '<span class="k">models</span>: [ { <span class="k">name</span>: <span class="s">"granite-4-tiny"</span>, <span class="k">enabled</span>: <span class="s">false</span> } ]',
      };
    },
    // Sweep run — POST /v1/nexus/sweep/run
    sweep: () => {
      return {
        ok: true,
        body:
          '<span class="k">sweep_id</span>: <span class="s">"sw_demo"</span>\n' +
          '<span class="k">mode</span>: <span class="s">"full"</span>\n' +
          '<span class="k">answered</span>: <span class="s">18</span>\n' +
          '<span class="k">remaining</span>: <span class="s">0</span>\n' +
          '<span class="k">slices</span>: <span class="s">4</span>',
      };
    },
    // Production records — GET /v1/nexus/production/records
    production: () => {
      return {
        ok: true,
        body:
          '<span class="k">count</span>: <span class="s">2</span>\n' +
          '  [ <span class="k">id</span>: <span class="s">"rec_1"</span>, <span class="k">kind</span>: <span class="s">"text"</span>, <span class="k">consent</span>: <span class="s">"granted"</span>, <span class="k">status</span>: <span class="s">"live"</span> ]\n' +
          '  [ <span class="k">id</span>: <span class="s">"rec_2"</span>, <span class="k">kind</span>: <span class="s">"audio"</span>, <span class="k">consent</span>: <span class="s">"revoked"</span>, <span class="k">status</span>: <span class="s">"quarantined"</span> ]',
      };
    },
    // STUN discovery — nexus-swarm stun_probe
    stun: () => {
      return {
        ok: true,
        body:
          '<span class="k">server</span>: <span class="s">"stun.cloudflare.com:3478"</span>\n' +
          '<span class="k">public_address</span>: <span class="s">"203.0.113.42:51820"</span>\n' +
          '<span class="k">nat_mapping</span>: <span class="s">"consistent"</span> <span class="k">(hole-punchable)</span>\n' +
          '<span class="k">software</span>: <span class="s">"nexus-swarm/1"</span>',
      };
    },
    // Signed advert verification — nexus-swarm advert::build / AdvertBook::accept
    advert: () => {
      return {
        ok: true,
        body:
          '<span class="k">node_id</span>: <span class="s">"a1b2c3…9f4e"</span> <span class="k">(Ed25519 public key)</span>\n' +
          '<span class="k">domain</span>: <span class="s">"NEXUS-SWARM-V1"</span>\n' +
          '<span class="k">valid_until</span>: <span class="s">"+600s"</span> <span class="k">(replay-protected seq)</span>\n' +
          '<span class="k">capabilities</span>: [ <span class="s">"share.slices"</span>, <span class="s">"run.engine.dense"</span> ]\n' +
          '<span class="k">verdict</span>: <span class="s">"accepted — newer than any earlier advert from this key"</span>',
      };
    },
    // P2P-AI profile handshake — GET /nexus/p2p/profile
    p2pprofile: () => {
      return {
        ok: true,
        body:
          '<span class="k">profile</span>: <span class="s">"p2p-ai"</span>\n' +
          '<span class="k">profile_version</span>: <span class="s">1</span>\n' +
          '<span class="k">engine_version</span>: <span class="s">"0.1.0"</span>\n' +
          '<span class="k">service</span>: <span class="s">"nexus-proxy"</span>\n' +
          '<span class="k">features</span>: [ <span class="s">"bearer-token"</span>, <span class="s">"fresh-session-id"</span>, <span class="s">"deny-by-default"</span> ]',
      };
    },

    // Streaming chat — POST /v1/chat/completions (SSE)
    chatstream: () => {
      return {
        ok: true,
        body:
          '<span class="k">data</span>: {<span class="s">"choices"</span>:[{<span class="s">"delta"</span>:{<span class="s">"content"</span>:<span class="s">"NEXUS "</span>}}]}<br>' +
          '<span class="k">data</span>: {<span class="s">"choices"</span>:[{<span class="s">"delta"</span>:{<span class="s">"content"</span>:<span class="s">"Engine "</span>}}]}<br>' +
          '<span class="k">data</span>: {<span class="s">"choices"</span>:[{<span class="s">"delta"</span>:{<span class="s">"content"</span>:<span class="s">"— local-first AI."</span>}}]}<br>' +
          '<span class="k">data</span>: [<span class="s">DONE</span>]',
      };
    },
    // Async job — POST /v1/nexus/jobs + GET /v1/nexus/jobs/:id
    job: () => {
      return {
        ok: true,
        body:
          '<span class="k">id</span>: <span class="s">"job_42"</span> · <span class="k">type</span>: <span class="s">"convert"</span> · <span class="k">state</span>: <span class="s">"running"</span><br>' +
          '<span class="k">accepted</span>: <span class="s">true</span> · <span class="k">status</span>: <span class="s">POST</span>/<span class="s">GET</span> <span class="s">/v1/nexus/jobs</span>',
      };
    },
    // Coverage-certified sweep — POST /v1/nexus/sweep/run
    sweeprun: () => {
      return {
        ok: true,
        body:
          '<span class="k">state</span>: <span class="s">"complete"</span> · <span class="k">slices</span>: <span class="s">8</span> · <span class="k">covered</span>: <span class="s">8</span><br>' +
          '<span class="k">question</span>: <span class="s">"What is NEXUS Engine?"</span><br>' +
          '<span class="k">certificate</span>: <span class="s">"nxcert_ 8/8 slices · coverage 100% · sha256:7a3f…"</span>',
      };
    },
    // Tool execution — POST /nexus/tools/execute
    toolexec: () => {
      return {
        ok: true,
        body:
          '<span class="k">tool</span>: <span class="s">"fs:read_file"</span> · <span class="k">capability</span>: <span class="s">"readonly"</span><br>' +
          '<span class="k">result</span>: <span class="s">"&lt;demo&gt; contents of notes.txt (3 lines)"</span> · <span class="k">ok</span>: <span class="s">true</span>',
      };
    },
    // API playground — arbitrary route call
    playground: () => {
      return {
        ok: true,
        body:
          '<span class="k">status</span>: <span class="s">200</span> · <span class="k">content-type</span>: <span class="s">application/json</span><br>' +
          '<span class="k">body</span>: { <span class="s">"status"</span>: <span class="s">"ok"</span>, <span class="s">"service"</span>: <span class="s">"nexus-proxy"</span> }',
      };
    },

    // Neuro-Synaptic activation gate — energy histogram + block-sparse down
    nnsgate: () => {
      return {
        ok: true,
        body:
          '<span class="k">mode</span>: <span class="s">"ekeep"</span> (element-level, sdown/sffn)<br>' +
          '<span class="k">block_width</span>: <span class="s">32</span> · <span class="k">threshold</span>: <span class="s">τ from energy histogram</span><br>' +
          '<span class="k">kept</span>: <span class="s">~41%</span> of activations · <span class="k">gated projection</span>: <span class="s">~2× faster</span><br>' +
          '<span class="k">kernels</span>: <span class="s">Q8_0, Q4_0, F16, F32</span> (read active blocks only)',
      };
    },
    // Native vision — SigLIP + Gemma 3 projector
    vision: () => {
      return {
        ok: true,
        body:
          '<span class="k">input</span>: <span class="s">PNG 896×896</span> (bounded decode, bilinear)<br>' +
          '<span class="k">encoder</span>: <span class="s">SigLIP</span> + <span class="s">Gemma 3 multimodal projector</span><br>' +
          '<span class="k">soft tokens</span>: <span class="s">injected into the native text engine</span><br>' +
          '<span class="k">stack</span>: <span class="s">Rust · CPU · in-process</span> (no Ollama/llama.cpp)',
      };
    },
    // Big-model slicing — slice plan + dynamic loading
    slicing: () => {
      return {
        ok: true,
        body:
          '<span class="k">shard_set</span>: <span class="s">*-00001-of-0000N.gguf</span> (one tensor index)<br>' +
          '<span class="k">slice_plan</span>: <span class="s">head → core → experts → tail</span> (forward order)<br>' +
          '<span class="k">dynamic</span>: <span class="s">budget re-derived from free RAM; cut to 1 MiB</span><br>' +
          '<span class="k">verify</span>: <span class="s">SHA-256 · non-finite check · coverage sweep</span>',
      };
    },
    // Sweep modes — configurable strategies
    sweepmodes: () => {
      return {
        ok: true,
        body:
          '<span class="k">mode</span>: <span class="s">"sweep-till-answered"</span> (others: cycle-bounded, incremental)<br>' +
          '<span class="k">slices</span>: <span class="s">window of slices per cycle</span><br>' +
          '<span class="k">stop</span>: <span class="s">runtime decides from the reply</span><br>' +
          '<span class="k">certificate</span>: <span class="s">nxcert_ coverage</span>',
      };
    },
    // Cogentic — dual verification + ledger
    cogentic: () => {
      return {
        ok: true,
        body:
          '<span class="k">session</span>: <span class="s">bounded problem, round budget 1..64</span><br>' +
          '<span class="k">verify</span>: <span class="s">2 adversarial verdicts per draft (individual + cross-draft)</span><br>' +
          '<span class="k">ledger</span>: <span class="s">promoted lemmas, deduped by normalised statement</span><br>' +
          '<span class="k">receipt</span>: <span class="s">cgl_&lt;24 hex&gt; binding session, attempt, statement, round</span>',
      };
    },
    // Robust aggregation — median-norm clipping + trust weights
    aggregate: () => {
      return {
        ok: true,
        body:
          '<span class="k">inputs</span>: <span class="s">folder of .nxu updates (untrusted)</span><br>' +
          '<span class="k">clip</span>: <span class="s">each target to median norm across holders</span><br>' +
          '<span class="k">trust</span>: <span class="s">max(0, cosine(own, reference))</span> or equal weights<br>' +
          '<span class="k">output</span>: <span class="s">one update per signing key, newest wins</span>',
      };
    },
    swarmkill: () => {
      return {
        ok: true,
        body:
          '<span class="k">command</span>: <span class="s">nexus-runtime swarm kill</span><br>' +
          '<span class="k">or route</span>: <span class="s">POST /v1/nexus/swarm/kill</span><br>' +
          '<span class="k">action</span>: <span class="s">stop swarm activity in this process at once</span><br>' +
          '<span class="k">saved</span>: <span class="s">enabled: false</span><br>' +
          '<span class="k">fail-safe</span>: <span class="s">if the file cannot be written, the in-process stop still holds</span><br>' +
          '<span class="k">event</span>: <span class="s">kill-switch security event recorded</span>',
      };
    },
    sandbox: () => {
      return {
        ok: true,
        body:
          '<span class="k">stage</span>: <span class="s">test (linux + windows)</span><br>' +
          '<span class="k">tools</span>: <span class="s">linux.*, windows.* (OS-prefixed, byte-identical)</span><br>' +
          '<span class="k">model</span>: <span class="s">proposes tool_calls — returned, never run</span><br>' +
          '<span class="k">gateway</span>: <span class="s">checks, routes and executes under approval rules</span><br>' +
          '<span class="k">airlock</span>: <span class="s">keeps compiler/test error lines verbatim, marked untrusted</span>',
      };
    },
    quicsession: () => {
      return {
        ok: true,
        body:
          '<span class="k">transport</span>: <span class="s">QUIC + TLS 1.3 (quinn + rustls)</span><br>' +
          '<span class="k">auth</span>: <span class="s">node public key, RFC 7250, pinned from advert</span><br>' +
          '<span class="k">punch</span>: <span class="s">both peers race dials → NAT opens</span><br>' +
          '<span class="k">frame</span>: <span class="s">DEFLATE (if smaller) → encrypt</span><br>' +
          '<span class="k">result</span>: <span class="s">session established through the punched path</span>',
      };
    },
    ogec: () => {
      return {
        ok: true,
        body:
          '<span class="k">input</span>: <span class="s">text · vision · audio · video · tools → spike packets</span><br>' +
          '<span class="k">error</span>: <span class="s">ε = ||incoming − prediction||</span><br>' +
          '<span class="k">gate</span>: <span class="s">ε &lt; θ → suppress (0 FLOPs)</span><br>' +
          '<span class="k">route</span>: <span class="s">delta ε → matching cortical column</span><br>' +
          '<span class="k">benefit</span>: <span class="s">predictable input costs ~nothing</span>',
      };
    },
    neuro: () => {
      return {
        ok: true,
        body:
          '<span class="k">GET /v1/nexus/neuro</span>: <span class="s">gate · expert mass · .nxn · sparse bytes</span><br>' +
          '<span class="k">POST /v1/nexus/neuro/set</span>: <span class="s">change gate + mass at runtime (token)</span><br>' +
          '<span class="k">desktop</span>: <span class="s">Runtime → Speed tab, native confirm on write</span><br>' +
          '<span class="k">measured</span>: <span class="s">mass=0.8 → +2.6% ppl, 12% faster</span>',
      };
    },
    swarmmgr: () => {
      return {
        ok: true,
        body:
          '<span class="k">start</span>: <span class="s">enabled + consent → one UDP socket, LAN + rendezvous</span><br>' +
          '<span class="k">join</span>: <span class="s">models/*.gguf → manifest (64 MiB slices), rescan 60 s</span><br>' +
          '<span class="k">fetch</span>: <span class="s">POST /v1/nexus/swarm/fetch → ≤8 peers, disk-capped</span><br>' +
          '<span class="k">kill</span>: <span class="s">abort tasks, close endpoint, drop manager</span>',
      };
    },
  };

  window.__nexusPlayground = (method, route, body) => {
    // Simulated responses keyed by route shape, replaying the documented shapes.
    const lower = route.toLowerCase();
    if (lower.includes('/health')) {
      return { status: 200, body: jstr({ status: 'ok', service: 'nexus-proxy', mode: 'mock' }) };
    }
    if (lower.includes('/v1/models')) {
      return { status: 200, body: jstr({ object: 'list', data: [
        { id: 'nexus-demo-7b', object: 'model', owned_by: 'nexus-runtime' },
        { id: 'nexus-demo-13b', object: 'model', owned_by: 'nexus-runtime' },
      ]}) };
    }
    if (lower.includes('/nexus/state/summary')) {
      return { status: 200, body: jstr({ session: 'sess_demo', active: 3, completed: 12, failed: 1, nodes: 15, edges: 18, memory_words: 480 }) };
    }
    if (lower.includes('/nexus/tools')) {
      return { status: 200, body: jstr({ count: 3, tools: [
        { id: 'fs:read_file', capability_tags: 'filesystem,read', one_line_purpose: 'Read a file from disk' },
        { id: 'web:fetch', capability_tags: 'web,http', one_line_purpose: 'Fetch a URL over HTTP' },
        { id: 'db:query', capability_tags: 'database,sql', one_line_purpose: 'Run a read-only SQL query' },
      ]}) };
    }
    if (lower.includes('/nexus/config')) {
      return { status: 200, body: jstr({ mode: 'mock', upstream: '127.0.0.1:11434', top_k: 5, cache_read: true, failure_memory: true, airlock_tokens: 250 }) };
    }
    if (lower.includes('/api/chat') || lower.includes('/v1/chat')) {
      return { status: 200, body: jstr({ model: 'nexus-demo-7b', message: { role: 'assistant', content: 'This is a simulated NEXUS Engine response to your chat request.' }, done: true }) };
    }
    if (lower.includes('/nexus/models/fit')) {
      return { status: 200, body: jstr({ feasible: true, profile: 'local', note: 'Analytic preflight — not a measured run.' }) };
    }
    if (lower.includes('/v1/nexus/jobs')) {
      return { status: 200, body: jstr({ count: 2, jobs: [
        { id: 'job_a1', type: 'convert', state: 'completed' },
        { id: 'job_b2', type: 'scan', state: 'running' },
      ]}) };
    }
    if (lower.includes('/nexus/models/inspect')) {
      return { status: 200, body: jstr({ format: 'gguf', arch: 'dense-transformer', tensors: 142, params: '7B', quant: 'Q4_0' }) };
    }
    if (lower.includes('/v1/nexus/supervisor')) {
      return { status: 200, body: jstr({ count: 2, supervisors: [
        { name: 'ollama-upstream', state: 'running', pid: 4210 },
        { name: 'converter-helper', state: 'stopped' },
      ]}) };
    }
    if (lower.includes('/v1/nexus/direct-load/models')) {
      return { status: 200, body: jstr({ count: 2, models: [
        { name: 'granite-4-tiny', source: 'ollama', direct_load: true },
        { name: 'llama-3-8b', source: 'lmstudio', direct_load: false },
      ]}) };
    }
    if (lower.includes('/v1/nexus/direct-load')) {
      return { status: 200, body: jstr({ enabled: false, note: 'NFL-1 direct loading is off; toggle via the management token.' }) };
    }
    if (lower.includes('/v1/nexus/retrieval/settings')) {
      return { status: 200, body: jstr({ saved: false, sources: ['fts5', 'vector'], top_k: 5, hybrid: true }) };
    }
    if (lower.includes('/v1/nexus/training/passive')) {
      return { status: 200, body: jstr({ scheduler: 'idle', policy: 'off', models: [{ name: 'granite-4-tiny', enabled: false }] }) };
    }
    if (lower.includes('/v1/nexus/training/runs')) {
      return { status: 200, body: jstr({ count: 2, runs: [
        { model: 'granite-4-tiny', outcome: 'converged', tokens: 1024 },
        { model: 'llama-3-8b', outcome: 'skipped', reason: 'policy off' },
      ]}) };
    }
    if (lower.includes('/v1/nexus/sweep/run')) {
      return { status: 200, body: jstr({ sweep_id: 'sw_demo', mode: 'full', answered: 18, remaining: 0, slices: 4 }) };
    }
    if (lower.includes('/v1/nexus/updates/verify')) {
      return { status: 200, body: jstr({ valid: true, model: 'granite-4-tiny', update: 'nxu_demo', checks: { integrity: 'ok', lineage: 'ok' } }) };
    }
    if (lower.includes('/v1/nexus/production/records')) {
      return { status: 200, body: jstr({ count: 2, records: [
        { id: 'rec_1', kind: 'text', consent: 'granted', status: 'live' },
        { id: 'rec_2', kind: 'audio', consent: 'revoked', status: 'quarantined' },
      ]}) };
    }
    if (lower.includes('/v1/nexus/adapters')) {
      return { status: 200, body: jstr({ count: 1, adapters: [{ name: 'chat-style', base: 'granite-4-tiny', bound: true }] }) };
    }
    if (lower.includes('/v1/images/generations')) {
      return { status: 200, body: jstr({ created: 1, data: [{ url: 'data:image/png;base64,<simulated>' }] }) };
    }
    // Unknown route: honest 404 with the route echoed back.
    return { status: 404, body: jstr({ error: 'No simulated response for ' + method + ' ' + route + '. See the API reference for the real shape.' }) };
  };

  // --- Active nav link (per page) ---------------------------------------
  const here = (location.pathname.split('/').pop() || 'index.html').toLowerCase();
  document.querySelectorAll('.links a[href]').forEach((a) => {
    const href = a.getAttribute('href') || '';
    if (href.startsWith('#')) return; // in-page anchors handled by scroll
    const target = href.split('/').pop().toLowerCase();
    if (target === here || (here === 'index.html' && (href.endsWith('index.html') || href === './' || href === '.'))) {
      a.classList.add('active');
    }
  });

  // --- Sticky nav shadow -------------------------------------------------
  const nav = document.querySelector('.nav');
  const onScroll = () => {
    if (!nav) return;
    nav.classList.toggle('scrolled', window.scrollY > 8);
  };
  onScroll();
  window.addEventListener('scroll', onScroll, { passive: true });

  // --- Mobile menu -------------------------------------------------------
  const toggle = document.getElementById('navToggle');
  const links = document.getElementById('navLinks');
  if (toggle && links) {
    toggle.addEventListener('click', () => {
      const open = links.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(open));
    });
    links.addEventListener('click', (event) => {
      if (event.target instanceof HTMLAnchorElement) {
        links.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        links.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
  }

  // --- Tabs (quickstart, etc.) ------------------------------------------
  const tabs = Array.from(document.querySelectorAll('.tab'));
  const panels = Array.from(document.querySelectorAll('.panel'));

  function activate(tab) {
    const id = tab.getAttribute('aria-controls');
    tabs.forEach((t) => {
      const selected = t === tab;
      t.classList.toggle('active', selected);
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
    });
    panels.forEach((panel) => {
      const show = panel.id === id;
      panel.classList.toggle('active', show);
      panel.hidden = !show;
    });
  }

  const initiallySelected = tabs.find((tab) => tab.getAttribute('aria-selected') === 'true');
  if (initiallySelected) activate(initiallySelected);

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', (event) => {
      const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End'];
      if (!keys.includes(event.key)) return;
      event.preventDefault();
      let next = index;
      if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
      if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      tabs[next].focus();
      activate(tabs[next]);
    });
  });

  // --- Copy buttons ------------------------------------------------------
  document.querySelectorAll('[data-copy]').forEach((button) => {
    button.addEventListener('click', async () => {
      const panel = button.closest('.panel') || button.closest('.step') || button.closest('figure');
      const code = panel ? panel.querySelector('pre code') : null;
      if (!code) return;
      const text = code.textContent || '';
      try {
        await navigator.clipboard.writeText(text);
        const original = button.textContent;
        button.textContent = 'Copied';
        button.classList.add('done');
        window.setTimeout(() => {
          button.textContent = original;
          button.classList.remove('done');
        }, 1600);
      } catch {
        button.textContent = 'Press Ctrl+C';
        window.setTimeout(() => { button.textContent = 'Copy'; }, 1600);
      }
    });
  });

  // --- Screenshot gallery: filter + lightbox ----------------------------
  const filterButtons = Array.from(document.querySelectorAll('.filter-btn'));
  const shots = Array.from(document.querySelectorAll('.shot'));
  if (filterButtons.length && shots.length) {
    filterButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        filterButtons.forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        const filter = btn.getAttribute('data-filter');
        shots.forEach((shot) => {
          const cats = (shot.getAttribute('data-cat') || '').split(' ');
          shot.classList.toggle('hidden', !(filter === 'all' || cats.includes(filter)));
        });
      });
    });
  }

  // Lightbox
  const lb = document.createElement('div');
  lb.className = 'lightbox';
  lb.setAttribute('role', 'dialog');
  lb.setAttribute('aria-modal', 'true');
  lb.setAttribute('aria-label', 'Screenshot viewer');
  lb.innerHTML = '<button class="lb-close" type="button" aria-label="Close">Close ✕</button>' +
    '<img alt="" /><div class="lb-caption"></div>';
  document.body.appendChild(lb);
  const lbImg = lb.querySelector('img');
  const lbCap = lb.querySelector('.lb-caption');
  const lbClose = lb.querySelector('.lb-close');

  function openLightbox(src, caption) {
    lbImg.src = src;
    lbImg.alt = caption || '';
    lbCap.textContent = caption || '';
    lb.classList.add('open');
    document.body.style.overflow = 'hidden';
  }
  function closeLightbox() {
    lb.classList.remove('open');
    document.body.style.overflow = '';
    lbImg.src = '';
  }
  document.querySelectorAll('.shot a').forEach((a) => {
    a.addEventListener('click', (event) => {
      event.preventDefault();
      const img = a.querySelector('img');
      const fig = a.closest('figure');
      const cap = fig ? fig.querySelector('figcaption') : null;
      const caption = cap ? cap.textContent.trim() : (img ? img.alt : '');
      openLightbox(a.getAttribute('href'), caption);
    });
  });
  lbClose.addEventListener('click', closeLightbox);
  lb.addEventListener('click', (event) => { if (event.target === lb) closeLightbox(); });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && lb.classList.contains('open')) closeLightbox();
  });

  // --- Multi-file code tab viewer (source viewers on examples/tutorials) ----
  document.querySelectorAll('.codetabs').forEach((group) => {
    const ctabs = Array.from(group.querySelectorAll('.ctab'));
    const cpanels = Array.from(group.querySelectorAll('.cpanel'));
    function activateC(tab) {
      const id = tab.getAttribute('aria-controls');
      ctabs.forEach((t) => {
        const sel = t === tab;
        t.classList.toggle('active', sel);
        t.setAttribute('aria-selected', String(sel));
      });
      cpanels.forEach((p) => {
        const show = p.id === id;
        p.classList.toggle('active', show);
        p.hidden = !show;
      });
    }
    const init = ctabs.find((t) => t.getAttribute('aria-selected') === 'true');
    if (init) activateC(init);
    ctabs.forEach((tab, i) => {
      tab.addEventListener('click', () => activateC(tab));
      tab.addEventListener('keydown', (e) => {
        if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) {
          e.preventDefault();
          let n = i;
          if (e.key === 'ArrowRight') n = (i + 1) % ctabs.length;
          if (e.key === 'ArrowLeft') n = (i - 1 + ctabs.length) % ctabs.length;
          if (e.key === 'Home') n = 0;
          if (e.key === 'End') n = ctabs.length - 1;
          ctabs[n].focus(); activateC(ctabs[n]);
        }
      });
    });
  });

  // --- Try-it panels (simulated interactive requests) -------------------
  document.querySelectorAll('[data-tryit]').forEach((panel) => {
    const btn = panel.querySelector('[data-tryit-run]');
    const out = panel.querySelector('[data-tryit-out]');
    const status = panel.querySelector('[data-tryit-status]');
    if (!btn || !out) return;
    const run = panel.getAttribute('data-tryit');
    const fn = window.__nexusTryit && window.__nexusTryit[run];
    btn.addEventListener('click', () => {
      if (status) { status.textContent = 'Running…'; status.className = 'ti-status'; }
      out.innerHTML = '<span class="e">// running request…</span>';
      // Simulate latency for a realistic feel.
      window.setTimeout(() => {
        try {
          const result = fn ? fn(panel) : { ok: false, body: 'No handler for this try-it.' };
          if (status) {
            if (result.ok) { status.textContent = '200 OK · simulated'; status.className = 'ti-status ok'; }
            else { status.textContent = 'Error · simulated'; status.className = 'ti-status err'; }
          }
          out.innerHTML = result.body;
        } catch (err) {
          if (status) { status.textContent = 'Error'; status.className = 'ti-status err'; }
          out.innerHTML = '<span class="e">' + (err.message || String(err)) + '</span>';
        }
      }, 420);
    });
  });

  // --- API playground (interactive request builder + simulated response) ---
  document.querySelectorAll('[data-playground]').forEach((pg) => {
    const methodSel = pg.querySelector('[data-pg-method]');
    const routeSel = pg.querySelector('[data-pg-route]');
    const bodyTa = pg.querySelector('[data-pg-body]');
    const runBtn = pg.querySelector('[data-pg-run]');
    const out = pg.querySelector('[data-pg-out]');
    const reqOut = pg.querySelector('[data-pg-req]');
    if (!runBtn || !out) return;
    const responder = window.__nexusPlayground;
    function buildRequest() {
      const method = methodSel ? methodSel.value : 'GET';
      const route = routeSel ? routeSel.value : '/health';
      const body = bodyTa ? bodyTa.value : '';
      return { method, route, body };
    }
    function render() {
      const { method, route, body } = buildRequest();
      if (reqOut) {
        reqOut.textContent =
          method + ' ' + route + '\n' +
          (body ? 'Content-Type: application/json\n\n' + body : '');
      }
    }
    [methodSel, routeSel, bodyTa].forEach((el) => el && el.addEventListener('input', render));
    render();
    runBtn.addEventListener('click', () => {
      const { method, route, body } = buildRequest();
      out.innerHTML = '<span class="e">// sending ' + method + ' ' + route + '…</span>';
      window.setTimeout(() => {
        try {
          const result = responder ? responder(method, route, body) : { status: 200, body: '{}' };
          const statusCls = result.status >= 400 ? 'err' : 'ok';
          out.innerHTML =
            '<span class="' + statusCls + '">HTTP ' + result.status + '</span>\n\n' + result.body;
        } catch (err) {
          out.innerHTML = '<span class="err">' + (err.message || String(err)) + '</span>';
        }
      }, 500);
    });
  });

  // --- Tutorial progress tracking (checkboxes persist in localStorage) ------
  const tutGroup = document.querySelector('[data-tutorial]');
  if (tutGroup) {
    const tutorialId = tutGroup.getAttribute('data-tutorial');
    const boxes = Array.from(tutGroup.querySelectorAll('.tut-check input[type="checkbox"]'));
    const steps = Array.from(tutGroup.querySelectorAll('.tut-step'));
    const fill = document.querySelector('.tp-fill');
    const countLabel = document.querySelector('.tp-count');
    const STORE = 'nexus-tut-' + tutorialId;
    let done = new Set();
    try { done = new Set(JSON.parse(localStorage.getItem(STORE) || '[]')); } catch {}
    function apply() {
      let n = 0;
      steps.forEach((step, i) => {
        const isDone = done.has(i);
        step.classList.toggle('done', isDone);
        if (isDone) n++;
      });
      if (fill) fill.style.width = (steps.length ? (n / steps.length) * 100 : 0) + '%';
      if (countLabel) countLabel.textContent = n + ' / ' + steps.length;
    }
    boxes.forEach((box, i) => {
      box.checked = done.has(i);
      box.addEventListener('change', () => {
        if (box.checked) done.add(i); else done.delete(i);
        try { localStorage.setItem(STORE, JSON.stringify([...done])); } catch {}
        apply();
      });
    });
    apply();
  }

  // --- Smooth-scroll offset for sticky nav on in-page anchors ------------
  document.querySelectorAll('a[href^="#"]').forEach((a) => {
    a.addEventListener('click', (event) => {
      const id = a.getAttribute('href');
      if (id.length < 2) return;
      const el = document.querySelector(id);
      if (!el) return;
      event.preventDefault();
      const top = el.getBoundingClientRect().top + window.scrollY - 84;
      window.scrollTo({ top, behavior: 'smooth' });
      history.replaceState(null, '', id);
    });
  });

})();
