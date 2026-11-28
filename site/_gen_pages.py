#!/usr/bin/env python3
"""Generate the multi-page documentation site for NEXUS Engine.

Produces: index.html, whitepaper.html, architecture.html, wiki.html,
tutorials.html, screenshots.html, status.html — all sharing one nav/footer.
Content is drawn from the repository's documented state (PROJECT.md features,
ROADMAP_STATUS.md, the UNX roadmap, the feature docs) and is kept honest:
distinguishing implemented code, contracts, planning and measured outcomes.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent

NAV = """<header class="nav" id="top">
  <div class="wrap nav-inner">
    <a class="brand" href="index.html" aria-label="NEXUS Engine home">
      <span class="logo" aria-hidden="true"><svg viewBox="0 0 32 32" width="26" height="26" role="presentation"><path d="M6 25V7l20 18V7" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
      <span class="brand-text">NEXUS <span class="dim">Engine</span></span>
    </a>
    <button class="nav-toggle" id="navToggle" aria-expanded="false" aria-controls="navLinks"><span class="sr">Menu</span><svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button>
    <nav class="links" id="navLinks" aria-label="Primary">
      <a href="index.html">Home</a>
      <a href="whitepaper.html">Whitepaper</a>
      <a href="architecture.html">Architecture</a>
      <a href="api.html">API</a>
      <a href="wiki.html">Wiki</a>
      <a href="tutorials.html">Tutorials</a>
      <a href="screenshots.html">Screenshots</a>
      <a href="status.html">Status</a>
      <a class="btn ghost small" href="https://github.com/Shatoshinakamoto/nexus-engine" rel="noopener">GitHub</a>
    </nav>
  </div>
</header>"""

FOOTER = """<footer class="footer">
  <div class="wrap footer-inner">
    <div class="footer-brand"><span class="brand-text">NEXUS <span class="dim">Engine</span></span><p>Local-first AI infrastructure &amp; model research.</p></div>
    <div class="footer-links">
      <a href="https://github.com/Shatoshinakamoto/nexus-engine" rel="noopener">GitHub</a>
      <a href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/README.md" rel="noopener">README</a>
      <a href="https://github.com/Shatoshinakamoto/nexus-engine/tree/main/docs" rel="noopener">Docs</a>
      <a href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/LICENSE-MIT" rel="noopener">License</a>
    </div>
    <p class="copyright">© 2026 NEXUS Engine Contributors · MIT OR Apache-2.0</p>
  </div>
</footer>"""

def page(title, desc, crumb, body, prev=None, nxt=None):
    pn = ""
    if prev or nxt:
        pn = '<section class="section alt"><div class="wrap"><nav class="page-nav">'
        if prev:
            pn += f'<a href="{prev[0]}"><span>← Previous</span><strong>{prev[1]}</strong></a>'
        else:
            pn += '<span></span>'
        if nxt:
            pn += f'<a class="next" href="{nxt[0]}"><span>Next →</span><strong>{nxt[1]}</strong></a>'
        pn += '</nav></div></section>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title} — NEXUS Engine</title>
  <meta name="description" content="{desc}" />
  <meta name="theme-color" content="#0b1020" />
  <link rel="icon" href="favicon.svg" type="image/svg+xml" />
  <link rel="stylesheet" href="styles.css" />
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  {NAV}
  <main id="main">
{body}
{pn}
  </main>
  {FOOTER}
  <script src="main.js" defer></script>
</body>
</html>
"""

def hero(eyebrow, h1, lede, tags=None):
    tags_html = ""
    if tags:
        tags_html = '<div class="tagline-row">' + "".join(f'<span class="tag {t[1]}">{t[0]}</span>' for t in tags) + '</div>'
    return f"""    <section class="page-hero">
      <div class="wrap">
        <nav class="crumbs" aria-label="Breadcrumb"><a href="index.html">Home</a><span class="sep">/</span><span>{eyebrow}</span></nav>
        <h1>{h1}</h1>
        <p class="lede">{lede}</p>
        {tags_html}
      </div>
    </section>"""

# =====================================================================
# INDEX
# =====================================================================
index_body = """
    <section class="hero">
      <div class="wrap">
        <p class="pill">Local-first · research &amp; development · full documentation</p>
        <h1>More capable local AI.<br /><span class="grad">Built to explore what’s next.</span></h1>
        <p class="lede">NEXUS Engine brings together context-efficient agent middleware, MCP tool integration,
          desktop control surfaces and a research path toward its own model format. This site is the complete
          documentation: a research whitepaper, an architecture guide, a full developer API reference, a wiki,
          tutorials, a screenshot gallery and the project’s live status — all kept honest about what is
          implemented, what is a contract awaiting a backend, and what still needs measured proof.</p>
        <div class="cta-row">
          <a class="btn primary" href="tutorials.html">Get started</a>
          <a class="btn" href="whitepaper.html">Read the whitepaper</a>
          <a class="btn ghost" href="api.html">Developer API</a>
          <a class="btn ghost" href="screenshots.html">Screenshots</a>
        </div>
        <div class="evidence-note"><strong>Research, not a performance promise.</strong> Format conversion,
          model combination, large-model streaming and distributed inference require compatibility, quality and
          hardware validation. Screenshots and code paths are not proof of those outcomes.</div>
      </div>
    </section>

    <section id="explore" class="section">
      <div class="wrap">
        <div class="section-head"><p class="eyebrow">THE DOCUMENTATION</p><h2>Explore every part of the project</h2>
          <p>Seven sections, from the research whitepaper to the live status ledger. Pick the depth you need.</p></div>
        <div class="grid three">
          <a class="doc-card" href="whitepaper.html"><span>01 / WHITEPAPER</span><strong>Research whitepaper</strong><small>The full scope, capabilities and research done across both tracks and the unified roadmap →</small></a>
          <a class="doc-card" href="architecture.html"><span>02 / ARCHITECTURE</span><strong>Architecture &amp; tech stack</strong><small>Components, data flow, the desktop apps and the security model →</small></a>
          <a class="doc-card" href="api.html"><span>03 / API</span><strong>Developer API reference</strong><small>All 228 HTTP routes, the CLI, the MCP gateway and the desktop bridge →</small></a>
          <a class="doc-card" href="wiki.html"><span>04 / WIKI</span><strong>Wiki &amp; concepts</strong><small>Glossary, capability index, formats and terms, big and small →</small></a>
          <a class="doc-card" href="tutorials.html"><span>05 / TUTORIALS</span><strong>Tutorials</strong><small>Step-by-step: proxy, MCP tools, model conversion, desktop, benchmarking →</small></a>
          <a class="doc-card" href="screenshots.html"><span>06 / SCREENSHOTS</span><strong>Screenshot gallery</strong><small>The shipped NEXUS Desktop plus the deprecated Studio &amp; Electron surfaces →</small></a>
          <a class="doc-card" href="status.html"><span>07 / STATUS</span><strong>Project status</strong><small>What exists in source, what still needs proof, and the next priorities →</small></a>
        </div>
      </div>
    </section>

    <section id="status-strip" class="section alt">
      <div class="wrap">
        <div class="section-head"><p class="eyebrow">CURRENT STATE · 2026-11-28</p><h2>Where the project stands</h2>
          <p>Reviewed against repository snapshot <code>7a91337</code>. The figures below are source-level facts, not measured production claims.</p></div>
        <div class="stat-strip">
          <div class="stat"><strong>228</strong><span>HTTP routes across the proxy (34) and native runtime (194)</span></div>
          <div class="stat"><strong>31</strong><span>documented features spanning middleware, tools and model research</span></div>
          <div class="stat"><strong>191</strong><span>UNX unified-roadmap task rows, every one carrying an evidence marker</span></div>
          <div class="stat"><strong>18</strong><span>owner decisions (UNX-D1..D18) all answered</span></div>
          <div class="stat"><strong>13</strong><span>developer CLI commands</span></div>
          <div class="stat"><strong>16</strong><span>NEXUS Desktop views in the shipped Tauri 2 + React app</span></div>
        </div>
        <div class="grid two">
          <div class="card accent-teal"><h3>Implemented in source</h3>
            <ul class="checks">
              <li>Track 1 agent middleware: proxy, context packer, Data Airlock, SQLite state, hybrid tool router, MCP gateway and CLI</li>
              <li>Track 2 model research: GGUF/SafeTensors inspection, ternary quantisation, <code>.nexus</code>/<code>.nxm</code> containers, native runtime</li>
              <li>The full Universal NXM plan: inspect-and-tag, signed composites, capability status, job records, production provenance</li>
              <li>NEXUS Desktop — the default Tauri 2 + React app with 16 views, parity fixtures and a gated approvals inbox</li>
            </ul>
            <a class="link" href="status.html">Read the status ledger →</a></div>
          <div class="card accent-violet"><h3>Still needs measured proof</h3>
            <ul class="checks">
              <li>Real-checkpoint quality and matching model/workload identity</li>
              <li>Production GPU inference and independently measured tokens/second</li>
              <li>Practical chunked execution and compatible model composition</li>
              <li>Target-hardware, installer signing and multi-host validation</li>
            </ul>
            <a class="link" href="whitepaper.html#research">See the research scope →</a></div>
        </div>
      </div>
    </section>

    <section id="tracks" class="section">
      <div class="wrap">
        <div class="section-head"><p class="eyebrow">THE PROJECT</p><h2>Two tracks, one long-term vision</h2>
          <p>Start with the middleware or explore the model tooling separately. The repository includes code, experiments and proposals at different stages of maturity.</p></div>
        <div class="grid two">
          <article class="card accent-teal"><div class="card-top"><span class="tag">Track 01</span><span class="tag subtle">Agent infrastructure</span></div>
            <h3>Make context work harder</h3><p>The Rust proxy and Node MCP Gateway provide building blocks for tool-using agents: select tools, archive oversized outputs, maintain task state and forward compatible requests.</p>
            <ul class="checks"><li>ToolCards, hybrid search and MCP discovery</li><li>Data Airlock, SQLite state and task graph</li><li>Schema validation, allow-lists and operator risk policies</li><li>CLI, local APIs and desktop interfaces</li></ul>
            <div class="card-actions"><a class="link" href="architecture.html#track1">Architecture →</a><a class="link" href="tutorials.html#proxy">Proxy tutorial →</a></div></article>
          <article class="card accent-violet"><div class="card-top"><span class="tag">Track 02</span><span class="tag subtle">Model research</span></div>
            <h3>Rethink how models are stored and run</h3><p>The codebase contains model inspection, conversion, quantization, a native inference runtime and fourth-mode components, including <code>.nexus</code>, <code>.nxm</code> and SafeTensors-NX primitives.</p>
            <ul class="checks"><li>GGUF and SafeTensors inspection &amp; compiler tooling</li><li>Ternary, Q8 and CPU/GPU kernel experiments</li><li>Fourth-mode container, slicing, state and API code</li><li>Vision: compatible model composition and selective loading</li></ul>
            <div class="card-actions"><a class="link" href="architecture.html#track2">Architecture →</a><a class="link" href="tutorials.html#models">Model tutorial →</a></div></article>
        </div>
      </div>
    </section>

    <section id="quickstart" class="section alt">
      <div class="wrap">
        <div class="section-head"><h2>Quickstart</h2>
          <p>The repository is currently private; cloning requires access. Try the mock path first. Real inference requires a running compatible service and a suitable local model.</p></div>
        <div class="tabs">
          <div class="tablist" role="tablist" aria-label="Quickstart options">
            <button class="tab active" type="button" role="tab" aria-selected="true" aria-controls="panel-docker" id="tab-docker">Docker</button>
            <button class="tab" type="button" role="tab" aria-selected="false" aria-controls="panel-native" id="tab-native">Native</button>
            <button class="tab" type="button" role="tab" aria-selected="false" aria-controls="panel-track2" id="tab-track2">Track 2</button>
          </div>
          <div class="panel active" role="tabpanel" id="panel-docker" aria-labelledby="tab-docker">
            <pre><code>git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine
docker compose up --build

curl -s localhost:11435/health
# {"status":"ok","service":"nexus-proxy"}</code></pre>
            <button class="copy" data-copy>Copy</button>
            <p class="note">Real Ollama: <code>NEXUS_MOCK_OLLAMA=0 docker compose --profile ollama up --build</code>, then pull a model in the Ollama container.</p>
          </div>
          <div class="panel" role="tabpanel" id="panel-native" aria-labelledby="tab-native" hidden>
            <pre><code># Rust 1.75+, Node 22.5+, Python 3.10+
bash scripts/setup-dev.sh
cargo build --release --workspace

make mock-proxy        # deterministic upstream
# or: make proxy       # real Ollama on 127.0.0.1:11434</code></pre>
            <button class="copy" data-copy>Copy</button>
            <p class="note">Live Ollama chat forwarding uses <code>/api/chat</code>. OpenAI-shaped chat is a synthetic fixture in mock mode and returns 501 in live mode; verify each client’s required behavior.</p>
          </div>
          <div class="panel" role="tabpanel" id="panel-track2" aria-labelledby="tab-track2" hidden>
            <pre><code>bash scripts/setup-dev.sh

python research/weight-compiler/compile_weights.py \\
  --input model.safetensors --output compiled/ --calibrate

./target/release/nexus-ir inspect model.safetensors --output model.nexus-ir.json
./target/release/nexus-ir route model.nexus-ir.json --domain coding</code></pre>
            <button class="copy" data-copy>Copy</button>
            <p class="note">A routing plan is illustrative; it does not establish real model-weight streaming or generation quality.</p>
          </div>
        </div>
        <p class="section-note">For a full walkthrough of each surface, see the <a class="link" href="tutorials.html">tutorials</a>.</p>
      </div>
    </section>

    <section id="desktop" class="section">
      <div class="wrap"><div class="section-head"><p class="eyebrow">DESKTOP</p><h2>Your local command center</h2>
        <p>NEXUS Desktop is the default desktop app: the React interface in <code>claude-ui/</code> and the Tauri&nbsp;2 app in <code>claude-rust/</code>. The older Studio and Electron shells moved to <code>deprecated/</code> and get no new features.</p></div>
        <div class="grid two"><div class="card accent-teal"><h3>NEXUS Desktop <span class="tag subtle">shipped</span></h3>
          <ul class="checks"><li>Tauri 2 app with a Rust core and a React interface, 16 views</li><li>Starts and watches <code>nexus-proxy</code>, <code>nexus-runtime</code> and the MCP gateway, each loopback-only</li><li>First-run setup, chat, models, tools, runtime, swarm, activity and an approvals inbox</li><li>Installers for Linux (deb, rpm) and Windows (NSIS, MSI), each with an SBOM and SHA256SUMS</li></ul>
          <a class="link" href="screenshots.html#nexus-desktop">View the screenshots →</a></div>
          <div class="card accent-violet"><h3>Deprecated surfaces <span class="tag subtle">not shipped</span></h3>
          <p>The Studio Control Plane (<code>:11438</code>) lives in <code>deprecated/nexus-desktop</code>; the Electron Command Center in <code>deprecated/desktop-electron</code>; the older Tauri port in <code>deprecated/desktop-rust</code>. They still build and run their tests in CI, receive no new features, and are not packaged. Their captures remain in the gallery for reference.</p>
          <a class="link" href="screenshots.html#deprecated">See the deprecated captures →</a></div></div>
      </div>
    </section>

    <section id="guides" class="section alt">
      <div class="wrap"><div class="section-head"><p class="eyebrow">DOCUMENTATION</p><h2>Go deeper</h2><p>The full documentation is split across this site. Linked source documentation is in a private GitHub repository and requires authorized access.</p></div>
        <div class="grid three docs-grid">
          <a class="doc-card" href="whitepaper.html"><span>01 / WHITEPAPER</span><strong>Research whitepaper</strong><small>Scope, capabilities and the research done →</small></a>
          <a class="doc-card" href="architecture.html"><span>02 / ARCHITECTURE</span><strong>Architecture &amp; tech stack</strong><small>Components, data flow, security →</small></a>
          <a class="doc-card" href="api.html"><span>03 / API</span><strong>Developer API reference</strong><small>Every route, CLI and bridge →</small></a>
          <a class="doc-card" href="wiki.html"><span>04 / WIKI</span><strong>Wiki &amp; concepts</strong><small>Glossary and capability index →</small></a>
          <a class="doc-card" href="tutorials.html"><span>05 / TUTORIALS</span><strong>Tutorials</strong><small>Step-by-step guides →</small></a>
          <a class="doc-card" href="status.html"><span>06 / STATUS</span><strong>Project status</strong><small>Evidence and next priorities →</small></a>
          <a class="doc-card" href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/PROJECT.md" rel="noopener"><span>07 / REPO</span><strong>Feature ledger</strong><small>F-01..F-31 in the repository →</small></a>
          <a class="doc-card" href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/MASTER-UNIFIED-ROADMAP.md" rel="noopener"><span>08 / MAP</span><strong>Master unified roadmap</strong><small>Every planning document, indexed →</small></a>
          <a class="doc-card" href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/ROADMAP_STATUS.md" rel="noopener"><span>09 / LEDGER</span><strong>Roadmap status</strong><small>Verified builds and open items →</small></a>
        </div>
      </div>
    </section>
"""

(OUT / "index.html").write_text(page("NEXUS Engine — local AI infrastructure & model research",
    "Explore NEXUS Engine: local AI agent middleware, MCP tools, desktop control surfaces, model conversion and research into chunked runtime execution — with full documentation.",
    "Home", index_body))

# =====================================================================
# WHITEPAPER
# =====================================================================
whitepaper_body = hero("Whitepaper", "Research whitepaper: scope, capabilities & the work done",
    "A complete account of what NEXUS Engine is, what it can do today, and the research it pursues — across agent middleware, model tooling, the unified .nxm roadmap and the long-horizon NXLLM goals. Every claim is labelled as implemented code, a declared contract, planning, or a measured outcome.",
    [("31 features", ""), ("228 routes", "subtle"), ("191 UNX rows", "subtle"), ("2 tracks + unified plan", "subtle")]) + """
    <section class="section">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="Whitepaper contents"><h4>Contents</h4><ul>
          <li><a href="#scope">Scope &amp; vision</a></li>
          <li><a href="#track1">Track 1: agent middleware</a></li>
          <li><a href="#track2">Track 2: model research</a></li>
          <li><a href="#unx">The unified .nxm plan</a></li>
          <li><a href="#fourth">Fourth mode &amp; swarms</a></li>
          <li><a href="#desktop">Desktop &amp; interfaces</a></li>
          <li><a href="#research">Research &amp; long horizon</a></li>
          <li><a href="#evidence">Evidence philosophy</a></li>
        </ul></aside>
        <div class="prose">
          <h2 id="scope">Scope &amp; vision</h2>
          <p class="lead">NEXUS Engine is a local-first project that builds two things at once: the
          <strong>infrastructure that makes local AI agents more capable</strong>, and a <strong>research path toward
          storing and running models in a project-native format</strong>. It is not a single product but a
          monorepo of crates, packages and research code, unified by one roadmap.</p>
          <p>The long-term vision is to reduce context bloat, make tool use smarter, and explore ternary-sparse
          model execution — while keeping every piece honest about whether it is implemented, a contract waiting
          for a backend, or still planning. The unified <code>.nxm</code> roadmap ties every workstream (inspection,
          composites, capability status, job records, production provenance) to a single, CI-checked task
          register so the build and the plan cannot drift apart.</p>

          <h2 id="track1">Track 1 — agent middleware</h2>
          <p>Track 1 makes context work harder. A Rust proxy (<code>nexus-proxy</code>) sits between an agent and
          an upstream model service (Ollama, real or mocked) and adds the building blocks a tool-using agent
          needs:</p>
          <ul>
            <li><strong>ToolCard routing</strong> — a hybrid index (FTS5 BM25 + float32 vector cosine) injects only the top 1–5 compact tool summaries per turn (~90%+ schema token reduction), expanding the full schema on selection.</li>
            <li><strong>Data Airlock</strong> — tool outputs over 250 tokens are archived losslessly and returned as a ~30-token structural concept map; <code>artifact.query</code> extracts line slices, JSONPath, sections and regex from the raw payload.</li>
            <li><strong>Context packer</strong> — a ~500-word working-memory budget with a deterministic six-section prefix (System → Goal → Task graph → Episodic concepts → Tool cards → Working memory).</li>
            <li><strong>State &amp; provenance</strong> — a transactional SQLite store (FTS5 + vectors) holds artifacts, memories, task nodes/edges and tool cards; a verifier enforces provenance and rejects summarized facts without a source.</li>
            <li><strong>Caching &amp; failure memory</strong> — exact and semantic caching for read-only tools, idempotency keys for writes, and a failure memory that blocks repeated broken calls.</li>
            <li><strong>MCP gateway &amp; CLI</strong> — a TypeScript host pool connects stdio/SSE MCP servers, validates schemas, enforces operator policies and secret redaction, and compiles tools into ToolCards.</li>
          </ul>
          <p>These are implemented code paths with fixture, security and end-to-end coverage. Live forwarding to a
          real external Ollama daemon remains hardware-dependent.</p>

          <h2 id="track2">Track 2 — model research</h2>
          <p>Track 2 rethinks how models are stored and run. It spans inspection, conversion, quantisation and a
          native runtime:</p>
          <ul>
            <li><strong>Readers &amp; inspection</strong> — GGUF v2/v3 (21 GGML block dequantizers) and SafeTensors/config parsing, Ollama manifest/blob discovery with SHA-256 verification, and architecture classification (Dense Transformer, Sparse MoE, Mamba/SSM &amp; Hybrid).</li>
            <li><strong>Quantisation &amp; compiler</strong> — a Python pipeline doing report-only SVD analysis and Absmean 1.58-bit ternary quantisation, plus a streaming compiler and the <code>.nexus</code> v1 / <code>.nxm</code> v2 container formats.</li>
            <li><strong>Kernels</strong> — 2-bit packed ternary (−1, 0, +1) zero-skipping matrix kernels with CPU SIMD (AVX2/NEON) and a WGPU compute pipeline with automatic CPU fallback.</li>
            <li><strong>Native runtime</strong> — a zero-copy <code>memmap2</code> inference engine executing real forward passes and autoregressive generation (Dense attention + RoPE + GQA + SwiGLU, sparse top-k MoE, Mamba/SSM selective scan, hybrid), with a hardware-adaptive tier planner and OpenAI/Ollama-shaped HTTP/SSE server.</li>
            <li><strong>Ternary bridge</strong> — a lossless GGML <code>TQ1_0</code>/<code>TQ2_0</code> → NEXUS <code>Ternary2BitGrouped</code> → GGML bridge measured bit-exact (0.0 dequantised deviation) at group sizes 128 and 256.</li>
          </ul>
          <p>The native runtime is source-complete through the decode-loop rehearsal (paged KV, continuous
          batching, attention over page tables). Engine wiring to real weights and measured tokens/second on
          hardware remain the open gates.</p>

          <h2 id="unx">The unified <code>.nxm</code> plan</h2>
          <p>The Universal NXM plan is the register every side roadmap hands requirements to. It has goals
          <code>UNX-G1</code>–<code>G11</code>, phases <code>UNX-P0</code>–<code>P9</code>, and <strong>191 task rows</strong>
          across 12 workstreams, with all 18 owner decisions (<code>UNX-D1</code>–<code>D18</code>) answered. Every
          implemented row carries an evidence marker naming its modules, routes and tests, and CI fails the
          change if a row, marker, route or document link goes missing.</p>
          <p>The phase flow runs from <strong>P0 specifications</strong> (schemas, registries, owner decisions) through
          <strong>P1 inspect-and-tag</strong> (read-only detection, Tag Records, fit and licence labels),
          <strong>P2 composites</strong> (signed <code>.nxm</code> containers with ledger, rollback and verified digests),
          <strong>P3–P8</strong> (isolated backends, per-modality contracts, encoding studies, parity) to
          <strong>P9 model production</strong> (jobs, dataset format, consent gates, provenance). The shipped
          inspect-and-tag pipeline sniffs magic bytes, reads bounded GGUF/SafeTensors headers, applies rule-pack
          fingerprints and writes schema-validated Tag Records beside a machine-local status overlay — never
          executing model content.</p>

          <h2 id="fourth">Fourth mode &amp; swarms</h2>
          <p>The “fourth mode” is a real collection of types, algorithms and API handlers in the tree, not just a
          future idea. It includes the <code>.nxm</code>/SafeTensors-NX format primitives, configurable M × #B slice
          allocation, incremental and exhaustive cycle bookkeeping, Cognitive Git (fork/diff/merge/revert) for
          the state tree, a dataset ledger, typed output and compute-trap helpers, and a configurable safeguard
          registry with a locked immutable core. A distributed coordinator registers nodes and schedules slices;
          its prompt-execution method uses a prompt-derived signal and is <em>not</em> evidence of real networked
          model-weight inference.</p>
          <p>The broader adaptive-intelligence vision — a 16,860-entry capability-contract checklist, an
          autonomous 1B-token governor, P2P audit sweeps and community quorums — is active in the repository as
          deterministic orchestration and configuration, with the empirical multi-host validation still open.</p>

          <h2 id="desktop">Desktop &amp; interfaces</h2>
          <p><strong>NEXUS Desktop</strong> (<code>claude-ui/</code> + <code>claude-rust/</code>) is the shipped default:
          a Tauri 2 shell with a Rust core and a React interface. It starts and watches the proxy, runtime and
          MCP gateway (each loopback-only), offers 16 views (Home, Chat, Models, Tools, Runtime, Swarm, Activity,
          API, Connections, Memory, Workflows, Router, FourthMode, Research, Help, Settings, Setup), a first-run
          wizard, an approvals inbox for the 15 sensitive actions, and installers with SBOMs. The legacy Studio
          (<code>:11438</code>) and Electron Command Center moved to <code>deprecated/</code> — they build and test in
          CI but are not shipped.</p>

          <h2 id="research">Research &amp; the long horizon</h2>
          <p>The NXLLM roadmap sets the long-horizon goals that the code and roadmap overlap with:</p>
          <ul>
            <li><strong>N1 measurement</strong> — reproducible model evidence (quality, identity, latency, throughput, resources).</li>
            <li><strong>N2 ingestion</strong> — real-checkpoint Ollama/GGUF/SafeTensors conversion and fidelity.</li>
            <li><strong>N3 execution</strong> — efficient runtime and kernels with like-for-like hardware comparison.</li>
            <li><strong>N4 cluster</strong> — multi-host model execution and end-to-end target-host evidence.</li>
            <li><strong>N5 learning</strong> — distillation and conversion under explicit quality budgets.</li>
            <li><strong>N6 product</strong> — complete user workflows, packaging and target-platform behaviour.</li>
            <li><strong>N9/M9</strong> — adaptive device tuning: an analytic roofline estimator that evaluates all 16 (mode, tier) candidates and rejects oversized targets with <code>NOT_FEASIBLE_ON_THIS_PROFILE</code>.</li>
            <li><strong>N10/M10</strong> — a living feasibility notebook reassessed each release cycle as methods and hardware change.</li>
          </ul>
          <p>Research code in <code>research/weight-compiler/</code> includes the ternary-bridge fidelity harness and
          low-bit studies (ASR, DiT, FFN tiling, outside-engine comparison, QAT) that record honest results —
          including ternary failures on state-trajectory fidelity where they occur.</p>

          <h2 id="evidence">Evidence philosophy</h2>
          <p>This project distinguishes four levels of evidence, and the documentation never collapses them:</p>
          <ul>
            <li><strong>Code in the repository</strong> — a path, a route, a handler that exists and is wired.</li>
            <li><strong>A passing synthetic fixture</strong> — a test that proves the code behaves against a fixed input.</li>
            <li><strong>An analytic hardware roofline bound</strong> — a theoretical limit, separated from measurement.</li>
            <li><strong>A measured real-model result</strong> — quality, identity and speed on actual hardware.</li>
          </ul>
          <p>A checklist, a receipt or a planning screen is not a demonstration of general capability. Where a
          contract awaits a backend, the route declares it and refuses the work honestly rather than simulating
          a result. No arbitrary model-size or tokens-per-second claim follows from any planning surface.</p>
        </div>
      </div>
    </section>
"""
(OUT / "whitepaper.html").write_text(page("Research whitepaper", "The full scope, capabilities and research done across both tracks and the unified roadmap of NEXUS Engine.",
    "Whitepaper", whitepaper_body, prev=None, nxt=("architecture.html", "Architecture")))

# =====================================================================
# ARCHITECTURE
# =====================================================================
arch_body = hero("Architecture", "Architecture & tech stack",
    "How the pieces fit together: the Track 1 middleware stack, the Track 2 model path, the desktop apps, the deployment shape and the security model that governs every surface.",
    [("Rust + TypeScript + Python", ""), ("loopback-first", "subtle"), ("strict CSP & headers", "subtle")]) + """
    <section class="section">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="Architecture contents"><h4>Contents</h4><ul>
          <li><a href="#stack">Tech stack</a></li>
          <li><a href="#track1">Track 1 stack</a></li>
          <li><a href="#track2">Track 2 stack</a></li>
          <li><a href="#desktop">Desktop apps</a></li>
          <li><a href="#deploy">Deployment</a></li>
          <li><a href="#security">Security model</a></li>
        </ul></aside>
        <div class="prose">
          <h2 id="stack">Tech stack</h2>
          <p>NEXUS Engine is a cross-platform monorepo combining a Rust Cargo workspace, a Node/TypeScript
          workspace and a Python research directory:</p>
          <ul>
            <li><strong>Rust</strong> — <code>crates/*</code>: the proxy, state store, airlock, packer, IR, Ollama tooling, ternary kernels and the native runtime. Built on <code>axum</code> + <code>tokio</code>.</li>
            <li><strong>TypeScript / Node</strong> — <code>packages/*</code> and <code>benchmarks/*</code>: the MCP gateway, developer CLI, baseline runner and the React desktop interface.</li>
            <li><strong>Python</strong> — <code>research/weight-compiler/</code>: SVD analysis, ternary quantisation and fidelity studies.</li>
            <li><strong>Desktop</strong> — Tauri 2 (<code>claude-rust/</code>) + React (<code>claude-ui/</code>) for NEXUS Desktop; the deprecated Studio and Electron shells live under <code>deprecated/</code>.</li>
          </ul>

          <h2 id="track1">Track 1 — the middleware stack</h2>
          <p>An agent calls the proxy on <code>127.0.0.1:11435</code>; the proxy forwards Ollama/OpenAI-shaped
          requests to a real or mock upstream on <code>127.0.0.1:11434</code>, layering middleware on the way:</p>
          <div class="flow" role="img" aria-label="Client to nexus-proxy to Ollama with airlock, packer, store and gateway stages">
            <div class="flow-row">
              <div class="node client">Client / Agent</div><div class="arrow" aria-hidden="true">→</div>
              <div class="node proxy"><strong>nexus-proxy</strong><span>:11435</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node upstream">Ollama <span>:11434</span></div>
            </div>
            <div class="flow-stages">
              <div class="stage"><b>1</b><span>Route top-k ToolCards</span></div>
              <div class="stage"><b>2</b><span>Airlock large outputs</span></div>
              <div class="stage"><b>3</b><span>Pack a stable prefix</span></div>
              <div class="stage"><b>4</b><span>Verify provenance</span></div>
              <div class="stage"><b>5</b><span>Cache &amp; remember failures</span></div>
            </div>
          </div>
          <div class="grid three small-gap">
            <div class="mini"><h4>nexus-store</h4><p>SQLite + FTS5 + float32 vectors, WAL, foreign keys, parameterized queries.</p></div>
            <div class="mini"><h4>nexus-airlock</h4><p>SHA-256 artifacts plus a ~30-token structural concept map.</p></div>
            <div class="mini"><h4>nexus-packer</h4><p>Token budget, six-section prefix, memory.recall, task.update.</p></div>
            <div class="mini"><h4>mcp-gateway</h4><p>MCP host pool, bounded schema validation, policies and redaction.</p></div>
            <div class="mini"><h4>nexus-cli</h4><p>Inspect state, register tools, route queries, run benchmarks.</p></div>
            <div class="mini"><h4>nexus-ir</h4><p>Model metadata inspection and illustrative routing plans.</p></div>
          </div>

          <h2 id="track2">Track 2 — the model stack</h2>
          <p>The model path is decoupled from Track 1. Models are inspected, converted, quantised and served by
          a separate native stack:</p>
          <div class="flow" role="img" aria-label="Model stack from readers through compiler and kernels to the runtime">
            <div class="flow-row">
              <div class="node client">GGUF / SafeTensors</div><div class="arrow" aria-hidden="true">→</div>
              <div class="node proxy"><strong>nexus-ir / nexus-ollama</strong><span>inspect · convert</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>.nexus / .nxm</strong><span>container</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>nexus-runtime</strong><span>:11436</span></div>
            </div>
            <div class="flow-stages">
              <div class="stage"><b>1</b><span>Parse headers (bounded, never the tensors)</span></div>
              <div class="stage"><b>2</b><span>Classify architecture (Dense / MoE / SSM)</span></div>
              <div class="stage"><b>3</b><span>Quantise (ternary / Q8) and compile</span></div>
              <div class="stage"><b>4</b><span>Serve via OpenAI/Ollama-shaped API</span></div>
              <div class="stage"><b>5</b><span>Native forward pass + generation</span></div>
            </div>
          </div>
          <p>The runtime exposes <code>/nexus/models/*</code> inspection, conversion and fit routes, the
          <code>/v1/nexus/jobs/*</code> job-record API, the <code>/v1/nexus/media/*</code> safeguard and provenance
          surface, and the per-modality contract routes. A hardware-adaptive tier planner and the
          <code>/v1/nexus/tune-for-device</code> roofline preflight sit above the engine.</p>

          <h2 id="desktop">Desktop apps</h2>
          <p><strong>NEXUS Desktop</strong> is a Tauri 2 app: a Rust core (<code>claude-rust/core</code>) that
          supervises the loopback services and a React renderer (<code>claude-ui/</code>) with 16 views. The
          renderer never calls the services directly — it forwards a validated <code>(method, path, body)</code>
          through a single Tauri <code>bridge_call</code> command. 15 sensitive actions require a native
          allow-once confirmation whose digest binds the decision to the exact HTTP call.</p>
          <p>The <strong>Studio</strong> (<code>deprecated/nexus-desktop</code>, <code>:11438</code>) and
          <strong>Electron Command Center</strong> (<code>deprecated/desktop-electron</code>) are the older
          shells. They still build and pass their tests in CI but receive no new features and are not packaged.</p>

          <h2 id="deploy">Deployment</h2>
          <ul>
            <li><strong>Docker</strong> — <code>docker compose up --build</code> runs the proxy with a mock upstream; a <code>ollama</code> profile attaches a real one.</li>
            <li><strong>Native</strong> — <code>cargo build --release --workspace</code> plus <code>make mock-proxy</code> or <code>make proxy</code> for a real upstream.</li>
            <li><strong>Desktop</strong> — installers for Linux (deb, rpm) and Windows (NSIS, MSI) with SBOMs and SHA256SUMS; signing waits for the owner’s certificate.</li>
            <li><strong>This site</strong> — the <code>site/</code> directory deploys to Vercel (project <code>nexus-engine-docs</code>) as a dependency-free static site with strict CSP and security headers.</li>
          </ul>

          <h2 id="security">Security model</h2>
          <p>Every surface is governed by a documented security posture:</p>
          <ul>
            <li><strong>Loopback-first.</strong> The proxy and runtime bind <code>127.0.0.1</code>; the desktop adds a loopback raw-authority SSRF check (CWE-918) and never calls localhost from the renderer directly.</li>
            <li><strong>Strict CSP &amp; headers.</strong> The site and the desktop serve with a restrictive Content-Security-Policy, <code>X-Content-Type-Options</code>, <code>X-Frame-Options: DENY</code>, <code>Referrer-Policy</code> and a <code>Permissions-Policy</code>.</li>
            <li><strong>Bounded parsing.</strong> Every parse path is bounded (sizes, counts, field lengths); nine libFuzzer targets replay an 87-seed hostile corpus in CI (UNX-SEC-02).</li>
            <li><strong>Schema validation &amp; allow-lists.</strong> MCP tool schemas are validated and pinned; tool calls are allow-listed and permission-checked (CWE-863); secrets are redacted.</li>
            <li><strong>Provenance &amp; integrity.</strong> Composites, conversions and generated media carry digest-verified records; the locked safeguard core cannot be switched off.</li>
            <li><strong>Consent gates.</strong> Voice cloning and identifiable-face work require a written, per-person, per-purpose, dated consent record; production outputs are quarantined if consent is revoked.</li>
          </ul>
        </div>
      </div>
    </section>
"""
(OUT / "architecture.html").write_text(page("Architecture & tech stack", "How the NEXUS Engine components fit together: the middleware stack, the model path, the desktop apps, deployment and the security model.",
    "Architecture", arch_body, prev=("whitepaper.html", "Whitepaper"), nxt=("api.html", "API")))

# =====================================================================
# WIKI
# =====================================================================
wiki_body = hero("Wiki", "Wiki & concepts",
    "A reference for every term, component and capability in the project — from the middleware crates to the format primitives, the roadmap phases and the desktop surfaces. Big or small, explained.",
    [("glossary", ""), ("capability index", "subtle"), ("formats & phases", "subtle")]) + """
    <section class="section">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="Wiki contents"><h4>Contents</h4><ul>
          <li><a href="#components">Components</a></li>
          <li><a href="#capabilities">Capability index</a></li>
          <li><a href="#formats">Formats &amp; containers</a></li>
          <li><a href="#phases">Roadmap phases</a></li>
          <li><a href="#desktop">Desktop concepts</a></li>
          <li><a href="#glossary">Glossary A–Z</a></li>
        </ul></aside>
        <div class="prose">
          <h2 id="components">Components</h2>
          <p>The building blocks of the repository, each a crate or package with a defined role.</p>
          <div class="grid two">
            <div class="inventory-card"><h3>Agent middleware</h3><ul>
              <li><strong>nexus-proxy</strong> — the HTTP/SSE reverse proxy and middleware host.</li>
              <li><strong>nexus-store</strong> — the transactional SQLite state database.</li>
              <li><strong>nexus-airlock</strong> — the large-output interceptor and artifact store.</li>
              <li><strong>nexus-packer</strong> — the token-budgeted context packer and virtual tools.</li>
              <li><strong>mcp-gateway</strong> — the TypeScript MCP host pool and ToolCard compiler.</li>
              <li><strong>nexus-cli</strong> — the developer command-line tool.</li>
            </ul></div>
            <div class="inventory-card"><h3>Model research</h3><ul>
              <li><strong>nexus-ir</strong> — zero-copy IR inspector and block streamer.</li>
              <li><strong>nexus-ollama</strong> — Ollama/GGUF/SafeTensors readers and the <code>.nexus</code>/<code>.nxm</code> compiler.</li>
              <li><strong>nexus-ternary-kernels</strong> — CPU SIMD and WGPU ternary kernels.</li>
              <li><strong>nexus-runtime</strong> — the native inference runtime and server.</li>
              <li><strong>nexus-detect</strong> — the inspect-and-tag pipeline (sniff, fingerprint, Tag Records).</li>
              <li><strong>weight-compiler</strong> — the Python quantisation and fidelity research.</li>
            </ul></div>
          </div>

          <h2 id="capabilities">Capability index</h2>
          <p>What the project can do, grouped by domain. Each is a source-level capability; whether it is
          measured on real hardware is a separate question recorded on the status page.</p>
          <div class="grid three small-gap">
            <div class="mini"><h4>Context &amp; tools</h4><p>Hybrid tool routing, ToolCards, context packing, virtual tools (capability.find, artifact.query, memory.recall, task.update).</p></div>
            <div class="mini"><h4>State &amp; memory</h4><p>SQLite state, task graph, episodic memory, cognitive-git state trees, memory arbiter.</p></div>
            <div class="mini"><h4>Inspection &amp; tagging</h4><p>Format sniffing, GGUF/SafeTensors header reads, rule-pack fingerprints, schema-validated Tag Records.</p></div>
            <div class="mini"><h4>Composites &amp; provenance</h4><p>Signed <code>.nxm</code> containers, ledger, rollback, verified digests, lineage and fidelity reports.</p></div>
            <div class="mini"><h4>Jobs &amp; downloads</h4><p>Job records with progress, cancel and resume; verified, resumable downloads.</p></div>
            <div class="mini"><h4>Media &amp; safeguards</h4><p>Per-modality contracts, locked safeguard core, written consent records, generation/provenance records.</p></div>
            <div class="mini"><h4>Model tooling</h4><p>GGUF/SafeTensors readers, ternary quantisation, <code>.nexus</code>/<code>.nxm</code> containers, native runtime.</p></div>
            <div class="mini"><h4>Device tuning</h4><p>N9/M9 analytic roofline preflight, 16-candidate evaluation, honest infeasibility verdicts.</p></div>
            <div class="mini"><h4>Desktop</h4><p>16-view Tauri 2 + React app, first-run wizard, approvals inbox, offline mode, installers.</p></div>
          </div>

          <h2 id="formats">Formats &amp; containers</h2>
          <dl class="glossary">
            <div class="gloss-item"><dt><code>.nexus</code></dt><dd>The project-native v1 binary container format: 64-byte-aligned, <code>memmap2</code>-mapped, holding per-row/group-128 1.58-bit ternary weights, preserved F16/Q8/Q4 sensitive layers, MoE routing and Mamba/SSM graphs, with an embedded tokenizer and hardware profiles.</dd></div>
            <div class="gloss-item"><dt><code>.nxm</code></dt><dd>The unified multi-modal container (v2 / v2.1): a composite that holds text, image, voice and video components, tags itself as it grows, and carries signed integrity, a ledger and a production record.</dd></div>
            <div class="gloss-item"><dt>SafeTensors-NX</dt><dd>The SafeTensors-derived primitive layout used by the fourth-mode cell/container format.</dd></div>
            <div class="gloss-item"><dt>GGUF (TQ1_0 / TQ2_0)</dt><dd>The GGML ternary quantisation block types bridged losslessly into NEXUS <code>Ternary2BitGrouped</code> (bit-exact at groups 128 and 256).</dd></div>
            <div class="gloss-item"><dt>Tag Record</dt><dd>The schema-validated record the inspect-and-tag pipeline writes beside a file: task tags, roles, features, provenance and licence flags.</dd></div>
            <div class="gloss-item"><dt>.nxdataset</dt><dd>The production dataset format (UNX-P9) that binds selected ledger rows by digest.</dd></div>
          </dl>

          <h2 id="phases">Roadmap phases</h2>
          <p>The Universal NXM plan organises work into ten phases. Each has an exit gate; a phase is not
          “done” until its gate is met.</p>
          <table class="table"><thead><tr><th>Phase</th><th>Focus</th><th>Exit gate</th></tr></thead><tbody>
            <tr><td>UNX-P0</td><td>Specifications, schemas, registries, owner decisions</td><td>Every parser-relied fact verified or removed</td></tr>
            <tr><td>UNX-P1</td><td>Inspect-and-tag (read-only)</td><td>Corpus accuracy, clean fuzzing, no model content executed</td></tr>
            <tr><td>UNX-P2</td><td>Composite <code>.nxm</code> containers</td><td>Composite created, grown, rolled back, verified, unpacked</td></tr>
            <tr><td>UNX-P3–P8</td><td>Backends, modalities, encoding studies, parity</td><td>Conformance suites and per-modality capability</td></tr>
            <tr><td>UNX-P9</td><td>Model production</td><td>Production jobs, dataset format, consent gates, provenance</td></tr>
          </tbody></table>

          <h2 id="desktop">Desktop concepts</h2>
          <dl class="glossary">
            <div class="gloss-item"><dt>NEXUS Desktop</dt><dd>The shipped Tauri 2 + React app (<code>claude-ui/</code> + <code>claude-rust/</code>), the default desktop surface.</dd></div>
            <div class="gloss-item"><dt>bridge_call</dt><dd>The single Tauri command the renderer uses to forward a validated HTTP call to the loopback services; sensitive actions are confirmed natively.</dd></div>
            <div class="gloss-item"><dt>Approvals inbox</dt><dd>The Activity view that lists waiting native confirmations without their content; they can only be declined by a shell-made UUID.</dd></div>
            <div class="gloss-item"><dt>Offline Mode</dt><dd>A runtime switch that hides provider-declared remote-model records on every list route while never filtering local scan results.</dd></div>
            <div class="gloss-item"><dt>Studio</dt><dd>The deprecated Control Plane (<code>deprecated/nexus-desktop</code>, <code>:11438</code>), an older 8-view loopback web UI.</dd></div>
            <div class="gloss-item"><dt>Command Center</dt><dd>The deprecated Electron shell (<code>deprecated/desktop-electron</code>), an older control surface for the proxy.</dd></div>
          </dl>

          <h2 id="glossary">Glossary A–Z</h2>
          <dl class="glossary">
            <div class="gloss-item"><dt>Airlock</dt><dd>The component that archives tool outputs over 250 tokens and returns a compact structural concept map.</dd></div>
            <div class="gloss-item"><dt>Capability router</dt><dd>The runtime component that plans and dispatches requests across registered components and policies.</dd></div>
            <div class="gloss-item"><dt>Cognitive Git</dt><dd>The state-tree fork/diff/merge/revert mechanism for task state and evidence.</dd></div>
            <div class="gloss-item"><dt>Data Airlock</dt><dd>See <em>Airlock</em>.</dd></div>
            <div class="gloss-item"><dt>Fourth mode</dt><dd>The collection of format, slice, swarm, state and safeguard primitives in <code>nexus-runtime</code> and <code>nexus-ollama</code>.</dd></div>
            <div class="gloss-item"><dt>Hybrid router</dt><dd>The tool routing that fuses FTS5 BM25 and vector cosine similarity over capability tags.</dd></div>
            <div class="gloss-item"><dt>Job record</dt><dd>A persisted, resumable record of a scan, conversion, download or generation job with a bounded event ring.</dd></div>
            <div class="gloss-item"><dt>Modification record</dt><dd>The EU AI Act–aligned record written on every export of a produced model (UNX-D16).</dd></div>
            <div class="gloss-item"><dt>N9 / M9</dt><dd>The adaptive device-tuning goal: an analytic roofline estimator plus repeated candidate trials.</dd></div>
            <div class="gloss-item"><dt>Production record</dt><dd>The provenance record (<code>ProductionRecordV1</code>) written for produced models and artefacts.</dd></div>
            <div class="gloss-item"><dt>Safeguard core</dt><dd>The set of media rules that must never be switchable — provenance marks, written consent, safety blocks.</dd></div>
            <div class="gloss-item"><dt>Ternary quantisation</dt><dd>1.58-bit (−1, 0, +1) weight packing, with Absmean round-to-nearest and zero-skipping kernels.</dd></div>
            <div class="gloss-item"><dt>ToolCard</dt><dd>The compact, capability-tagged record a tool is compiled into for routing and injection.</dd></div>
            <div class="gloss-item"><dt>Working memory</dt><dd>The ~500-word budgeted context the packer maintains, with a deterministic six-section prefix.</dd></div>
          </dl>
        </div>
      </div>
    </section>
"""
(OUT / "wiki.html").write_text(page("Wiki & concepts", "A reference for every term, component and capability in NEXUS Engine — components, formats, phases, desktop concepts and a glossary.",
    "Wiki", wiki_body, prev=("api.html", "API"), nxt=("tutorials.html", "Tutorials")))

# =====================================================================
# TUTORIALS
# =====================================================================
tut_body = hero("Tutorials", "Tutorials",
    "Step-by-step guides for the common paths: running the proxy, wiring MCP tools, inspecting and converting models, using the desktop, and measuring performance. Each tutorial states what is proven and what still needs a real backend or hardware.",
    [("5 guides", ""), ("mock-friendly", "subtle"), ("honest limits", "subtle")]) + """
    <section class="section">
      <div class="wrap">
        <div class="section-head"><p class="eyebrow">GET STARTED</p><h2>Choose a path</h2>
          <p>Start with the proxy if you want agent middleware; go to model tooling if you want conversion and the runtime.</p></div>
        <div class="grid three">
          <a class="doc-card" href="#proxy"><span>01 / MIDDLEWARE</span><strong>Run the proxy</strong><small>Start the mock or real upstream and exercise the middleware →</small></a>
          <a class="doc-card" href="#mcp"><span>02 / TOOLS</span><strong>Wire MCP tools</strong><small>Register tools, route them, query the airlock →</small></a>
          <a class="doc-card" href="#models"><span>03 / MODELS</span><strong>Inspect &amp; convert</strong><small>Read a model, quantise, compile to <code>.nexus</code>/<code>.nxm</code> →</small></a>
          <a class="doc-card" href="#desktop"><span>04 / DESKTOP</span><strong>Use NEXUS Desktop</strong><small>First run, chat, models, tools and the approvals inbox →</small></a>
          <a class="doc-card" href="#measure"><span>05 / MEASURE</span><strong>Benchmark</strong><small>HTTP and native measurement with honest limits →</small></a>
        </div>
      </div>
    </section>

    <section class="section alt">
      <div class="wrap"><div class="prose">
        <h2 id="proxy">Tutorial 01 — Run the proxy</h2>
        <p>The proxy is the entry point for agent middleware. The fastest path uses a deterministic mock upstream so
        you can exercise every middleware route without a model.</p>
        <div class="steps">
          <div class="step"><div><h3>Start the mock proxy</h3><p>Build and run the proxy with a mock upstream on <code>127.0.0.1:11435</code>.</p>
            <pre><code>cargo build --release --workspace
make mock-proxy
# or, with Docker:
# docker compose up --build</code></pre></div></div>
          <div class="step"><div><h3>Check health</h3><p>Confirm the proxy and its middleware are up.</p>
            <pre><code>curl -s localhost:11435/health
# {"status":"ok","service":"nexus-proxy"}</code></pre></div></div>
          <div class="step"><div><h3>Send a chat request</h3><p>The Ollama-shaped <code>/api/chat</code> route is forwarded. In mock mode the OpenAI-shaped route returns a synthetic fixture.</p>
            <pre><code>curl -s localhost:11435/api/chat -d '{"model":"m","messages":[{"role":"user","content":"hi"}]}'</code></pre></div></div>
          <div class="step"><div><h3>Use a real upstream</h3><p>Point the proxy at a real Ollama by running <code>make proxy</code> (or the <code>ollama</code> Docker profile). Live forwarding to an external daemon is hardware-dependent.</p></div></div>
        </div>
        <p class="section-note">For the full route list and request shapes, see the <a class="link" href="api.html">developer API reference</a>.</p>

        <h2 id="mcp">Tutorial 02 — Wire MCP tools</h2>
        <p>The MCP gateway connects external tool servers and compiles their tools into compact ToolCards that the
        proxy routes.</p>
        <div class="steps">
          <div class="step"><div><h3>Register tools</h3><p>Load tool definitions from a JSON file into the <code>tool_cards</code> table.</p>
            <pre><code>nexus-cli tools register --file my-tools.json</code></pre></div></div>
          <div class="step"><div><h3>Route a query</h3><p>Hybrid search (FTS5 BM25 + vector cosine) returns the top matching ToolCards.</p>
            <pre><code>nexus-cli tools route --query "read a pdf" --top-k 5</code></pre></div></div>
          <div class="step"><div><h3>Browse the public catalog</h3><p>Inspect the public multi-runtime registry of npx/uvx/npm/python/docker/binary toolkits.</p>
            <pre><code>nexus-cli tools catalog
nexus-cli tools add --preset &lt;name&gt;</code></pre></div></div>
          <div class="step"><div><h3>Query the airlock</h3><p>Extract a structural excerpt from an archived large output.</p>
            <pre><code>nexus-cli airlock query --artifact &lt;id&gt; --slice lines:1-40</code></pre></div></div>
        </div>
        <p class="section-note">Tool schemas are validated and pinned; calls are allow-listed and permission-checked. See <a class="link" href="architecture.html#security">the security model</a>.</p>

        <h2 id="models">Tutorial 03 — Inspect &amp; convert a model</h2>
        <p>Track 2 reads model files, classifies their architecture and can compile them into project containers.</p>
        <div class="steps">
          <div class="step"><div><h3>Inspect a model</h3><p>Read a model's metadata and architecture without loading the tensors.</p>
            <pre><code>./target/release/nexus-ir inspect model.safetensors --output model.nexus-ir.json</code></pre></div></div>
          <div class="step"><div><h3>Quantise (research path)</h3><p>The Python weight-compiler runs report-only SVD and Absmean 1.58-bit ternary quantisation.</p>
            <pre><code>python research/weight-compiler/compile_weights.py \\
  --input model.safetensors --output compiled/ --calibrate</code></pre></div></div>
          <div class="step"><div><h3>Compile to a container</h3><p>Convert into the <code>.nexus</code>/<code>.nxm</code> format and verify integrity.</p>
            <pre><code>curl -s localhost:11436/nexus/models/convert \\
  -d '{"input":"model.safetensors","target":".nxm"}'</code></pre></div></div>
          <div class="step"><div><h3>Check fit</h3><p>Evaluate whether a model fits a device profile before committing to a run.</p>
            <pre><code>curl -s localhost:11436/nexus/models/fit -d '{"model":".nxm","profile":"local"}'</code></pre></div></div>
        </div>
        <p class="section-note">Conversion fidelity is reported honestly (measured or not-measured). A file transformation alone does not create a faithful MoE or SSM — see the <a class="link" href="whitepaper.html#research">research scope</a>.</p>

        <h2 id="desktop">Tutorial 04 — Use NEXUS Desktop</h2>
        <p>NEXUS Desktop is the shipped Tauri 2 + React app. It starts and watches the loopback services for you.</p>
        <div class="steps">
          <div class="step"><div><h3>First run</h3><p>The setup wizard imports an existing NEXUS Studio, finds a local Ollama, and lets you pull models. Nothing starts before setup is finished or skipped.</p></div></div>
          <div class="step"><div><h3>Chat</h3><p>The Chat view streams turns through the proxy. Conversations persist locally.</p></div></div>
          <div class="step"><div><h3>Models &amp; tools</h3><p>The Models view manages installs, links and conversion; the Tools view shows allow-once tools, the MCP gateway and the approvals inbox.</p></div></div>
          <div class="step"><div><h3>Approve sensitive actions</h3><p>The 15 sensitive actions show a native allow-once dialog whose digest binds the decision to the exact call. The approvals inbox lists what is waiting.</p></div></div>
        </div>
        <p class="section-note">See the <a class="link" href="screenshots.html">screenshot gallery</a> for the 16 views, and <a class="link" href="architecture.html#desktop">the architecture</a> for the bridge model.</p>

        <h2 id="measure">Tutorial 05 — Benchmark</h2>
        <p>Two opt-in measurement paths exist. Both separate an analytic bound from a measured result.</p>
        <div class="steps">
          <div class="step"><div><h3>HTTP benchmark</h3><p>Measure a local inference endpoint with real requests and checks.</p>
            <pre><code>python scripts/benchmark-http.py --url http://127.0.0.1:11436/v1/chat/completions</code></pre></div></div>
          <div class="step"><div><h3>Native benchmark</h3><p>Run repeated CPU trials with input-integrity checks.</p>
            <pre><code>python scripts/benchmark-native.py --model compiled/model.nexus --rounds 5</code></pre></div></div>
          <div class="step"><div><h3>Device preflight</h3><p>The N9/M9 roofline estimator evaluates all 16 (mode, tier) candidates and rejects oversized targets honestly.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/tune-for-device \\
  -d '{"target_tokens":100,"mode":"ternary-hybrid"}'</code></pre></div></div>
        </div>
        <p class="section-note">Measured repeated multi-round live-checkpoint tok/s calibration across real GPU/edge devices remains an open hardware gate. <code>NOT_FEASIBLE_ON_THIS_PROFILE</code> is a current result, not a permanent conclusion.</p>
      </div></div>
    </section>
"""
(OUT / "tutorials.html").write_text(page("Tutorials", "Step-by-step guides for the proxy, MCP tools, model conversion, the desktop and benchmarking.",
    "Tutorials", tut_body, prev=("wiki.html", "Wiki"), nxt=("screenshots.html", "Screenshots")))

# =====================================================================
# SCREENSHOTS
# =====================================================================
NEXUS = [
    ("nexus_desktop_01_home.png", "NEXUS Desktop · Home", "Service status cards, cache-hit savings and the getting-started checklist.", "nexus"),
    ("nexus_desktop_02_chat.png", "NEXUS Desktop · Chat", "Live streamed turn and composer, with the local-model chip and conversation persistence.", "nexus"),
    ("nexus_desktop_03_models.png", "NEXUS Desktop · Models", "Installed and linked models, verified downloads, and the convert panel.", "nexus"),
    ("nexus_desktop_04_tools.png", "NEXUS Desktop · Tools & approvals", "Allow-once tools, MCP gateway status and the approvals inbox (DR-48–DR-52).", "nexus"),
    ("nexus_desktop_05_runtime.png", "NEXUS Desktop · Runtime", "Native runtime controls, the memory arbiter and the event log.", "nexus"),
    ("nexus_desktop_06_settings.png", "NEXUS Desktop · Settings", "Theme, density and accent; the management token guards management routes (UNX-API-06).", "nexus"),
    ("nexus_desktop_07_api.png", "NEXUS Desktop · API playground", "Filterable developer API catalog executing requests against the loopback runtime.", "nexus"),
    ("nexus_desktop_08_swarm_graph.png", "NEXUS Desktop · Swarm & graph", "The editable swarm topology editor with validation and cycle rejection.", "nexus"),
    ("nexus_desktop_09_activity.png", "NEXUS Desktop · Activity", "The hash-chained audit log recording every sensitive action and service event.", "nexus"),
    ("nexus_desktop_10_first_run.png", "NEXUS Desktop · First-run wizard", "The setup wizard: import, find NEXUS, Ollama, models and privacy.", "nexus"),
]
STUDIO = [
    ("studio_00_simple_mode.png", "Studio · Simple mode", "Consumer Simple Mode boot: Material 3 topbar, clean nav and the Ask AI quick selector.", "studio"),
    ("studio_00b_layout_customizer.png", "Studio · Layout customizer", "Drag-and-drop workspace customizer with the hidden-widget restore tray.", "studio"),
    ("studio_01_chat_xray.png", "Studio · Chat & X-Ray", "Mode ribbon, 4-Mode × Low–Ultra auto-run bar, live SSE turn, pipeline SVG and X-Ray.", "studio"),
    ("studio_02_models_converter.png", "Studio · Models & converter", "Unified model collection with format badges and the converter and verifier.", "studio"),
    ("studio_03_mcp_airlock.png", "Studio · MCP toolkit & airlock", "Airlock concept-map ingestion, tool sandbox and task graph.", "studio"),
    ("studio_03b_mcp_public_toolkits.png", "Studio · Public MCP registry", "Multi-runtime public registry, .nxmcp.json import, publisher and custom builder.", "studio"),
    ("studio_04_benchmarks.png", "Studio · Hardware & benchmarks", "CPU/SIMD/RAM/Storage/GPU grid and the 16-cell 4-Mode × Low–Ultra auto-configurator matrix.", "studio"),
    ("studio_04b_device_tuner_scaling.png", "Studio · Device tuner", "N9/M9 preflight: an honest NOT_FEASIBLE_ON_THIS_PROFILE verdict and roofline SVG.", "studio"),
    ("studio_05a_fourth_mode_swarm.png", "Studio · Fourth mode swarm", "Sliced-execution 5.00T swarm gauge, cortical heatmap and the nxcert_ receipt.", "studio"),
    ("studio_05b_safeguards.png", "Studio · Safeguards", "Configurable safeguard profiles with plain-English descriptions and scopes.", "studio"),
    ("studio_05c_safeguards_eval.png", "Studio · Safeguards eval", "Locked immutable core and a live nxguard_ policy receipt.", "studio"),
    ("studio_05d_quorum_designer.png", "Studio · Quorum designer", "Community Quorums Hub with filters, host-RAM fit badges and an SVG topology designer.", "studio"),
    ("studio_05e_community_publish.png", "Studio · Publish quorums", "Publish-readiness checklist, gh detection and a SHA-256 verified bundle.", "studio"),
    ("studio_05f_governor_1b_p2p.png", "Studio · 1B-token governor", "Autonomous 1B-token governor with policy pool and overload re-slice.", "studio"),
    ("studio_05g_p2p_audit_sweep.png", "Studio · P2P audit sweep", "SSRF-guarded multi-user P2P audit-sweep connector scheduling parallel waves.", "studio"),
    ("studio_06_wiki_tutorials.png", "Studio · Wiki & tutorials", "Dual-mode offline wiki (17 topics) and tutorials (13 guides).", "studio"),
    ("studio_07_api_docs.png", "Studio · API docs", "Filterable v2.9.0 developer API catalog (13 families) executing against loopback.", "studio"),
    ("studio_08_settings_control.png", "Studio · Settings", "Six themes, five accents, UI scale and the universal auto-tuner.", "studio"),
    ("studio_08b_dev_control_midnight.png", "Studio · Dev control plane", "Midnight-theme developer control plane with live sync dials and config diff.", "studio"),
]
ELECTRON = [
    ("electron_00_simple_mode.png", "Command Center · Simple mode", "Consumer Simple Mode home and quick-start surface.", "electron"),
    ("electron_00b_custom_layout.png", "Command Center · Custom layout", "Drag-and-drop layout customizer with the restore tray.", "electron"),
    ("electron_01_overview.png", "Command Center · Overview", "/health, state summary and proxy logs.", "electron"),
    ("electron_02_graph.png", "Command Center · Swarm graph", "Editable swarm topology editor (16 GB, kv q8).", "electron"),
    ("electron_02b_chat_quick_auto.png", "Command Center · Chat", "Persistent 4-Mode × Low–Ultra quick auto-run bar in chat.", "electron"),
    ("electron_03_docs.png", "Command Center · Wiki & API", "Offline dual-mode wiki and API reference tab.", "electron"),
    ("electron_04_settings_auto.png", "Command Center · Settings", "Emerald Matrix theme, auto-tuner and /nexus/config reset.", "electron"),
    ("electron_05_toolkits_quorums.png", "Command Center · Toolkits & quorums", "Multi-runtime MCP toolkits and custom quorums.", "electron"),
    ("electron_05b_governor_p2p.png", "Command Center · Governor & P2P", "Autonomous 1B-token governor and P2P audit-sweep planner.", "electron"),
]

def gallery(shots, cls="shot-grid"):
    out = []
    for fn, alt, cap, cat in shots:
        out.append(f'<figure class="shot" data-cat="{cat}">'
                   f'<a href="screenshots/{fn}"><img src="screenshots/{fn}" width="1312" height="816" loading="lazy" decoding="async" alt="{alt}"></a>'
                   f'<figcaption><strong>{cap.split("·")[0].strip() if "·" in cap else cap}</strong><span>{cap}</span></figcaption></figure>')
    return f'<div class="{cls}">' + "".join(out) + "</div>"

shots_body = hero("Screenshots", "Screenshot gallery",
    "Design-accurate captures of every desktop surface in the project. The shipped NEXUS Desktop is shown first; the deprecated Studio and Electron Command Center captures follow, preserved for reference. All captures are mock-ups of the interface — the data shown is illustrative and they are not proof of model size, speed, GPU execution or production readiness.",
    [("10 NEXUS Desktop", ""), ("19 Studio", "subtle"), ("9 Command Center", "subtle")]) + """
    <section class="section">
      <div class="wrap">
        <div class="gallery-filters" role="group" aria-label="Filter screenshots">
          <button class="filter-btn active" type="button" data-filter="all">All</button>
          <button class="filter-btn" type="button" data-filter="nexus">NEXUS Desktop (shipped)</button>
          <button class="filter-btn" type="button" data-filter="studio">Studio (deprecated)</button>
          <button class="filter-btn" type="button" data-filter="electron">Command Center (deprecated)</button>
        </div>

        <div class="gallery-section" id="nexus-desktop">
          <h3>NEXUS Desktop <span class="badge shipped">shipped</span></h3>
          <p class="context">The default desktop app — <code>claude-ui/</code> (React) + <code>claude-rust/</code> (Tauri 2), rendered in its real dark theme at 1312×816. These are the 16-view app's primary surfaces; the captures depict the interface, and the underlying React sources in <code>claude-ui/src/views/</code> are the ground truth.</p>
        """ + gallery(NEXUS, "shot-grid three") + """
        </div>

        <div class="gallery-section" id="deprecated">
          <h3>Studio Control Plane <span class="badge deprecated">deprecated</span></h3>
          <p class="context">The legacy Studio (<code>deprecated/nexus-desktop</code>, <code>:11438</code>) — an 8-view loopback web UI with Simple/Advanced modes, a drag-and-drop layout customizer, the unified model collection, the public MCP registry, hardware benchmarks, fourth-mode swarm controls, safeguards, quorums and the developer API docs. It still builds and tests in CI but is not shipped and receives no new features.</p>
        """ + gallery(STUDIO, "shot-grid three") + """
        </div>

        <div class="gallery-section">
          <h3>Electron Command Center <span class="badge deprecated">deprecated</span></h3>
          <p class="context">The legacy Electron Command Center (<code>deprecated/desktop-electron</code>) — a sandboxed control surface for the proxy with Overview, Chat, the swarm graph, offline wiki/API docs, settings, toolkits, quorums and the governor/P2P planner. Also deprecated and not shipped.</p>
        """ + gallery(ELECTRON, "shot-grid three") + """
        </div>

        <p class="section-note">Select any image to view it at full size. Captures were taken from live headless Chromium against the compiled services with zero console errors. The deprecated surfaces are shown for historical reference and to document the capabilities they covered before the NEXUS Desktop replaced them.</p>
      </div>
    </section>
"""
(OUT / "screenshots.html").write_text(page("Screenshot gallery", "Design-accurate captures of the shipped NEXUS Desktop and the deprecated Studio and Electron Command Center surfaces.",
    "Screenshots", shots_body, prev=("tutorials.html", "Tutorials"), nxt=("status.html", "Status")))

# =====================================================================
# STATUS
# =====================================================================
status_body = hero("Status", "Project status",
    "The live state of the integrated tree: what exists in source, what is verified, and what still needs measured proof. Reviewed against repository snapshot 7a91337 (2026-11-28).",
    [("verified 2026-11-28", ""), ("191 UNX rows closed", "subtle"), ("honest limits", "subtle")]) + """
    <section class="section">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="Status contents"><h4>Contents</h4><ul>
          <li><a href="#integrated">Integrated tree</a></li>
          <li><a href="#desktop">Desktop state</a></li>
          <li><a href="#unx">Unified roadmap</a></li>
          <li><a href="#exists">What exists in source</a></li>
          <li><a href="#proof">What needs proof</a></li>
          <li><a href="#priorities">Next priorities</a></li>
        </ul></aside>
        <div class="prose">
          <h2 id="integrated">The integrated tree</h2>
          <table class="table"><thead><tr><th>Area</th><th>Repository state</th><th>What is not yet established</th></tr></thead><tbody>
            <tr><td>Track 1 middleware</td><td>Verified on a Windows host (rustc 1.99.1, node v24.21.0, python 3.14.10): <code>cargo test --workspace</code> (939 passed, 0 failed, 13 ignored across 52 suites / 10 crates), release builds, 100/100 Tier 1 E2E (234/234 Tiers 1–4), Tier 5 adversarial, gateway integration, SSRF loopback check.</td><td>Linux seccomp/namespace self-probes, Docker container smoke, and live external Ollama/third-party MCP trials on dedicated target hardware remain environment-dependent.</td></tr>
            <tr><td>Native model path</td><td>Verified across the model-production PRs: <code>nexus-runtime</code> (483/483 unit + 43/43 integration), <code>nexus-detect</code> (169/169), ternary kernels (25/25), 40/40 requirement verifiers, and 22/22 live release HTTP sandbox checks.</td><td>Measured tok/s throughput, real-checkpoint long-context quality, and constrained-device benchmarks on live HuggingFace/Ollama checkpoints remain outstanding.</td></tr>
            <tr><td>Conversion</td><td>The native Rust <code>.nexus</code>/SafeTensors-NX compiler and the Python GGUF prototype both build and pass fixture suites; the ternary bridge is bit-exact.</td><td>General dense→MoE/SSM transformations still require training/distillation; synthetic fixtures alone cannot guarantee broad checkpoint quality.</td></tr>
            <tr><td>Performance tuning</td><td>The N9/M9 analytic roofline estimator evaluates all 16 (mode, tier) candidates and rejects oversized targets with <code>NOT_FEASIBLE_ON_THIS_PROFILE</code>; benchmark runners pass fixtures.</td><td>Measured repeated multi-round live-checkpoint tok/s calibration across real GPU/edge devices remains open.</td></tr>
          </tbody></table>

          <h2 id="desktop">Desktop state</h2>
          <p><strong>NEXUS Desktop</strong> (the default app) is implemented in <code>claude-ui/</code> (React, 16 views, parity with the ported Studio &amp; Command Center) and <code>claude-rust/</code> (Tauri 2, 45 runtime actions / 15 sensitive). Verified: typecheck, Vite build, 165/165 unit tests, 74/74 i18n keys, WCAG 2.2 AA contrast pass, and live Chromium QA of the preview with zero console/CSP errors. Installers build but are not yet signed — signing waits for the owner's certificate.</p>
          <p>The <strong>Studio</strong> and <strong>Electron Command Center</strong> are deprecated (2026-11-24) and moved to <code>deprecated/</code>. They still build and pass their tests in CI but are not shipped and receive no new features.</p>

          <h2 id="unx">The unified roadmap</h2>
          <p>The Universal NXM plan (goals <code>UNX-G1</code>–<code>G11</code>, phases <code>UNX-P0</code>–<code>P9</code>, 191 task rows, 12 workstreams) has all eighteen owner decisions answered. Every implemented row on the page-09 register carries an evidence marker naming its modules, routes and tests, and the master unified roadmap indexes every planning document — CI fails the change if a link goes missing. As of 2026-11-28, the <code>UNX-P0</code> specs, <code>UNX-CON-13</code> dual-payload compilation, the <code>UNX-P1</code> inspect-and-tag pipeline, the <code>UNX-P2</code> signed composites, the <code>UNX-P3</code>–<code>P8</code> isolation contracts and Offline Mode, and the <code>UNX-P9</code> production provenance are implemented in source. The phase exit gates (corpus accuracy, clean fuzzing, conformance suites, measured quality) are the open work.</p>

          <h2 id="exists">What exists in source</h2>
          <ul class="checks">
            <li>Proxy, state store, MCP Gateway and CLI paths</li>
            <li>Model tooling, native runtime, fourth-mode components and NEXUS Desktop</li>
            <li>Inspect-and-tag pipeline, signed <code>.nxm</code> composites and production-provenance records</li>
            <li>Offline enforcement, capability status ledger, remote-model records, advisory scanning</li>
            <li>Read-only store readers for Ollama, LM Studio, the Hub and five image-tool layouts</li>
            <li>Job records API with progress events, cancel and resume after restart</li>
            <li>Nine libFuzzer targets with an 87-seed hostile corpus, replayed in CI; fixture, security and E2E suites</li>
            <li>Declared metadata in Tag Records, the probe ledger with backend-version expiry, inert chat-template handling</li>
            <li>Composite integrity end to end: capability diffs on every ledger change, XOR parity that repairs a damaged extent, and honest lineage/fidelity reports</li>
            <li>Backend handshake and preflight (can-load / cannot-load / unknown), embedding-space identity, consent-gated Hub lookup</li>
          </ul>
          <p>Code, fixture coverage and a real-model benchmark are different kinds of evidence. A checklist or receipt alone is not a demonstration of general capability.</p>

          <h2 id="proof">What still needs proof</h2>
          <ul class="checks">
            <li>Real-model quality and matching model/workload identity</li>
            <li>Production GPU inference and independently measured speedups</li>
            <li>Measured tokens/second for the native inference line on real hardware</li>
            <li>Practical chunked execution and compatible model composition</li>
            <li>Target-hardware, installer signing and multi-host validation</li>
            <li>Authenticated tenant isolation and durable side-effect handling</li>
          </ul>
          <p>Actual feasibility depends on architecture, memory, storage, software and workload; no arbitrary model-size or tokens-per-second claim follows from planning screens. <code>NOT_FEASIBLE_ON_THIS_PROFILE</code> is a current result, not a permanent conclusion about future algorithms or hardware.</p>

          <h2 id="priorities">Next priorities</h2>
          <ol>
            <li>Run CI container smoke (<code>docker build</code> + mock <code>/health</code>) and target-hardware real-checkpoint validation on Windows 11 and Linux GPU hosts.</li>
            <li>Sign the NEXUS Desktop installers built from <code>claude-rust/</code> once the owner's certificate is available. The deprecated apps are not packaged.</li>
            <li>Connect N9/M9's analytic preflight and Studio UI to repeated live real-checkpoint benchmark rounds and record committed tok/s evidence.</li>
            <li>Execute Cycle 2 falsifiable experiments in the N10/M10 feasibility notebook each major release-planning cycle.</li>
            <li>P2P-AI integration: the P2P-AI profile, the <code>mcp-gateway</code> port move and OS-prefixed tool names.</li>
          </ol>
        </div>
      </div>
    </section>
"""
(OUT / "status.html").write_text(page("Project status", "The live state of the integrated tree: what exists in source, what is verified, and what still needs measured proof.",
    "Status", status_body, prev=("screenshots.html", "Screenshots"), nxt=None))

print("wrote index, whitepaper, architecture, wiki, tutorials, screenshots, status")
