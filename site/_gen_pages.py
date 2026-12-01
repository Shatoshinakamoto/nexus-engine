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
      <a href="examples.html">Examples</a>
      <a href="visuals.html">Visuals</a>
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
          <p>Eight sections, from the research whitepaper to the interactive example. Pick the depth you need.</p></div>
        <div class="grid three">
          <a class="doc-card" href="whitepaper.html"><span>01 / WHITEPAPER</span><strong>Research whitepaper</strong><small>The full scope, capabilities and research done across both tracks and the unified roadmap →</small></a>
          <a class="doc-card" href="architecture.html"><span>02 / ARCHITECTURE</span><strong>Architecture &amp; tech stack</strong><small>Components, data flow, the runtime surfaces, swarm &amp; peering, the desktop apps and the security model →</small></a>
          <a class="doc-card" href="api.html"><span>03 / API</span><strong>Developer API reference</strong><small>All 276 HTTP routes, the CLI, the MCP gateway, an interactive playground and the desktop bridge →</small></a>
          <a class="doc-card" href="wiki.html"><span>04 / WIKI</span><strong>Wiki &amp; concepts</strong><small>Glossary, a 47-feature capability matrix, formats and terms, big and small →</small></a>
          <a class="doc-card" href="tutorials.html"><span>05 / TUTORIALS</span><strong>Tutorials</strong><small>22 interactive, follow-along guides across the whole stack — middleware, streaming chat, tools, jobs, sweeps, production and swarm peering →</small></a>
          <a class="doc-card" href="examples.html"><span>06 / EXAMPLES</span><strong>Interactive example</strong><small>A runnable web client that connects to the engine and uses its API →</small></a>
          <a class="doc-card" href="visuals.html"><span>07 / VISUALS</span><strong>3D visualizations</strong><small>16 interactive Three.js renders of the runtime — the Rubik's Cube lattice, activation gate, slicing with its executed slice &amp; RAM object, swarm, QUIC sessions, slice exchange, swarm manager, routing, sandbox, formats, proofs and more →</small></a>
          <a class="doc-card" href="screenshots.html"><span>08 / SCREENSHOTS</span><strong>Screenshot gallery</strong><small>The shipped NEXUS Desktop plus the deprecated Studio &amp; Electron surfaces →</small></a>
          <a class="doc-card" href="status.html"><span>09 / STATUS</span><strong>Project status</strong><small>What exists in source, what still needs proof, and the next priorities →</small></a>
        </div>
      </div>
    </section>

    <section id="status-strip" class="section alt">
      <div class="wrap">
        <div class="section-head"><p class="eyebrow">CURRENT STATE · 2026-12-01</p><h2>Where the project stands</h2>
          <p>Reviewed against repository snapshot <code>ef32b84</code> (current <code>main</code>). The figures below are source-level facts, not measured production claims.</p></div>
        <div class="stat-strip">
          <div class="stat"><strong>270</strong><span>HTTP routes across the proxy (37) and native runtime (233)</span></div>
          <div class="stat"><strong>47</strong><span>feature specification documents spanning middleware, tools, the native model science and peering</span></div>
          <div class="stat"><strong>158</strong><span>planned task IDs across the NNS, NRT, CG, OGEC, NT, SWM, MPI and RCR groups</span></div>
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
              <li>Native model science: Neuro-Synaptic activation gate, DeepSeek MLA/MoE, native embeddings, vision &amp; LoRA training, big-model slicing, model growth, the omnimodal cortex and Cogentic proof orchestration</li>
              <li>Peering science: robust <code>.nxu</code> aggregation, bit-exact <code>.nxz</code> compression, STUN discovery and signed swarm adverts</li>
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

    <section id="offers" class="section">
      <div class="wrap">
        <div class="section-head"><p class="eyebrow">THE FULL STACK</p><h2>What NEXUS Engine offers — every capability, in one view</h2>
          <p>NEXUS Engine is not a single feature. It is a stack of capabilities that work together: agent
          middleware on one side, model research on the other, and a native runtime that ties them to a real
          local platform. Below is the complete surface, grouped by what it does, with a plain-English summary
          and the detail behind it. Nothing here is a promise of measured performance — every item states whether
          it is implemented in source, a contract awaiting a backend, or a research direction.</p></div>
          <div class="flow stack-visual" role="img" aria-label="The NEXUS stack from top to bottom: surface layer, middleware layer, platform layer, model layer, peering layer, desktop layer">
            <div class="flow-row stack-col">
              <div class="node done"><strong>Surface layer</strong><span>HTTP · CLI · desktop bridge · 276 routes</span></div>
              <div class="node done"><strong>Middleware layer</strong><span>tool routing · airlock · packing · provenance · cache</span></div>
              <div class="node proxy"><strong>Platform layer</strong><span>supervisor · jobs · SQLite state · retrieval · training · sweeps</span></div>
              <div class="node proxy"><strong>Model layer</strong><span>inspect · convert · quantise · native runtime · slicing · growth</span></div>
              <div class="node client"><strong>Peering layer</strong><span>STUN · adverts · capability gate · aggregation · P2P-AI</span></div>
              <div class="node client"><strong>Desktop layer</strong><span>NEXUS Desktop · 16 views · approvals · audit</span></div>
            </div>
          </div>
        <div class="grid two">
          <div class="card"><h3>Agent middleware</h3><div class="plain">In plain terms: the front door and traffic controller for AI agents.</div>
            <p>The Rust proxy (<code>nexus-proxy</code>, <code>:11435</code>) sits between an agent and its model
            upstream. It forwards Ollama/OpenAI-shaped requests while layering five middleware steps: route the
            top-k tools, archive oversized outputs, pack a stable context prefix, verify provenance, and cache
            reads while remembering failures.</p>
            <ul class="checks"><li>Ollama/OpenAI request forwarding with mock or real upstream</li><li>Five-step middleware pipeline</li><li>Strict request validation and honest refusal</li></ul></div>
          <div class="card"><h3>Tool integration (MCP)</h3><div class="plain">In plain terms: a safe way to let an agent use external tools.</div>
            <p>The <code>mcp-gateway</code> discovers, validates and pins tool schemas from external MCP servers,
            compiling them into compact ToolCards. The middleware routes queries with hybrid search (FTS5 BM25 +
            vector cosine over capability tags) and executes calls behind allow-lists and permission levels.</p>
            <ul class="checks"><li>Multi-runtime registry (npx/uvx/npm/python/docker/binary)</li><li>Bounded schema validation and redaction</li><li>readonly / write / destructive gating</li></ul></div>
          <div class="card"><h3>Context packing</h3><div class="plain">In plain terms: making the model's limited "memory" work harder.</div>
            <p>The <code>nexus-packer</code> builds a stable, six-section context prefix inside a token budget,
            carrying the working task graph and a <code>memory.recall</code> channel so the agent retains task
            state across turns without bloating every prompt.</p>
            <ul class="checks"><li>Token-budgeted six-section prefix</li><li>Task-graph and recall memory</li><li>Stable prefix for cache reuse</li></ul></div>
          <div class="card"><h3>Data Airlock</h3><div class="plain">In plain terms: a safe store for large outputs and a map of what they contain.</div>
            <p>Oversized outputs are archived by the <code>nexus-airlock</code> as SHA-256-addressed artifacts with
            a compact ~30-token structural concept map, so large content is stored and retrieved without ever
            being re-injected verbatim into a prompt.</p>
            <ul class="checks"><li>SHA-256 artifact addressing</li><li>Structural concept map</li><li>Bounded retrieval into context</li></ul></div>
          <div class="card"><h3>State &amp; task graph</h3><div class="plain">In plain terms: the engine's notepad and to-do list for the agent.</div>
            <p><code>nexus-store</code> persists sessions, the task graph, failure memory and metrics in SQLite with
            FTS5 and float32 vectors (WAL, foreign keys, parameterized queries). <code>/nexus/state/*</code> lets a
            client read and update this state over HTTP.</p>
            <ul class="checks"><li>SQLite + FTS5 + vectors, WAL</li><li>Session, task graph, failure memory</li><li>HTTP state routes</li></ul></div>
          <div class="card"><h3>Model inspection &amp; conversion</h3><div class="plain">In plain terms: reading a model's parts and repacking it for NEXUS.</div>
            <p>The Track 2 stack inspects GGUF and SafeTensors models, classifies the architecture (Dense / MoE /
            SSM), and converts them into the <code>.nexus</code> and <code>.nxm</code> containers through
            <code>nexus-ir</code> and the Ollama tooling.</p>
            <ul class="checks"><li>GGUF / SafeTensors inspection</li><li>Architecture classification</li><li><code>.nexus</code>/<code>.nxm</code> conversion</li></ul></div>
          <div class="card"><h3>Quantisation &amp; kernels</h3><div class="plain">In plain terms: compressing a model to run smaller and faster.</div>
            <p>The research path explores ternary and Q8 quantisation with CPU/SIMD kernels and fidelity studies
            in <code>research/weight-compiler</code>, plus the runtime's native forward pass that serves the
            converted models.</p>
            <ul class="checks"><li>Ternary / Q8 quantisation</li><li>CPU/SIMD kernel experiments</li><li>Fidelity research</li></ul></div>
          <div class="card"><h3>Native runtime</h3><div class="plain">In plain terms: the engine's own model-serving engine.</div>
            <p><code>nexus-runtime</code> (<code>:11436</code>) serves converted models via OpenAI/Ollama-shaped
            APIs with a native forward pass, tool-calling support, and OpenAI tool-call dialect translation. It is
            the surface every other capability builds on.</p>
            <ul class="checks"><li>OpenAI/Ollama-shaped serving</li><li>Native forward pass</li><li>OpenAI tool calling (<code>NX-P8</code>)</li></ul></div>
          <div class="card"><h3>Direct-load &amp; retrieval</h3><div class="plain">In plain terms: loading local model files directly and searching your data smartly.</div>
            <p><code>/v1/nexus/direct-load</code> (NFL-1) loads local model files (GGUF, Ollama blobs,
            <code>.safetensors</code>) without a daemon. <code>/v1/nexus/retrieval/*</code> configures and runs a
            hybrid FTS5 + vector search over your sources.</p>
            <ul class="checks"><li>Direct model loading</li><li>Hybrid FTS5 + vector search</li><li>Retrieval settings &amp; queries</li></ul></div>
          <div class="card"><h3>Supervisor &amp; jobs</h3><div class="plain">In plain terms: managing the helper processes and long-running work.</div>
            <p>The runtime supervises long-running helpers (conversion workers, backends, connectors) as separate
            processes via <code>/v1/nexus/supervisor</code>, and exposes a job-record API (<code>/v1/nexus/jobs</code>)
            so work can be submitted, tracked and cancelled without blocking a request.</p>
            <ul class="checks"><li>Helper process supervision</li><li>Async job records</li><li>Backend catalog &amp; conformance</li></ul></div>
          <div class="card"><h3>Training &amp; growth</h3><div class="plain">In plain terms: improving the model quietly in the background.</div>
            <p><code>/v1/nexus/training/passive</code> schedules background model improvement bounded by explicit
            limits, recording outcomes in <code>/v1/nexus/training/runs</code> and submitting tracked growth jobs
            (<code>/v1/nexus/jobs/grow</code>).</p>
            <ul class="checks"><li>Passive training schedule</li><li>Bounded growth policy</li><li>Training run records</li></ul></div>
          <div class="card"><h3>Sweeps &amp; answers</h3><div class="plain">In plain terms: answering a question over a whole document set, with proof of coverage.</div>
            <p><code>/v1/nexus/sweep/run</code> cuts a corpus into slices and answers a question, producing a
            coverage certificate (<code>nxcert_</code>) that records exactly how much of the corpus was processed
            before the answer was given.</p>
            <ul class="checks"><li>Corpus slicing</li><li>Coverage certificate</li><li>Honest coverage reporting</li></ul></div>
          <div class="card"><h3>Production &amp; provenance</h3><div class="plain">In plain terms: turning outputs into verifiable, governed records.</div>
            <p>The <code>/v1/nexus/production/*</code> surface turns outputs into verifiable records with provenance
            marks, integrity checks, consent tracking and EU AI Act–aligned exports.</p>
            <ul class="checks"><li>Provenance marks &amp; integrity</li><li>Consent tracking</li><li>EU AI Act export</li></ul></div>
          <div class="card"><h3>Safeguards</h3><div class="plain">In plain terms: guardrails that keep the engine within its rules.</div>
            <p>Safeguard profiles enforce consent, scope and policy boundaries, with a locked immutable core and
            policy receipts (<code>nxguard_</code>) recording the active guardrail configuration.</p>
            <ul class="checks"><li>Consent &amp; scope enforcement</li><li>Policy receipts</li><li>Locked immutable core</li></ul></div>
          <div class="card"><h3>Desktop app</h3><div class="plain">In plain terms: a full desktop control surface for everything above.</div>
            <p>NEXUS Desktop (Tauri 2 + React) is the shipped 16-view app: first-run wizard, chat, models, tools and
            approvals inbox, runtime controls, the swarm topology editor, the audit log and offline wiki/API docs.</p>
            <ul class="checks"><li>16-view Tauri 2 + React app</li><li>Approvals inbox (DR-48–DR-52)</li><li>Swarm graph &amp; audit log</li></ul></div>
          <div class="card"><h3>Swarm &amp; STUN peering</h3><div class="plain">In plain terms: letting NEXUS machines find each other and share model slices.</div>
            <p>The <code>nexus-swarm</code> crate implements NEXUS's own RFC 8489 STUN stack, node identity, signed
            adverts and a capability gate, so nodes can discover each other and share slices across a swarm on
            NEXUS's own network stack.</p>
            <ul class="checks"><li>Self-contained STUN stack</li><li>Signed, replay-protected adverts</li><li>Opt-in capability gate</li></ul></div>
          <div class="card"><h3>P2P-AI backend</h3><div class="plain">In plain terms: safely serving a P2P-AI node as a model backend.</div>
            <p>The opt-in <code>nexus-p2p-profile</code> gate makes a NEXUS service a model backend for a P2P-AI
            node: bearer-token auth, fresh per-call session ids, deny-by-default routes and body/token caps, keeping
            each caller's data apart.</p>
            <ul class="checks"><li>Bearer-token auth</li><li>Fresh session ids</li><li>Deny-by-default + caps</li></ul></div>
          <div class="card"><h3>Developer CLI &amp; API</h3><div class="plain">In plain terms: scriptable control of the whole engine.</div>
            <p>13 <code>nexus-cli</code> commands inspect state, register tools, route queries and run benchmarks,
            alongside the 276-route HTTP API and its interactive playground — the scriptable surface for everything
            above.</p>
            <ul class="checks"><li>13 CLI commands</li><li>276 HTTP routes</li><li>Interactive playground</li></ul></div>
        </div>
        <p class="section-note">Every capability above is documented in depth across the architecture, wiki, API reference and tutorials. Items marked as research directions are not yet measured — see the <a class="link" href="status.html">status ledger</a> for the honest, evidence-tagged breakdown.</p>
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
          <a class="doc-card" href="wiki.html"><span>04 / WIKI</span><strong>Wiki &amp; concepts</strong><small>Glossary, capability matrix, config reference and terms →</small></a>
          <a class="doc-card" href="tutorials.html"><span>05 / TUTORIALS</span><strong>Tutorials</strong><small>Step-by-step guides →</small></a>
          <a class="doc-card" href="examples.html"><span>06 / EXAMPLES</span><strong>Interactive example</strong><small>Runnable web client + source →</small></a>
          <a class="doc-card" href="status.html"><span>07 / STATUS</span><strong>Project status</strong><small>Evidence and next priorities →</small></a>
          <a class="doc-card" href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/PROJECT.md" rel="noopener"><span>07 / REPO</span><strong>Feature ledger</strong><small>F-01..F-38 in the repository →</small></a>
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
    [("47 feature specs", ""), ("276 routes", "subtle"), ("158 task IDs", "subtle"), ("2 tracks + unified plan", "subtle")]) + """
    <section class="section">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="Whitepaper contents"><h4>Contents</h4><ul>
          <li><a href="#scope">Scope &amp; vision</a></li>
          <li><a href="#track1">Track 1: agent middleware</a></li>
          <li><a href="#track2">Track 2: model research</a></li>
          <li><a href="#unx">The unified .nxm plan</a></li>
          <li><a href="#fourth">Fourth mode &amp; swarms</a></li>
          <li><a href="#desktop">Desktop &amp; interfaces</a></li>
          <li><a href="#capmap">The complete capability map</a></li>
          <li><a href="#formulas">Key formulas at a glance</a></li>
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

          <h2 id="capmap">The complete capability map</h2>
          <p class="lead">The sections above explain each track on its own. This map ties the whole project together:
          every capability the engine offers today, grouped into the layers a developer actually interacts with,
          from the HTTP surface a web app calls down to the native model path underneath. It is deliberately
          exhaustive — the point is full-stack coverage, not a summary. Each entry states plainly what it is, what
          it does, and where it lives. For an interactive 3D view of the runtime underneath these layers, see the
          <a class="link" href="visuals.html">3D visualizations</a>.</p>
          <div class="callout tip"><div><h3>How to read this map</h3>
            <p>The layers run top to bottom: a web app or agent talks HTTP to the <strong>surface layer</strong>; the
            <strong>middleware layer</strong> shapes and governs each request; the <strong>platform layer</strong> runs
            long-lived work and stores state; the <strong>model layer</strong> inspects, converts and serves models;
            and the <strong>peering layer</strong> lets separate machines share the work. Read across a row to see how
            one capability touches several layers, and read down a column to see one layer's full surface.</p></div></div>

          <h3>1 · The surface layer — what a client actually calls</h3>
          <p>This is the HTTP surface documented in the <a class="link" href="api.html">API reference</a>: 276 routes
          (37 on the proxy, 239 on the runtime) plus the CLI and the desktop bridge. Everything a web app, script or
          desktop tool touches lives here.</p>
          <ul>
            <li><strong>Ollama/OpenAI-shaped endpoints</strong> — <code>/api/chat</code>, <code>/api/generate</code>,
              <code>/api/embed</code>, <code>/v1/chat/completions</code>, <code>/v1/models</code>. The proxy forwards
              these to a real or mock upstream; the runtime serves them natively. This is the single most common
              entry point for any client.</li>
            <li><strong>Agent state routes</strong> — <code>/nexus/state/*</code> for session, task graph, memory and
              metrics. A client reads and updates the engine's working state here.</li>
            <li><strong>Tool routes</strong> — <code>/nexus/tools</code> (list), <code>/nexus/tools/route</code>
              (hybrid search) and <code>/nexus/tools/execute</code> (gated execution).</li>
            <li><strong>Config &amp; tuning</strong> — <code>/nexus/config</code> for live middleware settings, and
              device-tuning preflight routes for honest feasibility verdicts.</li>
            <li><strong>Media, safeguards &amp; production</strong> — per-modality contracts, consent and provenance
              records, and the governed production/export surface.</li>
            <li><strong>The developer CLI</strong> — 13 commands that wrap the same routes for scripts and terminals,
              plus the interactive playground for exploring any route live.</li>
          </ul>

          <h3>2 · The middleware layer — what shapes and governs each request</h3>
          <p>The proxy does not just forward. As a request passes through, five middleware steps run in order, and
          they are the reason the engine is more than a thin proxy.</p>
          <ul>
            <li><strong>Tool routing</strong> — hybrid FTS5 BM25 + vector cosine search over capability tags injects
              the top 1–5 ToolCards into context, often cutting token use by ~90% versus listing every tool.</li>
            <li><strong>Data Airlock</strong> — outputs over ~250 tokens are archived losslessly as SHA-256
              artifacts with a ~30-token structural concept map, so large content never bloats the prompt.</li>
            <li><strong>Context packing</strong> — a token-budgeted, deterministic six-section prefix with a
              <code>memory.recall</code> channel and virtual tools (capability.find, artifact.query, memory.recall,
              task.update).</li>
            <li><strong>Provenance &amp; task graph</strong> — calls are validated, linked into the task graph, and
              unproven facts are rejected rather than passed through.</li>
            <li><strong>Cache &amp; failure memory</strong> — exact and semantic caching for readonly tools,
              idempotency for writes, and failure blocking so known-bad calls are not repeated.</li>
          </ul>
          <p>Every step is governed by the security model: schema validation, server/tool allow-lists, permission
          levels, rate limits and secret redaction — never a free pass for a request.</p>

          <h3>3 · The platform layer — long-lived work and state</h3>
          <p>Below the per-request middleware sits the platform that keeps the engine running over time.</p>
          <ul>
            <li><strong>Supervisor</strong> — starts, watches, stops and sweeps long-running helper processes
              (conversion workers, backends, connectors) as separate processes, exposed via <code>/v1/nexus/supervisor</code>.</li>
            <li><strong>Job records</strong> — conversion, growth and sweep work is submitted as tracked jobs
              (<code>/v1/nexus/jobs</code>) that can be listed, polled, cancelled and resumed without blocking.</li>
            <li><strong>SQLite state store</strong> — the transactional backbone: artifacts, memories, the task
              graph, tool cards, FTS5 and vectors, all with WAL and parameterized queries.</li>
            <li><strong>Retrieval</strong> — hybrid FTS5 + vector search configured and resolved over your sources,
              with settings and query routes.</li>
            <li><strong>Direct-load (NFL-1)</strong> — loads local model files (GGUF, Ollama blobs,
              <code>.safetensors</code>) directly, without a daemon.</li>
            <li><strong>Passive training</strong> — schedules background model improvement bounded by explicit
              limits, logging outcomes to the training-runs record.</li>
            <li><strong>Sweeps</strong> — cuts a corpus into slices and answers a question with a coverage
              certificate, so an answer is always grounded in enumerated, provable coverage.</li>
          </ul>

          <h3>4 · The model layer — inspect, convert, quantise, serve</h3>
          <p>The Track 2 model path is decoupled from the middleware and runs on its own native stack.</p>
          <ul>
            <li><strong>Inspection</strong> — zero-copy GGUF and SafeTensors header reads; architecture
              classification into Dense / MoE / SSM; rule-pack fingerprints and schema-validated Tag Records.</li>
            <li><strong>Conversion</strong> — the <code>.nexus</code> and <code>.nxm</code> containers (64B-aligned
              memmap2, grouped ternary/SSM kernels) produced by the compiler tooling.</li>
            <li><strong>Quantisation</strong> — ternary (1.58-bit Absmean) and Q8 pipelines with SVD analysis and
              fidelity studies in the Python research path.</li>
            <li><strong>Native runtime</strong> — the <code>nexus-runtime</code> serves converted models via
              OpenAI/Ollama-shaped APIs with a native forward pass, OpenAI tool calling, and speculative decoding.</li>
            <li><strong>Device tuning</strong> — the N9/M9 analytic roofline preflight evaluates 16 (mode, tier)
              candidates and rejects oversized targets with an honest <code>NOT_FEASIBLE_ON_THIS_PROFILE</code>.</li>
          </ul>

          <h3>5 · The peering layer — machines that find each other</h3>
          <p>The newest layer lets separate NEXUS machines form a swarm and share the work, on the engine's own
          network stack.</p>
          <ul>
            <li><strong>STUN discovery</strong> — the self-contained RFC 8489 STUN stack (<code>nexus-swarm</code>)
              learns each node's public address through NAT, with a client, responder and address classifier.</li>
            <li><strong>Node identity</strong> — each installation holds its own Ed25519 swarm key, separate from
              every other NEXUS or P2P-AI key.</li>
            <li><strong>Signed adverts</strong> — short-lived, replay-protected, domain-separated
              (<code>NEXUS-SWARM-V1</code>) adverts listing what each node offers.</li>
            <li><strong>Capability gate</strong> — an opt-in, re-checked switch set (share.slices, run.engine.*,
              train.lora.slice, and more) with <code>Trusted</code>/<code>All</code> peer scopes.</li>
            <li><strong>P2P-AI backend</strong> — the opt-in <code>nexus-p2p-profile</code> gate that makes a service
              a bearer-token-authenticated, deny-by-default model backend for a P2P-AI node, with fresh per-call
              session ids and body/token caps.</li>
            <li><strong>Flow traces &amp; tool calling</strong> — OpenAI tool calling on the runtime, deterministic
              flow orchestration, read-only multi-copy trace viewing, and exact speculative draft-verify decoding.</li>
          </ul>

          <h3>6 · The desktop layer — the human control surface</h3>
          <p>NEXUS Desktop (Tauri 2 + React) is the shipped interface that brings all of the above to a person. It
          starts and watches the proxy, runtime and MCP gateway, exposes 16 views (Home, Chat, Models, Tools,
          Runtime, Swarm, Activity, API, Connections, Memory, Workflows, Router, FourthMode, Research, Help,
          Settings, Setup), runs a first-run wizard, and gates the 15 sensitive actions behind an approvals
          inbox. The deprecated Studio and Electron shells are preserved for reference but are not shipped.</p>

          <div class="callout"><div><h3>What this map is not</h3>
            <p>It is a source-level capability map, not a measured-performance claim. Some entries are implemented
            code, some are contracts awaiting an isolated backend or hardware, and some are research directions.
            The <a class="link" href="status.html">status ledger</a> labels every capability with its evidence
            level so you never mistake a code path for a proven outcome.</p></div></div>

          <h2 id="formulas">Key formulas at a glance</h2>
          <p>The capability map above names the techniques; this is the mathematics behind the most important of
          them, collected for reference. Each formula is implemented in the tree and gated in CI; where a technique
          is a research direction the entry says so.</p>
          <div class="grid two">
            <div class="card"><h3>Ternary quantisation</h3>
              <p>Weights collapse to a ternary set scaled by the block's absolute mean:</p>
              <pre><code>q(w) = clamp(round(w / α), {-1, 0, +1}) · α,   α = mean(|W|)</code></pre>
              <p>1.58 bits per weight; zero-skipping kernels skip the stored zeros.</p></div>
            <div class="card"><h3>Hybrid routing score</h3>
              <p>A ToolCard's score is BM25 keyword relevance plus cosine similarity of its capability vector:</p>
              <pre><code>score = BM25(q, D) + cos(q̂, c)
cos(a, b) = a·b / (|a| · |b|)</code></pre>
              <p>The top 1–5 cards are injected, often cutting tokens ~90%.</p></div>
            <div class="card"><h3>LoRA adaptation</h3>
              <p>A low-rank correction added to a frozen weight matrix:</p>
              <pre><code>W' = W + scale · (α / r) · B · A
A ∈ ℝ^(r×k),  B ∈ ℝ^(v×r)</code></pre>
              <p>Only <em>A</em> and <em>B</em> are trained; removing the adapter restores <em>W</em> exactly.</p></div>
            <div class="card"><h3>Speculative decoding acceptance</h3>
              <p>A draft token is accepted with probability that preserves the exact target distribution:</p>
              <pre><code>accept  = min(1, p_target / p_draft)
residual = (p_target − p_draft)₊</code></pre>
              <p>Rejected tokens are resampled from the residual, so no quality is lost.</p></div>
            <div class="card"><h3>Model merging</h3>
              <p>Four blending methods for same-architecture weights:</p>
              <pre><code>linear : w₁·W₁ + w₂·W₂
slerp  : spherical interpolation
ties   : sign-weighted, renormalised
dare   : drop + rescale survivors</code></pre>
              <p>TIES and DARE take a base as a third input.</p></div>
            <div class="card"><h3>Robust aggregation</h3>
              <p>Per-target clipping to the median norm and cosine trust weighting:</p>
              <pre><code>clip(x) = x · min(1, median_norm / |x|)
trust = max(0, cos(own_dir, reference_dir))</code></pre>
              <p>A minority of bad updates cannot pull the merged result far.</p></div>
            <div class="card"><h3>STUN mapped address</h3>
              <p>The server echoes the observed address XORed with the transaction id:</p>
              <pre><code>mapped = attribute_value XOR transaction_id</code></pre>
              <p>The client recovers its public address from the XOR-MAPPED-ADDRESS attribute.</p></div>
            <div class="card"><h3>Activation gate</h3>
              <p>Threshold firing keeps an activation only above the energy threshold; widening sums scaled FFNs:</p>
              <pre><code>keep_i = |h_i| &gt; τ
wide FFN(x) = Σ_s w_s · FFN_s(x)</code></pre>
              <p>Block-sparse kernels read only the kept blocks.</p></div>
          </div>
          <p class="section-note">These are the equations the engine implements. The full derivations, trade-offs and
          measured numbers are in the <a class="link" href="architecture.html#science">architecture's science section</a>.</p>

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
          <li><a href="#runtime-surfaces">Runtime surfaces</a></li>
          <li><a href="#swarm">Swarm &amp; peering</a></li>
          <li><a href="#science">The native model science</a></li>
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

          <h2 id="runtime-surfaces">The runtime's extended surfaces</h2>
          <p>Beyond model serving, the native runtime (<code>:11436</code>) carries a set of operational
          surfaces that make it a complete local AI platform rather than a single inference endpoint. Each is a
          plain HTTP route on the loopback, and each is documented in the <a class="link" href="api.html">API
          reference</a>:</p>
          <div class="grid two">
            <div class="card"><h3>Supervisor &amp; helper backends</h3>
              <p>The runtime does not run everything in one process. It supervises long-running helpers (conversion
              workers, backends, connectors) as separate processes and exposes <code>/v1/nexus/supervisor</code>
              to list, start, stop and sweep them. The backend protocol and <code>/v1/nexus/backends/*</code>
              catalog describe how helpers are installed and checked for conformance.</p></div>
            <div class="card"><h3>Direct load &amp; retrieval</h3>
              <p><code>/v1/nexus/direct-load</code> (<code>NFL-1</code>) lets the engine load local model files
              directly — GGUF from LM Studio, Ollama blobs, <code>.safetensors</code> — without a daemon.
              <code>/v1/nexus/retrieval/*</code> configures and resolves a hybrid search that blends FTS5 keyword
              matching with vector similarity.</p></div>
            <div class="card"><h3>Passive training &amp; growth</h3>
              <p><code>/v1/nexus/training/passive</code> schedules background model improvement and records the
              last outcomes in <code>/v1/nexus/training/runs</code>. Growth is bounded by explicit limits and can
              be submitted as a tracked job (<code>/v1/nexus/jobs/grow</code>) rather than a blocking call.</p></div>
            <div class="card"><h3>Sweeps &amp; production</h3>
              <p><code>/v1/nexus/sweep/run</code> cuts a corpus into slices and answers a question with a coverage
              certificate. The production surface (<code>/v1/nexus/production/*</code>) turns outputs into
              verifiable records with provenance marks, integrity checks and EU AI Act–aligned exports.</p></div>
          </div>
          <p class="section-note">All of these are implemented in source and gated in CI. Where a surface depends on
          a real backend, isolated worker or measured run, the route refuses honestly with a named reason rather
          than pretending to serve it.</p>

          <h2 id="swarm">Swarm &amp; peering (<code>nexus-swarm</code>, <code>nexus-p2p-profile</code>)</h2>
          <p>The newest capability in the tree is a self-contained peering layer that lets NEXUS nodes find each
          automatically and share model slices across a swarm — all on NEXUS's <strong>own</strong> network stack,
          deliberately separate from the P2P-AI network. It is built across two crates and three task groups
          (<code>SWM-1</code>, <code>SWM-3</code>, <code>SWM-15</code>).</p>
          <div class="callout tip"><div><h3>In plain terms</h3>
            <p>A <strong>swarm</strong> is a group of NEXUS machines that have found each other and agreed to share
            work. Think of it like several people at a meeting: each brings something (a model, a slice of a model,
            the ability to run part of it), they advertise what they can offer, and only those who opt in take part.
            <strong>STUN</strong> is the mechanism that lets a machine behind a home router discover its own public
            address — the same trick video calls use to figure out how to reach each other through NAT. NEXUS built
            its own STUN stack rather than depending on anyone else's, so the swarm is fully self-contained and
            the keys and signing are NEXUS-owned.</p></div></div>
          <div class="flow" role="img" aria-label="Swarm peering flow from STUN discovery through signed adverts to capability-gated sharing">
            <div class="flow-row">
              <div class="node client"><strong>STUN discovery</strong><span>learn public address</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node proxy"><strong>signed advert</strong><span>what I offer</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>AdvertBook</strong><span>replay-protected</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>capability gate</strong><span>opt-in, re-checked</span></div>
            </div>
          </div>
          <div class="grid two">
            <div class="card"><h3>The STUN stack (<code>SWM-1</code>)</h3>
              <p>The <code>nexus-swarm</code> crate implements NEXUS's own RFC 8489 STUN stack from scratch:</p>
              <ul class="checks">
                <li><code>stun</code> — the Binding message codec (XOR-MAPPED-ADDRESS, MAPPED-ADDRESS, ERROR-CODE, SOFTWARE, FINGERPRINT)</li>
                <li><code>client</code> — learns this node's public address and port, and classifies the NAT mapping from two servers (same mapping = hole-punchable; different = needs a relay)</li>
                <li><code>responder</code> — answers Binding requests, for peers or as a public NEXUS STUN server</li>
                <li><code>addr</code> — public / reserved / private address classification used everywhere</li>
                <li><code>servers</code> — the default NEXUS STUN server list</li>
              </ul>
              <p>The client sends from the same socket that will later carry hole punching and QUIC, so the mapping
              it learns is the one peers will actually use. Every datagram is treated as untrusted internet input:
              lengths and counts are enforced before allocation, and the responder never echoes more than the
              request plus one address attribute.</p></div>
            <div class="card"><h3>Identity &amp; signed adverts (<code>SWM-3</code>, <code>SWM-15</code>)</h3>
              <p>Each installation gets its own <strong>Ed25519 swarm key</strong> (separate from every other NEXUS
              or P2P-AI key). Nodes publish <strong>signed adverts</strong> listing their addresses and, per model
              swarm, the capabilities they offer. Adverts are short-lived (≤ 600 s), replay-protected by a
              per-key counter, and domain-separated (<code>NEXUS-SWARM-V1</code>) so P2P-AI and <code>.nxu</code>
              signatures cannot verify them.</p>
              <p>The closed capability set covers <code>share.slices</code>, <code>share.nxn</code>,
              <code>share.nxu</code>, <code>run.engine.*</code>, <code>run.direct</code>, <code>run.cube.stage</code>,
              <code>run.nnsr.stage</code>, <code>run.ogec.*</code>, <code>train.lora.slice</code> and
              <code>train.aggregate</code> — each with an explicit opt-in switch and a peer scope of
              <code>Trusted</code> or <code>All</code>.</p></div>
            <div class="card"><h3>The capability gate</h3>
              <p>A node advertises only what its switches allow, and <strong>every request is re-checked on
              arrival</strong> — so a stale advert grants nothing. The <code>Trusted</code> scope lets only known
              peers use the node; <code>All</code> lets any authenticated peer use it for inference or training
              (with the caveat that they can see the prompts or data they compute on). Nothing is wired into
              <code>serve</code>, the CLI or the desktop yet, so a default install sends no outbound traffic.</p>
              <p>Peer authentication and encryption (QUIC + TLS 1.3) arrive in later tasks (<code>SWM-6</code>);
              STUN itself is unauthenticated by design, and NEXUS only trusts a STUN answer as "this is what the
              server saw".</p></div>
            <div class="card"><h3>Settings, consent &amp; the kill switch (SWM-5)</h3>
              <p>The swarm's configuration lives in <code>swarm.json</code>, read at every command and request
              so changes apply without a restart. It holds <strong>master switch</strong>,
              <strong>consent_version</strong>, <strong>lan_listen</strong>, <strong>seed</strong>,
              <strong>share_nxn</strong>, <strong>share_nxu</strong>, <strong>inference</strong> and
              <strong>training</strong> (each with an <code>enabled</code> switch and a <code>peers</code> scope of
              <code>trusted</code> or <code>all</code>), <strong>stun_servers</strong>, <strong>rendezvous</strong>,
              <strong>trusted_peers</strong>, <code>port</code>, <code>max_disk_mb</code> and
              <code>max_upload_kbps</code>. Every switch is <strong>off until the user accepts the current consent
              text</strong>, and a file that is malformed, over 64 KiB, or has an unknown key fails closed — the
              swarm is treated as off. Writes are atomic (temp file, then rename), and no key holds a secret.</p>
              <p>The <strong>kill switch</strong> — <code>nexus-runtime swarm kill</code> or
              <code>POST /v1/nexus/swarm/kill</code> — stops swarm activity in the running process at once and
              saves <code>enabled: false</code>; if the file cannot be written the in-process stop still holds
              (fail safe). Turning the swarm on again with consent releases it. Consent and switch changes are
              recorded as security events.</p>
              <p class="plain"><strong>In plain terms:</strong> the swarm has a master switch that is off until you
              explicitly accept a consent notice, and a big red button that instantly stops all swarm activity in
              this process and locks it off — even if the settings file can't be saved. The dangerous option
              (letting <em>any</em> peer compute for you, rather than only ones you've trust-added) stays off by
              default and is never turned on by an update.</p></div>
            <div class="card"><h3>Peer sessions — QUIC + TLS 1.3 (SWM-6)</h3>
              <p>Real peer networking is now implemented. <strong>SWM-6</strong> runs <strong>QUIC with TLS 1.3</strong>
              (quinn + rustls, ring provider) on the socket the STUN client used. There are <strong>no certificates
              and no authority</strong>: both ends authenticate with their swarm <strong>node keys as raw public
              keys</strong> (RFC 7250). The dialer pins the key from the peer's signed advert; the listener learns the
              caller's node id from the handshake and can restrict to trusted peers. Request/response messages ride
              bidirectional streams; every message is compressed (DEFLATE, only when smaller) then encrypted by the
              session, with inflate capped at the declared size.</p>
              <p><strong>Hole punching</strong> works because both peers race dials to every candidate address of the
              other at once — when both do it simultaneously, each side's packets open its own NAT mapping and the
              QUIC session establishes through the punched path.</p></div>
            <div class="card"><h3>Discovery — LAN, rendezvous &amp; the directory (SWM-7)</h3>
              <p><strong>SWM-7</strong> adds discovery. <strong>LAN discovery</strong> runs over multicast
              (<code>239.255.78.83:37478</code>, TTL 1): listening is on by default (receive only), announcing a signed
              advert every 30 s only after consent. A <strong>PeerTable</strong> holds verified adverts (signature,
              time window, replay per node, capped). A <strong>Directory</strong> answers <code>lookup</code> (peer
              exchange, any node) and, on a rendezvous, <code>register</code> — a node may register only its own
              advert, and the answer reports the address the rendezvous saw (a public-address hint). A
              <code>SeqCounter</code> keeps advert numbers increasing across restarts, and
              <code>serve_node_session</code> routes one session's requests to the slice server and the directory.</p></div>
            <div class="card"><h3>Slice exchange — verified, resumable downloads (SWM-8)</h3>
              <p><strong>SWM-8</strong> turns the swarm into a real model-sharing network. A peer holding a complete
              (or partly downloaded) model becomes a <strong>SliceServer</strong>; a <strong>Download</strong> fetches
              the missing slices <strong>rarest-first, from several peers at once</strong> — each slice from one peer,
              hashed as it arrives, into a private <code>.nexus-swarm-partial/&lt;swarm id&gt;/</code> folder.
              Progress <strong>survives restarts</strong>; when every slice is held, each file is hashed in full and
              only then moved to its final name (never overwriting). A peer whose slice does not match is
              <strong>banned for the run</strong> and its slices go to other peers, and a manifest is accepted only if
              it hashes to the swarm id the user asked for. The <code>manifest / have / chunk</code> requests run over
              a QUIC session, with the switches checked on every request and upload capped by
              <code>max_upload_kbps</code>.</p>
              <p class="plain"><strong>In plain terms:</strong> several friends each hold different pages of a huge
              book. You ask each for the pages they have that nobody else has, take each page from one person, and
              check it's genuine as it arrives. A wrong page means you stop using that person for this round and get
              the page elsewhere. You can stop and restart without losing what you've collected.</p></div>
            <div class="card"><h3>The swarm manager — one service, everything wired (SWM-9)</h3>
              <p><strong>SWM-9</strong> is the piece that makes the swarm actually run. The
              <code>SwarmManager</code> (<code>nexus_swarm::manager</code>) runs the whole stack as one service,
              owned by <code>nexus-runtime serve</code> and reconciled with <code>swarm.json</code>: it opens one
              UDP socket for STUN and QUIC, listens and announces on the LAN every 30 s, registers with and looks
              up rendezvous servers, runs the slice server and directory, and starts only when
              <code>enabled</code> + consent are on and the kill switch is released. <code>serve</code> joins the
              swarm of every <code>*.gguf</code> in the models folder (split sets by their first file), building
              the manifest with the <code>SWM-4</code> builder and one swarm-wide slice size
              (<code>SWARM_SLICE_BYTES</code>, 64 MiB) — so every node holding the same files derives the same swarm
              id — cached in <code>swarm/manifests/</code> and rescanned every minute. It <strong>leaves</strong> the
              swarm of a model whose file disappears, pins each rendezvous entry's key
              (<code>&lt;node id&gt;@host:port</code>), dials LAN peers on private addresses but rendezvous/peer-learned
              peers only on public ones, and bans a peer for the manager's life after three bad slices.
              <code>max_disk_mb</code> now counts every model the manager downloads in a run.</p>
              <pre class="code"><code>serve → owns one SwarmManager → reconcile with swarm.json every 60 s + on change
models/*.gguf → manifest (cached) → share = join swarm, seed
POST /v1/nexus/swarm/fetch → rendezvous lookup → dial ≤ 8 peers → Download (disk-capped) → share
kill switch → abort tasks, close endpoint, drop manager</code></pre>
              <p class="plain"><strong>In plain terms:</strong> this is the "on" button wired up. Instead of you
              having to run several commands and remember which peers to talk to, the server watches your models
              folder, finds other NEXUS machines (on the LAN or through a rendezvous), keeps the secure
              connections and downloads going, checks every piece as it lands, and stops the whole thing
              instantly the moment you flip the kill switch.</p></div>
            <div class="card"><h3>The P2P-AI profile (<code>nexus-p2p-profile</code>)</h3>
              <p>A separate, opt-in switch (<code>--profile p2p-ai</code>) turns a NEXUS service into a
              <strong>model backend for a P2P-AI node</strong>. Remote callers reach the service through the node,
              so the profile keeps their data apart: every chat body gets a fresh 128-bit server-made
              <code>session_id</code>, tool routes answer 404 (tools run on the node, not here), and a bearer token
              (read from a file, never the command line) is required on every route except <code>/health</code>.</p>
              <p>It also verifies a P2P-AI gateway's signed discovery advert (<code>P2PAD-V1</code>), accepting the
              optional <code>offers</code> and <code>tls_pin_sha256</code> fields in exactly their documented shapes
              and refusing anything else. Off by default, it changes nothing when disabled.</p></div>
          </div>
          <p class="section-note">The swarm is implemented through <strong>SWM-1–SWM-9</strong>: the STUN stack, signed
          adverts and capability gate (SWM-1/3/4), settings, consent and the kill switch (SWM-5), QUIC + TLS 1.3
          sessions and hole punching (SWM-6), LAN/rendezvous discovery (SWM-7), verified, resumable slice
          exchange (SWM-8) and the <strong>swarm manager</strong> (SWM-9) that runs all of it as one service inside
          <code>serve</code> — all gated in CI (loopback STUN tests, advert vectors, QUIC handshake tests, manager
          labs). The manager joins the swarm of every GGUF model in the models folder, rescans each minute,
          reconciles with <code>swarm.json</code> after every change, and stops at once on the kill switch — so a
          default install still sends nothing until consent is accepted. See the
          <a class="link" href="status.html">status ledger</a> and the
          <a class="link" href="visuals.html">3D visualizations</a>.</p>

          <h2 id="science">The native model science &amp; algorithms</h2>
          <p>The capabilities above are the surfaces. This section is the <strong>science underneath them</strong>:
          the actual algorithms, the mathematics, and what was measured. NEXUS is a research project, so the
          engine implements real techniques — ternary sparsity, multi-head latent attention, low-rank adaptation,
          model merging, growth, slice-swept execution — and documents the trade-offs honestly rather than
          summarising them away. Every formula here corresponds to code in the tree; where a number is a measured
          result it is labelled as such, and where a technique is planned but not yet measured it is labelled that
          way too.</p>
          <div class="callout tip"><div><h3>In plain terms</h3>
            <p>Think of the engine as a workshop where each tool has a real, documented reason for existing and a
            real calculation behind it. This section is the workshop manual: it shows the actual math — how a
            neural layer is made sparse, how two models are blended, how a model grows larger, how attention
            compresses — so you can understand <em>why</em> each capability behaves the way it does, not just that
            it exists.</p></div></div>

          <h3 id="science-nns">The Neuro-Synaptic activation gate</h3>
          <p>The <strong>Neuro-Synaptic runtime</strong> (task group <code>NNS-*</code>) makes the dense feed-forward
          block do less work. After a block computes its SwiGLU / GeGLU intermediate activation
          <em>h</em>, the gate drops the weakest parts of it before the down projection, so the next matmul touches
          fewer values. Two mechanisms from the design document drive this:</p>
          <ul>
            <li><strong>Threshold firing</strong> — an element <em>h_i</em> is kept only if its energy exceeds a
              threshold <em>τ</em>: <code>keep_i = |h_i| &gt; τ</code>. Elements below <em>τ</em> are zeroed, so the
              down projection multiplies only the kept rows.</li>
            <li><strong>Lateral inhibition</strong> — within a group, a strong activation suppresses its weaker
              neighbours, sharpening the surviving signal so the dropped mass carries the least information.</li>
          </ul>
          <p>The gate has two forms. The <strong>block-structured</strong> form selects 32-wide blocks (a whole
          block is kept or zeroed), and the <strong>element-level</strong> form (<code>NNS-1b</code>, modes
          <code>sdown</code> and <code>sffn</code>) zeros the smallest individual elements. An <strong>energy
          histogram</strong> profiler measures how sparse a real model's activations actually are, so the threshold
          is chosen from measurement rather than guessed. Block-sparse kernels (Q8_0, Q4_0, F16, F32) read only
          the listed active blocks, so the savings are real in the matmul, not just in the mask.</p>
          <div class="flow" role="img" aria-label="Neuro-Synaptic gate flow: gate and up projections through SwiGLU, then profile, gate mode, block mask, down projection">
            <div class="flow-row">
              <div class="node client"><strong>gate_proj, up_proj</strong><span>dense input</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node proxy"><strong>SwiGLU/GeGLU</strong><span>intermediate h</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>profile</strong><span>energy histogram</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>gate</strong><span>threshold/block-mask</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>block-sparse down</strong><span>only active blocks</span></div>
            </div>
          </div>
          <p><strong>Measured (implemented, measured on Phi-4-mini):</strong> the element-level form with input-major
          weight copies makes gated projections close to <strong>2× faster</strong> and whole tokens
          <strong>8–15% faster</strong>, at a perplexity cost of <strong>7–15%</strong>. It is therefore an
          <strong>opt-in trade-off</strong>, off by default, until per-layer calibration (<code>NNS-1c</code>) lands.
          The gate's calibration and the suggested level are recorded in a signed <code>.nxn</code> sidecar (see
          below) — it <em>suggests</em> but never forces the gate on.</p>
          <div class="callout"><div><h3>Status</h3>
            <p>Implemented in source (<code>crates/nexus-runtime/src/neuro_gate.rs</code>,
            <code>crates/nexus-ternary-kernels/src/block_sparse.rs</code>) with the numbers above measured on
            Phi-4-mini. The <code>.nxn</code> profile format is implemented; per-layer calibration automation is
            the next step. <strong>NNS-2 / NNS-3</strong> have also run predictive-coding gate measurements on real
            models — <strong>Qwen3-Coder-30B-A3B</strong> and <strong>gpt-oss-20b</strong> — on the owner's PC,
            extending the measured result beyond the Phi-4-mini reference.</p>
            <p><strong>NNS-3 long-text expert mass</strong> measures the gate on <strong>1,024 WikiText-2 tokens</strong>
            (via the <code>fetch-wikitext-eval</code> command, <code>NEXUS_NNS_EVAL_FILE</code>, mass-only rows): on
            Granite 4.0 H Tiny, <code>mass=0.8</code> cost only <strong>+2.6% perplexity</strong> while running
            <strong>12% faster</strong>. The sparse copies of all projections are capped at <strong>6 GiB per
            engine</strong> (CWE-400); projections past the cap fall back to the dense kernel on the sparsified input
            — same output, no speed-up. <strong>NNS-13</strong> exposes the gate over HTTP:
            <code>GET /v1/nexus/neuro</code> reads every loaded model's gate mode, expert mass, <code>.nxn</code>
            profile summary and sparse-copy bytes, and <code>POST /v1/nexus/neuro/set</code> (management token)
            changes one model's gate and expert mass at runtime — mirrored in a new <strong>desktop Speed
            tab</strong> (Runtime → Speed) with a native confirmation on write.</p></div></div>

          <h3 id="science-deepseek">Native DeepSeek: multi-head latent attention &amp; MoE</h3>
          <p>NEXUS runs the <strong>DeepSeek-V2 family natively</strong> (task <code>NRT-3</code>): DeepSeek-Coder-V2-Lite
          and DeepSeek-V2-Lite (16B, 2.4B active), with the same code path covering the full DeepSeek-V2 (236B)
          and the DeepSeek-V3 / R1 671B layout. Two techniques make this possible:</p>
          <ul>
            <li><strong>Multi-head latent attention (MLA)</strong> — instead of storing a separate key and value
              projection per head, DeepSeek compresses the KV pair into a single low-rank latent vector
              <em>c_t = W_kc · k_t</em> (and analogously for values), shared across heads. Attention then operates
              on this compressed latent, drastically cutting the KV cache that grows with sequence length. The
              runtime reconstructs the full per-head keys and values from the latent on the fly.</li>
            <li><strong>Mixture-of-Experts (MoE)</strong> — each layer's FFN is replaced by <em>E</em> expert
              networks plus a router that selects the top-<em>k</em> experts per token. Only the routed experts
              compute, so a 671B-parameter model activates only ~2.4B–37B per token.</li>
          </ul>
          <p>Before this, the converter mapped no DeepSeek attention tensor and DeepSeek <code>.nxm</code> files
          could be built and fused but never generate text inside NEXUS. Running them in llama.cpp or Ollama does
          not count. The DeepSeek-MLA layout adapter (see big-model slicing) also rebuilds the older
          <code>attn_kv_b</code> layout exactly from the newer <code>attn_k_b</code> + <code>attn_v_b</code>, so two
          DeepSeek models of one architecture can be fused even when their GGUF layouts differ.</p>
          <div class="callout"><div><h3>Status</h3>
            <p>Implemented in source. The other <code>NRT-3</code> families (LFM2, Gemma 4 E-series and MoE,
            Qwen3.5) and DeepSeek LoRA training are the next steps.</p></div></div>

          <h3 id="science-native-family">Native embeddings, vision &amp; training</h3>
          <p>The native engine runs real specialised models, not just chat:</p>
          <ul>
            <li><strong>Embeddings (<code>NRT-2</code>)</strong> — <code>/v1/embeddings</code> and Ollama
              <code>/api/embed</code> run EmbeddingGemma (300M) and Qwen3-Embedding (0.6B) through the full native
              forward pass, then <strong>pool, project and normalise</strong> the way the model card specifies.
              Previously NEXUS answered with the mean of the chat model's input-token rows (no layers run).</li>
            <li><strong>Vision (<code>NRT-1</code>)</strong> — a Gemma 3 model with its vision projector reads
              pictures natively: the <strong>SigLIP</strong> vision encoder and the Gemma 3 multimodal projector run
              in-process (Rust, CPU), and the resulting soft tokens enter the native text engine directly. No
              Ollama, llama.cpp or Python is involved.</li>
            <li><strong>Training (<code>NRT-9</code>, <code>NRT-10</code>)</strong> — <code>nexus-runtime train-lora</code>
              trains a <strong>low-rank adapter (LoRA)</strong> on a frozen <code>.nexus</code> base in-process
              (Rust, CPU, candle autodiff), signs it as a <code>.nxu</code> update, and <code>run --adapter</code>
              applies it in the native engine. The base is never modified.</li>
          </ul>
          <div class="callout tip"><div><h3>The LoRA math, in plain terms</h3>
            <p>Instead of changing every weight of a frozen model, LoRA adds a tiny, trainable correction. For a
            weight matrix <em>W</em>, the adapted weight is
            <code>W' = W + scale · (α / r) · B·A</code>, where <em>A</em> is a small <em>r × k</em> matrix,
            <em>B</em> is a <em>v × r</em> matrix, <em>r</em> is the rank (often 8–64), and <em>α/r</em> is the
            scaling. Only <em>A</em> and <em>B</em> are trained — a few thousand parameters instead of millions —
            yet the adapter can redirect the model's behaviour, and removing it restores the base exactly.</p></div></div>
          <div class="callout"><div><h3>Status</h3>
            <p>Embeddings, vision and LoRA training are implemented in source. BERT-family embedders, cross-encoder
            rerankers, and other vision families are the next stages.</p></div></div>

          <h3 id="science-slicing">Big-model slicing, dynamic slicing &amp; sliced fusing</h3>
          <p>The "slice swarm" planner assumes ~2.25 bits per weight and never opens a weight file, so it cannot
          tell whether a real model loads. <strong>Big-model slicing</strong> does the real thing for models far
          larger than RAM:</p>
          <ul>
            <li><strong>Shard sets</strong> — a split GGUF (<code>*-00001-of-0000N.gguf</code>) or the linked GGUF
              component of a <code>.nxm</code> v2.1 composite is opened as one model with one tensor index.</li>
            <li><strong>Slice plans</strong> — tensors are grouped in forward order: <code>head</code>, then per
              layer a <code>core</code> slice and MoE expert groups (the experts, gate, up and down weights of the
              same experts — exactly what a router asks for), then <code>tail</code>. Oversized tensors are cut on
              row or expert boundaries.</li>
            <li><strong>Sliced loading</strong> — every slice is read into an owned buffer under a RAM budget,
              SHA-256 hashed, decoded, and checked for non-finite values, with sweeps that verify full coverage and
              byte-identical reads.</li>
            <li><strong>Dynamic slicing</strong> — the budget is re-derived from measured free RAM before every
              admission; a slice that no longer fits is cut in two at run time (down to 1 MiB) and waits a bounded
              time for memory to return.</li>
            <li><strong>Sliced fusing</strong> — two same-architecture models are merged (linear or SLERP) chunk by
              chunk and re-quantised, so fusing two 400 GB models needs only a few GB of RAM.</li>
            <li><strong>MXFP4</strong> — gpt-oss weights (GGUF type 39) decode through the shared quantisation path.</li>
          </ul>
          <div class="flow" role="img" aria-label="Big-model slicing flow: shard set into forward-ordered slices, loaded under a RAM budget with SHA-256 and coverage checks">
            <div class="flow-row">
              <div class="node client"><strong>shard set</strong><span>one tensor index</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node proxy"><strong>slice plan</strong><span>head · core · experts · tail</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>sliced load</strong><span>RAM budget · SHA-256</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>dynamic cut</strong><span>split to 1 MiB if needed</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>coverage verify</strong><span>byte-identical read</span></div>
            </div>
          </div>
          <div class="callout"><div><h3>Status</h3>
            <p>Implemented in source (<code>crates/nexus-ollama/src/big_model.rs</code>) with a documented real run
            on a 671B model. This is the engine that makes the swarm's "share slices" capability physically
            possible.</p></div></div>

          <h3 id="science-growth">Model growth: depth, widen &amp; MoE up-cycling</h3>
          <p>Fusing blends same-shape models and keeps the parameter count; <strong>growing</strong> writes a
          <em>bigger</em> model. Three published techniques are implemented (task <code>grow</code>):</p>
          <ul>
            <li><strong>Depth</strong> — the output layers become a list of layer ranges taken from one or more
              models of one architecture and width. This is <strong>depth up-scaling</strong> (Kim et al. 2023,
              SOLAR 10.7B). It is <em>not</em> function-preserving: stacked layers change the function and need
              continued pre-training.</li>
            <li><strong>Widen</strong> — each layer's FFN becomes the concatenation of the FFN neurons of several
              same-shape models, with each source's down projection scaled by a weight, so the new FFN computes
              <code>sum_s w_s · FFN_s(x)</code>. This is <strong>Net2Net width growth</strong> (Chen et al. 2016),
              function-preserving when the models are repeats with weights summing to 1.</li>
            <li><strong>MoE</strong> — each layer's FFN is replaced by <em>E</em> experts (the FFNs of <em>E</em>
              dense same-shape models) plus a router, producing a Mixtral-style <code>llama</code> MoE or
              <code>qwen3moe</code>. This is <strong>sparse up-cycling</strong> (Komatsuzaki et al. 2023),
              function-preserving when every expert is the base (normalised top-k weights sum to 1).</li>
          </ul>
          <div class="flow" role="img" aria-label="Model growth flow: base models through depth, widen or MoE growth into a larger model">
            <div class="flow-row">
              <div class="node client"><strong>base models</strong><span>same architecture</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node proxy"><strong>depth</strong><span>stack layer ranges</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>widen</strong><span>Σ w_s·FFN_s(x)</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>moe</strong><span>E experts + router</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>larger model</strong><span>bigger parameter count</span></div>
            </div>
          </div>
          <div class="callout"><div><h3>Status</h3>
            <p>All three growth methods are implemented in source. Whether a grown model retains useful quality is
            a research question that needs measured pre-training — the functions are honest about which methods are
            function-preserving and which are not.</p></div></div>

          <h3 id="science-ogec">The omnimodal generative cortex</h3>
          <p>The owner's <strong>OGEC</strong> spec asks for one resident model that drives light output heads for
          pictures, video, audio and text, with few diffusion steps and skipped work on parts of the output that
          stopped changing. The first measured pieces:</p>
          <ul>
            <li><strong>OGEC-1 — tiled &amp; tiny decoding</strong> — decoding Stable-Diffusion latents to pixels
              three ways: the full KL VAE, the same VAE over <strong>overlapping tiles</strong> (peak memory follows
              the tile, not the picture), and the <strong>TAESD tiny decoder</strong> (~1.2M parameters), so a small
              machine can decode large pictures and stream cheap previews.</li>
            <li><strong>OGEC-2 — patch-convergence profiler</strong> — a per-patch convergence profiler for
              few-step samplers, measuring the spec's "lateral inhibition patch freezing" claim on real SD-Turbo
              runs before any kernel is built for it.</li>
            <li><strong>OGEC-4 — streaming music &amp; speech</strong> — <code>MusicGen::generate_streaming</code>
              hands out audio in chunks while later frames are still being generated, with a sample-offset timestamp
              on each chunk and cancel between chunks.</li>
          </ul>
          <div class="callout"><div><h3>Status</h3>
            <p>OGEC-1, OGEC-2 and OGEC-4 are implemented in source with the decoding and streaming paths measured.
            The full omnimodal cortex (one model driving all modalities) is the long-horizon goal.</p></div></div>

          <h3 id="science-cogentic">Cogentic: proof-discovery orchestration</h3>
          <p>The <strong>Cogentic harness</strong> (<code>CG-01</code>) brings a 2026 Google Research
          proof-discovery architecture into NEXUS as a deterministic <strong>orchestration kernel</strong>. It is
          deliberately <em>not</em> a mathematician — it performs no derivations and makes no model calls. Provers
          and verifiers are the operator's own agents, submitting attempts and verdicts through
          <code>POST /v1/nexus/cogentic</code>. NEXUS supplies the mechanisable part: the state machine, the ledger
          discipline, and the receipts.</p>
          <div class="flow" role="img" aria-label="Cogentic flow: session create, plan round, record attempts, dual verify, close round with ledger and receipts">
            <div class="flow-row">
              <div class="node client"><strong>create session</strong><span>problem + budget</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node proxy"><strong>plan round</strong><span>assign prover slots</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>record attempts</strong><span>method, fragments</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>dual verify</strong><span>2 adversarial verdicts</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>ledger + receipts</strong><span>promoted lemmas</span></div>
            </div>
          </div>
          <p>The security model is the point: a draft is accepted <strong>only when two independent adversarial
          verdicts both pass</strong> (one per draft plus a side-by-side cross-draft verdict). Verified counterexamples
          become <strong>exclusions</strong> so later rounds do not revisit them, and every promoted lemma carries a
          <code>cgl_&lt;24 hex&gt;</code> receipt binding session, attempt, statement and round. It is bounded
          (8 live sessions, capped ledger/records) and offline by construction.</p>
          <div class="callout"><div><h3>Status</h3>
            <p>Implemented in source with unit tests; the browser Research view mirrors the same rules offline. The
            actual proofs come from the operator's agents — the kernel is the honest, mechanisable discipline.</p></div></div>

          <h3 id="science-network">Network training science: aggregation &amp; compressed updates</h3>
          <p>When many people share small model updates (<code>.nxu</code> files), some may be broken or harmful.
          The <strong>robust aggregator</strong> (task <code>NT-04</code>) combines a folder of updates into one
          new update for your own copy, so a minority of bad updates cannot pull the result far. Each node
          aggregates for itself — there is no central server and no global model.</p>
          <ul>
            <li><strong>Verified deltas</strong> — every <code>.nxu</code> is checked (signature, base, shapes, norm
              cap) before it is used; refused files are recorded with a reason code.</li>
            <li><strong>Dense effective delta</strong> — after the full verifier, each update is expanded to a dense
              delta of the form <code>α/r · B·A</code> (the LoRA shape), size-capped.</li>
            <li><strong>Median-norm clipping</strong> — each target is clipped to the <em>median</em> norm across the
              holders, so a single outlier update cannot dominate.</li>
            <li><strong>Trust weights</strong> — if a reference direction is given, a trust weight is
              <code>max(0, cosine(own direction, reference))</code>; otherwise equal weights are used.</li>
          </ul>
          <div class="flow" role="img" aria-label="Robust aggregation flow: inbox of updates through verification, dense delta, median clip and trust weighting to one update">
            <div class="flow-row">
              <div class="node client"><strong>inbox</strong><span>untrusted .nxu</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node proxy"><strong>verify</strong><span>signature, base, shapes, norm</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>dense delta</strong><span>α/r · B·A</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>median clip</strong><span>per target</span></div><div class="arrow" aria-hidden="true">→</div>
              <div class="node done"><strong>trust weight</strong><span>one update, newest wins</span></div>
            </div>
          </div>
          <p><strong>Compressed updates</strong> (<code>NT-13</code>) make shared updates for 600B-class models
          practical over home connections. The <code>.nxz</code> codec is bit-exact, and the biggest saving comes
          from sending only the <strong>difference from the previous round</strong> rather than the full file each
          time.</p>
          <div class="callout"><div><h3>Status</h3>
            <p>The aggregator library and the <code>.nxz</code> codec are implemented in source with fuzzing. The
            network that fills the inbox, backdoor canaries, and the desktop view are the next network-training
            tasks — the aggregation math itself is built and tested against fixtures.</p></div></div>

          <h3 id="science-middleware-math">The math behind the middleware</h3>
          <p>The middleware is not hand-waving either; its core operations have precise definitions:</p>
          <ul>
            <li><strong>Hybrid tool routing</strong> — each ToolCard is scored by <strong>BM25</strong> keyword
              relevance plus <strong>cosine similarity</strong> of its capability vector to the query. BM25 scores a
              term <em>t</em> in document <em>D</em> as
              <code>IDF(t) · (f · (k1+1)) / (f + k1·(1 - b + b·|D|/avgdl))</code> (<em>f</em> is term frequency,
              <em>|D|/avgdl</em> normalises for document length), and cosine is
              <code>a·b / (|a|·|b|)</code>. The top 1–5 ToolCards are injected — often a ~90% token reduction versus
              listing every tool.</li>
            <li><strong>Ternary quantisation</strong> — weights are quantised to a ternary set
              <code>{-α, 0, +α}</code> where <em>α</em> is the <strong>absolute mean (absmean)</strong> of the
              block, i.e. <code>α = mean(|W|)</code>. This 1.58-bit representation is what makes the ternary kernels
              and the <code>.nexus</code> container compact.</li>
            <li><strong>Speculative decoding</strong> — a draft model proposes tokens that the target model
              verifies. A draft token is accepted with probability
              <code>min(1, p_target / p_draft)</code>, with the residual mass
              <code>(p_target − p_draft)_+</code> resampled, so the accepted sequence provably follows the exact
              target distribution — no quality loss from the draft.</li>
            <li><strong>STUN address discovery</strong> — the client asks a STUN server for its observed address;
              the server echoes it in an <strong>XOR-MAPPED-ADDRESS</strong> attribute, where the address is XORed
              with the transaction id, so the client recovers its public address as
              <code>mapped = attr ^ transaction_id</code>.</li>
          </ul>
          <div class="callout"><div><h3>Status</h3>
            <p>All four are implemented in source. BM25/cosine routing, ternary quantisation and STUN are measured
            in the middleware and kernel suites; speculative decoding is implemented with the exact
            draft-verify sampler and is gated in CI.</p></div></div>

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
          <li><a href="#matrix">Full-stack capability matrix</a></li>
          <li><a href="#config">Configuration reference</a></li>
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
              <li><strong>nexus-swarm</strong> — the STUN peering stack, node identity, signed adverts and the capability gate.</li>
              <li><strong>nexus-p2p-profile</strong> — the opt-in P2P-AI backend gate (tokens, fresh sessions, deny-by-default).</li>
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
            <div class="mini"><h4>Supervisor &amp; backends</h4><p>Process supervisor for helpers, backend protocol, install/load plans, conformance checks.</p></div>
            <div class="mini"><h4>Direct load &amp; retrieval</h4><p>Load local model files directly (NFL-1); hybrid FTS5 + vector retrieval with settings and resolution.</p></div>
            <div class="mini"><h4>Training &amp; growth</h4><p>Passive training schedule and outcome log, bounded growth limits, grow jobs.</p></div>
            <div class="mini"><h4>Sweeps &amp; production</h4><p>Slice sweeps with coverage certificates; governed production records, verification and EU export.</p></div>
            <div class="mini"><h4>Swarm &amp; STUN</h4><p>NEXUS's own STUN stack, node identity, signed adverts and a capability gate for automatic peering and model-slice swarms.</p></div>
            <div class="mini"><h4>P2P-AI profile</h4><p>An opt-in gate that makes a service a model backend for a P2P-AI node: bearer tokens, fresh sessions, deny-by-default routes.</p></div>
            <div class="mini"><h4>Flow traces &amp; tool calling</h4><p>OpenAI tool calling on the runtime, deterministic flow orchestration, multi-copy trace viewing and speculative decoding.</p></div>
            <div class="mini"><h4>Neuro-Synaptic gate</h4><p>Threshold firing and lateral inhibition drop the weakest activations before the down projection; block-sparse kernels read only active blocks; calibration lives in a signed <code>.nxn</code> sidecar.</p></div>
            <div class="mini"><h4>Native DeepSeek</h4><p>Multi-head latent attention (MLA) and mixture-of-experts run natively, covering the DeepSeek-V2/V3/R1 layouts with a real forward pass.</p></div>
            <div class="mini"><h4>Native embeddings, vision &amp; training</h4><p>Real embedding, SigLIP vision and LoRA-trained models run in-process; adapters are signed <code>.nxu</code> updates applied at inference.</p></div>
            <div class="mini"><h4>Big-model slicing</h4><p>Shard sets, forward-ordered slice plans, dynamic RAM-budgeted slicing and chunk-by-chunk sliced fusing for models far larger than RAM.</p></div>
            <div class="mini"><h4>Model growth</h4><p>Depth up-scaling, Net2Net widening and sparse MoE up-cycling grow a model's parameter count using three published techniques.</p></div>
            <div class="mini"><h4>Omnimodal cortex</h4><p>Tiled and tiny VAE decoding, a patch-convergence profiler, and streaming music/speech generation from one resident model.</p></div>
            <div class="mini"><h4>Cogentic</h4><p>A deterministic proof-discovery orchestrator: dual adversarial verification, a verified ledger, exclusions and content-derived receipts.</p></div>
            <div class="mini"><h4>Robust aggregation</h4><p>Combines many <code>.nxu</code> updates into one with median-norm clipping and cosine trust weights, so bad updates cannot dominate.</p></div>
            <div class="mini"><h4>Compressed updates</h4><p>Bit-exact <code>.nxz</code> transport and round-delta sending so 600B-class updates fit home connections.</p></div>
            <div class="mini"><h4>Sweep modes &amp; retrieval</h4><p>Configurable sweep strategies (sweep-till-answered, cycle-bounded, incremental) and retrieval settings for models and runtimes.</p></div>
            <div class="mini"><h4>Mid-prompt injection</h4><p>Add a message while the model is still writing; it reads it at the next step and continues without discarding what was written.</p></div>
            <div class="mini"><h4>Growth limits</h4><p>User-settable maximum parameter count, disk usage and free-space floor that refuse growth before anything is written.</p></div>
            <div class="mini"><h4>Desktop</h4><p>16-view Tauri 2 + React app, first-run wizard, approvals inbox, offline mode, installers.</p></div>
          </div>

          <h2 id="matrix">Full-stack capability matrix</h2>
          <p>Every documented feature (<code>F-01</code>–<code>F-38</code>) in the project ledger, with where it
          lives and its maturity. <strong>Implemented</strong> = source code in the tree;
          <strong>Contract</strong> = declared and gated, awaiting an isolated backend or hardware;
          <strong>Plan</strong> = planning, deprecated, or long-horizon. This is source-level status, not a measured result.</p>
          <table class="matrix"><thead><tr><th>Feature</th><th>What it does</th><th>Where</th><th>Status</th></tr></thead><tbody>
            <tr><td>F-01 Monorepo layout</td><td>Unified Cargo + Node + Python workspace with docs mirror.</td><td><code>crates/*</code>, <code>packages/*</code>, <code>research/</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-02 Baseline runner &amp; benchmarks</td><td>Vanilla Ollama <code>/api/chat</code> comparison; M9 analytic device preflight over 16 candidates.</td><td><code>benchmarks/baseline-runner</code></td><td><span class="pill-sm impl">implemented</span> <span class="pill-sm contract">hardware</span></td></tr>
            <tr><td>F-03 SQLite state DB</td><td>Transactional store: artifacts, memories, task graph, tool cards (FTS5 + vectors).</td><td><code>crates/nexus-store</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-04 Ollama/OpenAI proxy</td><td>Reverse proxy with middleware: 37 routes, live tuning, mock upstream.</td><td><code>crates/nexus-proxy</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-05 Data Airlock</td><td>Intercepts outputs &gt; 250 tokens, archives losslessly, returns ~30-token concept map.</td><td><code>crates/nexus-airlock</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-06 Context packer</td><td>~500-word working memory, deterministic six-section prefix.</td><td><code>crates/nexus-packer</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-07 capability.find</td><td>Virtual tool: dynamically mounts full tool schemas on demand.</td><td><code>nexus-packer</code>, <code>nexus-proxy</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-08 artifact.query</td><td>Virtual tool: structural extraction (lines, JSONPath, sections, regex) from archived payloads.</td><td><code>nexus-airlock</code>, <code>nexus-packer</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-09 memory.recall</td><td>Virtual tool: hybrid search over episodic memories.</td><td><code>nexus-store</code>, <code>nexus-packer</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-10 task.update</td><td>Virtual tool: updates task nodes, scrubs working memory into verified facts.</td><td><code>nexus-packer</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-11 MCP host pool &amp; compiler</td><td>Connects stdio/SSE MCP servers, validates schemas, compiles ToolCards.</td><td><code>packages/mcp-gateway</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-12 Hybrid tool router</td><td>FTS5 BM25 + vector cosine; injects top 1–5 ToolCards (~90% token reduction).</td><td><code>nexus-store</code>, <code>nexus-proxy</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-13 Cache &amp; failure memory</td><td>Exact + semantic cache for readonly tools; idempotency for writes; failure blocking.</td><td><code>crates/nexus-proxy</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-14 Task graph &amp; provenance</td><td>Validates calls, links graph edges, rejects unproven facts.</td><td><code>nexus-proxy</code>, <code>nexus-packer</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-15 Workflow executor</td><td>Declarative multi-step tool workflows in one turn.</td><td><code>crates/nexus-proxy</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-16 Developer CLI</td><td>Inspect state, manage tools, query airlock, benchmark.</td><td><code>packages/nexus-cli</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-17 IR inspector</td><td>Zero-copy GGUF/SafeTensors parser, paged block streamer, lookahead router.</td><td><code>crates/nexus-ir</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-18 Ternary quantisation</td><td>SVD analysis + Absmean 1.58-bit ternary pipeline.</td><td><code>research/weight-compiler</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-19 Ternary kernels</td><td>2-bit packed ternary zero-skipping kernels (AVX2/NEON + WGPU).</td><td><code>crates/nexus-ternary-kernels</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-20 Security controls &amp; docs</td><td>NIST/OWASP/CWE headers, security comments, CVE audit, docs suite.</td><td><code>CLAUDE.md</code>, <code>docs/</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-21 Store ingestion &amp; classifier</td><td>Ollama/GGUF/SafeTensors readers; Dense/MoE/SSM classification.</td><td><code>nexus-ollama</code>, <code>nexus-ir</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-22 .nexus container &amp; compiler</td><td>64B-aligned memmap2 container, grouped ternary/SSM kernels, streaming compiler.</td><td><code>nexus-ollama</code>, <code>nexus-ternary-kernels</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-23 Native inference runtime</td><td>Zero-copy forward passes, generation, tier planner, OpenAI/Ollama server.</td><td><code>crates/nexus-runtime</code></td><td><span class="pill-sm impl">implemented</span> <span class="pill-sm contract">hardware</span></td></tr>
            <tr><td>F-24 Middleware parity &amp; vision</td><td>Live forwarding, multimodal messages, image extraction, CORS.</td><td><code>nexus-proxy</code>, <code>nexus-airlock</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-25 SQLite efficiency &amp; gateway bridge</td><td>Cached queries, streamed slicing, authenticated MCP HTTP bridge (96/96).</td><td><code>nexus-store</code>, <code>mcp-gateway</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-26 Reproducible benchmarks</td><td>Viewable comparative benchmarks with JSON/MD/HTML reports.</td><td><code>benchmarks/</code>, <code>nexus-cli</code></td><td><span class="pill-sm impl">implemented</span> <span class="pill-sm contract">hardware</span></td></tr>
            <tr><td>F-27 Desktop foundation</td><td>Loopback Studio UI, 8 views, command palette, Tauri (deprecated).</td><td><code>deprecated/nexus-desktop</code></td><td><span class="pill-sm plan">deprecated</span></td></tr>
            <tr><td>F-28 Roadmap &amp; runbook docs</td><td>Verified builds, E2E results, open items, living docs sync.</td><td><code>docs/</code></td><td><span class="pill-sm impl">implemented</span></td></tr>
            <tr><td>F-29 Electron Command Center</td><td>Sandboxed Electron control surface, IPC, auto-configurator (deprecated).</td><td><code>deprecated/desktop-electron</code></td><td><span class="pill-sm plan">deprecated</span></td></tr>
            <tr><td>F-30 Model discovery &amp; catalog</td><td>Bounded read-only scans of local model roots, catalog search.</td><td><code>deprecated/desktop-electron</code></td><td><span class="pill-sm plan">deprecated</span></td></tr>
            <tr><td>F-31 Swarm topology editor</td><td>Editable graph editor with validation and cycle rejection.</td><td><code>deprecated/desktop-electron</code>, <code>nexus-runtime</code></td><td><span class="pill-sm plan">deprecated</span></td></tr>
            <tr><td>F-32 <code>.nxm</code> format readers &amp; registry</td><td>Universal format readers (safetensors, GGUF, Ollama, folder, archive) and the format registry.</td><td><code>nexus-ollama</code>, <code>nexus-ir</code>, <code>registry/</code></td><td><span class="pill-sm contract">code merged</span></td></tr>
            <tr><td>F-33 Model detection &amp; capability tags</td><td>Recognition rules, tag records, folder scans and the tag routes.</td><td><code>crates/nexus-detect</code>, <code>/v1/nexus/tags</code></td><td><span class="pill-sm contract">code merged</span></td></tr>
            <tr><td>F-34 Composite <code>.nxm</code> v2.1 &amp; unified loader</td><td>Composite container with directory superblock, per-component integrity, selective loading.</td><td><code>nexus-runtime</code>, <code>nexus-store</code></td><td><span class="pill-sm contract">code merged</span></td></tr>
            <tr><td>F-35 Isolated backends &amp; sandboxed conversion</td><td>Backend protocol, seccomp/namespace isolation, sandboxed conversion, supervisor, Hub lookup.</td><td><code>crates/nexus-runtime</code></td><td><span class="pill-sm contract">code merged</span></td></tr>
            <tr><td>F-36 Production, dataset ledger &amp; consent</td><td><code>.nxdataset</code>, production records, speaker/face consent, EU record export.</td><td><code>crates/nexus-runtime</code></td><td><span class="pill-sm contract">code merged</span></td></tr>
            <tr><td>F-37 Merge, fuse &amp; quantize tooling</td><td>Merge backend, quantisation conversion, fidelity gate, lineage.</td><td><code>nexus-runtime</code>, <code>research/</code></td><td><span class="pill-sm contract">code merged</span></td></tr>
            <tr><td>F-38 UNX desktop hand-over surfaces</td><td>Desktop detection, tags, composite and production views in the NEXUS Desktop.</td><td><code>claude-ui</code>, <code>claude-rust</code></td><td><span class="pill-sm contract">code merged</span></td></tr>
          </tbody></table>
          <p class="section-note">The shipped NEXUS Desktop (<code>claude-ui/</code> + <code>claude-rust/</code>) is the
          current replacement for the deprecated F-27/F-29/F-30/F-31 surfaces — it ports their capabilities into a
          single 16-view Tauri 2 + React app. See the <a class="link" href="screenshots.html">screenshot gallery</a>.</p>

          <h2 id="config">Configuration reference</h2>
          <p>Every capability has knobs. This is the configuration surface for each feature area — what you can
          set, where you set it (policy file, environment variable, CLI flag, or desktop), and the default. Setting
          a value that would violate a cap is refused <em>before</em> anything is written, so the engine never
          silently overruns a limit.</p>
          <div class="callout tip"><div><h3>In plain terms</h3>
            <p>This is the "settings panel" for the whole engine, collected in one place. Each row is a feature and
            the knobs you can turn for it — like telling the engine "cap my model at 600 billion parameters" or
            "use the sweep-till-answered strategy" or "turn the activation gate on with this calibrated profile."
            You can set each knob in a config file, an environment variable, a command-line flag, or the desktop app,
            and the engine checks every limit up front so it can't quietly break a rule.</p></div></div>
          <table class="table"><thead><tr><th>Feature</th><th>Configuration</th><th>Where you set it</th><th>Default</th></tr></thead><tbody>
            <tr><td>Proxy middleware</td><td>upstream mode (mock/real), top-k tools, airlock token budget, cache &amp; failure memory toggles, live tuning.</td><td>policy file, env vars, <code>/nexus/config</code></td><td>mock upstream, top_k 5, airlock 250 tokens</td></tr>
            <tr><td>Tool routing</td><td>top-k injection count, capability tags, hybrid weighting, allow-lists, permission levels.</td><td>policy file, MCP gateway config</td><td>top 1–5 ToolCards</td></tr>
            <tr><td>Sweep</td><td>mode (sweep-till-answered / cycle-bounded / incremental), slice window, stop criteria, coverage threshold.</td><td><code>sweep</code> command, retrieval-settings, desktop</td><td>sweep-till-answered</td></tr>
            <tr><td>Retrieval</td><td>sources (FTS5 / vector), hybrid toggle, top-k, per-model and per-runtime defaults.</td><td><code>retrieval-settings</code> / <code>retrieval-defaults</code>, desktop</td><td>fts5 + vector, top_k 5</td></tr>
            <tr><td>Direct-load (NFL-1)</td><td>enable/disable, allowed file types, management token.</td><td>management token, runtime flags</td><td>off</td></tr>
            <tr><td>Supervisor</td><td>which helpers to supervise, start/stop/sweep policy, conformance checks.</td><td><code>/v1/nexus/supervisor</code>, backend catalog</td><td>per helper</td></tr>
            <tr><td>Passive training</td><td>scheduler (idle), policy on/off, which models, growth submission.</td><td><code>/v1/nexus/training/passive</code>, desktop</td><td>idle, off</td></tr>
            <tr><td>Growth limits</td><td>max_parameters, max_storage_bytes, min_free_disk_bytes.</td><td>policy file, env vars, CLI flags, desktop (Model Workshop)</td><td>no cap, no cap, 10 GiB free</td></tr>
            <tr><td>Neuro-Synaptic gate</td><td>gate mode (off / keep / tau / ekeep), block width, threshold τ, per-layer keeps from a <code>.nxn</code> profile.</td><td><code>nxn profile</code>, runtime flags</td><td>off (opt-in)</td></tr>
            <tr><td>Big-model slicing</td><td>RAM budget, slice cut floor, dynamic-slicing toggle, fusing method (linear / SLERP).</td><td><code>slices/configure</code>, CLI flags</td><td>budget from free RAM, 1 MiB floor</td></tr>
            <tr><td>Model growth</td><td>method (depth / widen / moe), sources, output architecture, expert count.</td><td><code>grow</code> command, <code>/v1/nexus/grow/*</code></td><td>per method</td></tr>
            <tr><td>Model merging</td><td>merge/fuse method (linear / slerp / ties / dare), base, weights.</td><td><code>nexus-native merge/fuse</code>, <code>/v1/nexus/jobs/fuse</code></td><td>per method</td></tr>
            <tr><td>Quantisation</td><td>target (f16 / q8_0 / q4_0 / ternary-hybrid / ternary-all), fidelity gate.</td><td>compiler flags, <code>quantize</code></td><td>per target</td></tr>
            <tr><td>Swarm peering</td><td>capability switches (share.slices, run.engine.*, train.*, …), peer scope (Trusted / All), STUN server list.</td><td>capability switches, config</td><td>all off (opt-in)</td></tr>
            <tr><td>P2P-AI profile</td><td>enable <code>--profile p2p-ai</code>, token file, body/token/concurrent caps, allowed routes.</td><td>env vars, CLI flags</td><td>off</td></tr>
            <tr><td>Peer swarm (SWM-1–SWM-9)</td><td>enabled, consent_version, lan_listen, seed, share_nxn, share_nxu, inference/training (enabled + peers), stun_servers, rendezvous (`&lt;node id&gt;@host:port`, key pinned), trusted_peers, port, max_disk_mb (across the whole run), max_upload_kbps — every switch off until consent accepted; process-wide kill switch; QUIC/TLS sessions, LAN/rendezvous discovery, slice exchange and the SWM-9 swarm manager all governed by the same switches and peer scope; `NEXUS_SWARM_NETWORK=0` keeps networking off.</td><td><code>swarm.json</code>, <code>nexus-runtime swarm</code> CLI, <code>/v1/nexus/swarm/*</code></td><td>all off (fail-closed)</td></tr>
            <tr><td>Robust aggregation</td><td>min-updates threshold, median-norm clip, trust reference, per-key newest-wins.</td><td><code>update aggregate</code>, policy</td><td>median clip, equal weights</td></tr>
            <tr><td>Compressed updates</td><td>pack/unpack, round-delta vs full, previous-round selection.</td><td><code>update pack</code> / <code>update unpack</code></td><td>round-delta</td></tr>
            <tr><td>Cogentic</td><td>round budget (1–64), prover slots (1–16), directions (1–16), caps on ledger/records/notes.</td><td><code>POST /v1/nexus/cogentic</code></td><td>bounded, fail-closed</td></tr>
            <tr><td>Mid-prompt injection</td><td>enable <code>nexus_inject</code>, supported chat templates.</td><td>runtime flags, request flag</td><td>template-dependent</td></tr>
            <tr><td>Production &amp; safeguards</td><td>consent policy, provenance marks, EU export format, locked core.</td><td>policy, <code>/v1/nexus/safeguards</code></td><td>locked core on</td></tr>
          </tbody></table>
          <p class="section-note">Each knob is enforced at the point of use: a value that would exceed a cap, bind a
          non-loopback address without the required profile, or enable a capability without its opt-in is refused
          with a named reason. The full per-route contract is in the <a class="link" href="api.html">API reference</a>.</p>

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
            <div class="gloss-item"><dt>Direct load</dt><dd>Loading local model files (GGUF, SafeTensors, Ollama blobs) directly into the runtime without a daemon (NFL-1).</dd></div>
            <div class="gloss-item"><dt>Fourth mode</dt><dd>The collection of format, slice, swarm, state and safeguard primitives in <code>nexus-runtime</code> and <code>nexus-ollama</code>.</dd></div>
            <div class="gloss-item"><dt>Hybrid router</dt><dd>The tool routing that fuses FTS5 BM25 and vector cosine similarity over capability tags.</dd></div>
            <div class="gloss-item"><dt>Job record</dt><dd>A persisted, resumable record of a scan, conversion, download or generation job with a bounded event ring.</dd></div>
            <div class="gloss-item"><dt>Modification record</dt><dd>The EU AI Act–aligned record written on every export of a produced model (UNX-D16).</dd></div>
            <div class="gloss-item"><dt>N9 / M9</dt><dd>The adaptive device-tuning goal: an analytic roofline estimator plus repeated candidate trials.</dd></div>
            <div class="gloss-item"><dt>Passive training</dt><dd>Background model improvement scheduled on idle cycles, with outcomes recorded per run.</dd></div>
            <div class="gloss-item"><dt>Production record</dt><dd>The provenance record (<code>ProductionRecordV1</code>) written for produced models and artefacts.</dd></div>
            <div class="gloss-item"><dt>Safeguard core</dt><dd>The set of media rules that must never be switchable — provenance marks, written consent, safety blocks.</dd></div>
            <div class="gloss-item"><dt>Supervisor</dt><dd>The runtime component that starts, watches, stops and sweeps long-running helper processes.</dd></div>
            <div class="gloss-item"><dt>STUN</dt><dd>The protocol a node uses to learn its own public address through a NAT; NEXUS implements its own RFC 8489 STUN stack in <code>nexus-swarm</code>.</dd></div>
            <div class="gloss-item"><dt>Swarm</dt><dd>A group of NEXUS nodes that have found each other and agreed, opt-in, to share model slices and run sliced inference or training across peers.</dd></div>
            <div class="gloss-item"><dt>Sweep</dt><dd>Cutting a corpus into slices and working through them to answer a question, with a coverage certificate.</dd></div>
            <div class="gloss-item"><dt>P2P-AI profile</dt><dd>An opt-in gate that turns a NEXUS service into a model backend for a P2P-AI node, keeping each caller's data apart.</dd></div>
            <div class="gloss-item"><dt>Speculative decoding</dt><dd>A draft-and-verify sampling scheme that provably preserves the exact target distribution while skipping rejected tokens.</dd></div>
            <div class="gloss-item"><dt>Ternary quantisation</dt><dd>1.58-bit (−1, 0, +1) weight packing, with Absmean round-to-nearest and zero-skipping kernels.</dd></div>
            <div class="gloss-item"><dt>ToolCard</dt><dd>The compact, capability-tagged record a tool is compiled into for routing and injection.</dd></div>
            <div class="gloss-item"><dt>Working memory</dt><dd>The ~500-word budgeted context the packer maintains, with a deterministic six-section prefix.</dd></div>
            <div class="gloss-item"><dt>.nxn</dt><dd>A signed sidecar profile recording the calibrated per-layer keep fractions and suggested gate level of a model's activation gate, plus the perplexities it was measured at. It suggests; it never forces the gate on.</dd></div>
            <div class="gloss-item"><dt>.nxu</dt><dd>A signed, verified model update (a low-rank adapter delta) that can be applied to a base model or shared across a network.</dd></div>
            <div class="gloss-item"><dt>.nxz</dt><dd>The bit-exact compressed transport format for <code>.nxu</code> updates, with round-delta sending so only the difference from the previous round travels.</dd></div>
            <div class="gloss-item"><dt>Absmean</dt><dd>The absolute mean of a weight block, <code>mean(|W|)</code>; the scale factor <em>α</em> for ternary quantisation to {−α, 0, +α}.</dd></div>
            <div class="gloss-item"><dt>BM25</dt><dd>A keyword-relevance ranking function used in hybrid tool routing; scores a term by frequency, document length and an inverse-document-frequency weight.</dd></div>
            <div class="gloss-item"><dt>Cogentic</dt><dd>A deterministic proof-discovery orchestrator that runs prover/verifier rounds, accepting a draft only when two independent adversarial verdicts both pass.</dd></div>
            <div class="gloss-item"><dt>DARE</dt><dd>A model-merge method: drop some weights and rescale the survivors to keep the total magnitude.</dd></div>
            <div class="gloss-item"><dt>Depth growth</dt><dd>Growing a model by stacking layer ranges from one or more same-architecture models (SOLAR/Kim 2023); not function-preserving without continued pre-training.</dd></div>
            <div class="gloss-item"><dt>Lateral inhibition</dt><dd>A gate mechanism where a strong activation suppresses its weaker neighbours, sharpening the surviving signal.</dd></div>
            <div class="gloss-item"><dt>LoRA</dt><dd>Low-rank adaptation: a trainable correction <code>W' = W + scale·(α/r)·B·A</code> added to a frozen weight matrix, with only <em>A</em> and <em>B</em> trained.</dd></div>
            <div class="gloss-item"><dt>MLA</dt><dd>Multi-head latent attention: DeepSeek's compression of the per-head key/value pair into a single low-rank latent, cutting the KV cache.</dd></div>
            <div class="gloss-item"><dt>MoE</dt><dd>Mixture-of-Experts: each layer's FFN becomes <em>E</em> expert networks plus a router selecting the top-<em>k</em> per token.</dd></div>
            <div class="gloss-item"><dt>Net2Net</dt><dd>Width-growth technique (Chen et al. 2016): concatenate FFN neurons with per-source weights so the new FFN computes <code>Σ w_s·FFN_s(x)</code>.</dd></div>
            <div class="gloss-item"><dt>Neuro-Synaptic gate</dt><dd>The opt-in activation filter that drops weak activations before the down projection via threshold firing and lateral inhibition, with block-sparse kernels.</dd></div>
            <div class="gloss-item"><dt>Mid-prompt injection</dt><dd>Adding a message while a model is still generating; it reads the new message at its next step and continues without discarding what was written.</dd></div>
            <div class="gloss-item"><dt>Patch freezing</dt><dd>In few-step samplers, skipping work on output patches that have stopped changing; measured by the patch-convergence profiler.</dd></div>
            <div class="gloss-item"><dt>SLERP</dt><dd>Spherical linear interpolation: a model-merge method that interpolates between two weight directions on the unit sphere.</dd></div>
            <div class="gloss-item"><dt>SigLIP</dt><dd>The vision encoder run in-process by native vision, producing the image embeddings fed into a multimodal text engine.</dd></div>
            <div class="gloss-item"><dt>Slice plan</dt><dd>The forward-ordered grouping of a large model's tensors (head, core, experts, tail) into slices that fit a RAM budget.</dd></div>
            <div class="gloss-item"><dt>Sparse up-cycling</dt><dd>MoE growth technique (Komatsuzaki et al. 2023): replace a dense FFN with expert FFNs plus a router.</dd></div>
            <div class="gloss-item"><dt>TIES</dt><dd>A model-merge method: combine sign-weighted weights and renormalise, keeping the merged magnitude bounded.</dd></div>
            <div class="gloss-item"><dt>Threshold firing</dt><dd>The gate mechanism that keeps an activation only if <code>|h_i| &gt; τ</code>, zeroing everything below the energy threshold.</dd></div>
            <div class="gloss-item"><dt>Trust weight</dt><dd>In robust aggregation, <code>max(0, cosine(own direction, reference))</code>; how much an update is trusted based on how it aligns with a reference direction.</dd></div>
            <div class="gloss-item"><dt>Widen growth</dt><dd>Growing a model by widening each layer's FFN via Net2Net concatenation; function-preserving for repeats with weights summing to 1.</dd></div>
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
    "Professional, interactive, follow-along guides for the full NEXUS Engine stack: running the proxy, connecting from a web app, wiring MCP tools, the Data Airlock, model inspection and conversion, the desktop, jobs, benchmarking and production safeguards. Mark steps complete to track your progress — your checklist is saved in this browser. Each tutorial states what is proven and what still needs a real backend or hardware.",
    [("34 tutorials", ""), ("interactive", "subtle"), ("progress saved", "subtle")]) + """
    <section class="section">
      <div class="wrap" data-tutorial="nexus-tutorials">
        <div class="tut-progress">
          <div class="tp-label"><span>Your progress</span><span class="tp-count">0 / 0</span></div>
          <div class="tp-bar"><div class="tp-fill"></div></div>
        </div>

        <div class="section-head"><p class="eyebrow">GET STARTED</p><h2>Choose a path</h2>
          <p>Work top to bottom for full-stack coverage, or jump to the surface you need. Every step has a checkbox; tick the ones you complete to track progress. Interactive panels replay real response shapes — click <strong>Run</strong> to see them.</p></div>
        <div class="grid three">
          <a class="doc-card" href="#t-proxy"><span>01 / MIDDLEWARE</span><strong>Run the proxy</strong><small>Start the mock or real upstream and exercise the middleware →</small></a>
          <a class="doc-card" href="#t-connect"><span>02 / WEB</span><strong>Connect from a web app</strong><small>Build a browser client against the engine API →</small></a>
          <a class="doc-card" href="#t-mcp"><span>03 / TOOLS</span><strong>Wire MCP tools</strong><small>Register tools, route them, query the airlock →</small></a>
          <a class="doc-card" href="#t-airlock"><span>04 / AIRLOCK</span><strong>Use the Data Airlock</strong><small>Archive large outputs and query them →</small></a>
          <a class="doc-card" href="#t-models"><span>05 / MODELS</span><strong>Inspect &amp; convert</strong><small>Read a model, quantise, compile to <code>.nexus</code>/<code>.nxm</code> →</small></a>
          <a class="doc-card" href="#t-desktop"><span>06 / DESKTOP</span><strong>Use NEXUS Desktop</strong><small>First run, chat, models, tools and approvals →</small></a>
          <a class="doc-card" href="#t-jobs"><span>07 / JOBS</span><strong>Jobs &amp; async work</strong><small>Track, cancel and resume long-running jobs →</small></a>
          <a class="doc-card" href="#t-measure"><span>08 / MEASURE</span><strong>Benchmark</strong><small>HTTP and native measurement with honest limits →</small></a>
          <a class="doc-card" href="#t-safeguards"><span>09 / SAFEGUARDS</span><strong>Safeguards &amp; provenance</strong><small>Consent, records and production provenance →</small></a>
          <a class="doc-card" href="#t-directload"><span>10 / LOADING</span><strong>Direct-load &amp; retrieval</strong><small>Load local models directly; tune retrieval →</small></a>
          <a class="doc-card" href="#t-supervisor"><span>11 / SUPERVISOR</span><strong>Supervisor &amp; backends</strong><small>Start, stop and sweep helper processes →</small></a>
          <a class="doc-card" href="#t-training"><span>12 / TRAINING</span><strong>Passive training &amp; growth</strong><small>Schedule background model improvement →</small></a>
          <a class="doc-card" href="#t-sweep"><span>13 / SWEEP</span><strong>Sweeps &amp; answers</strong><small>Run slice sweeps and resolve retrieval →</small></a>
          <a class="doc-card" href="#t-production"><span>14 / PRODUCTION</span><strong>Production &amp; EU export</strong><small>Generate, verify and export records →</small></a>
          <a class="doc-card" href="#t-stun"><span>15 / SWARM</span><strong>Discover with STUN</strong><small>Learn your public address through NAT →</small></a>
          <a class="doc-card" href="#t-advert"><span>16 / SWARM</span><strong>Signed adverts</strong><small>Publish &amp; verify what you offer →</small></a>
          <a class="doc-card" href="#t-p2p"><span>17 / P2P</span><strong>P2P-AI backend</strong><small>Serve a P2P-AI node safely →</small></a>
          <a class="doc-card" href="#t-stream"><span>18 / WEB</span><strong>Streaming chat client</strong><small>Read SSE token-by-token →</small></a>
          <a class="doc-card" href="#t-jobs-tut"><span>19 / JOBS</span><strong>Async jobs</strong><small>Submit, track, cancel →</small></a>
          <a class="doc-card" href="#t-sweep-tut"><span>20 / SWEEP</span><strong>Coverage-certified sweep</strong><small>Cut a corpus, prove coverage →</small></a>
          <a class="doc-card" href="#t-tools-tut"><span>21 / TOOLS</span><strong>Tool execution &amp; gating</strong><small>Run a routed tool safely →</small></a>
          <a class="doc-card" href="#t-api-walk"><span>22 / API</span><strong>Full API walkthrough</strong><small>Drive the playground →</small></a>
          <a class="doc-card" href="#t-nns"><span>23 / SCIENCE</span><strong>Neuro-Synaptic gate</strong><small>Make activations sparse →</small></a>
          <a class="doc-card" href="#t-vision"><span>24 / SCIENCE</span><strong>Native vision &amp; embeddings</strong><small>See &amp; embed in-process →</small></a>
          <a class="doc-card" href="#t-slicing"><span>25 / SCIENCE</span><strong>Big-model slicing &amp; growth</strong><small>Run &amp; grow huge models →</small></a>
          <a class="doc-card" href="#t-sweepmodes"><span>26 / SCIENCE</span><strong>Sweep modes &amp; retrieval</strong><small>Configure sweep strategies →</small></a>
          <a class="doc-card" href="#t-cogentic"><span>27 / SCIENCE</span><strong>Cogentic proofs</strong><small>Orchestrate proof discovery →</small></a>
          <a class="doc-card" href="#t-aggregate"><span>28 / SCIENCE</span><strong>Robust aggregation</strong><small>Merge shared updates safely →</small></a>
          <a class="doc-card" href="#t-swarmset"><span>29 / SWARM</span><strong>Configure the swarm</strong><small>Settings, consent &amp; kill switch →</small></a>
          <a class="doc-card" href="#t-sandbox"><span>30 / SANDBOX</span><strong>OS sandbox copies</strong><small>Flow stages &amp; safe tool calls →</small></a>
          <a class="doc-card" href="#t-swarmsessions"><span>31 / SWARM</span><strong>Swarm sessions &amp; exchange</strong><small>QUIC, discovery &amp; slice downloads →</small></a>
          <a class="doc-card" href="#t-ogec"><span>32 / SCIENCE</span><strong>Omnimodal cortex</strong><small>Predictive coding across modalities →</small></a>
          <a class="doc-card" href="#t-nnsruntime"><span>33 / SCIENCE</span><strong>Runtime gate control</strong><small>NNS-13 over HTTP &amp; desktop →</small></a>
          <a class="doc-card" href="#t-swarmmgr"><span>34 / SWARM</span><strong>Swarm manager</strong><small>SWM-9 lifecycle &amp; kill switch →</small></a>
        </div>

        <div class="prose">
        <h2 id="t-proxy">Tutorial 01 — Run the proxy</h2>
        <p>The proxy is the entry point for agent middleware. The fastest path uses a deterministic mock upstream so
        you can exercise every middleware route without a model. Mark each step as you go.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Start the mock proxy</h3><p>Build and run the proxy with a mock upstream on <code>127.0.0.1:11435</code>.</p>
            <pre><code>cargo build --release --workspace
make mock-proxy
# or, with Docker:
# docker compose up --build</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Proxy is running</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Check health</h3><p>Confirm the proxy and its middleware are up. Try the interactive panel — it replays the exact response shape.</p>
            <pre><code>curl -s localhost:11435/health
# {"status":"ok","service":"nexus-proxy"}</code></pre>
            <div class="tryit" data-tryit="health">
              <div class="tryit-head"><span class="ti-label">GET /health · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Health verified</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Send a chat request</h3><p>The Ollama-shaped <code>/api/chat</code> route is forwarded. In mock mode the OpenAI-shaped route returns a synthetic fixture.</p>
            <pre><code>curl -s localhost:11435/api/chat -d '{"model":"m","messages":[{"role":"user","content":"hi"}]}'</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Chat request succeeded</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Use a real upstream</h3><p>Point the proxy at a real Ollama by running <code>make proxy</code> (or the <code>ollama</code> Docker profile). Live forwarding to an external daemon is hardware-dependent.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Real upstream configured</span></label></div>
          </div></div>
        </div>
        <p class="section-note">For the full route list and request shapes, see the <a class="link" href="api.html">developer API reference</a>. Continue to <a class="link" href="#t-connect">connect from a web app →</a></p>

        <h2 id="t-connect">Tutorial 02 — Connect from a web app</h2>
        <p>NEXUS Engine is a plain HTTP API on the loopback. Any web page can call it with <code>fetch</code>. This is the
        pattern behind the <a class="link" href="examples.html">interactive example client</a>. The try-it below simulates a
        state-summary call so you can see the request and response without a running engine.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Call a GET route</h3><p>Build a <code>fetch</code> against the proxy and parse JSON. Errors are caught so the UI never crashes on a network failure.</p>
            <div class="codetabs lang-tabs">
              <div class="ctablist" role="tablist"><button class="ctab active" type="button" role="tab" aria-selected="true" aria-controls="c-js" id="ct-js">JavaScript</button><button class="ctab" type="button" role="tab" aria-selected="false" aria-controls="c-curl" id="ct-curl">curl</button></div>
              <div class="cpanel active" role="tabpanel" id="c-js" aria-labelledby="ct-js"><pre><code>async function getState(base = 'http://127.0.0.1:11435') {
  try {
    const r = await fetch(base + '/nexus/state/summary');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } catch (err) {
    console.warn('engine unreachable, using fallback', err);
    return fallbackState(); // demo data
  }
}</code></pre></div>
              <div class="cpanel" role="tabpanel" id="c-curl" aria-labelledby="ct-curl" hidden><pre><code>curl -s http://127.0.0.1:11435/nexus/state/summary | jq</code></pre></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Send a POST with a body</h3><p>POST routes take a JSON body and <code>Content-Type: application/json</code>. The chat route returns a streamed or complete response.</p>
            <pre><code>await fetch(base + '/api/chat', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ model: 'm', messages: [{ role: 'user', content: 'hi' }] })
});</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Try it — state summary</h3><p>Click Run to see the simulated <code>GET /nexus/state/summary</code> request and response.</p>
            <div class="tryit" data-tryit="state">
              <div class="tryit-head"><span class="ti-label">GET /nexus/state/summary · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Web client pattern works</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Handle loopback limits</h3><p>The engine binds <code>127.0.0.1</code>. A page served from the same machine reaches it; a hosted page cannot. For server-side apps, put an authenticated backend in front. See <a class="link" href="examples.html#patterns">the connection patterns</a>.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Loopback constraint understood</span></label></div>
          </div></div>
        </div>

        <h2 id="t-mcp">Tutorial 03 — Wire MCP tools</h2>
        <p>The MCP gateway connects external tool servers and compiles their tools into compact ToolCards that the
        proxy routes. Schemas are validated and pinned; calls are allow-listed and permission-checked.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Register tools</h3><p>Load tool definitions from a JSON file into the <code>tool_cards</code> table.</p>
            <pre><code>nexus-cli tools register --file my-tools.json</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Route a query (try it)</h3><p>Hybrid search fuses FTS5 BM25 and vector cosine over capability tags. Type a query and Run to see the top ToolCards.</p>
            <div class="tryit" data-tryit="route">
              <div class="tryit-head"><span class="ti-label">GET /nexus/tools/route · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body">
                <input type="text" data-ti-input value="read a pdf" placeholder="natural-language query">
                <div class="ti-out" data-tryit-out>Response will appear here.</div>
              </div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Tools routed</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Browse &amp; add the public catalog</h3><p>Inspect the multi-runtime registry (npx/uvx/npm/python/docker/binary) and add a preset.</p>
            <pre><code>nexus-cli tools catalog
nexus-cli tools add --preset fetch-uvx --register-sqlite</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Execute a tool</h3><p>Routed tools are executed through the middleware with side-effect gating. <code>readonly</code> tools pass freely; <code>write</code> and <code>destructive</code> levels are gated.</p>
            <pre><code>curl -s localhost:11435/nexus/tools/execute \\
  -d '{"tool":"fs:read_file","args":{"path":"notes.txt"}}'</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>MCP tools wired</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Tool schemas are validated and pinned; calls are allow-listed and permission-checked. See <a class="link" href="architecture.html#security">the security model</a>.</p>

        <h2 id="t-airlock">Tutorial 04 — Use the Data Airlock</h2>
        <p>The Data Airlock intercepts tool outputs over 250 tokens, archives them losslessly, and returns a compact
        ~30-token structural concept map so the context stays small. The raw payload stays queryable.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Ingest a large output</h3><p>Archive a large tool output. The route stores a SHA-256 artifact and returns its id plus the concept map.</p>
            <div class="tryit" data-tryit="airlock">
              <div class="tryit-head"><span class="ti-label">POST /nexus/airlock/ingest · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Output ingested</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Query the archived artifact</h3><p>Extract a structural excerpt using <code>lines:A-B</code>, <code>jsonpath:$.path</code>, <code>section:hdr</code> or <code>regex:pat</code>.</p>
            <pre><code>curl -s localhost:11435/nexus/airlock/query \\
  -d '{"artifact_id":"sha256:…","query":"lines:1-40"}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>List archived artifacts</h3><p>Browse what has been archived, with metadata, without pulling the raw payload into context.</p>
            <pre><code>curl -s "localhost:11435/nexus/artifacts?limit=10" | jq</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Airlock queried</span></label></div>
          </div></div>
        </div>

        <h2 id="t-models">Tutorial 05 — Inspect &amp; convert a model</h2>
        <p>Track 2 reads model files, classifies their architecture and can compile them into project containers.
        Conversion fidelity is reported honestly — measured or not-measured.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Inspect a model</h3><p>Read a model's metadata and architecture without loading the tensors.</p>
            <pre><code>./target/release/nexus-ir inspect model.safetensors --output model.nexus-ir.json</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Quantise (research path)</h3><p>The Python weight-compiler runs report-only SVD and Absmean 1.58-bit ternary quantisation.</p>
            <pre><code>python research/weight-compiler/compile_weights.py \\
  --input model.safetensors --output compiled/ --calibrate</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Compile to a container (try it)</h3><p>Convert into the <code>.nexus</code>/<code>.nxm</code> format and verify integrity. The try-it replays the response shape.</p>
            <div class="tryit" data-tryit="convert">
              <div class="tryit-head"><span class="ti-label">POST /nexus/models/convert · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Model converted</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Check fit before running</h3><p>Evaluate whether a model fits a device profile before committing to a run.</p>
            <pre><code>curl -s localhost:11436/nexus/models/fit -d '{"model":".nxm","profile":"local"}'</code></pre>
            <p class="note">A file transformation alone does not create a faithful MoE or SSM — see the <a class="link" href="whitepaper.html#research">research scope</a>.</p>
          </div></div>
        </div>

        <h2 id="t-desktop">Tutorial 06 — Use NEXUS Desktop</h2>
        <p>NEXUS Desktop is the shipped Tauri 2 + React app. It starts and watches the loopback services for you, so
        you do not run them manually.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>First run</h3><p>The setup wizard imports an existing NEXUS Studio, finds a local Ollama, and lets you pull models. Nothing starts before setup is finished or skipped.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>First-run wizard done</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Chat</h3><p>The Chat view streams turns through the proxy. Conversations persist locally in the encrypted vault.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Chat used</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Models &amp; tools</h3><p>The Models view manages installs, links and conversion; the Tools view shows allow-once tools, the MCP gateway and the approvals inbox.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Models &amp; tools explored</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Approve sensitive actions</h3><p>The 23 sensitive actions (8 proxy + 15 runtime) show a native allow-once dialog whose digest binds the decision to the exact call. The approvals inbox lists what is waiting.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Approvals flow understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">See the <a class="link" href="screenshots.html">screenshot gallery</a> for the 16 views, and <a class="link" href="architecture.html#desktop">the architecture</a> for the bridge model.</p>

        <h2 id="t-jobs">Tutorial 07 — Jobs &amp; async work</h2>
        <p>Long-running work — scans, conversions, downloads, generations — is tracked as job records with progress
        events, cancellation and resume after restart. Jobs are bounded and in-memory, with a bounded event ring.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>List jobs</h3><p>Inspect the job registry and their states.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/jobs | jq</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Watch progress events</h3><p>Jobs emit a bounded event ring you can stream.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/jobs/events | jq</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Cancel a running job</h3><p>Cancellation is cooperative — the job stops at its next checkpoint.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/jobs/&lt;job_id&gt;/cancel</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Jobs API used</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Resume after restart</h3><p>Job records persist a snapshot so interrupted work can resume. Bounded, in-memory registry — restart-safety depends on the configured persistence path.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Resume understood</span></label></div>
          </div></div>
        </div>

        <h2 id="t-measure">Tutorial 08 — Benchmark</h2>
        <p>Two opt-in measurement paths exist. Both separate an analytic bound from a measured result.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>HTTP benchmark</h3><p>Measure a local inference endpoint with real requests and checks.</p>
            <pre><code>python scripts/benchmark-http.py --url http://127.0.0.1:11436/v1/chat/completions</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Native benchmark</h3><p>Run repeated CPU trials with input-integrity checks.</p>
            <pre><code>python scripts/benchmark-native.py --model compiled/model.nexus --rounds 5</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Device preflight</h3><p>The N9/M9 roofline estimator evaluates all 16 (mode, tier) candidates and rejects oversized targets honestly with <code>NOT_FEASIBLE_ON_THIS_PROFILE</code>.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/tune-for-device \\
  -d '{"target_tokens":100,"mode":"ternary-hybrid"}'</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Benchmark run</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Measured repeated multi-round live-checkpoint tok/s calibration across real GPU/edge devices remains an open hardware gate. <code>NOT_FEASIBLE_ON_THIS_PROFILE</code> is a current result, not a permanent conclusion.</p>

        <h2 id="t-safeguards">Tutorial 09 — Safeguards &amp; provenance</h2>
        <p>Production media and model outputs are governed by a locked safeguard core: written consent records,
        provenance marks, modification records and evaluation gates. The locked core cannot be switched off.</p>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Read the safeguard registry</h3><p>Inspect the media-safeguard profiles. The locked immutable core is always present.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/media/safeguards | jq</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Record written consent</h3><p>Voice cloning and identifiable-face work require a written, per-person, per-purpose, dated consent record.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/media/consent \\
  -d '{"subject":"person","purpose":"voice","scope":"…","date":"2026-11-26"}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Write a modification record</h3><p>Every export of a produced model carries an EU AI Act–aligned modification record (one per output digest).</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/production/modification-record \\
  -d '{"output_digest":"sha256:…","changes":["…"]}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Quarantine on revoked consent</h3><p>If consent is revoked, the tied outputs are quarantined automatically.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/production/consent/quarantine \\
  -d '{"consent_id":"…"}'</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Safeguards &amp; provenance understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">These routes are implemented in source and gated in CI. Verified behaviour on real production outputs depends on the production-provenance phase exit gate. See the <a class="link" href="status.html">status ledger</a>.</p>

        <h2 id="t-directload">Tutorial 10 — Direct-load &amp; retrieval</h2>
        <p>Instead of only pulling from an Ollama daemon, the runtime can load local model files directly
        (<code>NFL-1</code>), and it ships a hybrid retrieval layer that fuses full-text and vector search. Both are
        plain HTTP routes on the loopback.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p><strong>Direct-load</strong> means pointing the engine at model files already on your disk — a GGUF from
          LM Studio, an Ollama blob, a <code>.safetensors</code> — and skipping the daemon entirely. <strong>Retrieval</strong>
          is how the engine finds the right passage or fact: it blends keyword matching (fast, exact) with vector
          similarity (fuzzy, semantic) so a question like "how do I cancel a job" matches even when the words differ.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Read the direct-load setting</h3><p>Check whether direct loading is enabled and what it would open.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/direct-load | jq</code></pre>
            <div class="tryit" data-tryit="directload">
              <div class="tryit-head"><span class="ti-label">GET /v1/nexus/direct-load · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Direct-load setting read</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>List eligible local models</h3><p>See which files on disk are eligible for direct load. This is a management read that scans local model folders.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/direct-load/models | jq</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Read the retrieval settings</h3><p>Inspect how retrieval blends sources and how many results it keeps.</p>
            <div class="tryit" data-tryit="retrieval">
              <div class="tryit-head"><span class="ti-label">GET /v1/nexus/retrieval/settings · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Retrieval settings read</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Toggle direct-load safely</h3><p>Changing direct-load is a policy change: it decides which local files the server opens, so it needs the management token. Turn it on only for folders you control.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Direct-load &amp; retrieval understood</span></label></div>
          </div></div>
        </div>

        <h2 id="t-supervisor">Tutorial 11 — Supervisor &amp; helper backends</h2>
        <p>The runtime does not run everything in one process. Long-running helpers (conversion workers, backends,
        connectors) are supervised: the runtime starts, watches, stops and sweeps them as separate processes.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Think of the <strong>supervisor</strong> as a process manager. Instead of one big program doing everything,
          the engine spawns small worker programs for specific jobs (like converting a model) and keeps an eye on them.
          If a worker hangs or finishes, the supervisor knows and can clean up. The routes below are how you ask the
          supervisor to <em>list</em>, <em>start</em>, <em>stop</em> and <em>sweep</em> (tidy up) those workers.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>List supervised processes</h3><p>See which helper processes are running and their state.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/supervisor | jq</code></pre>
            <div class="tryit" data-tryit="supervisor">
              <div class="tryit-head"><span class="ti-label">GET /v1/nexus/supervisor · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Supervisor listed</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Start and stop a helper</h3><p>Starting and stopping helper processes is a management action (<code>RRW1-09</code>).</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/supervisor/start -d '{"name":"converter-helper"}'
curl -s -X POST localhost:11436/v1/nexus/supervisor/stop  -d '{"name":"converter-helper"}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Sweep helpers</h3><p>A sweep walks the supervised processes and reclaims or reports on finished ones.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/supervisor/sweep -d '{}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Inspect backends &amp; dialects</h3><p>The backend protocol is how helpers are described and installed. Inspect the catalog and conformance.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/backends | jq
curl -s localhost:11436/v1/nexus/backends/conformance | jq</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Supervisor &amp; backends understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Supervisor actions are gated by the management token and, for process control, run on the loopback. The Linux isolation path (seccomp/namespace) is implemented; Windows and macOS isolation layers are not yet executed.</p>

        <h2 id="t-training">Tutorial 12 — Passive training &amp; growth</h2>
        <p>Beyond serving, the runtime can improve a model in the background with <strong>passive training</strong> and
        <strong>growth</strong>. These are policy-gated: turning them on or off changes what the engine does, so they need
        the management token.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p><strong>Passive training</strong> is like letting a model quietly practice on its own time, using idle
          cycles, and recording what it learned. <strong>Growth</strong> is letting a model get bigger or change shape
          (adding depth, widening, or mixing experts). Both are switched off by default — you opt in, and the engine
          records every outcome so you can see what actually happened.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Read the training schedule</h3><p>Inspect the scheduler, the current policy and the listed models.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/training/passive | jq</code></pre>
            <div class="tryit" data-tryit="training">
              <div class="tryit-head"><span class="ti-label">GET /v1/nexus/training/passive · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Training schedule read</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Review past runs</h3><p>The runtime keeps the last 32 passive-training outcomes with their results.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/training/runs | jq</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Set growth limits</h3><p>Growth is bounded by explicit limits. Reading is open; setting them is a policy change.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/growth/limits | jq</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Submit a grow job</h3><p>Grow a GGUF model (depth, widen, MoE) as a tracked runtime job rather than a blocking call.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/jobs/grow -d '{"plan":"…"}'</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Training &amp; growth understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Passive training and growth are implemented in source and gated in CI. Measured convergence on real checkpoints is reported per run; it is not a guaranteed outcome.</p>

        <h2 id="t-sweep">Tutorial 13 — Sweeps &amp; answer resolution</h2>
        <p>A <strong>sweep</strong> cuts a corpus into slices and works through them to answer a question, with a
        certificate proving how much was covered. Retrieval resolution turns a question into the best sources to cite.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Imagine you have a big document and one question. A <strong>sweep</strong> chops the document into manageable
          pieces, works through each piece, and keeps track of how much it covered — ending with a certificate that says
          "I answered 18 of 18 slices." <strong>Resolution</strong> is the opposite direction: given a question, it finds
          the specific pieces most likely to contain the answer so you can cite them.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Run a sweep (try it)</h3><p>Run a sweep over slices in one of four modes: <code>full</code>, <code>cycles</code>, <code>until_answered</code>, <code>incremental</code>.</p>
            <div class="tryit" data-tryit="sweep">
              <div class="tryit-head"><span class="ti-label">POST /v1/nexus/sweep/run · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Sweep run</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Read sweep certificates</h3><p>After a sweep, read the coverage certificates that record how much was answered.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/sweeps/certificates | jq</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Resolve a retrieval query</h3><p>Turn a question into the best sources and citations.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/retrieval/resolve \\
  -d '{"question":"how do I cancel a job","top_k":5}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Configure slices</h3><p>Slices can be pre-cut or given as raw text to be cut into <code>slice_chars</code>-sized pieces.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/slices/configure -d '{"slice_chars":2000}'</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Sweeps &amp; resolution understood</span></label></div>
          </div></div>
        </div>

        <h2 id="t-production">Tutorial 14 — Production, verification &amp; EU export</h2>
        <p>The production surface turns model outputs into governed, verifiable records. Every produced output carries
        a provenance mark, can be verified against its bytes, and can be exported as an EU AI Act–aligned record.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>When the engine produces something — text, audio, an image — it does not just hand you the file. It writes a
          <strong>record</strong> tied to that file's fingerprint, checks the file still matches (verification), and can
          produce an <strong>EU AI Act export</strong>: a document describing what the model is, how it was modified, and
          what safeguards applied. If consent for a person is revoked, the tied outputs are <strong>quarantined</strong>
          automatically rather than quietly left in circulation.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>List production records</h3><p>See live and quarantined outputs with their consent status.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/production/records | jq</code></pre>
            <div class="tryit" data-tryit="production">
              <div class="tryit-head"><span class="ti-label">GET /v1/nexus/production/records · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Records listed</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Generate &amp; verify an output</h3><p>Generate text with the runtime, then verify the stored file against its integrity mark.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/production/text -d '{"prompt":"…"}'
curl -s -X POST localhost:11436/v1/nexus/production/verify-output -d '{"id":"out_…"}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Inspect the signing key</h3><p>Read the public half of the installation signing key used to mark outputs.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/production/signing-key | jq</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Export the EU AI Act record</h3><p>Produce the modification record required for EU AI Act traceability, one per output digest.</p>
            <pre><code>curl -s -X POST localhost:11436/v1/nexus/production/eu-ai-act-export \\
  -d '{"output_digest":"sha256:…"}'</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Production &amp; EU export understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">These routes are implemented in source and gated in CI. Real production on small models is not yet executed — see the <a class="link" href="status.html">status ledger</a> for the open exit gate.</p>

        <h2 id="t-stun">Tutorial 15 — Discover your address with STUN</h2>
        <p>Before two NEXUS nodes can share anything, each must learn its own public address — the address the
        outside world sees through its router's NAT. NEXUS built its own STUN stack (<code>nexus-swarm</code>) to do
        this, with no dependence on any other project's network code.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Every device behind a home router has a <strong>private</strong> address (like <code>192.168.x.x</code>)
          that only works inside the home, and a <strong>public</strong> address that the router shows to the
          internet. A device cannot see its own public address directly. <strong>STUN</strong> (Simple Traversal of
          UDP through NAT) is the standard trick: the device asks a public server "what address did you see me
          come from?", and the server answers with the public address it observed. NEXUS implements this from
          scratch in <code>nexus-swarm</code> so it is self-contained and the keys stay NEXUS-owned.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Probe the STUN servers</h3><p>Run the built-in probe against the default NEXUS STUN list. It prints only the port of the public address unless you opt in to showing the IP.</p>
            <pre><code>cargo run -p nexus-swarm --example stun_probe
# or pass specific servers:
cargo run -p nexus-swarm --example stun_probe -- stun.cloudflare.com:3478 stun.l.google.com:19302</code></pre>
            <div class="tryit" data-tryit="stun">
              <div class="tryit-head"><span class="ti-label">STUN binding result · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>STUN probe understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Read the binding codec</h3><p>The <code>stun</code> module is a full RFC 8489 Binding codec: it parses and builds XOR-MAPPED-ADDRESS, MAPPED-ADDRESS, ERROR-CODE, SOFTWARE and FINGERPRINT, enforcing a 1280-byte cap and at most 32 attributes before any allocation.</p>
            <pre><code>use nexus_swarm::stun;
// parse a Binding request; lengths and counts are checked before allocating</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Check the NAT mapping</h3><p>The client queries two servers. If both report the same mapping, the node is <strong>hole-punchable</strong> (peers can reach it directly); if they differ, a relay will be needed later.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>NAT mapping classified</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Run your own STUN responder</h3><p>The <code>responder</code> answers Binding requests for peers, or can run as a public NEXUS STUN server. It never echoes more than the request plus one address attribute and rate-limits per source prefix.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>STUN discovery complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">STUN is unauthenticated by design; NEXUS trusts an answer only as "this is what the server saw." Real hole punching and QUIC peer sessions arrive in later SWM tasks.</p>

        <h2 id="t-advert">Tutorial 16 — Publish &amp; verify a signed advert</h2>
        <p>Once a node knows its address, it tells the swarm what it can offer — a <strong>signed advert</strong>.
        Adverts are short-lived, replay-protected, and domain-separated so no other NEXUS or P2P-AI signature can
        forge one.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>An <strong>advert</strong> is a node's public "business card": here is my address, and here is what I can
          do — I can share model slices, or run a dense model, or train LoRA slices. The card is <strong>signed</strong>
          with the node's own key, so anyone can verify it really came from that node and was not tampered with. It
          is also <strong>short-lived</strong> (a few minutes) and <strong>replay-protected</strong> (each new advert
          must have a higher sequence number), so a stolen old card grants nothing. A node only advertises what its
          owner has explicitly switched on.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Create the node identity</h3><p>Each installation gets one Ed25519 swarm key, stored in <code>&lt;config&gt;/nexus/swarm/identity.pk8</code> with 0700 folder / 0600 file permissions, never replaced or printed.</p>
            <pre><code>use nexus_swarm::identity::NodeIdentity;
let id = NodeIdentity::load_or_create(&config_dir.join("nexus/swarm/identity.pk8"))?;</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Set the capability switches</h3><p>Choose what the node offers. Every capability is off by default; you opt in explicitly.</p>
            <pre><code>use nexus_swarm::capability::*;
let switches = CapabilitySwitches { enabled: true, seed: true, ..Default::default() };</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Build &amp; seal the advert (try it)</h3><p>The advert is sealed into a <code>NEXUS-SWARM-V1</code> domain-separated signed envelope over canonical JSON, valid for at most 600 seconds.</p>
            <div class="tryit" data-tryit="advert">
              <div class="tryit-head"><span class="ti-label">advert::build + AdvertBook::accept · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Advert built &amp; verified</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Verify on arrival</h3><p>A receiver checks network, node, time and capabilities, then accepts only a newer sequence number into the capped <code>AdvertBook</code>. Every request is re-checked against the current switches, so a stale advert grants nothing.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Signed adverts understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">The closed capability set covers share.slices, share.nxn, share.nxu, run.engine.*, run.direct, run.cube.stage, run.nnsr.stage, run.ogec.*, train.lora.slice and train.aggregate — each with a Trusted / All peer scope.</p>

        <h2 id="t-p2p">Tutorial 17 — Run a P2P-AI profile backend</h2>
        <p>A separate, opt-in switch turns a NEXUS service into a <strong>model backend for a P2P-AI node</strong>.
        Remote callers reach the service through the node, so the profile keeps their data apart and checks every
        call. It is off by default and changes nothing when disabled.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Imagine your NEXUS machine is a kitchen, and a P2P-AI node is a waiter taking orders from many
          customers. Without the profile, the kitchen might mix up which customer's order is whose. The
          <strong>P2P-AI profile</strong> is the kitchen's rule book: every order gets a fresh, random
          <code>session_id</code> made by the server (so orders can never be confused), the kitchen only cooks the
          dishes on its allowed menu (everything else is a 404), it never runs tools itself (the waiter does that),
          and it demands a <strong>bearer token</strong> — a password read from a file, never typed on the command
          line where it could be seen — before serving anyone.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Start with the profile on</h3><p>Launch the proxy or runtime with <code>--profile p2p-ai</code> (or <code>NEXUS_PROFILE=p2p-ai</code>) and a token file. A non-loopback bind is refused unless the profile and its token are on.</p>
            <pre><code>NEXUS_PROFILE=p2p-ai NEXUS_P2P_TOKEN_FILE=/etc/nexus/p2p-token make proxy</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Handshake with the node</h3><p>The node checks <code>GET /nexus/p2p/profile</code> to confirm the service is a P2P-AI backend and see its features.</p>
            <div class="tryit" data-tryit="p2pprofile">
              <div class="tryit-head"><span class="ti-label">GET /nexus/p2p/profile · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Handshake verified</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Send a stateless call</h3><p>Every chat body gets a fresh 128-bit server-made <code>session_id</code>; the caller's own id is replaced. State, memory and config routes answer 404, so one caller's data never touches another's.</p>
            <pre><code>curl -s localhost:11435/v1/chat/completions \
  -H "Authorization: Bearer $(cat /etc/nexus/p2p-token)" \
  -d '{"model":"m","messages":[{"role":"user","content":"hi"}]}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Respect the limits</h3><p>The profile caps the body size, the max token counts and the concurrent requests, refusing overload with 413/400/503 rather than degrading silently.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>P2P-AI backend understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">The profile is implemented in source and gated by conformance tests. Real multi-node P2P-AI traffic depends on the P2P-AI network and is not exercised in the local suite.</p>

        <h2 id="t-stream">Tutorial 18 — Build a streaming chat web client</h2>
        <p>Most production chat UIs stream tokens as they arrive rather than waiting for the full reply. This
        tutorial builds that client from scratch against the engine's streaming endpoint, reading the response
        body token-by-token.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>When you stream a chat reply, the engine doesn't wait until it has the whole answer. It sends it
          piece by piece — like a sentence arriving one word at a time — and your page reads each piece and prints
          it immediately. The browser exposes these pieces as a <strong>stream</strong> you can read chunk by
          chunk. This tutorial wires up exactly that reader against <code>POST /v1/chat/completions</code> with
          <code>stream: true</code>, so the user sees text appear as the model generates it.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Request streaming</h3><p>Set <code>stream: true</code> and <code>Accept: text/event-stream</code>. The engine answers with Server-Sent Events: one <code>data:</code> line per chunk, ending with <code>data: [DONE]</code>.</p>
            <pre><code>const res = await fetch(base + '/v1/chat/completions', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
  body: JSON.stringify({ model: 'm', messages: [{ role: 'user', content: 'hi' }], stream: true }),
});</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Read the response stream</h3><p>The response has a <code>ReadableStream</code> body. Use a <code>TextDecoder</code> and a reader loop to pull chunks as they arrive.</p>
            <pre><code>const reader = res.body.getReader();
const decoder = new TextDecoder();
let buf = '';
while (true) {
  const { value, done } = await reader.read();
  if (done) break;
  buf += decoder.decode(value, { stream: true });</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Parse SSE lines &amp; render deltas</h3><p>Split on newlines, keep the trailing partial line in the buffer, and extract each <code>delta.content</code> to print immediately.</p>
            <pre><code>for (const line of buf.split('\n')) {
  if (!line.startsWith('data:')) continue;
  const payload = line.slice(5).trim();
  if (payload === '[DONE]') continue;
  const json = JSON.parse(payload);
  if (json.choices?.[0]?.delta?.content) append(json.choices[0].delta.content);
}</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Try the stream (try it)</h3><p>The panel below replays the exact SSE frame sequence the engine returns for a streaming turn.</p>
            <div class="tryit" data-tryit="chatstream">
              <div class="tryit-head"><span class="ti-label">POST /v1/chat/completions · SSE frames · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Streaming client built</span></label></div>
            </div>
          </div></div>
        </div>
        <p class="section-note">This is the real streaming path used by the example web client's chat panel. A real upstream (Ollama) produces the tokens; mock mode replays them. The reader loop is identical either way.</p>

        <h2 id="t-jobs-tut">Tutorial 19 — Submit &amp; track async jobs</h2>
        <p>Long-running work — conversions, growth runs, sweeps — should not block a request. The runtime exposes a
        job-record API so a web app can submit work, get a job id, and poll for its outcome.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Think of a job like a pizza order: you place the order (submit), you get a receipt number (the job id),
          and instead of standing in the shop waiting, you go away and periodically check "is my pizza ready?"
          (poll the job status). The engine works the same way — you <code>POST</code> the work, it returns a job id
          immediately, and you <code>GET</code> that id to see whether it's still running, done, or failed. This keeps
          your page responsive and lets many jobs run at once.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Submit a job</h3><p>POST the work description to <code>/v1/nexus/jobs</code>. The runtime accepts it, returns a job id, and works in the background.</p>
            <pre><code>const r = await fetch(base + '/v1/nexus/jobs', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ type: 'convert', model: 'llama-3-8b' }),
});
const { id } = await r.json();   // "job_42"</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Poll the job</h3><p>GET the job record by id. Read <code>state</code>; when it reaches a terminal state (<code>done</code>, <code>failed</code>) stop polling.</p>
            <pre><code>async function poll(id) {
  const r = await fetch(`${base}/v1/nexus/jobs/${id}`);
  const job = await r.json();
  if (['done', 'failed', 'canceled'].includes(job.state)) return job;
  await new Promise((res) => setTimeout(res, 1000));
  return poll(id);
}</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>List &amp; cancel</h3><p>GET <code>/v1/nexus/jobs</code> lists every job; POST to the cancel route to stop a running one. Both are real runtime routes.</p>
            <div class="tryit" data-tryit="job">
              <div class="tryit-head"><span class="ti-label">POST /v1/nexus/jobs · job record · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Async jobs wired</span></label></div>
            </div>
          </div></div>
        </div>
        <p class="section-note">The job API is implemented and gated in CI. Real completion of conversion/growth jobs depends on the model and hardware; the route reports honest state, never a fabricated result.</p>

        <h2 id="t-sweep-tut">Tutorial 20 — Run a coverage-certified sweep</h2>
        <p>A sweep answers a question by cutting a corpus into slices and working through them, producing a
        <strong>coverage certificate</strong> that proves how much of the corpus was actually read before answering.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Imagine you have a 100-page book and a question. Instead of reading every page, you cut the book into
          small sections, read each one, and keep notes on what each section says about the question. When you're
          done, you can state exactly which pages you read — say, 90 out of 100 — and attach a signed
          <strong>certificate</strong> proving that claim. A <strong>sweep</strong> does this for a document corpus:
          it slices the corpus, processes the slices, and hands you a certificate recording the coverage, so you
          know the answer was grounded in real, enumerated content rather than guessed.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Submit a question</h3><p>POST the question and corpus to <code>/v1/nexus/sweep/run</code>. The runtime accepts and returns a job reference for the sweep.</p>
            <pre><code>await fetch(base + '/v1/nexus/sweep/run', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ question: 'What is the engine?', corpus: 'docs' }),
});</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Read the coverage certificate</h3><p>When the sweep completes, the status route returns the number of slices, how many were covered, and a signed certificate (<code>nxcert_</code>) you can verify independently.</p>
            <div class="tryit" data-tryit="sweeprun">
              <div class="tryit-head"><span class="ti-label">GET /v1/nexus/sweep/status · coverage certificate · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Coverage-certified sweep understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Ground the answer in coverage</h3><p>Never present a sweep answer without its certificate. If coverage is incomplete, the honest move is to state the gap rather than imply full coverage.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Sweep &amp; certificate understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">The sweep surface is implemented and gated in CI. Actual coverage depends on the corpus being indexed; the certificate reflects what was truly processed.</p>

        <h2 id="t-tools-tut">Tutorial 21 — Tool execution &amp; side-effect gating</h2>
        <p>Tools routed by the middleware are executed through <code>POST /nexus/tools/execute</code>, but not
        freely — every tool has a capability level, and <code>write</code>/<code>destructive</code> calls are gated
        behind an approval.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>A tool is like a door with a security level. A <strong>readonly</strong> tool — reading a file — is a
          door anyone in the room can walk through: it just runs. A <strong>write</strong> tool — editing a file —
          is a door that locks until someone with authority unlocks it. A <strong>destructive</strong> tool — deleting
          data — needs an explicit, one-time approval. The engine checks the tool's level before it runs: readonly
          passes freely, write and destructive wait for a grant. This is how the middleware keeps an agent from
          doing damage without asking first.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Call a readonly tool</h3><p>POST the tool name and arguments. A readonly tool executes and returns its result directly.</p>
            <pre><code>await fetch(base + '/nexus/tools/execute', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ tool: 'fs:read_file', args: { path: 'notes.txt' } }),
});</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Understand the gating</h3><p>The tool's capability tag determines the path: <code>readonly</code> runs; <code>write</code>/<code>destructive</code> require an allow-once approval (DR-48–DR-52) before the middleware forwards the call.</p>
            <div class="tryit" data-tryit="toolexec">
              <div class="tryit-head"><span class="ti-label">POST /nexus/tools/execute · readonly tool · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Tool execution &amp; gating understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Verify the result</h3><p>The response carries the tool's result plus an <code>ok</code> flag. If gating denied the call, the response is an honest refusal with a reason — never a fabricated success.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Side-effect gating understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Tool execution is implemented and gated in CI. Real tool behavior depends on the registered toolkit; the middleware's gating and redaction are the enforced contract.</p>

        <h2 id="t-api-walk">Tutorial 22 — The full API walkthrough</h2>
        <p>The <a class="link" href="api.html">API reference</a> documents 276 routes across the proxy and runtime.
        This tutorial shows how to drive any route from a web app using the same pattern, and how to use the
        interactive playground to explore the surface before you code.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Every capability on this site — chat, models, jobs, sweeps, training, production — is just an HTTP
          request to a documented path. The API reference is the complete menu of those paths. This tutorial shows
          the one pattern that works for all of them: pick a method and a path, send the right JSON body if it's a
          POST, and read the JSON back. The playground lets you try any route live so you can see the exact
          request and response before writing code against it.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>The universal call helper</h3><p>A single helper covers GET and POST for every route. Build the URL, set the method and body, and parse the response.</p>
            <pre><code>async function call(base, path, { method = 'GET', body } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { ok: res.ok, status: res.status, data: await res.json().catch(() => null) };
}</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Call across families</h3><p>Same helper, different paths: models, state, tools, jobs, sweeps, training, production — 276 routes, one pattern.</p>
            <pre><code>call(proxy, '/nexus/state/summary');
call(runtime, '/v1/models');
call(runtime, '/v1/nexus/jobs');
call(runtime, '/v1/nexus/sweep/run', { method: 'POST',
  body: { question: 'What is the engine?', corpus: 'docs' } });</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Explore in the playground (try it)</h3><p>The playground lets you pick a route and fire a real request, showing the exact method, path and response. This is the fastest way to learn a route's shape.</p>
            <div class="tryit" data-tryit="playground">
              <div class="tryit-head"><span class="ti-label">API playground · any route · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>API walkthrough complete</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Handle errors honestly</h3><p>A route that depends on a real backend or hardware refuses with a named reason and a non-2xx status. Your client should surface that reason rather than pretending success.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Full API pattern understood</span></label></div>
          </div></div>
        </div>
        <p class="section-note">276 routes (37 proxy + 239 runtime) are documented with real descriptions. The playground's route picker lets you exercise any of them against a running engine.</p>

        <h2 id="t-nns">Tutorial 23 — Use the Neuro-Synaptic activation gate</h2>
        <p>The gate makes a feed-forward block do less work by dropping the weakest activations before the down
        projection. It is an opt-in trade-off: measurably faster, with a measurable quality cost.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>A neural layer computes a big list of numbers (activations). Most of them are small and contribute
          little. The <strong>activation gate</strong> is a filter that throws away the smallest ones before the
          next multiplication, so the layer does far fewer operations. The catch: throwing away information has a
          small cost in accuracy. So the gate is off by default, and you turn it on only when the speed win matters
          more than the small quality loss — and the <code>.nxn</code> profile records the calibrated threshold that
          keeps the loss acceptable.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Understand the two mechanisms</h3><p><strong>Threshold firing</strong> keeps an activation only if <code>|h_i| &gt; τ</code>; <strong>lateral inhibition</strong> lets a strong activation suppress weak neighbours, sharpening what survives.</p>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Profile the model</h3><p>The energy histogram measures how sparse the model's activations actually are, so <em>τ</em> is chosen from measurement, not guessed.</p>
            <div class="tryit" data-tryit="nnsgate">
              <div class="tryit-head"><span class="ti-label">Neuro-Synaptic gate · profile + block-sparse down · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Activation gate understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Choose a mode &amp; pay the cost</h3><p>Block-structured (32-wide blocks) or element-level (<code>ekeep</code>). Measured on Phi-4-mini: ~2× faster gated projections and 8–15% faster tokens at a 7–15% perplexity cost.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Trade-off understood</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Load a calibrated .nxn profile</h3><p><code>nexus-runtime nxn profile</code> measures a model and writes a signed <code>.nxn</code> sidecar; <code>nxn inspect</code> verifies it. Loading installs the keeps but the gate stays off until you turn it on.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Neuro-Synaptic gate complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Implemented in source with the numbers above measured on Phi-4-mini. Per-layer calibration automation is the next step.</p>

        <h2 id="t-vision">Tutorial 24 — Run native vision &amp; embeddings</h2>
        <p>NEXUS runs real specialised models in-process: a vision model that reads pictures and an embedding model
        that turns text into vectors — no Ollama, llama.cpp or Python involved.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Usually, to let a program "see" an image or turn words into searchable numbers, you'd call a separate
          tool like Ollama. NEXUS does it <strong>inside its own engine</strong>: the vision encoder and the text
          model run in the same process, and the picture's "meaning" is converted into special tokens that flow
          straight into the text engine. For embeddings, the same idea turns a sentence into a vector you can
          compare for similarity — all computed natively, so there's no external dependency to install or keep
          running.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Send a picture to native vision</h3><p>A Gemma 3 model with its vision projector reads a PNG: SigLIP encodes it, the projector turns it into soft tokens, and they enter the text engine.</p>
            <div class="tryit" data-tryit="vision">
              <div class="tryit-head"><span class="ti-label">Native vision · SigLIP + Gemma 3 projector · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Native vision understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Embed text natively</h3><p><code>POST /v1/embeddings</code> runs EmbeddingGemma or Qwen3-Embedding through the full forward pass, then pools, projects and normalises — real layers, not a mean of token rows.</p>
            <pre><code>curl -s localhost:11436/v1/embeddings \
  -d '{"model":"qwen3-embedding","input":"local-first AI"}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Use the vectors</h3><p>The returned vectors feed the hybrid retrieval system (FTS5 + cosine), so native embeddings power the engine's own search.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Native vision &amp; embeddings complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Embeddings and vision are implemented in source. BERT-family embedders and other vision families are the next stages.</p>

        <h2 id="t-slicing">Tutorial 25 — Slice &amp; grow huge models</h2>
        <p>Models far larger than RAM are loaded in slices, and models can be grown larger using three published
        techniques. This tutorial walks both.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>A 600-billion-parameter model won't fit in your computer's memory all at once.
          <strong>Slicing</strong> opens it as one logical model but loads it in pieces (slices), reading each into
          memory under a budget, checking it, and freeing it before loading the next. <strong>Growth</strong> does
          the opposite of fusing: instead of blending two same-size models into one same-size model, it builds a
          <em>bigger</em> model — by stacking extra layers (depth), widening the FFN (widen), or adding expert
          networks (MoE).</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Build a slice plan</h3><p>Tensors are grouped in forward order: head, then per layer a core slice and MoE expert groups, then tail. Oversized tensors are cut on row or expert boundaries.</p>
            <div class="tryit" data-tryit="slicing">
              <div class="tryit-head"><span class="ti-label">Big-model slicing · slice plan + dynamic load · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Big-model slicing understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Dynamic slicing under a RAM budget</h3><p>The budget is re-derived from measured free RAM before every admission; a slice that no longer fits is cut in two at run time (down to 1 MiB) and waits for memory to return.</p>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Grow a model</h3><p>Three methods: <strong>depth</strong> (stack layer ranges, SOLAR/Kim 2023), <strong>widen</strong> (concat FFNs with weights <code>Σ w_s·FFN_s(x)</code>, Net2Net/Chen 2016), <strong>moe</strong> (replace FFN with experts + router, sparse up-cycling/Komatsuzaki 2023).</p>
            <pre><code>nexus-runtime grow --method widen --sources a.nxm b.nxm --out grown.nxm</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>4</span></div><div class="ts-body">
            <h3>Know what is preserved</h3><p>Widen is function-preserving when sources are repeats with weights summing to 1; MoE is preserved when every expert is the base. Depth never preserves the function — it needs continued pre-training.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Slicing &amp; growth complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Slicing is implemented with a documented real run on a 671B model. Growth methods are implemented; whether a grown model retains quality is a measured research question.</p>

        <h2 id="t-sweepmodes">Tutorial 26 — Configure sweep modes &amp; retrieval</h2>
        <p>A sweep answers a question over text too big for one prompt by cutting it into slices and working through
        them. Sweep modes let you choose the strategy, and retrieval settings tune the search.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Imagine reading a 500-page report to answer one question. <strong>Sweep-till-answered</strong> keeps
          feeding the model windows of pages until it gives a confident answer; <strong>cycle-bounded</strong> reads
          exactly N cycles and stops; <strong>incremental</strong> reads a bit, re-decides, and reads a bit more.
          You pick the strategy based on whether you want speed or thoroughness, and you tune how the model searches
          its memory (retrieval) to decide which slices matter most.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Pick a sweep mode</h3><p>Choose sweep-till-answered, cycle-bounded, or incremental. Each controls how the runtime decides to stop.</p>
            <div class="tryit" data-tryit="sweepmodes">
              <div class="tryit-head"><span class="ti-label">Sweep modes · strategy + certificate · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Sweep modes understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Configure retrieval</h3><p>Set sources (FTS5, vector), hybrid mode and top-k for models, the <code>.nxm</code> model and the runtime, via retrieval-settings routes or the desktop.</p>
            <pre><code>curl -s localhost:11436/v1/nexus/retrieval/settings \
  -d '{"sources":["fts5","vector"],"top_k":8,"hybrid":true}'</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Read the coverage certificate</h3><p>Whatever mode you choose, the answer carries an <code>nxcert_</code> coverage certificate recording how much of the corpus was processed.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Sweep modes &amp; retrieval complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Sweep modes and configurable retrieval are implemented in source. Coverage depends on the indexed corpus.</p>

        <h2 id="t-cogentic">Tutorial 27 — Orchestrate proof discovery with Cogentic</h2>
        <p>Cogentic is a deterministic orchestration kernel for automated proof discovery: it runs rounds of provers
        and verifiers, but never does the maths itself. It supplies the discipline: dual verification, a verified
        ledger, and receipts.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Imagine a team trying to prove a hard theorem. Several people (provers) write candidate proofs; two
          independent critics (verifiers) each check every draft, and a draft only counts if <strong>both</strong>
          critics agree. A librarian (the auditor) files only the fragments that survived isolated re-checking into a
          permanent ledger, each with a tamper-proof receipt. Dead ends are recorded so nobody wastes time retrying
          them. NEXUS's Cogentic kernel is that organiser — it runs the rounds and enforces the rules; the actual
          thinking is done by your own agents.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Create a session</h3><p>POST a bounded problem statement, a round budget (1–64), prover slots per round (1–16) and 1–16 research directions to <code>POST /v1/nexus/cogentic</code>.</p>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Run a round with dual verification</h3><p>Each prover attempt gets one adversarial verdict plus a side-by-side cross-draft verdict. A draft is accepted only when both pass.</p>
            <div class="tryit" data-tryit="cogentic">
              <div class="tryit-head"><span class="ti-label">POST /v1/nexus/cogentic · dual verify + ledger · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Cogentic orchestration understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Read the ledger &amp; receipts</h3><p>Only fragments that survive isolated re-checking are promoted, deduplicated by normalised statement, each with a <code>cgl_&lt;24 hex&gt;</code> receipt. Verified counterexamples become exclusions.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Cogentic complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Implemented in source with unit tests; the browser Research view mirrors the rules offline. The proofs come from your agents — the kernel is the honest discipline.</p>

        <h2 id="t-aggregate">Tutorial 28 — Aggregate shared model updates safely</h2>
        <p>When many people share model updates, some may be broken or harmful. The robust aggregator combines a
        folder of updates into one for your own copy, so a minority of bad updates cannot pull the result far.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Imagine ten people each hand you a small suggested change to a model. One or two might be wrong or
          sneaky. Rather than taking any single suggestion, you <strong>combine all ten</strong> and lean on the
          majority: you trim any single change that's too large (clip to the median), and you trust a change more
          when it points the same way as a reference you trust. The result is one conservative update that a minority
          of bad suggestions can't drag off course. NEXUS does this for each of your copies — there's no central
          server and no single global model.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Verify every update</h3><p>Each <code>.nxu</code> is checked for signature, base, shapes and a norm cap before use; refused files are recorded with a reason code.</p>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Aggregate with median clipping &amp; trust</h3><p>Expand each to a dense delta, clip each target to the median norm across holders, and weight by <code>max(0, cosine(own, reference))</code> (or equal weights without a reference).</p>
            <div class="tryit" data-tryit="aggregate">
              <div class="tryit-head"><span class="ti-label">update aggregate · median clip + trust weights · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Robust aggregation understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Send it compactly</h3><p>Combine the result with <code>.nxz</code> compression and round-delta sending so a 600B-class update fits a home connection without losing a bit.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Aggregation &amp; compression complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">The aggregator and <code>.nxz</code> codec are implemented in source with fuzzing. The network that carries the updates is the next network-training task.</p>

        <h2 id="t-swarmset">Tutorial 29 — Configure the peer swarm (SWM-5)</h2>
        <p>The peer swarm's behaviour is governed by <code>swarm.json</code> and the <code>nexus-runtime swarm</code>
        command. This tutorial walks the settings, the consent gate and the kill switch — the SWM-5 surface that
        decides what a node shares and how it can be shut off instantly.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Think of the swarm like a shared workshop you can join. Before anything is shared, you read and accept
          a consent notice. Then you decide exactly what to share — with whom, and how much (disk and bandwidth).
          There is a master switch that's off until you opt in, separate toggles for sharing models, running
          inference and running training, and a big red kill button that instantly shuts the whole thing down in
          this process and locks it off. Nothing is sent until you've accepted consent and flipped the right
          switches.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Check status &amp; consent</h3><p>Read the effective state, the file location, the node id and the
            current consent text and version. <code>swarm status</code> reports <code>on</code>, <code>off</code> or
            <code>killed</code>; <code>swarm consent</code> prints the text you must accept before enabling.</p>
            <pre class="code"><code>nexus-runtime swarm status
nexus-runtime swarm consent</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Enable with consent &amp; set switches</h3><p>Turn the swarm on by accepting the current consent
            version, then set the switches you want. <code>--accept</code> records acceptance; without it the command
            fails and nothing turns on. Switches cover <code>lan_listen</code>, <code>seed</code>,
            <code>share_nxn</code>, <code>share_nxu</code>, <code>inference</code>, <code>training</code> and the peer
            scopes.</p>
            <pre class="code"><code>nexus-runtime swarm enable --accept
nexus-runtime swarm set inference on
nexus-runtime swarm set inference_peers trusted</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Consent &amp; switches configured</span></label></div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Trust peers &amp; fire the kill switch</h3><p>Add node ids from other users with
            <code>swarm trust add</code> (64-char lowercase hex, at most 256). The kill switch stops all swarm
            activity in this process at once and saves <code>enabled: false</code> — if the file can't be written,
            the in-process stop still holds (fail safe).</p>
            <pre class="code"><code>nexus-runtime swarm trust add &lt;node-id&gt;
nexus-runtime swarm kill
curl -X POST localhost:11436/v1/nexus/swarm/kill</code></pre>
            <div class="tryit" data-tryit="swarmkill">
              <div class="tryit-head"><span class="ti-label">swarm kill switch · process-wide stop · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Kill switch understood</span></label></div>
            </div>
          </div></div>
        </div>
        <p class="section-note">SWM-5 is implemented in source (<code>crates/nexus-swarm/src/settings.rs</code>,
        <code>crates/nexus-runtime/src/swarm_api.rs</code>) with the settings file, consent, kill switch, routes and
        CLI. Peer networking itself (QUIC + TLS) arrives in SWM-6/SWM-7 — turning the swarm on today records the
        choice but sends no outbound traffic.</p>

        <h2 id="t-sandbox">Tutorial 30 — Use the OS sandbox copies</h2>
        <p>The universal-sandbox plan gives every setup a set of per-OS project copies — <code>universal</code>,
        <code>linux</code>, <code>windows</code>, <code>macos</code> — driven by a flow file. This tutorial shows how
        a model proposes tool calls across the copies while the gateway keeps them safe.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Imagine one project that must work on four different operating systems. Instead of one codebase that
          might break on one OS, you keep four copies — a universal one and one per OS — and move work between them
          in stages: edit the universal copy, test on Linux and Windows, then fix the copy that failed. The NEXUS
          model suggests which file to read or which build to run, but it never runs them itself — the gateway
          checks and executes, so a model can't act with your permissions by mistake.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Read the flow file</h3><p>A <code>P2P-AI.md</code> flow file sets the stages and, per stage, which
            copy-prefixed tools are available — <code>universal.*</code>, <code>linux.*</code>,
            <code>windows.*</code>, <code>macos.*</code> — plus the required test targets.</p>
            <pre class="code"><code># stage "edit":    tools universal.*, p2p.stage
# stage "test":    tools linux.*, windows.*
# stage "debug":   tools windows.*   (the failing copy)</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Compile ToolCards per stage</h3><p>NEXUS compiles ToolCards for only the current stage's tools and
            returns tool calls — it never runs them. OS-prefixed names pass through byte-identical, so
            <code>windows.filesystem.write_file</code> is never stripped or renamed.</p>
            <div class="tryit" data-tryit="sandbox">
              <div class="tryit-head"><span class="ti-label">flow stage tool routing · returned, never run · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Stage routing understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Keep build &amp; test logs honest</h3><p>The Data Airlock keeps compiler and test error lines verbatim
            (file, line, code) while summarising the rest, and marks the output untrusted — so a summary can never
            hide an error the gateway needs to act on.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Sandbox flow &amp; airlock complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">The sandbox flow is a plan with tasks NX-P1…NX-P11; the P2P-AI profile, OS-prefixed
        names, stage hints and the airlock behaviour are implemented in source. The full multi-copy flow engine
        lives in P2P-AI's gateway, not in this repository.</p>

        <h2 id="t-swarmsessions">Tutorial 31 — Run swarm sessions &amp; exchange slices (SWM-6/7/8)</h2>
        <p>With consent granted, the swarm moves from "records the choice" to a real peer network. This tutorial
        walks the three new layers: QUIC + TLS 1.3 sessions with hole punching (SWM-6), LAN/rendezvous discovery
        (SWM-7) and verified, resumable slice exchange (SWM-8).</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Once you've opted in, your machine can talk to other NEXUS machines directly — no central server. They
          find each other on the local network (or through a rendezvous server), establish a secure, certificate-free
          connection by swapping and pinning each other's public keys, punch through the NAT between them, and then
          trade pieces of large models. Each piece is checked as it arrives, you can grab different pieces from
          different friends at once, and if you stop and restart you don't lose your progress.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Discover peers (SWM-7)</h3><p>LAN discovery listens on multicast and, after consent, announces a
            signed advert every 30 s. A <code>PeerTable</code> holds verified adverts; a <code>Directory</code>
            answers <code>lookup</code> and, on a rendezvous, <code>register</code> — a node registers only its own
            advert and learns the public address the rendezvous saw.</p>
            <pre class="code"><code>multicast 239.255.78.83:37478 (TTL 1) · advert every 30 s (post-consent)
directory: lookup (peer exchange) · register (own advert only)</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Punch a QUIC session (SWM-6)</h3><p>Both peers race dials to every candidate address of the other
            over QUIC + TLS 1.3. Authentication uses the swarm <strong>node keys as raw public keys</strong>
            (RFC 7250) — no certificates. When both dial at once, the packets open each side's NAT and the session
            establishes through the punched path. Messages are compressed then encrypted.</p>
            <pre class="code"><code>punch_connect: race dials to every candidate addr
auth: node public key pinned from the signed advert (RFC 7250)
frame: DEFLATE (if smaller) → encrypt; inflate capped at declared size</code></pre>
            <div class="tryit" data-tryit="quicsession">
              <div class="tryit-head"><span class="ti-label">QUIC hole-punch handshake · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>QUIC session understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Exchange slices (SWM-8)</h3><p>A peer holding a model becomes a <strong>SliceServer</strong>; a
            <strong>Download</strong> fetches missing slices <strong>rarest-first from several peers at once</strong>,
            each slice from one peer and hashed on arrival, into a private partial folder. Progress survives
            restarts; a bad slice bans that peer for the run.</p>
            <pre class="code"><code>manifest / have / chunk over a QUIC session
rarest_first · each slice one peer · SHA-256 on arrival
full-file hash → move to final name (never overwrite)</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Slice exchange complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">SWM-6/7/8 are implemented in source (<code>nexus_swarm::transport</code>,
        <code>discovery</code>, <code>exchange</code>) and gated in CI. The swarm manager that starts them after
        consent arrives with SWM-9, so a default install still sends nothing until consent is accepted.</p>

        <h2 id="t-ogec">Tutorial 32 — Run the omnimodal generative cortex</h2>
        <p>The <strong>omnimodal generative cortex</strong> (OGEC) unifies text, vision, audio, video and tools into
        one runtime. This tutorial shows how the thalamic router and predictive coding make it do less work.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Instead of five separate engines (one for text, one for images, one for sound, and so on), NEXUS has a
          single "brain" that handles everything. When input arrives, it first asks: "do I already expect this?" If
          the input matches the prediction, nothing happens — zero compute. Only the surprise, the difference
          between what came in and what was expected, gets routed to the part of the brain that handles it. So
          repetitive or predictable input costs almost nothing.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Normalise every modality to spike packets</h3><p>Text, vision, audio, video and tool signals are
            transduced at the sensory boundary into a <strong>universal spatio-temporal spike/latent bus</strong>,
            so one resident weight lattice serves every modality.</p>
            <pre class="code"><code>text/vision/audio/video/tools → sensory spike packets → thalamic hub</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Compute the prediction error</h3><p>The thalamic router computes
            <code>ε = ||incoming − top-down prediction||</code>. If <code>ε &lt; θ</code> the packet is suppressed
            (0 FLOPs, 0 memory reads); otherwise only the delta ε is routed to the matching cortical column.</p>
            <pre class="code"><code>ε = || sensory_packet − prediction ||
if ε < θ: suppress → 0 compute
else:     route delta ε to the cortical column</code></pre>
            <div class="tryit" data-tryit="ogec">
              <div class="tryit-head"><span class="ti-label">predictive-coding gate · ε threshold · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>Predictive coding understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Route to cortical columns</h3><p>The delta is dispatched to the matching cortical column built atop
            the Rubik's Cube weight lattice — linguistic, visuo-spatial/diffusion, or acoustic/temporal — so streaming
            video, audio and multi-turn chat skip deep recomputation when the prediction holds.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>Omnimodal cortex complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">OGEC is a specification (<code>docs/architecture/rubiks-cube-runtime/</code>) built on
        the Rubik's Cube lattice and the Neuro-Synaptic runtime; the predictive-coding gate is the same
        <code>ε</code>-threshold principle the activation gate uses, applied at the sensory boundary.</p>

        <h2 id="t-nnsruntime">Tutorial 33 — Control the Neuro-Synaptic gate at runtime (NNS-13)</h2>
        <p><strong>NNS-13</strong> makes the activation gate operable at runtime instead of only at build time.
        You can read every loaded model's gate state over HTTP and change a model's gate mode and expert mass
        without restarting — mirrored in the desktop's Runtime → Speed tab.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>Think of the gate as a throttle on how much of the model's internal math actually runs. Instead of
          rebuilding the model to change the throttle, you can now ask the running engine "what's the throttle
          on right now?" and "set it to this level" over the network, or click it in the desktop's Speed tab. The
          change applies to the loaded model immediately.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Read the neuro state</h3><p><code>GET /v1/nexus/neuro</code> reports, for every loaded model,
            the current <strong>gate mode</strong> (<code>off</code>, <code>keep=</code>, <code>tau=</code>,
            <code>ekeep=</code>, <code>sdown=</code>, <code>sffn=</code>), the <strong>expert mass</strong>, the
            <code>.nxn</code> profile summary and the sparse-copy bytes used.</p>
            <pre class="code"><code>GET /v1/nexus/neuro
→ [ { model, gate, expert_mass, nxn_profile, sparse_bytes }, ... ]</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Change a model's gate &amp; mass</h3><p><code>POST /v1/nexus/neuro/set</code> (management token
            required) changes one loaded model's gate mode and expert mass at runtime. On the desktop this is the
            Runtime → <strong>Speed</strong> tab, and <code>neuroSet</code> is a <strong>sensitive action</strong>
            that asks for native confirmation before it applies.</p>
            <pre class="code"><code>POST /v1/nexus/neuro/set  (management token)
{ model: "qwen3-coder", gate: "tau=0.1", expert_mass: 0.8 }</code></pre>
            <div class="tryit" data-tryit="neuro">
              <div class="tryit-head"><span class="ti-label">NNS-13 gate control · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>NNS-13 gate control understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Measure the trade-off</h3><p>The expert mass is tuned against long-text evaluation: on Granite 4.0 H
            Tiny over 1,024 WikiText-2 tokens, <code>mass=0.8</code> cost only <strong>+2.6% perplexity</strong> while
            running <strong>12% faster</strong>. Sparse projection copies are capped at 6 GiB per engine
            (CWE-400); anything past the cap falls back to the dense kernel on the sparsified input — same output,
            no speed-up.</p>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>NNS-13 complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Implemented in source (<code>crates/nexus-runtime/src/server.rs</code>,
        <code>neuro_gate.rs</code>) with route tests and a desktop Speed tab; the numbers above are measured on
        real models. See <a class="link" href="visuals.html">3D visualizations</a> for the gate.</p>

        <h2 id="t-swarmmgr">Tutorial 34 — Run the swarm manager (SWM-9)</h2>
        <p>The <strong>swarm manager</strong> is the service that actually runs the peer swarm inside
        <code>serve</code>. This tutorial walks enabling it, joining your models, fetching a model from peers and
        firing the kill switch.</p>
        <div class="callout tip"><div><h3>In plain terms</h3>
          <p>This is the real "on" button for sharing. Once you've given consent, the server watches your models
          folder, finds other NEXUS machines, keeps secure connections and downloads going, checks every piece as
          it lands, and stops everything instantly when you hit the kill switch. You don't run the discovery,
          punching or download commands yourself — the manager does it and reports its state.</p></div></div>
        <div class="tut-steps">
          <div class="tut-step"><div class="ts-mark"><span>1</span></div><div class="ts-body">
            <h3>Turn networking on</h3><p>Set <code>enabled: true</code> and accept consent in
            <code>swarm.json</code>, then the manager starts (one UDP socket for STUN + QUIC, LAN announce,
            rendezvous registration, slice server and directory). It joins the swarm of every
            <code>*.gguf</code> in the models folder, building the manifest with the <code>SWM-4</code> builder and
            a 64 MiB slice size so peers holding the same files derive the same swarm id.</p>
            <pre class="code"><code>swarm.json: { "enabled": true, "consent_version": ... }
NEXUS_SWARM_NETWORK=0 forces networking off whatever the settings say</code></pre>
            <div class="tryit" data-tryit="swarmmgr">
              <div class="tryit-head"><span class="ti-label">SWM-9 manager lifecycle · simulated</span><span class="ti-status">Click Run</span></div>
              <div class="tryit-body"><div class="ti-out" data-tryit-out>Response will appear here.</div></div>
              <div class="ts-actions"><button class="btn small" data-tryit-run>Run</button><label class="tut-check"><input type="checkbox"><span>SWM-9 manager understood</span></label></div>
            </div>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>2</span></div><div class="ts-body">
            <h3>Fetch a model from peers</h3><p><code>POST /v1/nexus/swarm/fetch</code> (management token) looks
            the swarm up at a rendezvous, dials up to <strong>8 offering peers</strong> and downloads within the
            disk cap, counting every model it downloads in the run against <code>max_disk_mb</code>.</p>
            <pre class="code"><code>POST /v1/nexus/swarm/fetch  (management token)
{ "swarm": "&lt;swarm id&gt;" }  →  dials ≤ 8 peers, Download within disk room</code></pre>
          </div></div>
          <div class="tut-step"><div class="ts-mark"><span>3</span></div><div class="ts-body">
            <h3>Watch status &amp; fire the kill switch</h3><p><code>GET /v1/nexus/swarm/status</code> reports the
            running manager's networking, peers, swarms, public address (port only), banned peers and bytes
            downloaded. <code>POST /v1/nexus/swarm/kill</code> aborts the manager's tasks, closes the endpoint and
            drops it at once, saving <code>enabled: false</code>.</p>
            <pre class="code"><code>GET  /v1/nexus/swarm/status   → networking · peers · swarms · banned · bytes
POST /v1/nexus/swarm/kill    → abort tasks, close endpoint, drop manager</code></pre>
            <div class="ts-actions"><label class="tut-check"><input type="checkbox"><span>SWM-9 manager complete</span></label></div>
          </div></div>
        </div>
        <p class="section-note">Implemented in source (<code>nexus_swarm::manager::SwarmManager</code>, owned by
        <code>nexus-runtime serve</code> via <code>swarm_node.rs</code>); manager labs and runtime end-to-end tests
        are gated in CI (81 of 81 swarm tests). See the <a class="link" href="visuals.html">3D visualizations</a>
        for the manager scene.</p>

        <div class="callout info"><div><h3>You finished the tutorials</h3>
          <p>You have walked the full stack: middleware, web integration, streaming chat, tools and their gating, the airlock, model conversion, the desktop, jobs, measurement, sweeps, direct-load, the supervisor, training, production, the swarm/P2P peering layer, the complete API surface, the native model science (Neuro-Synaptic gate, native vision/embeddings, big-model slicing, growth, Cogentic and robust aggregation), swarm settings and consent, the OS sandbox copies, swarm QUIC sessions and slice exchange, the omnimodal
        generative cortex, runtime Neuro-Synaptic gate control and the swarm manager. For the complete route-by-route reference, see the <a class="link" href="api.html">developer API</a>, and for a working client to copy, see the <a class="link" href="examples.html">interactive example</a>.</p></div></div>
        </div>
      </div>
    </section>
"""
(OUT / "tutorials.html").write_text(page("Tutorials", "Interactive, follow-along guides across the full NEXUS Engine stack: proxy, web clients, streaming chat, tools and gating, the airlock, models, the desktop, jobs, sweeps, direct-load, supervisor, training, production, the swarm/P2P peering layer and the complete API surface.",
    "Tutorials", tut_body, prev=("wiki.html", "Wiki"), nxt=("examples.html", "Examples")))

# =====================================================================
# EXAMPLES — interactive, runnable example web client
# =====================================================================
# The full source is shown here inline so users can read & copy it. The same
# files also live in site/example/ and run as a standalone web app (embedded
# below via an iframe). The client connects to a running NEXUS Engine over
# its loopback HTTP API, with a demo-mode fallback for the embedded preview.
import re as _re
EX_INDEX = open(OUT / "example" / "index.html", encoding="utf-8").read()
EX_APP = open(OUT / "example" / "app.js", encoding="utf-8").read()

# Strip the leading block comment from the embedded index source for a clean viewer.
EX_INDEX_CLEAN = _re.sub(r"\s*<!--.*?-->\s*", "\n", EX_INDEX, count=1, flags=_re.S)
_html_esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

examples_body = hero("Examples", "Interactive example: a web client for NEXUS Engine",
    "A complete, dependency-free web page and JavaScript client that connects to a running NEXUS Engine and exercises its real HTTP API — health checks, model listing, streaming chat, proxy state, the tool registry and execution, config, the supervisor, direct-load, retrieval queries, jobs, sweeps, passive training, production records and exports. Every panel issues a genuine fetch; a request inspector shows the exact method, target and body. Run it locally against your engine, or try the live embedded preview (which falls back to demo mode when no engine is reachable). The full source for both files is shown inline.",
    [("real-stack", ""), ("zero dependencies", "subtle"), ("request inspector", "subtle")]) + """
    <section class="section">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="Examples contents"><h4>Contents</h4><ul>
          <li><a href="#preview">Live preview</a></li>
          <li><a href="#run">Run it locally</a></li>
          <li><a href="#how">How it works</a></li>
          <li><a href="#source">Full source</a></li>
          <li><a href="#patterns">Connect from your site</a></li>
        </ul></aside>
        <div class="prose">
          <h2 id="preview">Live preview</h2>
          <p>The client below is the real <code>example/index.html</code> + <code>example/app.js</code>, embedded in an iframe.
          It tries to reach a NEXUS Engine on <code>127.0.0.1:11435</code> (proxy) and <code>11436</code> (runtime).
          From this hosted page it cannot reach your local loopback, so it automatically falls back to
          <strong>demo mode</strong> — replaying realistic sample responses so you can see the exact request and
          response shapes. Click <strong>Force demo mode</strong> to be sure, or <strong>Check services</strong>
          to see the detection logic.</p>
          <div class="embed-frame">
            <div class="embed-bar">
              <span class="eb-title">example/index.html · live preview</span>
              <a href="example/index.html" target="_blank" rel="noopener">Open full page ↗</a>
            </div>
            <iframe src="example/index.html" title="NEXUS Engine example web client — live preview" loading="lazy"></iframe>
          </div>
          <p class="embed-note">The iframe loads the static files; the client's demo mode is what you see here.
          To talk to a real engine, run the files locally (below) so the browser shares the loopback with the engine.</p>

          <h2 id="run">Run it locally</h2>
          <p>The example is two files with no build step. Serve the <code>example/</code> folder next to a running engine.</p>
          <div class="steps">
            <div class="step"><div><h3>Start the engine</h3><p>Run the proxy with a mock upstream (or Docker) so the example has something to talk to.</p>
              <pre><code>cargo build --release --workspace
make mock-proxy
# or: docker compose up --build</code></pre></div></div>
            <div class="step"><div><h3>Serve the example</h3><p>From the <code>site/</code> directory, serve static files. Any static server works.</p>
              <pre><code>python3 -m http.server 8137 --directory site
# then open http://127.0.0.1:8137/example/index.html</code></pre></div></div>
            <div class="step"><div><h3>Open the client</h3><p>The client auto-detects the engine on the default loopback ports. If it finds the engine, the badge reads <strong>LIVE</strong>; otherwise it runs in demo mode.</p>
              <pre><code># in the client, click "Check services"
# LIVE = connected · DEMO MODE = sample data</code></pre></div></div>
            <div class="step"><div><h3>Try the buttons</h3><p>Each button fires a real request to a documented route: <strong>Load models</strong> → <code>GET /v1/models</code>, <strong>Proxy state</strong> → <code>GET /nexus/state/summary</code>, <strong>Tools registry</strong> → <code>GET /nexus/tools</code>, <strong>Jobs</strong> → <code>GET /v1/nexus/jobs</code>, <strong>Sweep</strong> → <code>POST /v1/nexus/sweep/run</code>, <strong>Retrieval query</strong> → <code>POST /v1/nexus/retrieval/query</code>, <strong>Tool execution</strong> → <code>POST /nexus/tools/execute</code>, <strong>Export</strong> → <code>GET /v1/nexus/production/export</code>, and <strong>Send chat</strong> → a streaming <code>POST /v1/chat/completions</code>. The <strong>request inspector</strong> logs the exact method, target and body for every call.</p></div></div>
          </div>

          <h2 id="how">How it works</h2>
          <p>The client is a thin, honest HTTP wrapper around the engine's loopback API. The pattern is the same one
          you would use to connect NEXUS Engine from any web app:</p>
          <ul>
            <li><strong>Base URL + path.</strong> Each call builds a <code>fetch(baseUrl + path)</code> against the proxy (<code>:11435</code>) or runtime (<code>:11436</code>).</li>
            <li><strong>JSON in, JSON out.</strong> Requests send <code>Content-Type: application/json</code>; responses are parsed and rendered. Non-2xx or network errors become structured results, never unhandled exceptions.</li>
            <li><strong>Demo-mode fallback.</strong> When the engine is unreachable (CORS, loopback mismatch, or no engine running), the client replays sample responses so the UI is always demonstrable. This mirrors the project's mock-upstream approach.</li>
            <li><strong>Real-stack, not mock.</strong> There is no mock engine behind these panels — every call is a genuine <code>fetch</code> to the engine's HTTP surface. Demo mode is a graceful fallback only, used when no engine is reachable, and is clearly badged so it is never mistaken for the live path.</li>
            <li><strong>Streaming read.</strong> The chat panel reads the SSE response body token-by-token from the real response <code>ReadableStream</code>, the same way any streaming client would.</li>
            <li><strong>Loopback-only.</strong> The engine binds <code>127.0.0.1</code>. A browser page served from the same machine can reach it; a hosted page (like this preview) cannot, which is why demo mode exists.</li>
          </ul>
          <div class="callout info"><div><h3>Why not call the engine directly from this page?</h3>
            <p>The engine is loopback-only and the hosted preview runs on Vercel's network, not your machine. A real integration must run where the engine runs — see <a class="link" href="#patterns">Connect from your site</a> for the patterns that make this safe.</p></div></div>

          <h2 id="source">Full source</h2>
          <p>Two files, shown in full. Copy them into a new folder (or the <code>example/</code> directory) and open <code>index.html</code>.</p>

          <div class="codetabs">
            <div class="ctablist" role="tablist" aria-label="Example source files">
              <button class="ctab active" type="button" role="tab" aria-selected="true" aria-controls="cp-index" id="ct-index">index.html</button>
              <button class="ctab" type="button" role="tab" aria-selected="false" aria-controls="cp-app" id="ct-app">app.js</button>
            </div>
            <div class="cpanel active" role="tabpanel" id="cp-index" aria-labelledby="ct-index"><span class="clabel">HTML · self-contained</span><pre><code>""" + _html_esc(EX_INDEX_CLEAN) + """</code></pre></div>
            <div class="cpanel" role="tabpanel" id="cp-app" aria-labelledby="ct-app" hidden><span class="clabel">JavaScript · fetch API</span><pre><code>""" + _html_esc(EX_APP) + """</code></pre></div>
          </div>
          <p class="section-note">Use the tabs to switch between the two files. The copy button on each panel copies the active file's source.</p>

          <h2 id="patterns">Connect from your site</h2>
          <p>The example uses the simplest pattern — same-origin, loopback, browser <code>fetch</code>. For production
          web apps, pick the pattern that matches where your engine runs and who your users are:</p>
          <div class="grid two">
            <div class="card accent-teal"><h3>Same-machine (desktop tools)</h3>
              <p>Your web app runs on the same machine as the engine. Call the loopback URLs directly with <code>fetch</code>. The browser reaches <code>127.0.0.1:11435</code> because it is local.</p>
              <pre><code>fetch('http://127.0.0.1:11435/nexus/state/summary')
  .then(r => r.json())
  .then(state => render(state));</code></pre>
              <p class="note">This is the pattern the example client uses. Safe because the engine is loopback-only.</p></div>
            <div class="card accent-violet"><h3>Through a backend proxy</h3>
              <p>Your web app runs on a server and the engine runs elsewhere. Put a small authenticated backend in front of the engine so the browser never holds the engine address or token. The backend validates, rate-limits, and forwards.</p>
              <pre><code>// your backend (Node/Python/etc.)
app.get('/api/nexus/state', async (req, res) => {
  if (!authorized(req)) return res.status(401).end();
  const r = await fetch(`${ENGINE}/nexus/state/summary`);
  res.json(await r.json());
});</code></pre>
              <p class="note">Keeps the engine loopback-only; your server is the only client that reaches it.</p></div>
          </div>
          <div class="grid two">
            <div class="card accent-teal"><h3>CLI &amp; scripts (no browser)</h3>
              <p>For automation, pipelines and scripts, use <code>curl</code> or the <code>nexus-cli</code> directly against the loopback API — no browser involved.</p>
              <pre><code>curl -s localhost:11435/nexus/state/summary | jq
nexus-cli status --proxy-url localhost:11435
nexus-cli tools route -q "read a pdf" -k 5</code></pre></div>
            <div class="card accent-violet"><h3>Desktop app (Tauri bridge)</h3>
              <p>NEXUS Desktop never calls the services directly. It forwards a validated <code>(method, path, body)</code> through a single Tauri <code>bridge_call</code> command; sensitive actions require a native allow-once confirmation. Reuse this pattern for any desktop integration.</p>
              <pre><code>// Tauri renderer
const { data } = await invoke('bridge_call', {
  table: 'proxy', method: 'GET',
  path: '/nexus/state/summary'
});</code></pre></div>
          </div>
          <div class="callout"><div><h3>Security reminder</h3>
            <p>The engine is loopback-only and carries strict headers. Never expose the loopback ports to the public internet without an authenticated proxy in front. The MCP gateway enforces server/tool allow-lists, schema pins, rate limits and secret redaction — see <a class="link" href="architecture.html#security">the security model</a>.</p></div>
            <div class="callout-code"><pre>// loopback-only · never public</pre></div></div>
        </div>
      </div>
    </section>
"""
(OUT / "examples.html").write_text(page("Example: a web client for NEXUS Engine",
    "A complete, runnable example web client and JavaScript that connects to a NEXUS Engine and exercises its HTTP API, with a live embedded preview and full source code.",
    "Examples", examples_body, prev=("tutorials.html", "Tutorials"), nxt=("screenshots.html", "Screenshots")))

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
    "Screenshots", shots_body, prev=("examples.html", "Examples"), nxt=("status.html", "Status")))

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
            <li>Native model science: Neuro-Synaptic activation gate with block-sparse kernels, DeepSeek MLA/MoE, native embeddings, SigLIP vision and in-process LoRA training</li>
            <li>Measured Neuro-Synaptic predictive-coding (NNS-2/NNS-3) results on real models: Qwen3-Coder-30B-A3B and gpt-oss-20b on the owner's PC</li>
            <li>Big-model slicing (shard sets, dynamic RAM-budgeted slicing, sliced fusing, MXFP4) and model growth (depth / widen / MoE)</li>
            <li>The omnimodal generative cortex: tiled and tiny VAE decoding, patch-convergence profiling, streaming music/speech</li>
            <li>Cogentic proof-discovery orchestration with dual adversarial verification, a verified ledger and receipts</li>
            <li>Robust <code>.nxu</code> aggregation (median-norm clipping, cosine trust weights) and bit-exact <code>.nxz</code> compression</li>
            <li>Swarm peering end to end: STUN discovery, signed adverts, capability switches, slice manifests (SWM-1–SWM-4), settings/consent/kill switch (SWM-5), QUIC + TLS 1.3 sessions and hole punching (SWM-6), LAN/rendezvous discovery (SWM-7), verified, resumable slice exchange (SWM-8) and the <strong>SWM-9 swarm manager</strong> running inside <code>serve</code> (join GGUF models, rescan, <code>/v1/nexus/swarm/fetch</code>, kill switch)</li>
            <li>Neuro-Synaptic gate controllable at runtime: <code>GET /v1/nexus/neuro</code> and <code>POST /v1/nexus/neuro/set</code> over HTTP, plus the desktop Runtime → Speed tab (<strong>NNS-13</strong>), and NNS-3 long-text expert-mass evaluation over 1,024 WikiText-2 tokens</li>
            <li>Sweep modes, configurable retrieval, mid-prompt injection, growth limits and production-backend merge/quantise/train</li>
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
            <li>Measured quality of grown models and of gate-sparsified checkpoint fidelity beyond the Phi-4-mini reference</li>
            <li>End-to-end multi-node swarm hole punching, relayed sharing and the network that carries <code>.nxu</code> updates</li>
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
visuals_body = """<section class="section">
  <div class="wrap">
    <div class="hero-sm">
      <span class="eyebrow">VISUAL RUNTIME</span>
      <h1>3D visualizations of the runtime</h1>
      <p>Every capability this engine implements runs on real mathematics. This page turns that math into
      interactive 3D renders you can rotate, zoom and watch run — the Rubik's Cube tensor lattice, the
      Neuro-Synaptic activation gate, big-model slicing (with the executed slice and its changing resident
      RAM object shown), the peer swarm, tool routing, the OS sandbox copies, the model formats,
      speculative decoding, network aggregation, the Cogentic proof ring, the swarm's QUIC sessions and
      hole punching, slice exchange across peers, the omnimodal cortex, model growth, the supervisor and
      the <strong>SWM-9 swarm manager</strong>. Each scene is a live WebGL render driven by Three.js, with
      displayed 3D labels, the underlying formula, and a live readout beside it.
      These are visual representations of the runtime's behaviour, not the engine itself — they are built
      to make the science legible, and every one corresponds to code and specification in the tree.</p>
    </div>
    <div class="callout tip"><div><h3>How to read these</h3>
      <p>Click a scene tab to load it. Drag to orbit, scroll to zoom, and use the controls under each
      canvas. Colours are consistent across scenes: <span style="color:var(--teal)">teal</span> marks
      active/running work, <span style="color:var(--violet)">violet</span> marks a resident resource or
      stationary weight, <span style="color:var(--amber)">amber</span> marks a gate, threshold or decision
      point, and <span style="color:var(--dim)">muted</span> marks idle or queued work. The readout under
      each scene updates live from the simulation.</p></div></div>

    <div class="viz-tabs" id="vizTabs">
      <button class="viz-tab active" data-viz="rubik">1 · Rubik's Cube lattice</button>
      <button class="viz-tab" data-viz="gate">2 · Neuro-Synaptic gate</button>
      <button class="viz-tab" data-viz="slicing">3 · Big-model slicing</button>
      <button class="viz-tab" data-viz="swarm">4 · Swarm topology</button>
      <button class="viz-tab" data-viz="router">5 · Tool routing</button>
      <button class="viz-tab" data-viz="sandbox">6 · OS sandbox copies</button>
      <button class="viz-tab" data-viz="formats">7 · Model formats</button>
      <button class="viz-tab" data-viz="spec">8 · Speculative decoding</button>
      <button class="viz-tab" data-viz="agg">9 · Network aggregation</button>
      <button class="viz-tab" data-viz="cogentic">10 · Cogentic proofs</button>
      <button class="viz-tab" data-viz="quic">11 · Swarm QUIC sessions</button>
      <button class="viz-tab" data-viz="exchange">12 · Slice exchange</button>
      <button class="viz-tab" data-viz="ogec">13 · Omnimodal cortex</button>
      <button class="viz-tab" data-viz="growth">14 · Model growth</button>
      <button class="viz-tab" data-viz="supervisor">15 · Supervisor &amp; backends</button>
      <button class="viz-tab" data-viz="swarmmgr">16 · Swarm manager (SWM-9)</button>
    </div>

    <!-- 1 RUBIK -->
    <div class="viz-panel active" id="viz-rubik">
      <div class="viz-stage" data-viz-canvas="rubik">
        <div class="viz-hud"><span class="hud-tag">RUBIK'S CUBE · DYNAMIC TENSOR LATTICE</span><span class="hud-stat" id="hs-rubik">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="rubik" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="rubik" data-viz-act="speed">Speed</button>
          <button class="viz-btn" data-viz-toggle="rubik" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>Rubik's Cube Execution Model</strong> turns a monolithic one-shot forward pass into a
      <strong>3-dimensional stationary tensor lattice</strong>. Instead of locking the whole weight matrix
      <code>W ∈ ℝ^(d_model × d_ffn)</code> for a single prompt, the resident weights are partitioned along three
      axes and virtual sessions sweep through the sub-cubes:</p>
      <ul>
        <li><strong>Depth axis (Z)</strong> — the transformer stack split into contiguous layer blocks
          <code>L_0 … L_(k-1)</code>.</li>
        <li><strong>Width axis (X)</strong> — attention heads and FFN projections split into orthogonal
          sub-slices <code>S_0 … S_(m-1)</code> via zero-copy stride views (no weight duplication in RAM).</li>
        <li><strong>Temporal axis (Y)</strong> — concurrent virtual sessions <code>V_0 … V_(n-1)</code>
          interleaved across time, each claiming a free <code>(Z, X)</code> sub-cube as prior slices finish.</li>
      </ul>
      <p>The resident weight pool is <strong>1× RAM/VRAM</strong>, yet virtualises into <strong>4, 8, 12 or K
      concurrent virtual models</strong>. When a session finishes a slice, the scheduler reclaims its slot for a
      new session — the cycle ring in the render. The runtime exposes <strong>safe mutation windows</strong>
      between slice transitions, so mid-prompt steering and context appends touch one isolated session's KV ring
      without tearing down siblings.</p>
      <pre class="code"><code>Σ_i = ⟨ ℓ_cursor, [h_start : h_end], K_i, τ_phase ⟩
scores_slice = einsum(q_slice, K_cache[v, z, x], 'b t d, b s d -> b t s') / √d_slice
τ_phase ∈ { PREFILL, DECODE, MUTATE, YIELD }</code></pre>
      <div class="viz-readout" id="ro-rubik">Live readout: —</div>
    </div>

    <!-- 2 GATE -->
    <div class="viz-panel" id="viz-gate">
      <div class="viz-stage" data-viz-canvas="gate">
        <div class="viz-hud"><span class="hud-tag">NEURO-SYNAPTIC ACTIVATION GATE</span><span class="hud-stat" id="hs-gate">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="gate" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="gate" data-viz-act="tau">Threshold τ</button>
          <button class="viz-btn" data-viz-toggle="gate" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>Neuro-Synaptic activation gate</strong> (NNS-*) makes the dense feed-forward block do less
      work. After a block computes its SwiGLU/GeGLU intermediate activation <em>h</em>, the gate drops the weakest
      parts before the down projection, so the next matmul touches fewer values. Two mechanisms drive it:</p>
      <ul>
        <li><strong>Threshold firing</strong> — an element <em>h_i</em> is kept only if <code>keep_i = |h_i| &gt; τ</code>;
          everything below the energy threshold τ is zeroed.</li>
        <li><strong>Lateral inhibition</strong> — within a group, a strong activation suppresses its weaker
          neighbours, sharpening the surviving signal so the dropped mass carries the least information.</li>
      </ul>
      <p>The block-structured form selects whole 32-wide blocks (kept or zeroed); the element-level form (NNS-1b)
      zeros the smallest individual elements. An energy-histogram profiler measures how sparse a real model's
      activations actually are, so the threshold is chosen from measurement. Block-sparse kernels (Q8_0, Q4_0,
      F16, F32) read only the active blocks, so the savings are real in the matmul.</p>
      <pre class="code"><code>keep_i = |h_i| &gt; τ        (threshold firing)
h' = h · mask,   mask_i = keep_i
measured on Phi-4-mini: ~2× faster gated projections,
8–15% faster tokens, at 7–15% perplexity cost → opt-in</code></pre>
      <p>The calibration and suggested gate level are recorded in a signed <code>.nxn</code> sidecar — it
      <em>suggests</em> but never forces the gate on.</p>
      <div class="viz-readout" id="ro-gate">Live readout: —</div>
    </div>

    <!-- 3 SLICING -->
    <div class="viz-panel" id="viz-slicing">
      <div class="viz-stage" data-viz-canvas="slicing">
        <div class="viz-hud"><span class="hud-tag">BIG-MODEL SLICING · RAM-BUDGETED SHARDS</span><span class="hud-stat" id="hs-slicing">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="slicing" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="slicing" data-viz-act="budget">RAM budget</button>
          <button class="viz-btn" data-viz-toggle="slicing" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>big-model slicing</strong> engine loads models far larger than available RAM by cutting the
      shard set into <strong>forward-ordered slice plans</strong> that fit a budget. Each slice is a byte range
      with a SHA-256 digest; the loader walks the plan, mapping slices with <code>memmap2</code> as it goes. If a
      slice still won't fit, the <strong>dynamic slicer</strong> splits it to a 1 MiB floor. The render shows the
      model split into its <strong>head · core · experts · tail</strong> slices, each labelled with its byte range;
      a bright <strong>executor cursor</strong> sweeps the model left-to-right marking which slice is
      <strong>currently being executed</strong>, and the <strong>resident RAM object</strong> beside it changes
      with the slice — filling to that slice's resident bytes, with the previous slice's resident block fading
      away as it is freed. The inset shows the over-budget slice being split into 1 MiB sub-chunks streaming in,
      and every slice is verified byte-identical against its SHA-256 as it is consumed.</p>
      <pre class="code"><code>swarm_id = SHA-256("NEXUS-SWARM-V1\nswarm\n" + model_identity + manifest_digest)
plan = [head · core · experts · tail]   (forward-ordered)
coverage: every slice verified byte-identical against its SHA-256</code></pre>
      <p>Sliced fusing then merges multiple DeepSeek-MLA models whose GGUF layouts differ, and MXFP4 (gpt-oss
      type-39) weights decode through the shared quantisation path.</p>
      <div class="viz-readout" id="ro-slicing">Live readout: —</div>
    </div>

    <!-- 4 SWARM -->
    <div class="viz-panel" id="viz-swarm">
      <div class="viz-stage" data-viz-canvas="swarm">
        <div class="viz-hud"><span class="hud-tag">PEER SWARM · STUN + SIGNED ADVERTS</span><span class="hud-stat" id="hs-swarm">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="swarm" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="swarm" data-viz-act="caps">Capability</button>
          <button class="viz-btn" data-viz-toggle="swarm" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>peer swarm</strong> lets NEXUS nodes find each other and share model slices — on NEXUS's
      <em>own</em> STUN stack, deliberately separate from P2P-AI. <strong>STUN</strong> learns a node's public
      address through NAT (the XOR-MAPPED-ADDRESS attribute), classifying the mapping as hole-punchable or
      relay-needed. Each node publishes <strong>signed adverts</strong> (Ed25519, ≤ 600 s, replay-protected by a
      per-key counter, domain-separated as <code>NEXUS-SWARM-V1</code>) listing its addresses and the
      capabilities it offers.</p>
      <p>The closed capability set — <code>share.slices</code>, <code>share.nxn</code>, <code>share.nxu</code>,
      <code>run.engine.*</code>, <code>run.direct</code>, <code>run.cube.stage</code>, <code>run.nnsr.stage</code>,
      <code>run.ogec.*</code>, <code>train.lora.slice</code>, <code>train.aggregate</code> — is gated by
      <strong>opt-in switches</strong>, a peer scope (<code>Trusted</code> or <code>All</code>), and the OGEC gate.
      <strong>SWM-5</strong> adds the settings file, consent, and a process-wide <strong>kill switch</strong>:
      <code>swarm.json</code> is read at every command, every switch is off until consent is accepted, and
      <code>swarm kill</code> stops activity at once and saves <code>enabled: false</code>.</p>
      <pre class="code"><code>mapped_addr = attribute_value XOR transaction_id
advert = sign(Ed25519, "NEXUS-SWARM-V1\nadvert\n" + node + ...)
capability gate: every request re-checked on arrival (stale advert grants nothing)</code></pre>
      <div class="viz-readout" id="ro-swarm">Live readout: —</div>
    </div>

    <!-- 5 ROUTER -->
    <div class="viz-panel" id="viz-router">
      <div class="viz-stage" data-viz-canvas="router">
        <div class="viz-hud"><span class="hud-tag">TOOL ROUTING · HYBRID CAPABLE ROUTER</span><span class="hud-stat" id="hs-router">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="router" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="router" data-viz-act="topk">Top-k</button>
          <button class="viz-btn" data-viz-toggle="router" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>capability router</strong> plans and dispatches a request across registered tools. Each tool
      is compiled into a compact, capability-tagged <strong>ToolCard</strong>. The router scores every card with a
      <strong>hybrid</strong> function — FTS5 <strong>BM25</strong> keyword relevance plus <strong>cosine
      similarity</strong> of the query's capability vector against the card's tags — and injects the top 1–5 into
      the prompt, often cutting tokens by ~90%. The <strong>Data Airlock</strong> then archives any tool output
      over 250 tokens and returns a compact structural concept map.</p>
      <pre class="code"><code>score = BM25(q, D) + cos(q̂, c)
cos(a, b) = a·b / (|a| · |b|)
top-k ToolCards injected → Airlock archives outputs &gt; 250 tokens</code></pre>
      <p>For P2P-AI, ToolCards are compiled <strong>per flow stage</strong> and OS-prefixed names
      (<code>linux.filesystem.read_file</code>, <code>windows.build.run</code>) are returned byte-identical —
      never stripped, renamed or merged.</p>
      <div class="viz-readout" id="ro-router">Live readout: —</div>
    </div>

    <!-- 6 SANDBOX -->
    <div class="viz-panel" id="viz-sandbox">
      <div class="viz-stage" data-viz-canvas="sandbox">
        <div class="viz-hud"><span class="hud-tag">OS SANDBOX COPIES · PER-OS FLOW STAGES</span><span class="hud-stat" id="hs-sandbox">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="sandbox" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="sandbox" data-viz-act="stage">Stage</button>
          <button class="viz-btn" data-viz-toggle="sandbox" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>universal sandbox</strong> plan (NX-P1…NX-P11) gives every volunteer setup a
      <strong>OS-neutral toolkit</strong> plus <strong>one project copy per kind</strong> — <code>universal</code>,
      <code>linux</code>, <code>windows</code>, <code>macos</code> — synced through signed draft versions on the
      P2P-AI gateway. Tools are named by copy and passed through unchanged: <code>universal.filesystem.read_file</code>,
      <code>linux.build.run</code>, <code>windows.filesystem.write_file</code>.</p>
      <p>A <code>P2P-AI.md</code> <strong>flow file</strong> sets the stages — e.g. "edit in universal, then test
      on Linux and Windows, then fix in the failing OS copy". The gateway always runs the tool loop; the NEXUS
      model proposes tool calls, which are <strong>returned, never run</strong> — the gateway checks, routes and
      executes them under its own approval rules. This keeps NEXUS a stateless backend and prevents the
      confused-deputy problem.</p>
      <pre class="code"><code>stage "edit":    tools = universal.*, p2p.stage
stage "test":    tools = linux.*, windows.*
stage "debug":   tools = windows.*   (the failing copy)
NEXUS returns tool_calls; the gateway runs them (confused-deputy safe)</code></pre>
      <div class="viz-readout" id="ro-sandbox">Live readout: —</div>
    </div>

    <!-- 7 FORMATS -->
    <div class="viz-panel" id="viz-formats">
      <div class="viz-stage" data-viz-canvas="formats">
        <div class="viz-hud"><span class="hud-tag">MODEL FORMATS · CONTAINERS &amp; UPDATES</span><span class="hud-stat" id="hs-formats">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="formats" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="formats" data-viz-act="cycle">Cycle</button>
          <button class="viz-btn" data-viz-toggle="formats" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>NEXUS ships a family of container and update formats. Each is a signed, integrity-checked artefact with
      a distinct job in the pipeline. The render cycles through them, each drawn as a distinct 3D structure:</p>
      <div class="grid two">
        <div class="card"><h3><code>.nexus</code> — v1 binary container</h3>
          <p>64-byte-aligned, <code>memmap2</code>-mapped. Holds per-row/group-128 1.58-bit ternary weights,
          preserved F16/Q8/Q4 sensitive layers, MoE routing and Mamba/SSM graphs, with an embedded tokenizer and
          hardware profiles.</p></div>
        <div class="card"><h3><code>.nxm</code> — unified multi-modal container</h3>
          <p>v2 / v2.1 composite: text, image, voice and video components, tags itself as it grows, and carries
          signed integrity, a ledger and a production record.</p></div>
        <div class="card"><h3><code>.nxu</code> — signed model update</h3>
          <p>A verified low-rank adapter delta (the LoRA correction) that can be applied to a base model or
          shared across the network.</p></div>
        <div class="card"><h3><code>.nxz</code> — compressed transport</h3>
          <p>Bit-exact compressed form of <code>.nxu</code> with round-delta sending, so only the difference from
          the previous round travels the wire.</p></div>
        <div class="card"><h3><code>.nxn</code> — neuro-synaptic sidecar</h3>
          <p>A signed profile recording calibrated per-layer keep fractions and a suggested gate level, plus the
          perplexities it was measured at. Suggests; never forces.</p></div>
        <div class="card"><h3>SafeTensors-NX &amp; GGUF</h3>
          <p>SafeTensors-derived primitive layout for the fourth-mode cell format; GGUF TQ1_0/TQ2_0 ternary
          block types bridged losslessly into <code>Ternary2BitGrouped</code>.</p></div>
      </div>
      <div class="viz-readout" id="ro-formats">Live readout: —</div>
    </div>

    <!-- 8 SPEC -->
    <div class="viz-panel" id="viz-spec">
      <div class="viz-stage" data-viz-canvas="spec">
        <div class="viz-hud"><span class="hud-tag">SPECULATIVE DECODING · DRAFT &amp; VERIFY</span><span class="hud-stat" id="hs-spec">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="spec" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="spec" data-viz-act="ratio">Accept ratio</button>
          <button class="viz-btn" data-viz-toggle="spec" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p><strong>Speculative decoding</strong> uses a fast draft model to propose several tokens, then a slower
      target model verifies them in one pass. A draft token is <strong>accepted</strong> with probability that
      provably preserves the exact target distribution; rejected tokens are resampled from the residual, so no
      quality is lost while the accepted prefix is skipped. The render shows the draft chain, the verify pass,
      and the accept/reject decisions flowing through.</p>
      <pre class="code"><code>accept   = min(1, p_target / p_draft)
residual = (p_target − p_draft)₊
Expected speedup ∝ (1 − α) · d + 1, where α = reject rate, d = draft length</code></pre>
      <p>Because acceptance is a ratio of probabilities, the output distribution is <em>identical</em> to the
      target model's — speculative decoding trades compute, never quality.</p>
      <div class="viz-readout" id="ro-spec">Live readout: —</div>
    </div>

    <!-- 9 AGG -->
    <div class="viz-panel" id="viz-agg">
      <div class="viz-stage" data-viz-canvas="agg">
        <div class="viz-hud"><span class="hud-tag">NETWORK AGGREGATION · ROBUST MERGE</span><span class="hud-stat" id="hs-agg">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="agg" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="agg" data-viz-act="clip">Clip</button>
          <button class="viz-btn" data-viz-toggle="agg" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>Distributed training shares <code>.nxu</code> updates across a swarm, where some peers may be slow or
      wrong. <strong>Robust aggregation</strong> (NT-04) merges them so a minority cannot pull the result far:
      each update is verified (signature, base, shapes, norm), converted to its dense low-rank delta, then
      clipped to the <strong>median norm</strong> of the group per target and weighted by a <strong>cosine trust</strong>
      against a reference direction.</p>
      <pre class="code"><code>dense delta = (α / r) · B·A
clip(x)  = x · min(1, median_norm / |x|)
trust   = max(0, cos(own_dir, reference_dir))
merged  = Σ trust_i · clip(update_i)   (newest wins per key)</code></pre>
      <p>The <code>.nxz</code> transport then compresses the round's update bit-exactly, sending only the delta
      from the previous round.</p>
      <div class="viz-readout" id="ro-agg">Live readout: —</div>
    </div>

    <!-- 10 COGENTIC -->
    <div class="viz-panel" id="viz-cogentic">
      <div class="viz-stage" data-viz-canvas="cogentic">
        <div class="viz-hud"><span class="hud-tag">COGENTIC · PROOF-DISCOVERY RING</span><span class="hud-stat" id="hs-cogentic">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="cogentic" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="cogentic" data-viz-act="rounds">Rounds</button>
          <button class="viz-btn" data-viz-toggle="cogentic" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>Cogentic</strong> kernel (CG-01) is a deterministic <strong>proof-discovery
      orchestrator</strong>. It runs prover/verifier rounds where a draft is accepted only when
      <strong>two independent adversarial verdicts both pass</strong> — a dual-verify design that makes a bad
      proof expensive to slip through. Every accepted proof is recorded in a verified ledger and emitted as a
      <code>cgl_</code> receipt, so a claim is auditable after the fact.</p>
      <pre class="code"><code>accept(draft) = verdict_A(draft) ∧ verdict_B(draft)
ledger += receipt(draft, both_verdicts, round)
caps: rounds ∈ [1,64], prover slots ∈ [1,16], fail-closed</code></pre>
      <p>The render shows the ring of prover/verifier rounds, with drafts passing only through the dual-verify
      gate before landing in the ledger.</p>
      <div class="viz-readout" id="ro-cogentic">Live readout: —</div>
    </div>

    <!-- 11 QUIC -->
    <div class="viz-panel" id="viz-quic">
      <div class="viz-stage" data-viz-canvas="quic">
        <div class="viz-hud"><span class="hud-tag">SWARM SESSIONS · QUIC + TLS 1.3 · HOLE PUNCH</span><span class="hud-stat" id="hs-quic">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="quic" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="quic" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p><strong>SWM-6</strong> wires real peer sessions over <strong>QUIC with TLS 1.3</strong> (quinn + rustls,
      ring provider) on the very socket the STUN client used. There are <strong>no certificates and no
      certificate authority</strong>: both ends authenticate with their swarm <strong>node keys as raw public
      keys</strong> (RFC 7250). The dialer pins the key from the peer's signed advert; the listener learns the
      caller's node id from the handshake and can restrict to trusted peers. Request/response messages ride
      bidirectional streams, and every message is compressed (DEFLATE, only when smaller) then encrypted by the
      session, with inflate capped at the declared size.</p>
      <p><strong>Hole punching</strong> works because both peers race dials to every candidate address of the other
      at once — when both do it simultaneously, each side's packets open its own NAT mapping, and the QUIC session
      establishes through the punched path. The render shows the two peers behind their NAT walls, the STUN
      mapping, and the racing dial packets closing the path.</p>
      <pre class="code"><code>punch_connect: race dials to every candidate addr of the peer
auth: node public key (RFC 7250), pinned from the signed advert
frame: DEFLATE (if smaller) → encrypt → send; inflate capped at declared size</code></pre>
      <div class="viz-readout" id="ro-quic">Live readout: —</div>
    </div>

    <!-- 12 EXCHANGE -->
    <div class="viz-panel" id="viz-exchange">
      <div class="viz-stage" data-viz-canvas="exchange">
        <div class="viz-hud"><span class="hud-tag">SLICE EXCHANGE · SWM-8 · RESUMABLE MULTI-PEER</span><span class="hud-stat" id="hs-exchange">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="exchange" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="exchange" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p><strong>SWM-8</strong> turns the swarm into a real model-sharing network. A peer that has a complete (or
      partly downloaded) model becomes a <strong>SliceServer</strong>; anyone who needs it runs a
      <strong>Download</strong> that fetches the missing slices <strong>rarest-first, from several peers at
      once</strong> — each slice from one peer, hashed as it arrives, into a private
      <code>.nexus-swarm-partial/&lt;swarm id&gt;/</code> folder. Progress <strong>survives restarts</strong>; when
      every slice is held, each file is hashed in full and only then moved to its final name (never
      overwriting). A peer whose slice does not match is <strong>banned for the run</strong> and its slices go to
      other peers, and a peer's manifest is accepted only if it hashes to the swarm id the user asked for.</p>
      <pre class="code"><code>requests: manifest / have / chunk over a QUIC session
rarest_first: order missing slices by how few peers hold them
verify: SHA-256 on arrival + full-file hash before final move</code></pre>
      <p class="plain"><strong>In plain terms:</strong> imagine several friends each holding different pages of a
      huge book. You ask each of them for the pages they have that nobody else has, take each page from one person,
      and check it's the real page as it arrives. If someone hands you a wrong page, you stop using them for this
      round and get that page from someone else. You can stop and restart and you won't lose what you've already
      collected.</p>
      <div class="viz-readout" id="ro-exchange">Live readout: —</div>
    </div>

    <!-- 13 OGEC -->
    <div class="viz-panel" id="viz-ogec">
      <div class="viz-stage" data-viz-canvas="ogec">
        <div class="viz-hud"><span class="hud-tag">OMNIMODAL CORTEX · OGEC · PREDICTIVE CODING</span><span class="hud-stat" id="hs-ogec">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="ogec" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="ogec" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>omnimodal generative cortex</strong> (OGEC) unifies every modality into one runtime instead of
      separate text, vision, audio, video and tool pipelines. Every modality is normalised at the sensory boundary
      into <strong>spatio-temporal spike/latent packets</strong> entering a single <strong>thalamic router</strong>,
      which computes a <strong>prediction error</strong> <code>ε = ||incoming − top-down prediction||</code>. If
      ε is below threshold (a redundant frame, silence, boilerplate) the packet is <strong>suppressed — 0 compute
      cycles</strong>. Only the delta error is routed to the relevant <strong>cortical columns</strong> built atop
      the Rubik's Cube weight lattice.</p>
      <pre class="code"><code>ε = || sensory_packet − top_down_prediction ||
if ε < θ:  suppress → 0 FLOPs, 0 memory reads
else:       route delta ε to the matching cortical column</code></pre>
      <p>This is the <strong>predictive-coding</strong> principle (Friston / Rao-Ballard) mapped onto the runtime:
      higher areas predict, lower areas send only the error, and streaming video, audio and multi-turn chat skip
      deep recomputation when the prediction holds.</p>
      <div class="viz-readout" id="ro-ogec">Live readout: —</div>
    </div>

    <!-- 14 GROWTH -->
    <div class="viz-panel" id="viz-growth">
      <div class="viz-stage" data-viz-canvas="growth">
        <div class="viz-hud"><span class="hud-tag">MODEL GROWTH · DEPTH / WIDEN / MoE</span><span class="hud-stat" id="hs-growth">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="growth" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="growth" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p><strong>Model growth</strong> makes a model larger from existing same-architecture weights, in three
      methods. <strong>Depth growth</strong> (SOLAR / Kim 2023) stacks layer ranges from one or more models —
      not function-preserving without continued pre-training. <strong>Widen growth</strong> (Net2Net / Chen 2016)
      concatenates FFN neurons with per-source weights so the new FFN computes
      <code>Σ_s w_s · FFN_s(x)</code>, which is function-preserving for repeats with weights summing to 1.
      <strong>MoE growth</strong> (Komatsuzaki 2023, sparse up-cycling) replaces a dense FFN with expert FFNs plus
      a router.</p>
      <pre class="code"><code>depth:  stack layer ranges L_0..L_k        (SOLAR / Kim 2023)
widen:  FFN'(x) = Σ_s w_s · FFN_s(x)      (Net2Net / Chen 2016)
moe:    dense FFN → E experts + top-k router (Komatsuzaki 2023)</code></pre>
      <p>The render shows a base model on the left growing into a larger model on the right as the three methods
      add layers, width and experts — all from one resident weight pool.</p>
      <div class="viz-readout" id="ro-growth">Live readout: —</div>
    </div>

    <!-- 15 SUPERVISOR -->
    <div class="viz-panel" id="viz-supervisor">
      <div class="viz-stage" data-viz-canvas="supervisor">
        <div class="viz-hud"><span class="hud-tag">SUPERVISOR · HELPER PROCESSES · CONFORMANCE</span><span class="hud-stat" id="hs-supervisor">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="supervisor" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="supervisor" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>supervisor</strong> does not run everything in one process. It starts, watches, stops and
      <strong>sweeps</strong> long-running helpers — conversion workers, model backends, connectors — as separate
      processes, exposed through <code>/v1/nexus/supervisor</code> (list, start, stop, sweep). The
      <strong>backend protocol</strong> and the <code>/v1/nexus/backends/*</code> catalog describe how helpers are
      installed and checked for conformance, so a helper is verified before it is used.</p>
      <pre class="code"><code>GET  /v1/nexus/supervisor           list supervised helpers &amp; state
POST /v1/nexus/supervisor/start     start a helper
POST /v1/nexus/supervisor/stop      stop a helper
POST /v1/nexus/supervisor/sweep     sweep helpers (reclaim, restart policy)</code></pre>
      <p class="plain"><strong>In plain terms:</strong> the supervisor is like a process manager for the engine's
      background workers. Instead of one giant program doing everything, it keeps a set of small helper programs
      running, can start or stop any of them, periodically sweeps them to keep things tidy, and checks each helper
      conforms to the rules before letting it do work.</p>
      <div class="viz-readout" id="ro-supervisor">Live readout: —</div>
    </div>

    <div class="viz-panel" id="viz-swarmmgr">
      <div class="viz-stage" data-viz-canvas="swarmmgr">
        <div class="viz-hud"><span class="hud-tag">SWARM MANAGER · SWM-9 · ONE SERVICE</span><span class="hud-stat" id="hs-swarmmgr">—</span></div>
        <div class="viz-ctrl">
          <button class="viz-btn on" data-viz-toggle="swarmmgr" data-viz-act="play">Play</button>
          <button class="viz-btn" data-viz-toggle="swarmmgr" data-viz-act="net">Networking</button>
          <button class="viz-btn" data-viz-toggle="swarmmgr" data-viz-act="kill">Kill switch</button>
          <button class="viz-btn" data-viz-toggle="swarmmgr" data-viz-act="rotate">Auto-rotate</button>
        </div>
      </div>
      <p>The <strong>swarm manager (SWM-9)</strong> is the piece that makes the peer swarm actually run.
      <code>nexus_swarm::manager::SwarmManager</code> runs the whole stack — STUN, QUIC + TLS 1.3 endpoint, LAN
      announce, rendezvous, slice server and directory — as <strong>one service</strong> owned by
      <code>nexus-runtime serve</code>. It is reconciled with <code>swarm.json</code> every minute and right after
      every settings change: it starts only when <code>enabled</code> + consent are on and the kill switch is
      released, and stops at once when the swarm is turned off or the kill switch fires. <code>serve</code> joins
      the swarm of every <code>*.gguf</code> in the models folder (split sets by their first file), building the
      manifest with the <code>SWM-4</code> builder and one swarm-wide slice size (<code>SWARM_SLICE_BYTES</code>,
      64 MiB) so every node holding the same files derives the same swarm id; manifests are cached in
      <code>swarm/manifests/</code> and rescanned each minute. <code>POST /v1/nexus/swarm/fetch</code> looks a
      swarm up at a rendezvous, dials up to 8 offering peers and downloads within the disk cap; a peer that sends
      a bad slice is banned for the manager's life after three strikes.</p>
      <pre class="code"><code>serve owns one SwarmManager → reconcile with swarm.json (60 s + on change)
models/*.gguf → manifest (cached) → share = join swarm, seed
POST /v1/nexus/swarm/fetch → rendezvous lookup → dial ≤ 8 peers → Download → share
kill switch → abort tasks, close endpoint, drop manager
NEXUS_SWARM_NETWORK=0 → networking off whatever the settings say</code></pre>
      <p class="plain"><strong>In plain terms:</strong> this is the "on" button wired up. Instead of you running
      several commands and remembering which peers to talk to, the server watches your models folder, finds other
      NEXUS machines on the LAN or through a rendezvous, keeps the secure connections and downloads going, checks
      every piece as it lands, and stops the entire thing instantly the moment you flip the kill switch.</p>
      <div class="viz-readout" id="ro-swarmmgr">Live readout: —</div>
    </div>

    <h2 id="viz-science">The science behind each scene</h2>
    <p>These renders are visualisations of documented behaviour, not the engine running. Every formula shown
    corresponds to a specification or source module in the tree — the Rubik's Cube lattice to
    <code>docs/architecture/rubiks-cube-runtime/</code>, the gate to <code>crates/nexus-runtime/src/neuro_gate.rs</code>,
    slicing to <code>crates/nexus-ollama/src/big_model.rs</code>, the swarm to <code>crates/nexus-swarm/</code> and
    <code>crates/nexus-p2p-profile/</code>, routing to the proxy and <code>nexus-store</code> ToolCards, the
    sandbox to the P2P-AI integration plan, and aggregation to the network-training design. Where a technique is
    measured, the number is labelled; where it is a research direction, that is stated too. The deeper written
    treatment is in the <a class="link" href="architecture.html#science">architecture science section</a> and the
    <a class="link" href="whitepaper.html#formulas">key formulas card</a>.</p>
    <p class="section-note">The 3D engine (Three.js, MIT-licensed) is vendored locally under
    <code>vendor/three/</code> so the site stays fully self-contained and CSP-conformant — no external CDN
    request is made.</p>
  </div>
</section>
<script type="module" src="visuals.js"></script>
"""
(OUT / "visuals.html").write_text(page("3D visualizations", "Interactive Three.js renders of the NEXUS Engine runtime: the Rubik's Cube tensor lattice, Neuro-Synaptic gate, big-model slicing, peer swarm, tool routing, OS sandbox copies, model formats, speculative decoding, network aggregation and Cogentic proofs — with the underlying math beside each.",
    "Visuals", visuals_body, prev=("examples.html", "Examples"), nxt=("screenshots.html", "Screenshots")))

(OUT / "status.html").write_text(page("Project status", "The live state of the integrated tree: what exists in source, what is verified, and what still needs measured proof.",
    "Status", status_body, prev=("screenshots.html", "Screenshots"), nxt=None))

print("wrote index, whitepaper, architecture, wiki, tutorials, screenshots, visuals, status")
