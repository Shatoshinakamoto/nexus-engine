/**
 * File: sites2/src/pages/desktop.mjs
 * Purpose: the "Desktop" page of the sites2 prototype: what NEXUS Desktop is, shown with
 *          screenshots captured from the running app. The page shape takes cues from the
 *          desktop page of ltx.io (app screenshot hero, a numbered walk through the app,
 *          cards, install steps, questions); the words and pictures are NEXUS's own.
 *
 * Inputs:  the helper set from lib.mjs.
 * Outputs: trusted HTML for <main>.
 *
 * Content rule (owner): the screenshots are byte-identical copies of docs/screenshots
 *          (live captures of the Tauri app, not mock-ups). Views the app itself marks as
 *          experimental are marked the same way here, and the page says plainly that no
 *          installer is published yet. What a visitor must know about the published engine
 *          download (the Linux version it needs, its known privacy fault) is in the
 *          questions; docs/features/sites2-prototype.md lists every place to change when a
 *          new release is published.
 *
 * Security controls: values from data files are escaped by the helpers (CWE-79); no inline
 *          script, style or event handler (CSP, OWASP ASVS V14.4); links use the allow-listed
 *          bases (CWE-601). The commands shown run as the current user, never with sudo
 *          (CWE-250): system packages are named and linked, not installed by a command here.
 *          They build with `cargo --locked` and `npm ci --ignore-scripts`, so only what the
 *          lock files pin is built (CWE-494, CWE-829). They are the commands behind the
 *          Makefile's desktop targets, written out because Windows has no make.
 *
 * Dependencies: ../lib.mjs (through the helper set).
 */

/**
 * Render the desktop page body.
 * @param {object} h helper set from lib.mjs helpers()
 * @returns {string} HTML
 */
export function desktop(h) {
  const { img, status, evidence, kicker, code, doc, EXT, root, links, esc, halo } = h;
  const arrow = '<svg class="arrow" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';
  const feat = (name) => `${links.repo}/blob/main/docs/features/${name}.md`;

  /** The numbered walk through the app: a tab and its screenshot panel. */
  const views = [
    { id: 'home', media: 'desktop-home', title: 'Home', pill: 'shipped',
      text: 'What is running and what is not, at a glance: the proxy, the runtime, the tool gateway and Ollama if you use it. Below that, what to do first and what happened last.' },
    { id: 'chat', media: 'desktop-chat', title: 'Chat', pill: 'shipped',
      text: 'Pick a model and talk to it. A switch lets you chat with model files straight from disk, with no conversion step.' },
    { id: 'models', media: 'desktop-models', title: 'Models', pill: 'shipped',
      text: 'The models you have installed, the ones NEXUS found already on this computer, ways to get more, and a checker for NEXUS model files.' },
    { id: 'tools', media: 'desktop-tools', title: 'Tools and approvals', pill: 'shipped',
      text: 'Register MCP tools, set how they are routed and decide which ones must ask you first. Nothing is registered until you add it.' },
    { id: 'runtime', media: 'desktop-runtime', title: 'Runtime', pill: 'experimental',
      text: 'The native runtime\u2019s health, models, processor cores and memory, its current settings and a self-test of the model formats. The app marks this view Experimental, and so do we.' },
    { id: 'swarm', media: 'desktop-swarm', title: 'Swarm and graph', pill: 'experimental',
      text: 'The peer swarm starts switched off, with a plain notice of what turning it on means and a kill switch beside it. Letting peers run prompts or train on this computer stays off until you switch each one on.' },
    { id: 'activity', media: 'desktop-activity', title: 'Activity', pill: 'shipped',
      text: 'Every approval and every change: when it happened, what was asked, which service asked and what you decided.' },
  ];

  const tabs = views.map((v, i) => `<li role="presentation"><button type="button" class="num-tab" role="tab" id="tab-${v.id}" aria-controls="panel-${v.id}" aria-selected="${i === 0 ? 'true' : 'false'}"${i === 0 ? '' : ' tabindex="-1"'} data-tab><span class="num mono">0${i + 1}</span><span class="num-title">${esc(v.title)}</span></button></li>`).join('\n          ');
  const panels = views.map((v, i) => `<section class="num-panel" id="panel-${v.id}" role="tabpanel" aria-labelledby="tab-${v.id}" tabindex="0" data-panel${i === 0 ? '' : ' data-rest'}>
          <h3 class="num-panel-title"><span class="num mono">0${i + 1}</span>${esc(v.title)}</h3>
          <div class="num-media"><div class="stage-frame">${img(v.media)}</div></div>
          <p>${v.text}</p>
          <p class="meta-row">${status(v.pill)}</p>
        </section>`).join('\n        ');

  return `
<section class="hero hero-desktop" aria-labelledby="hero-title">
  <div class="wrap hero-in">
    ${kicker('NEXUS Desktop')}
    <h1 id="hero-title">The engine,<br><span class="grad">with a window on it.</span></h1>
    <p class="lead">One window to chat, manage models, connect tools and see everything the engine did. It runs as you, stays on this computer and asks before it acts.</p>
    <div class="actions">
      <a class="btn btn-lg" href="#start">Build it from source</a>
      <a class="btn btn-ghost btn-lg" href="${root}index.html#get">Get the engine alpha</a>
    </div>
    <p class="notice" role="note">${status('planned')}<span>Installers for the desktop app are not published yet. Today you build it from source. The alpha download holds the engine binaries only.</span></p>
  </div>
  <div class="wrap stage-wrap">
    <figure class="stage">
      <div class="stage-halo">${halo({ h: 540, seed: 4242, cls: 'stage-synapse stage-synapse-short' })}<div class="stage-frame stage-frame-crop">${img('desktop-first-run', { eager: true, alt: 'NEXUS Desktop, first-run setup (the upper part of the window). A welcome step with three cards: NEXUS runs for you, it stays on this computer, and it asks before it acts.' })}</div></div>
      <figcaption class="mono">The first thing the app shows (upper part of the window). Captured from the running app, like every screenshot on this page.</figcaption>
    </figure>
  </div>
</section>

<section class="section" id="views" aria-labelledby="views-title">
  <div class="wrap">
    <header class="section-head reveal">
      ${kicker('A walk through the app')}
      <h2 id="views-title">Seven views of the real app</h2>
      <p class="section-lead">Each screenshot shows the app running with the real engine behind it. The screenshots were added on 9 December 2026, and small things in the app have changed since. Its sidebar has more views than these seven. The ones it labels Experimental carry the same label here.</p>
    </header>
    <div class="numbered numbered-wide" data-tabs>
      <ul class="num-tabs" role="tablist" aria-label="Views of NEXUS Desktop" aria-orientation="vertical">
          ${tabs}
      </ul>
      <div class="num-panels">
        ${panels}
      </div>
    </div>
  </div>
</section>

<section class="section section-alt" id="safety" aria-labelledby="safety-title">
  <div class="wrap">
    <header class="section-head reveal">
      ${kicker('Safe by default')}
      <h2 id="safety-title">It runs for you, not over you</h2>
    </header>
    <ul class="cards" role="list">
      <li class="card reveal"><h3>Runs as you</h3><p>The app and the services it starts run under your own account. It does not need administrator rights.</p></li>
      <li class="card reveal"><h3>Stays on this computer</h3><p>The proxy, the runtime and the gateway listen on 127.0.0.1 only. Other machines on your network cannot reach them.</p></li>
      <li class="card reveal"><h3>Offline Mode ships on</h3><p>A fresh install makes no outside connections for you. You switch network features on one by one, when you want them.</p></li>
      <li class="card reveal"><h3>Asks before it acts</h3><p>Sensitive actions wait for your answer in a dialog drawn by the operating system, not by the app\u2019s own page. Its default answer is Cancel.</p></li>
      <li class="card reveal"><h3>Keeps a record</h3><p>Approvals and changes go into an append-only activity log. Each entry is chained to the one before by hash, so a removed entry shows.</p></li>
      <li class="card reveal"><h3>Peer sharing is opt-in</h3><p>The swarm is off until you turn it on, it tells you what that means first, and a kill switch turns it all off again.</p></li>
    </ul>
    <p class="section-foot reveal"><a class="link" href="${feat('claude-desktop')}" ${EXT}>Read how the desktop app is secured ${arrow}</a></p>
  </div>
</section>

<section class="section" id="start" aria-labelledby="start-title">
  <div class="wrap start-grid">
    <header class="section-head reveal">
      ${kicker('Getting started')}
      <h2 id="start-title">Build it in four steps</h2>
      <p class="section-lead">The app runs two engine programs, the proxy and the runtime, so you build those first. Run every command as yourself: none of them needs administrator rights.</p>
      <p class="meta-row">${evidence('2026-12-22_173818Z_sites2-build-steps_b0c9cb1', 'These steps on Ubuntu 24.04')}</p>
      <p class="meta-row">${status('planned')}<span class="src mono">Installers on the release page</span></p>
    </header>
    <div class="steps">
      <div class="step reveal">
        <h3>Before you start</h3>
        <ul class="ticks" role="list">
          <li>About 10 GB of free disk space, and 16 GB of memory: one part of the build needs 7 GB by itself.</li>
          <li>Rust, installed with rustup. The repository picks the exact release.</li>
          <li>Node.js 22.5 or newer. The tool gateway needs 22.13 or newer.</li>
          <li>On Linux: a C++ compiler, the development packages of WebKitGTK 4.1 and D-Bus, and a keyring such as GNOME Keyring or KWallet.</li>
          <li>On Windows: the Visual Studio C++ build tools.</li>
        </ul>
        <p class="step-foot"><a class="link" href="${links.repo}/blob/main/docs/commands/claude-rust.md" ${EXT}>All requirements by system ${arrow}</a></p>
      </div>
      <ol class="steps" role="list">
        <li class="step reveal">
          <h3><span class="num mono">01</span>Get the source</h3>
          <p>Two repositories, side by side: the engine is built with NEXUS Database from the folder next to it.</p>
          ${code('git clone https://github.com/Shatoshinakamoto/nexus-engine.git\ngit clone https://github.com/Shatoshinakamoto/nexus-database.git\ncd nexus-engine', 'Terminal')}
        </li>
        <li class="step reveal">
          <h3><span class="num mono">02</span>Build the engine</h3>
          <p>On four processor cores our first build took 13 minutes, after the download of its libraries.</p>
          ${code('cargo build --release --locked -p nexus-proxy -p nexus-runtime', 'Terminal')}
        </li>
        <li class="step reveal">
          <h3><span class="num mono">03</span>Install what the app needs</h3>
          <p>This installs exactly what the lock file lists and runs no install scripts.</p>
          ${code('npm --prefix claude-ui ci --ignore-scripts', 'Terminal')}
        </li>
        <li class="step reveal">
          <h3><span class="num mono">04</span>Build and open it</h3>
          <p>Compiling the app took us 2 more minutes. A short setup opens first, and nothing runs until you finish or skip it. In its step “Find NEXUS”, name your nexus-engine folder and choose the two programs you built.</p>
          ${code('npm --prefix claude-ui run build\ncd claude-rust\ncargo run --locked -p claude-rust', 'Terminal')}
        </li>
      </ol>
    </div>
  </div>
</section>

<section class="section section-alt" id="faq" aria-labelledby="faq-title">
  <div class="wrap faq-grid">
    <header class="section-head reveal">
      ${kicker('Questions')}
      <h2 id="faq-title">Before you build</h2>
    </header>
    <div class="faq reveal">
      <details><summary>Why is there no installer?</summary><p>The project is in alpha. Engine binaries are published for Windows and Linux PCs with an Intel or AMD processor and for Macs with an Apple chip, and they are unsigned. The Linux runtime in that download needs glibc 2.43 or newer. Ubuntu 26.04 has that version. Ubuntu 24.04 does not, so there it does not start, but one you build yourself does. No installer for the desktop app has been published yet. The repository holds the script that builds them, and publishing them is planned.</p></details>
      <details><summary>Which systems does it run on?</summary><p>The app is built with Tauri. It is driven end to end in tests on Linux, and it is built and tested on Windows. It has not been tested on macOS yet, although engine binaries for Macs with an Apple chip are published.</p></details>
      <details><summary>Does it send my chats anywhere?</summary><p>No. Models run on your computer, services listen on 127.0.0.1 only and Offline Mode is on from the start. There is no telemetry and no account.</p><p>The published alpha 4 has one known fault here. If a proxy server is set on your computer, that download can send your chats to it. The source you build from is fixed, but a new download is not out yet. <a class="link" href="${feat('local-only-http')}" ${EXT}>What happens and how to avoid it</a></p></details>
      <details><summary>Can I use the models I already have?</summary><p>Yes. The Models view lists what it finds from Ollama and LM Studio, and direct loading runs GGUF and safetensors files as they are. <a class="link" href="${doc('learn/direct-loading.html')}" ${EXT}>How direct loading works</a></p></details>
      <details><summary>What do the Experimental labels mean?</summary><p>The view works and you can use it, but it may change and it has had less testing. The app marks these views itself, in its sidebar.</p></details>
    </div>
  </div>
</section>

<section class="closing closing-slim" aria-labelledby="closing-title">
  <div class="wrap closing-in">
    <h2 id="closing-title">See what it runs.</h2>
    <div class="actions">
      <a class="btn btn-lg" href="${root}models/">Explore the models ${arrow}</a>
      <a class="btn btn-ghost btn-lg" href="${links.repo}" ${EXT}>Source on GitHub</a>
    </div>
  </div>
</section>
`;
}
