/**
 * File: sites2/src/pages/home.mjs
 * Purpose: the home page of the sites2 prototype. Its section order takes cues from the
 *          layout of ltx.io (announcement line, centred hero over one large picture, a
 *          statement, a featured piece of research above a list of rows, a sideways list of
 *          cases, principle rows, three ways in, a closing call). The name, words, colours,
 *          pictures and code are NEXUS's own.
 *
 * Inputs:  the helper set from lib.mjs and the build facts (run count, the recorded
 *          mid-prompt-injection transcript).
 * Outputs: trusted HTML for <main>.
 *
 * Content rule (owner): only things NEXUS really does are shown, each with the archived
 *          run or recorded transcript it comes from; experimental and planned items say so.
 *
 * Security controls: every value taken from a data file is escaped by the helpers
 *          (CWE-79); no inline script, style or event handler is written (CSP, ASVS V14.4);
 *          outbound links use the allow-listed bases (CWE-601).
 *
 * Dependencies: ../lib.mjs (through the helper set).
 */

/**
 * Render the home page body.
 * @param {object} h helper set from lib.mjs helpers()
 * @param {object} facts build facts: { runsLabel, featureDocsLabel, inject: {...} } (see tools/build.mjs)
 * @returns {string} HTML
 */
export function home(h, facts) {
  const { img, status, evidence, kicker, audio, doc, gh, EXT, root, links, esc, synapse, halo } = h;
  const inj = facts.inject;
  /** A feature page in the repository's docs (for what the published docs site does not carry yet). */
  const feat = (name) => `${links.repo}/blob/main/docs/features/${name}.md`;
  const arrow = '<svg class="arrow" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';

  /** One row of the research list. */
  const row = (r) => `<li class="row">
      <h3 class="row-title"><a href="${r.href}" ${r.ext ? EXT : ''}>${esc(r.title)}</a></h3>
      <p class="row-text">${r.text}</p>
      <div class="row-meta">${status(r.status)}${r.run ? evidence(r.run) : ''}</div>
      <span class="row-arrow" aria-hidden="true">${arrow}</span>
    </li>`;

  const rows = [
    { title: 'Grounded sweeps', href: doc('learn/sweep-modes.html'), ext: true, status: 'measured', run: '2026-12-07_114551Z_runtime-pc-pass_ec2e41a',
      text: 'Answers from long documents only when the quoted evidence is really in the text. On real documents, the ranked doubling sweep got 7 of 7 questions right with 7.3% of the prompt tokens a full sweep reads.' },
    { title: 'Models bigger than memory', href: doc('learn/big-models.html'), ext: true, status: 'slow', run: '2026-12-01_001000Z_runtime-deepseek-671b_d7a2639',
      text: 'DeepSeek-V3, 671 billion parameters and 378 GB on disk, generated text on a desktop with 96 GB of RAM. It reads its weights straight from disk, so a token takes about ten seconds.' },
    { title: 'Direct loading', href: doc('learn/direct-loading.html'), ext: true, status: 'shipped',
      text: 'Run a GGUF file, a safetensors checkpoint or a model already installed for Ollama or LM Studio as it is. No conversion step and no second copy on disk.' },
    { title: 'Native speech', href: `${root}models/#speech`, status: 'measured', run: '2026-12-06_210046Z_runtime-ogec_5ffccd8',
      text: 'A voice that runs inside the engine and starts speaking 354 ms after the request when streamed, on four CPU cores. Whole clips are made 2.5 times faster than they play.' },
    { title: 'Peer swarm', href: doc('learn/peer-swarm.html'), ext: true, status: 'experimental',
      text: 'Fetch verified slices of a model from several peers at once. It is off until you switch it on, and the desktop app has a kill switch for it.' },
    { title: 'GPU for image and speech models', href: `${root}models/#faq`, status: 'planned',
      text: 'Pictures, speech and vision run on the CPU today, which is why the timings on this site are long. GPU support for them is planned, and GPU work in NEXUS always needs your yes first.' },
  ];

  /** One card of the sideways "recorded runs" list. */
  const card = (c) => `<li class="run-card">
      ${c.media ? `<div class="run-media">${c.media}</div>` : `<div class="run-media run-figure"><span class="run-big">${esc(c.big)}</span><span class="run-unit mono">${esc(c.unit)}</span></div>`}
      <div class="run-body">
        <p class="run-tag mono">${esc(c.tag)}</p>
        <h3>${esc(c.title)}</h3>
        <p>${c.text}</p>
        ${c.extra || ''}
        <p class="run-where mono">${esc(c.where)}</p>
        <div class="run-ev">${c.status ? status(c.status) : ''}${evidence(c.run)}</div>
      </div>
    </li>`;

  const cards = [
    { tag: 'Big models', title: '671 billion parameters on a 96 GB desktop', big: '671B', unit: 'parameters, run from disk', where: 'Ryzen 9 5900X, 96 GB RAM, 9 GGUF shards', status: 'slow', run: '2026-12-01_001000Z_runtime-deepseek-671b_d7a2639',
      text: 'DeepSeek-V3 generated text inside the NEXUS runtime with every tensor used in place from memory-mapped files. About 11 s per prompt token and 9 to 12 s per new token, with 2 GB of private memory.' },
    { tag: 'Pictures', title: 'SDXL that matches the reference picture', media: img('sdxl-fox-nexus'), where: '4 CPU cores, 512 × 512, 20 Euler steps', status: 'optin', run: '2026-12-12_184306Z_runtime-diffusion_4885b55',
      text: 'From the same starting noise, no pixel differs from the diffusers float32 result by more than 1 step in 255. NEXUS needed 231 s where diffusers needs about 150 s on the same machine.' },
    { tag: 'Voice', title: 'A spoken question, a spoken answer', big: '3.6 s', unit: 'to listen, answer and speak', where: '4 CPU cores, Whisper, Qwen 2.5 and the native voice', run: '2026-12-07_221933Z_runtime-voice-cascade_a8cfb94',
      text: 'One request carries speech in, runs a text model on the words, and speaks the answer: 1.47 s to listen, 1.12 s to answer, 1.04 s to speak. This is the answer it spoke.',
      extra: audio('voice-cascade-answer', 'NEXUS said') },
    { tag: 'Text', title: 'Gemma 4 26B, token for token', big: '6 / 6', unit: 'checks on the 26B model', where: 'Owner\u2019s PC, CPU only, Q4_K_M file', run: '2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b',
      text: 'The 26 billion parameter model answered three chat prompts with exactly the token ids llama.cpp chose on the same file, and the file\u2019s SHA-256 was checked before and after.' },
    { tag: 'Tools', title: 'Tool calls in each model\u2019s own format', big: '5 / 5', unit: 'right calls for three model families', where: '4 CPU cores, five-task set', run: '2026-12-07_223048Z_runtime-tool-bench_3ba26a2',
      text: 'Qwen 2.5 0.5B, Qwen3.5 0.8B and Gemma 4 E2B each called the right tool five times out of five. Voxtral Mini 3B managed one of five, and the record says so.' },
    { tag: 'Kept on file', title: 'DeepCache came out slower. The result stays.', media: img('stepcache-strip', { alt: 'Part of a strip of five versions of one generated picture of a red apple in front of wooden planks, each made with a different step-cache setting.' }), where: '4 CPU cores, SD 2.1, three fixed prompts', status: 'negative', run: '2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359',
      text: 'A DeepCache-style cache was slower and further from the original picture than the simpler step cache at every setting, and it turned the planks in this picture sideways. It is kept as an opt-in research mode.' },
  ];

  return `
<section class="hero" aria-labelledby="hero-title">
  <div class="wrap hero-in">
    ${kicker('Local-first AI engine')}
    <h1 id="hero-title">Every kind of model,<br><span class="grad">on your own computer.</span></h1>
    <p class="lead">NEXUS runs text, vision, speech and image models in its own native runtime. It speaks the OpenAI and Ollama APIs your tools already use, and it archives every test run so you can check each claim on this page.</p>
    <div class="actions">
      <a class="btn btn-lg" href="#get">Get the alpha</a>
      <a class="btn btn-ghost btn-lg" href="${root}models/">See what it runs ${arrow}</a>
    </div>
  </div>
  <div class="wrap stage-wrap">
    <figure class="stage">
      <div class="stage-halo">${halo({ seed: 20261222, cls: 'stage-synapse' })}<div class="stage-frame">${img('desktop-home', { eager: true })}</div></div>
      <figcaption class="mono">NEXUS Desktop, Home. Captured from the running app with the proxy and the runtime live on 127.0.0.1.</figcaption>
    </figure>
    <aside class="float float-a" aria-label="A picture made by NEXUS">
      ${img('sdxl-fox-nexus', { eager: true })}
      <p class="mono">Made by NEXUS · SDXL · 512 px</p>
    </aside>
    <aside class="float float-b" aria-label="A recorded mid-answer correction">
      <p class="mono float-label">Recorded run</p>
      <p class="float-line"><span class="who">you</span> Stop counting. Say DONE.</p>
      <p class="float-line"><span class="who who-m">model</span> DONE</p>
    </aside>
  </div>
</section>

<section class="speaks" aria-labelledby="speaks-title">
  <div class="wrap speaks-in">
    <h2 id="speaks-title" class="speaks-title mono">Speaks what your tools already speak</h2>
    <ul class="chips" role="list">
      <li>OpenAI API</li><li>Ollama API</li><li>LM Studio REST <span class="chip-note">opt-in</span></li><li>MCP tools</li><li>GGUF</li><li>safetensors</li><li>Ollama model folder</li><li>LM Studio model folder</li>
    </ul>
  </div>
</section>

<section class="statement" aria-label="What NEXUS is">
  <div class="wrap">
    <p class="statement-text reveal">NEXUS does not wrap another engine. The model runs in its own runtime, <span class="grad">checked number by number against reference implementations</span>, and every check is filed where you can read it.</p>
    <dl class="stats reveal">
      <div><dt>${esc(facts.runsLabel)}</dt><dd>test runs archived in the repository, with their commands, logs and verdicts</dd></div>
      <div><dt>${esc(facts.featureDocsLabel)}</dt><dd>feature pages, each with how it works, how it is secured and its test evidence</dd></div>
      <div><dt>127.0.0.1</dt><dd>is where every service listens. Offline Mode ships switched on</dd></div>
    </dl>
  </div>
</section>

<section class="section" id="research" aria-labelledby="research-title">
  <div class="wrap">
    <header class="section-head reveal">
      ${kicker('From the lab')}
      <h2 id="research-title">Research you can run</h2>
      <p class="section-lead">New ways to run models. Each one comes with a recorded run, and each says plainly how far along it is.</p>
    </header>

    <article class="feature reveal" aria-labelledby="feature-title">
      <div class="feature-media">
        <div class="term" data-replay>
          <div class="term-bar mono"><span>POST /api/chat</span><span class="term-model">${esc(inj.model)}</span></div>
          <ol class="term-lines" role="list">
            <li class="term-line" data-step><span class="who">you</span><span>${esc(inj.prompt)}</span></li>
            <li class="term-line" data-step><span class="who who-m">model</span><span class="term-count">${esc(inj.before)}<span class="term-caret" aria-hidden="true"></span></span></li>
            <li class="term-line term-inject" data-step><span class="who">you</span><span>${esc(inj.text)} <em class="term-note mono">injected after ${esc(inj.afterSeconds)} s, at token ${inj.atToken}</em></span></li>
            <li class="term-line" data-step><span class="who who-m">model</span><span class="term-done">${esc(inj.after)}</span></li>
          </ol>
          <p class="term-foot mono">${inj.promptTokens} prompt tokens · ${inj.generated} generated · ${esc(inj.seconds)} s in all · the injection was ${inj.queued} tokens</p>
          <button type="button" class="btn btn-ghost btn-sm term-replay" data-replay-button hidden>Replay the run</button>
        </div>
      </div>
      <div class="feature-body">
        <p class="feature-tags">${status('shipped')}<span class="src mono">Recorded ${esc(inj.date)} · commit ${esc(inj.commit)}</span></p>
        <h3 id="feature-title">Correct the model while it is still answering</h3>
        <p>Send a new message in the middle of an answer. The model reads it at the next token and carries on with everything it has already worked out, instead of throwing the work away and starting again.</p>
        <p>In this recorded run a restart would have read ${inj.restart} tokens again. The injection read ${inj.queued}.</p>
        <p class="feature-links"><a class="link" href="${doc('learn/mid-prompt-injection.html')}" ${EXT}>How it works ${arrow}</a><a class="link" href="${doc('tutorials/mid-prompt-injection.html')}" ${EXT}>Try it yourself ${arrow}</a></p>
      </div>
    </article>

    <div class="rows-wrap">
      <h3 class="rows-title reveal">More from the lab</h3>
      <ul class="rows" role="list">
        ${rows.map(row).join('\n        ')}
      </ul>
    </div>
  </div>
</section>

<section class="section section-alt" id="evidence" aria-labelledby="evidence-title">
  <div class="wrap evidence-grid">
    <header class="section-head evidence-head reveal">
      ${kicker('Recorded runs')}
      <h2 id="evidence-title">Run on real machines. Written down.</h2>
      <p class="section-lead">There are no customer quotes here. These are our own archived runs, with the machine they ran on, including the ones that came out slower than we hoped.</p>
      <p><a class="btn btn-ghost" href="${doc('test-history/')}" ${EXT}>Browse all ${esc(facts.runsLabel)} runs</a></p>
      <div class="scroller-buttons" data-scroller-buttons hidden>
        <button type="button" class="icon-btn" data-scroll="-1"><span class="sr">Earlier runs</span><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M19 12H5M11 6l-6 6 6 6"/></svg></button>
        <button type="button" class="icon-btn" data-scroll="1"><span class="sr">Later runs</span><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
      </div>
    </header>
    <div class="scroller" data-scroller tabindex="0" role="region" aria-label="Recorded runs, scroll sideways">
      <ul class="run-list" role="list">
        ${cards.map(card).join('\n        ')}
      </ul>
    </div>
  </div>
</section>

<section class="section" id="principles" aria-labelledby="principles-title">
  <div class="wrap principles-grid">
    <header class="section-head reveal">
      ${kicker('How it is built')}
      <h2 id="principles-title">Built so you do not have to take our word for it</h2>
    </header>
    <dl class="principles">
      <div class="principle reveal"><dt>Local by default</dt><dd>Every service listens on 127.0.0.1 only, and Offline Mode ships switched on. Nothing leaves the computer unless you turn a network feature on. The published alpha 4 has <a class="link" href="#alpha-4">one known exception</a>.</dd></div>
      <div class="principle reveal"><dt>It asks before it acts</dt><dd>Sensitive settings, and every tool you mark \u201cAsk me first\u201d, wait for your answer in a system dialog. Destructive tools are refused until you put them on that list. Each decision is written to an activity log whose entries are chained by hash, so a missing one shows.</dd></div>
      <div class="principle reveal"><dt>Open source</dt><dd>MIT or Apache-2.0, whichever suits you. Read the code, build it yourself and change it.</dd></div>
      <div class="principle reveal"><dt>The evidence is on file</dt><dd>Test runs are archived with what was run, on what, and how it ended: passes, failures, partial results and runs later marked invalid. They are never rewritten.</dd></div>
    </dl>
  </div>
</section>

<section class="section section-alt" id="start" aria-labelledby="start-title">
  <div class="wrap">
    <header class="section-head section-head-center reveal">
      <h2 id="start-title">Use it. Build on it. Own it.</h2>
      <p class="section-lead">Three ways in, depending on what you came for.</p>
    </header>
    <ul class="paths" role="list">
      <li class="path reveal">
        <svg class="glyph" viewBox="0 0 120 80" aria-hidden="true" focusable="false"><rect class="g-l" x="14" y="12" width="92" height="56" rx="6"/><path class="g-l" d="M14 26h92M38 26v42"/><circle class="g-n t1" cx="24" cy="19" r="2.4"/><circle class="g-n t3" cx="32" cy="19" r="2.4"/><circle class="g-n t4" cx="72" cy="47" r="4"/><path class="g-l" d="M52 40h10M52 54h14M82 47h14"/></svg>
        <p class="path-tag mono">Use it</p>
        <h3>NEXUS Desktop</h3>
        <p>A control centre for the engine: chat, models, tools, approvals and the activity log in one window.</p>
        <a class="link" href="${root}desktop/">See the desktop app ${arrow}</a>
      </li>
      <li class="path reveal">
        <svg class="glyph" viewBox="0 0 120 80" aria-hidden="true" focusable="false"><path class="g-l" d="M38 20 20 40l18 20M82 20l18 20-18 20M68 14 52 66"/><circle class="g-n t1" cx="20" cy="40" r="3.4"/><circle class="g-n t4" cx="100" cy="40" r="3.4"/><circle class="g-n t3" cx="60" cy="40" r="2.6"/></svg>
        <p class="path-tag mono">Build on it</p>
        <h3>The API</h3>
        <p>Point any OpenAI or Ollama client at 127.0.0.1. Reach for the NEXUS routes when you want what those APIs cannot do.</p>
        <a class="link" href="${doc('api/')}" ${EXT}>Open the API reference ${arrow}</a>
      </li>
      <li class="path reveal">
        <svg class="glyph" viewBox="0 0 120 80" aria-hidden="true" focusable="false"><path class="g-l" d="M34 16v48M34 40c0-14 26-8 26-22M34 46c0 12 30 4 30 18"/><circle class="g-n t1" cx="34" cy="16" r="4"/><circle class="g-n t2" cx="34" cy="64" r="4"/><circle class="g-n t3" cx="60" cy="18" r="4"/><circle class="g-n t4" cx="64" cy="64" r="4"/><path class="g-l" d="M78 30h24M78 42h18M78 54h22"/></svg>
        <p class="path-tag mono">Own it</p>
        <h3>The source</h3>
        <p>Clone the engine and NEXUS Database side by side, build with Cargo and run the same tests we do. The licence lets you keep what you change.</p>
        <a class="link" href="${links.repo}" ${EXT}>Go to GitHub ${arrow}</a>
      </li>
    </ul>
  </div>
</section>

<section class="closing" id="get" aria-labelledby="closing-title">
  ${synapse({ w: 1600, h: 520, count: 90, seed: 77, inner: 0.55, outer: 1.0, cls: 'closing-synapse' })}
  <div class="wrap closing-in">
    <h2 id="closing-title">Run it yourself.<br>Check it yourself.</h2>
    <p class="lead">The alpha is a pre-release: unsigned engine binaries for Windows and Linux PCs with an Intel or AMD processor and for Macs with an Apple chip, and the source to build everything else.</p>
    <div class="actions">
      <a class="btn btn-lg" href="${links.release}" aria-describedby="alpha-4" ${EXT}>Download from GitHub</a>
      <a class="btn btn-ghost btn-lg" href="${gh('HistoryTest')}" ${EXT}>Read the test history</a>
    </div>
    <p class="notice" id="alpha-4" role="note"><span class="announce-tag">Alpha 4</span><span>Two things to know first. If a proxy server is set on your computer, this download can send your chats to it; the source is already fixed (<a class="link" href="${feat('local-only-http')}" ${EXT}>how to avoid it</a>). On Linux, its model runtime needs glibc 2.43 or newer. Ubuntu 26.04 has that version, Ubuntu 24.04 does not, so there it does not start (<a class="link" href="${root}desktop/#start">one you build yourself</a> does).</span></p>
  </div>
</section>
`;
}
