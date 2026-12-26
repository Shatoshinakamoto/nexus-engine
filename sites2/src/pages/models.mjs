/**
 * File: sites2/src/pages/models.mjs
 * Purpose: the "Models" page of the sites2 prototype: what the native runtime can run, shown
 *          with pictures and sound it really made. The page shape takes cues from the model
 *          page of ltx.io (hero, one introduced feature, a numbered list that swaps its
 *          media, a strip of capability links, capability sections, questions); every word,
 *          picture and sound is NEXUS's own.
 *
 * Inputs:  the helper set from lib.mjs.
 * Outputs: trusted HTML for <main>.
 *
 * Content rule (owner): every picture and clip is an artifact of an archived HistoryTest
 *          run (checked by tools/media.py against the run's manifest); what is opt-in,
 *          experimental, slow or not built is labelled as such.
 *
 * Security controls: values from data files are escaped by the helpers (CWE-79); no inline
 *          script, style or event handler (CSP, OWASP ASVS V14.4); links use the allow-listed
 *          bases (CWE-601).
 *
 * Dependencies: ../lib.mjs (through the helper set).
 */

/**
 * Render the models page body.
 * @param {object} h helper set from lib.mjs helpers()
 * @returns {string} HTML
 */
export function models(h) {
  const { img, status, evidence, kicker, compare, audio, doc, EXT, root, links, esc, item } = h;
  const arrow = '<svg class="arrow" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';
  /** Link to a feature page in the repository (the long, technical write-up). */
  const feat = (name) => `${links.repo}/blob/main/docs/features/${name}.md`;

  /** A captioned generated picture. */
  const shot = (id, caption) => `<figure class="shot">${img(id)}<figcaption>${caption}</figcaption></figure>`;

  /** One numbered "built to be checked" item: a tab and its panel. */
  const steps = [
    {
      id: 'switch', title: 'Change the prompt halfway through a picture',
      text: 'The same mid-answer correction that works for text works while a picture is being made. Here the prompt changes at step 2 of 4, and the result is a third picture that follows the new words from that step on.',
      pill: 'shipped', run: '2026-12-01_100319Z_runtime-mpi-media_2620250',
      media: `<div class="trio">
          ${shot('turbo-fox', '<span class="mono">Prompt A, all 4 steps</span>a red fox sitting in a snowy forest, photo')}
          ${shot('turbo-switch', '<span class="mono">Switched at step 2</span>A, then B from the second step')}
          ${shot('turbo-fruit', '<span class="mono">Prompt B, all 4 steps</span>a bowl of fruit on a wooden table, still life')}
        </div>`,
    },
    {
      id: 'sampler', title: 'Choose the sampler, the steps and the guidance',
      text: 'Stable Diffusion 2.1 runs many-step sampling natively, with DDIM or UniPC and classifier-free guidance. The same prompt and seed give three different pictures here because the sampler or the guidance changed. On four CPU cores a guided step takes about 23 seconds.',
      pill: 'shipped', run: '2026-12-01_100500Z_runtime-diffusion_ebd4065',
      media: `<div class="trio">
          ${shot('sd21-lighthouse-ddim', '<span class="mono">DDIM, 25 steps</span>592 s')}
          ${shot('sd21-lighthouse-unipc', '<span class="mono">UniPC, 20 steps</span>465 s')}
          ${shot('sd21-lighthouse-unguided', '<span class="mono">UniPC, no guidance</span>283 s')}
        </div>`,
    },
    {
      id: 'reference', title: 'Compared with the reference, and marked down when it misses',
      text: 'Stable Diffusion 2.1 against the diffusers reference from the same seed: 37.8 dB PSNR and 0.989 SSIM. The pictures look the same, but small floating-point differences on edges put it under the tolerance we set, so the run is filed as partial, not as a pass.',
      pill: 'measured', run: '2026-12-07_214230Z_qa05-sd-reference_b15044d',
      media: compare({ a: 'sd21-seed42-nexus', b: 'sd21-seed42-reference', labelA: 'NEXUS', labelB: 'diffusers', name: 'Stable Diffusion 2.1, seed 42' }),
    },
    {
      id: 'cache', title: 'Faster steps, with the cost shown beside them',
      text: 'Reusing work between steps makes a picture sooner and changes it a little. The whole-step cache was 1.94 times faster at 25.7 dB from the uncached picture. A DeepCache-style cache did worse on both counts, so it stays an opt-in research mode and its run is filed as a fail.',
      pill: 'negative', run: '2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359',
      media: `<figure class="shot shot-wide">${img('stepcache-strip')}<figcaption><span class="mono">Left to right</span>no cache · whole-step cache · DeepCache at three settings</figcaption></figure>`,
    },
  ];

  const tabs = steps.map((s, i) => `<li role="presentation"><button type="button" class="num-tab" role="tab" id="tab-${s.id}" aria-controls="panel-${s.id}" aria-selected="${i === 0 ? 'true' : 'false'}"${i === 0 ? '' : ' tabindex="-1"'} data-tab><span class="num mono">0${i + 1}</span><span class="num-title">${esc(s.title)}</span></button></li>`).join('\n          ');
  const panels = steps.map((s, i) => `<section class="num-panel" id="panel-${s.id}" role="tabpanel" aria-labelledby="tab-${s.id}" tabindex="0" data-panel${i === 0 ? '' : ' data-rest'}>
          <h3 class="num-panel-title"><span class="num mono">0${i + 1}</span>${esc(s.title)}</h3>
          <div class="num-media">${s.media}</div>
          <p>${s.text}</p>
          <p class="meta-row">${status(s.pill)}${evidence(s.run)}</p>
        </section>`).join('\n        ');

  /**
   * One row of the families table.
   * The explicit ARIA roles keep the table semantics when the style sheet stacks each row into a
   * card on a phone (changing a table's display value can otherwise drop them in some browsers).
   */
  const fam = (kind, names, pill, note, link) => `<tr role="row"><th scope="row" role="rowheader">${esc(kind)}</th><td role="cell">${names}</td><td role="cell">${status(pill)}</td><td role="cell">${note}${link ? ` <a class="link" href="${feat(link)}" ${EXT}>Details<span class="sr"> on ${esc(kind)}</span></a>` : ''}</td></tr>`;

  const sdxl = item('sdxl-fox-nexus');

  return `
<section class="hero hero-models" aria-labelledby="hero-title">
  <div class="wrap hero-in">
    ${kicker('The native runtime')}
    <h1 id="hero-title">See, speak, listen, draw.<br><span class="grad">One runtime.</span></h1>
    <p class="lead">NEXUS runs each kind of model with its own code, in one process, on your computer. Everything pictured or played on this page was made by NEXUS and comes from an archived test run you can open.</p>
    <nav class="tabstrip" aria-label="On this page">
      <ul role="list">
        <li><a href="#images">Images</a></li>
        <li><a href="#vision">Vision</a></li>
        <li><a href="#speech">Speech</a></li>
        <li><a href="#listening">Listening</a></li>
        <li><a href="#video">Video</a></li>
        <li><a href="#text">Text</a></li>
        <li><a href="#families">All families</a></li>
      </ul>
    </nav>
  </div>
  <div class="wrap">
    <ul class="mosaic" role="list">
      <li>${img('sd21-seed42-nexus', { eager: true })}</li>
      <li>${img('sd21-cat', { eager: true })}</li>
      <li class="mosaic-big">${img('sdxl-fox-nexus', { eager: true })}</li>
      <li>${img('turbo-fruit', { eager: true })}</li>
      <li>${img('sd21-lighthouse-ddim', { eager: true })}</li>
    </ul>
    <p class="mosaic-note mono">Five pictures made by the NEXUS runtime, on the CPU. Their prompts and test runs are listed below.</p>
  </div>
</section>

<section class="section" id="sdxl" aria-labelledby="sdxl-title">
  <div class="wrap intro-grid">
    <div class="intro-media reveal">
      ${compare({ a: 'sdxl-fox-nexus', b: 'sdxl-fox-diffusers', labelA: 'NEXUS', labelB: 'diffusers', name: 'SDXL, a red fox in the snow' })}
      <p class="caption mono">Prompt: a red fox in the snow, photo · seed 42 · ${sdxl.width} px · 20 Euler steps · guidance 5</p>
    </div>
    <div class="intro-body reveal">
      ${kicker('Newest in the runtime')}
      <h2 id="sdxl-title">SDXL, rebuilt natively. Drag the line: you will not find the difference.</h2>
      <p>Stable Diffusion XL base now runs inside NEXUS with both text encoders, the larger U-Net and its own sampler. From the same starting noise, the picture matches the diffusers float32 reference to within one step in 255 on every pixel.</p>
      <dl class="figures">
        <div><dt>1 / 255</dt><dd>largest difference on any pixel</dd></div>
        <div><dt>77 dB</dt><dd>PSNR against the reference</dd></div>
        <div><dt>231 s</dt><dd>for 20 steps on 4 CPU cores. diffusers needs about 150 s</dd></div>
        <div><dt>10.5 GB</dt><dd>peak memory in low-memory mode</dd></div>
      </dl>
      <p class="meta-row">${status('optin')}${evidence('2026-12-12_184306Z_runtime-diffusion_4885b55', 'Parity run')}${evidence('2026-12-12_211533Z_runtime-diffusion_d71c241', 'Speed run')}</p>
      <p class="fine">It is off until you set <code>NEXUS_SDXL=1</code>. Not built yet for SDXL: the refiner, SDXL-Turbo, LoRA, image-to-image, inpainting and GPU. <a class="link" href="${feat('native-sdxl')}" ${EXT}>Read the full write-up ${arrow}</a></p>
    </div>
  </div>
</section>

<section class="section section-alt" id="checked" aria-labelledby="checked-title">
  <div class="wrap">
    <header class="section-head reveal">
      ${kicker('Image generation')}
      <h2 id="checked-title">Built to be checked</h2>
      <p class="section-lead">Four things the image runtime does, each with the pictures from its own test run.</p>
    </header>
    <div class="numbered" data-tabs>
      <ul class="num-tabs" role="tablist" aria-label="Image runtime examples" aria-orientation="vertical">
          ${tabs}
      </ul>
      <div class="num-panels">
        ${panels}
      </div>
    </div>
  </div>
</section>

<section class="section cap" id="images" aria-labelledby="images-title">
  <div class="wrap cap-grid">
    <header class="cap-head reveal">
      ${kicker('Images')}
      <h2 id="images-title">Pictures from text</h2>
      <p>Three diffusion models run natively: Stable Diffusion 2.1 for many-step work, SD-Turbo for pictures in one to four steps, and SDXL base as an opt-in. Every picture is made on the CPU. On four processor cores, once the model is loaded, SD-Turbo needs 40 seconds for a 512 pixel picture in two steps, or about 10 with its fast kernels switched on. Stable Diffusion 2.1 takes several minutes.</p>
      <ul class="ticks" role="list">
        <li>DDIM, UniPC and Euler samplers with guidance</li>
        <li>Prompt changes while a picture is in progress</li>
        <li>Step caching as an opt-in, with its quality cost measured</li>
        <li>Fast SD-Turbo kernels with <code>NEXUS_SD_KERNELS=fast</code>, newer than alpha 4: no colour value moves by more than 1 step in 255</li>
        <li>A low-memory mode that holds one part of SDXL at a time</li>
      </ul>
      <p class="meta-row">${status('shipped')}${evidence('2026-12-01_100500Z_runtime-diffusion_ebd4065', 'SD 2.1 run')}${evidence('2026-12-22_182555Z_runtime-media-plan_66a80cc', 'SD-Turbo speed run')}</p>
      <p><a class="link" href="${feat('native-multistep-diffusion')}" ${EXT}>How many-step diffusion works ${arrow}</a></p>
    </header>
    <div class="cap-media reveal">
      <div class="duo">
        ${shot('sd21-cat', '<span class="mono">SD 2.1 · UniPC, 20 steps · 438 s</span>a photo of a grey cat sleeping on a green sofa')}
        ${shot('sd21-lighthouse-ddim', '<span class="mono">SD 2.1 · DDIM, 25 steps · 592 s</span>a lighthouse on a rocky coast at sunset, oil painting')}
      </div>
    </div>
  </div>
</section>

<section class="section section-alt cap" id="vision" aria-labelledby="vision-title">
  <div class="wrap cap-grid cap-flip">
    <header class="cap-head reveal">
      ${kicker('Vision')}
      <h2 id="vision-title">Models that look at pictures</h2>
      <p>Seven families of vision model read pictures inside NEXUS. The picture encoder and its projector run in the same process as the text model, straight from the GGUF and projector files you already have.</p>
      <ul class="chips chips-left" role="list">
        <li>Gemma 3</li><li>SmolVLM</li><li>Qwen2-VL</li><li>Qwen2.5-VL</li><li>Qwen3-VL</li><li>Pixtral</li><li>Ministral 3</li>
      </ul>
      <p class="meta-row">${status('shipped')}${evidence('2026-11-30_071932Z_runtime-vision_d81e3f5', 'Gemma 3 run')}${evidence('2026-12-02_012431Z_runtime-vision_213cbdb', 'Qwen2-VL run')}</p>
      <p><a class="link" href="${feat('native-vision')}" ${EXT}>How native vision works ${arrow}</a></p>
    </header>
    <div class="cap-media reveal">
      <div class="quotes">
        <figure class="quote"><figcaption class="mono">Gemma 3 4B, shown a photo of a bee on a flower</figcaption><blockquote><p>A bumblebee.</p></blockquote></figure>
        <figure class="quote"><figcaption class="mono">Gemma 3 4B, shown a photo of two kittens</figcaption><blockquote><p>Two tabby kittens are sprawled out on a bright pink sofa&hellip;</p></blockquote></figure>
        <figure class="quote"><figcaption class="mono">Qwen2-VL 2B, shown the same kittens</figcaption><blockquote><p>Two cats are sleeping on a pink blanket.</p></blockquote></figure>
        <p class="fine">These are the recorded answers. The test photos themselves are not kept in the repository, so they are not shown here. One picture took 116 s with Gemma 3 4B on four CPU cores.</p>
      </div>
    </div>
  </div>
</section>

<section class="section cap" id="speech" aria-labelledby="speech-title">
  <div class="wrap cap-grid">
    <header class="cap-head reveal">
      ${kicker('Speech')}
      <h2 id="speech-title">A voice that keeps up</h2>
      <p>The native voice turns text into speech faster than the speech plays, with no GPU. Play the clips: they are the files the test run wrote, unedited.</p>
      <dl class="figures figures-3">
        <div><dt>0.39</dt><dd>seconds of work per second of speech, whole clip</dd></div>
        <div><dt>354 ms</dt><dd>until the first sound when streamed</dd></div>
        <div><dt>2.8%</dt><dd>of words misheard when Whisper listens back</dd></div>
      </dl>
      <p class="meta-row">${status('measured')}${evidence('2026-12-06_210046Z_runtime-ogec_5ffccd8')}</p>
      <p class="fine">Measured on four CPU cores with six sentences. A second voice model, Parler-TTS, also runs but is about twelve times slower and misheard far more often, so the fast one is the default.</p>
    </header>
    <div class="cap-media reveal">
      <div class="clips">
        ${audio('voice-hello', 'Native voice')}
        ${audio('voice-plants', 'Native voice')}
        ${audio('voice-train', 'Native voice, with numbers')}
      </div>
    </div>
  </div>
</section>

<section class="section section-alt cap" id="listening" aria-labelledby="listening-title">
  <div class="wrap cap-grid cap-flip">
    <header class="cap-head reveal">
      ${kicker('Listening')}
      <h2 id="listening-title">Models that hear</h2>
      <p>Voxtral Mini 3B, Qwen2-Audio and Gemma 3n take sound as part of the conversation and answer in text. A single request can also chain three models: one listens, one answers, one speaks.</p>
      <ul class="ticks" role="list">
        <li>Transcribe a clip or ask a question about it</li>
        <li>Speech in, speech out through the voice cascade route</li>
        <li>WAV files only for now</li>
      </ul>
      <p class="meta-row">${status('slow')}${evidence('2026-12-07_221933Z_runtime-voice-cascade_a8cfb94', 'Cascade run')}</p>
      <p class="fine">Voxtral needs 60 to 70 s on four CPU cores to answer about an 11 second clip. The small cascade shown here took 3.6 s. <a class="link" href="${feat('native-audio-input')}" ${EXT}>How native audio input works ${arrow}</a></p>
    </header>
    <div class="cap-media reveal">
      <ol class="chain" role="list">
        <li><span class="chain-step mono">1 · Whisper listens · 1.47 s</span><p>A spoken question, transcribed with no word wrong.</p></li>
        <li><span class="chain-step mono">2 · Qwen 2.5 answers · 1.12 s</span><p>&ldquo;The capital city of France is Paris.&rdquo;</p></li>
        <li><span class="chain-step mono">3 · The native voice speaks · 1.04 s</span>${audio('voice-cascade-answer', 'The spoken answer')}</li>
      </ol>
    </div>
  </div>
</section>

<section class="section cap" id="video" aria-labelledby="video-title">
  <div class="wrap cap-grid">
    <header class="cap-head reveal">
      ${kicker('Video')}
      <h2 id="video-title">Short clips, early days</h2>
      <p>NEXUS can turn text or a picture into a short animated GIF with a training-free method on top of Stable Diffusion 2.1. It works, it is slow on a CPU, and it is nowhere near a dedicated video model.</p>
      <p class="meta-row">${status('experimental')}</p>
      <p><a class="link" href="${feat('native-video-generation')}" ${EXT}>Read how it works ${arrow}</a></p>
    </header>
    <div class="cap-media reveal">
      <div class="empty">
        <p class="empty-title">No clip is shown here on purpose.</p>
        <p>This site only shows media that is filed with a test run, and no generated clip is filed yet. When one is, it goes here.</p>
      </div>
    </div>
  </div>
</section>

<section class="section section-alt cap" id="text" aria-labelledby="text-title">
  <div class="wrap cap-grid cap-flip">
    <header class="cap-head reveal">
      ${kicker('Text')}
      <h2 id="text-title">Language models, from half a billion parameters to 671 billion</h2>
      <p>Chat, tool calls, embeddings and reranking run natively, and a model larger than your memory can still run from disk. Gemma 4 26B was checked token by token against llama.cpp on the same file.</p>
      <ul class="ticks" role="list">
        <li>Tool calls parsed in each family&rsquo;s own format</li>
        <li>Mid-answer correction and grounded sweeps over long documents</li>
        <li>GGUF and safetensors files loaded directly, without converting</li>
      </ul>
      <p class="meta-row">${status('shipped')}${evidence('2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b', 'Gemma 4 26B')}${evidence('2026-12-01_001000Z_runtime-deepseek-671b_d7a2639', 'DeepSeek 671B')}</p>
    </header>
    <div class="cap-media reveal">
      <table class="scores">
        <caption>Tool calls on a five-task set, four CPU cores ${evidence('2026-12-07_223048Z_runtime-tool-bench_3ba26a2')}</caption>
        <thead><tr><th scope="col">Model</th><th scope="col">Right calls</th></tr></thead>
        <tbody>
          <tr><th scope="row">Qwen 2.5 0.5B</th><td><span class="score score-5" aria-hidden="true"></span>5 of 5</td></tr>
          <tr><th scope="row">Qwen3.5 0.8B</th><td><span class="score score-5" aria-hidden="true"></span>5 of 5</td></tr>
          <tr><th scope="row">Gemma 4 E2B</th><td><span class="score score-5" aria-hidden="true"></span>5 of 5</td></tr>
          <tr><th scope="row">Voxtral Mini 3B</th><td><span class="score score-1" aria-hidden="true"></span>1 of 5</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</section>

<section class="section" id="families" aria-labelledby="families-title">
  <div class="wrap">
    <header class="section-head reveal">
      ${kicker('Where each one stands')}
      <h2 id="families-title">Every family, with its status</h2>
      <p class="section-lead">Shipped means it runs in the default build. Opt-in means you switch it on. Experimental means it works but is not ready to rely on.</p>
    </header>
    <div class="table-wrap reveal" tabindex="0" role="region" aria-label="Model families and their status">
      <table class="families" role="table">
        <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Kind</th><th scope="col" role="columnheader">Families</th><th scope="col" role="columnheader">Status</th><th scope="col" role="columnheader">Notes</th></tr></thead>
        <tbody role="rowgroup">
          ${fam('Text', 'Qwen 2.5, Qwen3.5, Gemma 3, Gemma 4, DeepSeek-V3, LFM2', 'shipped', 'From 0.5B to 671B parameters. LFM2 asks you to accept its own licence first.', 'native-gemma4')}
          ${fam('Tool calls', 'Qwen, Qwen3.5, Gemma 4, Mistral-style', 'shipped', 'Each family&rsquo;s own call format is parsed.', 'native-tool-calls')}
          ${fam('Embeddings and reranking', 'BERT, nomic-bert, cross-encoders', 'shipped', 'For search over your own documents.', 'native-embeddings')}
          ${fam('Vision', 'Gemma 3, SmolVLM, Qwen2-VL, Qwen2.5-VL, Qwen3-VL, Pixtral, Ministral 3', 'shipped', 'LLaVA is planned.', 'native-vision')}
          ${fam('Listening', 'Voxtral, Qwen2-Audio, Gemma 3n', 'slow', 'WAV input only. About a minute per answer on four CPU cores.', 'native-audio-input')}
          ${fam('Speech', 'Native voice (VITS), Parler-TTS', 'measured', 'The native voice is the fast default.', 'omnimodal-generative-cortex')}
          ${fam('Images', 'Stable Diffusion 2.1, SD-Turbo', 'shipped', 'CPU only. SD-Turbo is fetched only after you accept its licence.', 'native-multistep-diffusion')}
          ${fam('Images', 'SDXL base', 'optin', 'Set NEXUS_SDXL=1. Matches the reference picture.', 'native-sdxl')}
          ${fam('Video', 'Text2Video-Zero on SD 2.1', 'experimental', 'Short GIF clips.', 'native-video-generation')}
          ${fam('GPU for image, speech and vision models', 'The image, speech and vision families above', 'planned', 'These run on the CPU today.', '')}
        </tbody>
      </table>
    </div>
  </div>
</section>

<section class="section section-alt" id="faq" aria-labelledby="faq-title">
  <div class="wrap faq-grid">
    <header class="section-head reveal">
      ${kicker('Questions')}
      <h2 id="faq-title">Fair questions</h2>
    </header>
    <div class="faq reveal">
      <details><summary>Is this a wrapper around llama.cpp or Ollama?</summary><p>No. The models run in NEXUS&rsquo;s own Rust runtime. llama.cpp and diffusers are used as references to check the results against, which is where numbers like &ldquo;the same token ids&rdquo; and &ldquo;1 step in 255&rdquo; come from.</p></details>
      <details><summary>Do I need a GPU?</summary><p>No, and for pictures, speech and vision a GPU would not be used today. That is why the timings on this page are long. GPU support for these models is planned, and any GPU work in NEXUS asks for your yes first, because the same GPU usually draws your screen.</p></details>
      <details><summary>Do I have to convert my models?</summary><p>No. NEXUS runs a GGUF file, a safetensors checkpoint or a model already installed for Ollama or LM Studio as it is, with no second copy. This is called direct loading, and it is on unless you switch it off. <a class="link" href="${doc('learn/direct-loading.html')}" ${EXT}>How direct loading works</a></p></details>
      <details><summary>Where do the pictures and clips on this page come from?</summary><p>Each one is a file written by a test run and kept in the repository&rsquo;s test history. The site&rsquo;s build checks every file against the checksum recorded by that run, and each picture links to the run it came from. Pictures are re-encoded as WebP to keep the page light; the originals are in the run folders.</p></details>
      <details><summary>Does NEXUS come with the models?</summary><p>No. You bring the model files, and each model keeps its own licence. NEXUS records the licence it detects and will not fetch a model with special terms until you accept them.</p></details>
      <details><summary>Why show a result that failed?</summary><p>Because it is true, and because it saves the next person the same experiment. Runs are never deleted or rewritten: a result that did not hold is kept and labelled.</p></details>
    </div>
  </div>
</section>

<section class="closing closing-slim" aria-labelledby="closing-title">
  <div class="wrap closing-in">
    <h2 id="closing-title">Bring a model. See what it does.</h2>
    <div class="actions">
      <a class="btn btn-lg" href="${root}index.html#get">Get the alpha</a>
      <a class="btn btn-ghost btn-lg" href="${root}desktop/">See the desktop app ${arrow}</a>
    </div>
  </div>
</section>
`;
}
