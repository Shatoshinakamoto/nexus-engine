/**
 * File: sites2/src/lib.mjs
 * Purpose: the small set of HTML helpers every sites2 page template uses: escaping,
 *          pictures, evidence links, status labels, the compare slider, sound players
 *          and the "synapse" drawing that is the visual signature of the prototype.
 *
 * Inputs:  a context built by tools/build.mjs: the media manifest (assets/media/manifest.json),
 *          the verdicts read from HistoryTest run records, the link table and the page's
 *          relative root ('' or '../').
 * Outputs: HTML strings. Nothing here touches the file system or the network.
 *
 * Trust boundary: text that comes from data files (media.json, run records) is untrusted
 *          for HTML purposes and always passes through esc(). The page templates
 *          themselves are trusted source code.
 *
 * Security controls:
 *   - CWE-79 (XSS): esc() encodes the five HTML-significant characters for both element
 *     and attribute context; every value from a data file goes through it.
 *   - CWE-601 / CWE-829: links are built only from the allow-listed bases in site.mjs;
 *     external links carry rel="noopener noreferrer".
 *   - CSP style-src 'self' / script-src 'self' (OWASP ASVS V14.4): no helper emits a
 *     style attribute, a <style> or <script> body, or an event-handler attribute.
 *   - CWE-345: evidence() refuses a run id that the builder did not find in HistoryTest.
 *
 * Dependencies: none (plain ECMAScript).
 */

/**
 * Encode text for use in HTML element content or a double-quoted attribute.
 * @param {unknown} value any value; it is converted with String()
 * @returns {string} text with & < > " ' replaced by character references
 * Security: the single output-encoding function of the site (CWE-79).
 */
export function esc(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

/** Status labels a claim can carry. The key is the CSS modifier, the value the visible text. */
export const STATUS = {
  shipped: 'Shipped',
  measured: 'Measured',
  optin: 'Opt-in',
  experimental: 'Experimental',
  planned: 'Planned',
  slow: 'Works, slowly',
  negative: 'Negative result',
};

/**
 * Deterministic pseudo-random generator (mulberry32), so the synapse drawings are the same
 * on every build. Not used for anything secret (CWE-338 does not apply: decoration only).
 * @param {number} seed 32-bit integer
 * @returns {() => number} function returning numbers in [0, 1)
 */
function prng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Draw the synapse motif: pins that radiate from an ellipse, each ending in a node, coloured
 * along the cyan-to-magenta sweep of the NEXUS logo. Pure decoration (aria-hidden).
 * @param {object} o
 * @param {number} o.w viewBox width, 100..4000
 * @param {number} o.h viewBox height, 100..4000
 * @param {number} o.count number of pins, 1..160
 * @param {number} o.seed integer seed
 * @param {number} [o.inner=0.62] inner ellipse radius as a fraction of the half size
 * @param {number} [o.outer=0.98] outer ellipse radius as a fraction of the half size
 * @param {string} [o.cls=''] extra class names (trusted, from the template)
 * @returns {string} an inline <svg> element
 */
export function synapse({ w, h, count, seed, inner = 0.62, outer = 0.98, cls = '' }) {
  const rnd = prng(seed);
  const cx = w / 2;
  const cy = h / 2;
  const parts = [];
  for (let i = 0; i < count; i += 1) {
    const angle = ((i + rnd() * 0.8) / count) * Math.PI * 2;
    const r0 = inner + rnd() * 0.05;
    const r1 = Math.min(outer, r0 + 0.08 + rnd() * (outer - inner - 0.08));
    const x0 = cx + Math.cos(angle) * cx * r0;
    const y0 = cy + Math.sin(angle) * cy * r0;
    const x1 = cx + Math.cos(angle) * cx * r1;
    const y1 = cy + Math.sin(angle) * cy * r1;
    // Colour class 1..4 follows the angle, so the ring sweeps cyan -> blue -> violet -> magenta like the logo.
    const tone = 1 + Math.floor((((angle + Math.PI * 0.9) % (Math.PI * 2)) / (Math.PI * 2)) * 4);
    const size = (1.6 + rnd() * 3.4).toFixed(1);
    const delay = 1 + Math.floor(rnd() * 6);
    parts.push(`<line class="syn-l t${tone}" x1="${x0.toFixed(1)}" y1="${y0.toFixed(1)}" x2="${x1.toFixed(1)}" y2="${y1.toFixed(1)}"/>`);
    parts.push(`<circle class="syn-n t${tone} d${delay}" cx="${x1.toFixed(1)}" cy="${y1.toFixed(1)}" r="${size}"/>`);
  }
  return `<svg class="synapse ${cls}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="xMidYMid meet" aria-hidden="true" focusable="false">${parts.join('')}</svg>`;
}

/**
 * Draw the synapse motif as a halo around a rectangle: pins that leave the edge of a picture
 * frame and end in a node, the way the pins leave the brain in the NEXUS logo. The inner
 * rectangle (w x h) is where the frame sits; the pins live in the margin around it, so the
 * element is placed with left -mx/w, top -my/h and the matching size (see .stage-synapse).
 * Pure decoration (aria-hidden).
 * @param {object} o
 * @param {number} [o.w=1440] width of the framed picture, in drawing units
 * @param {number} [o.h=900] height of the framed picture
 * @param {number} [o.mx=144] margin left and right of the frame that pins may use
 * @param {number} [o.my=144] margin above and below the frame
 * @param {number} [o.count=84] number of pins, 1..200
 * @param {number} o.seed integer seed
 * @param {string} [o.cls=''] extra class names (trusted, from the template)
 * @returns {string} an inline <svg> element
 */
export function halo({ w = 1440, h = 900, mx = 144, my = 144, count = 84, seed, cls = '' }) {
  const rnd = prng(seed);
  const W = w + 2 * mx;
  const H = h + 2 * my;
  const perimeter = 2 * (w + h);
  const parts = [];
  for (let i = 0; i < count; i += 1) {
    // Walk the frame clockwise from its top-left corner; jitter keeps the spacing from looking ruled.
    const d = ((i + rnd() * 0.9) / count) * perimeter;
    let x; let y; let nx; let ny;
    if (d < w) { x = mx + d; y = my; nx = 0; ny = -1; }
    else if (d < w + h) { x = mx + w; y = my + (d - w); nx = 1; ny = 0; }
    else if (d < 2 * w + h) { x = mx + w - (d - w - h); y = my + h; nx = 0; ny = 1; }
    else { x = mx; y = my + h - (d - 2 * w - h); nx = -1; ny = 0; }
    // Lean each pin away from the centre of its side, so the halo fans out instead of standing straight.
    const lean = 0.5;
    let dx = nx !== 0 ? nx : ((x - W / 2) / (w / 2)) * lean;
    let dy = ny !== 0 ? ny : ((y - H / 2) / (h / 2)) * lean;
    const norm = Math.hypot(dx, dy);
    dx /= norm; dy /= norm;
    const room = (nx !== 0 ? mx : my) * 0.94;
    const len = room * (0.22 + rnd() * 0.78);
    const x1 = x + dx * len;
    const y1 = y + dy * len;
    // Colour follows the position from left to right, like the sweep of the headline.
    const tone = 1 + Math.min(3, Math.max(0, Math.floor((x1 / W) * 4)));
    const size = (2.4 + rnd() * 4.2).toFixed(1);
    const delay = 1 + Math.floor(rnd() * 6);
    parts.push(`<line class="syn-l t${tone}" x1="${(x - dx * 14).toFixed(1)}" y1="${(y - dy * 14).toFixed(1)}" x2="${x1.toFixed(1)}" y2="${y1.toFixed(1)}"/>`);
    parts.push(`<circle class="syn-n t${tone} d${delay}" cx="${x1.toFixed(1)}" cy="${y1.toFixed(1)}" r="${size}"/>`);
  }
  return `<svg class="synapse ${cls}" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true" focusable="false">${parts.join('')}</svg>`;
}

/**
 * Build the helper set for one page.
 * @param {object} ctx
 * @param {string} ctx.root relative path from the page to the site root: '' or '../'
 * @param {Map<string, object>} ctx.media media manifest records by id
 * @param {Map<string, {verdict: string, date: string}>} ctx.runs HistoryTest runs the builder verified
 * @param {object} ctx.links link bases from site.mjs
 * @returns {object} helper functions that return HTML strings
 */
export function helpers(ctx) {
  const { root, media, runs, links } = ctx;

  /** Look up a media record or fail the build: a page can only show media that media.py produced. */
  const item = (id) => {
    const rec = media.get(id);
    if (!rec) throw new Error(`unknown media id: ${id}`);
    return rec;
  };

  /** URL of a page on the published documentation site (the current site/ build). */
  const doc = (path) => `${links.docs}${path}`;
  /** URL of a file or folder in the public repository on GitHub. */
  const gh = (path) => `${links.repo}/tree/main/${path}`;
  /** Attributes for a link that leaves the site. */
  const EXT = 'rel="noopener noreferrer"';

  /**
   * A picture from the media manifest, with intrinsic size (no layout shift) and its alt text.
   * @param {string} id media id
   * @param {{cls?: string, eager?: boolean, alt?: string}} [o] eager: load at once (above the fold);
   *        alt: replaces the manifest text, '' marks the picture as decorative
   */
  const img = (id, o = {}) => {
    const rec = item(id);
    const alt = o.alt !== undefined ? o.alt : rec.alt || '';
    const load = o.eager ? 'fetchpriority="high"' : 'loading="lazy"';
    return `<img${o.cls ? ` class="${o.cls}"` : ''} src="${root}assets/media/${esc(rec.file)}" width="${rec.width}" height="${rec.height}" alt="${esc(alt)}" decoding="async" ${load}>`;
  };

  /** Small status label. kind is a key of STATUS. */
  const status = (kind) => {
    if (!STATUS[kind]) throw new Error(`unknown status: ${kind}`);
    return `<span class="pill pill-${kind}"><span class="pill-dot" aria-hidden="true"></span>${STATUS[kind]}</span>`;
  };

  /**
   * Link to the archived test run behind a claim. The verdict shown is the one written in the
   * run's RUN.md, read by the builder, so the site cannot call a partial run a pass.
   * @param {string} runId HistoryTest run folder name
   * @param {string} [label] text before the verdict; defaults to "Run <date>"
   * Security: a run id the builder did not find in HistoryTest stops the build (CWE-345).
   */
  const evidence = (runId, label) => {
    const run = runs.get(runId);
    if (!run) throw new Error(`evidence run not found in HistoryTest: ${runId}`);
    const text = label || `Run ${run.date}`;
    return `<a class="ev ev-${esc(run.verdict)}" href="${gh(`HistoryTest/runs/${encodeURIComponent(runId)}`)}" ${EXT}><span class="ev-dot" aria-hidden="true"></span><span>${esc(text)}</span><span class="ev-verdict">${esc(run.verdict)}</span><span class="sr"> (archived test run, opens GitHub)</span></a>`;
  };

  /** Section marker: a node on a pin, then a short label. The NEXUS answer to a plain eyebrow line. */
  const kicker = (text) => `<p class="kicker"><span class="kicker-pin" aria-hidden="true"></span>${esc(text)}</p>`;

  /**
   * Before/after slider over two pictures of the same size. The range input is the control, so
   * it works with a keyboard and with assistive technology; without JavaScript both pictures
   * are shown side by side instead.
   * @param {{a: string, b: string, labelA: string, labelB: string, name: string}} o media ids and labels
   */
  const compare = (o) => {
    const a = item(o.a);
    return `<div class="compare" data-compare>
  <div class="compare-stage">
    <div class="compare-b">${img(o.b)}<span class="compare-tag compare-tag-b">${esc(o.labelB)}</span></div>
    <div class="compare-a" data-compare-a>${img(o.a)}<span class="compare-tag compare-tag-a">${esc(o.labelA)}</span></div>
    <span class="compare-bar" data-compare-bar aria-hidden="true"><span class="compare-knob"></span></span>
    <label class="compare-range"><span class="sr">${esc(o.name)}: move to compare ${esc(o.labelA)} with ${esc(o.labelB)}</span><input type="range" min="0" max="100" value="50" step="1" data-compare-input></label>
  </div>
  <p class="compare-size mono">${a.width} × ${a.height} px</p>
</div>`;
  };

  /**
   * A sound clip with its transcript. Uses the browser's own audio control (keyboard and
   * screen-reader support come with it). preload="none": nothing is downloaded until asked.
   * @param {string} id media id of a .wav item
   * @param {string} who short label of what produced the clip
   */
  const audio = (id, who) => {
    const rec = item(id);
    return `<figure class="clip">
  <figcaption><span class="clip-who mono">${esc(who)}</span><q class="clip-text">${esc(rec.transcript || '')}</q></figcaption>
  <audio controls preload="none" src="${root}assets/media/${esc(rec.file)}"><a href="${root}assets/media/${esc(rec.file)}">Download the clip (WAV)</a></audio>
</figure>`;
  };

  /** A terminal-style code block with a copy button (the button is wired in assets/site.js). */
  const code = (text, label) => `<div class="code"><div class="code-bar"><span class="mono">${esc(label)}</span><button type="button" class="code-copy" data-copy>Copy</button></div><pre tabindex="0"><code>${esc(text)}</code></pre></div>`;

  return { esc, img, status, evidence, kicker, compare, audio, code, doc, gh, item, EXT, root, links, synapse, halo };
}
