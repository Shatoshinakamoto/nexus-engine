#!/usr/bin/env node
/**
 * File: sites2/tools/test-browser.cjs
 * Purpose: open the sites2 prototype in a real browser (headless Chromium) and check what a
 *          static check cannot see: that no page scrolls sideways from a 320 px phone to a
 *          3440 px ultrawide screen, that every picture and sound clip loads, that rendered
 *          text is readable in both themes, that everything works from the keyboard, that
 *          the pages still work with scripts switched off and with reduced motion, and that
 *          the browser reports no error and no content-security-policy violation. It also
 *          clicks every download button and checks that the visitor sees the note on what to
 *          know first together with the link to the release, and it jumps to every section of
 *          every page and checks that the section starts just below the header bar.
 *          With --shots it also saves screenshots at several screen sizes.
 *          Checks that only look at one freshly opened page run side by side (up to four at
 *          a time, never more than the computer has cores); the checks that press keys and
 *          wait for animations run alone, so a busy computer does not disturb them.
 *
 * Usage:   node sites2/tools/test-browser.cjs [--json FILE] [--shots DIR]
 *            --json FILE   also write the results as JSON to FILE
 *            --shots DIR   save screenshots (PNG, two device pixels per CSS pixel) in DIR,
 *                          which must already exist
 * Exit codes: 0 every check passed; 1 at least one failed; 2 bad argument;
 *             3 Playwright or the preview server could not be started.
 *
 * Inputs:  the built site in sites2/ (it starts sites2/tools/serve.mjs itself on a free
 *          loopback port and stops it at the end).
 * Outputs: a report on standard output; optional JSON and PNG files where you asked.
 *
 * Trust boundary: the browser loads pages from this computer's loopback address only; the
 *          pages make no network request, so nothing leaves the machine.
 *
 * Security controls:
 *   - NIST SC-7: the server it starts binds 127.0.0.1 only, and every URL this test opens is
 *     built from that fixed origin.
 *   - CWE-78: the server is started without a shell, with a fixed argument list.
 *   - CWE-22: --json and --shots are resolved once; screenshot names come from a fixed list.
 *   - It asserts the site's own controls in a live browser: no console error (a
 *     content-security-policy violation is one), the policy header as configured, and that
 *     build files next to the site are not served (CWE-538).
 *   - CWE-345 / NIST SI-5: no download button skips the advice about the release.
 *   - WCAG 2.2 AA checks: 1.4.3 contrast, 1.4.10 reflow at 320 px, 2.1.1 keyboard,
 *     2.4.1 skip link, 2.4.7 focus visible, 2.3.3 / 2.2.2 reduced motion, 4.1.2 name and state.
 *
 * Dependencies: playwright with Chromium (test environment only; not a site dependency and
 *          never shipped). Node.js 22 standard library.
 */
'use strict';

const { spawn } = require('node:child_process');
const { existsSync, statSync, writeFileSync } = require('node:fs');
const net = require('node:net');
const { availableParallelism } = require('node:os');
const { join, resolve } = require('node:path');

const TOOLS = __dirname;
const argv = process.argv.slice(2);
/** Value of a `--name value` argument, or null. */
function option(name) { const i = argv.indexOf(name); return i === -1 ? null : argv[i + 1]; }
// SECURITY: allow-list of options (CWE-20).
for (let i = 0; i < argv.length; i += 2) {
  if (!['--json', '--shots'].includes(argv[i]) || argv[i + 1] === undefined) { console.error('test-browser.cjs: options are --json FILE and --shots DIR'); process.exit(2); }
}
const jsonFile = option('--json') ? resolve(option('--json')) : null;
const shotsDir = option('--shots') ? resolve(option('--shots')) : null;
if (shotsDir && !(existsSync(shotsDir) && statSync(shotsDir).isDirectory())) { console.error('test-browser.cjs: --shots must name a folder that exists'); process.exit(2); }

let chromium;
try { ({ chromium } = require('playwright')); } catch (err) {
  console.error('test-browser.cjs: Playwright is not available to require("playwright"). It is a test-only tool; see docs/commands/sites2-tools.md.');
  process.exit(3);
}

const PAGES = [{ key: 'home', path: '' }, { key: 'models', path: 'models/' }, { key: 'desktop', path: 'desktop/' }];
/** Screen widths from a small phone to an ultrawide monitor (CSS pixels). */
const SIZES = [
  { w: 320, h: 640 }, { w: 390, h: 844 }, { w: 768, h: 1024 }, { w: 1024, h: 768 },
  { w: 1440, h: 900 }, { w: 1920, h: 1080 }, { w: 2560, h: 1440 }, { w: 3440, h: 1440 },
];
/** Screenshots saved with --shots. */
const SHOTS = [
  { name: 'home-phone-390', page: '', w: 390, h: 844, scheme: 'dark' },
  { name: 'home-tablet-820', page: '', w: 820, h: 1180, scheme: 'dark' },
  { name: 'home-laptop-1440', page: '', w: 1440, h: 900, scheme: 'dark' },
  { name: 'home-laptop-1440-light', page: '', w: 1440, h: 900, scheme: 'light' },
  { name: 'home-desktop-1920', page: '', w: 1920, h: 1080, scheme: 'dark' },
  { name: 'home-ultrawide-3440', page: '', w: 3440, h: 1440, scheme: 'dark', scale: 1 },
  { name: 'models-phone-390', page: 'models/', w: 390, h: 844, scheme: 'dark' },
  { name: 'models-laptop-1440', page: 'models/', w: 1440, h: 900, scheme: 'dark' },
  { name: 'models-laptop-1440-light', page: 'models/', w: 1440, h: 900, scheme: 'light' },
  { name: 'models-ultrawide-3440', page: 'models/', w: 3440, h: 1440, scheme: 'dark', scale: 1 },
  { name: 'desktop-phone-390', page: 'desktop/', w: 390, h: 844, scheme: 'dark' },
  { name: 'desktop-laptop-1440', page: 'desktop/', w: 1440, h: 900, scheme: 'dark' },
  { name: 'home-full-1440', page: '', w: 1440, h: 900, scheme: 'dark', full: true, scale: 1 },
  { name: 'models-full-1440', page: 'models/', w: 1440, h: 900, scheme: 'dark', full: true, scale: 1 },
  { name: 'desktop-full-1440', page: 'desktop/', w: 1440, h: 900, scheme: 'dark', full: true, scale: 1 },
  { name: 'home-full-phone-390', page: '', w: 390, h: 844, scheme: 'dark', full: true },
  { name: 'models-full-phone-390', page: 'models/', w: 390, h: 844, scheme: 'dark', full: true },
];

const results = [];
/**
 * Record one check.
 * @param {string} name what was checked
 * @param {boolean} ok whether it passed
 * @param {string} [detail] what was seen when it failed
 */
function record(name, ok, detail) {
  results.push({ name, ok: Boolean(ok), detail: ok ? '' : String(detail || '') });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `\n      ${String(detail).slice(0, 600)}`}`);
}

/** How many pages are looked at side by side: enough to be quick, few enough not to overload the computer (CWE-400). */
const SIDE_BY_SIDE = Math.max(1, Math.min(4, availableParallelism()));

/**
 * Run checks that do not depend on each other side by side, and report them in the order they are listed, so two
 * reports can be compared line by line.
 * @param {((report: typeof record) => Promise<void>)[]} tasks each opens its own page and reports through its argument
 * @returns {Promise<void>} rejects when a task throws; the caller records that as a failed run
 */
async function sideBySide(tasks) {
  const reports = tasks.map(() => []);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) { const i = next; next += 1; await tasks[i]((...line) => reports[i].push(line)); }
  };
  try {
    await Promise.all(Array.from({ length: Math.min(SIDE_BY_SIDE, tasks.length) }, worker));
  } finally {
    // Also after an error, so the report shows what had been checked before it.
    for (const lines of reports) for (const line of lines) record(...line);
  }
}

/** Ask the system for a free loopback port. */
function freePort() {
  return new Promise((done, fail) => {
    const probe = net.createServer();
    probe.once('error', fail);
    // SECURITY: loopback only, even for this one-moment probe (NIST SC-7).
    probe.listen(0, '127.0.0.1', () => { const { port } = probe.address(); probe.close(() => done(port)); });
  });
}

/**
 * Start the preview server and wait until it answers.
 * @returns {Promise<{origin: string, stop: () => void}>}
 */
async function startServer() {
  const port = await freePort();
  // SECURITY: no shell, fixed arguments (CWE-78).
  const child = spawn(process.execPath, [join(TOOLS, 'serve.mjs'), '--port', String(port), '--host', '127.0.0.1'], { stdio: ['ignore', 'pipe', 'pipe'] });
  const origin = `http://127.0.0.1:${port}`;
  const started = Date.now();
  for (;;) {
    try { const r = await fetch(`${origin}/`, { method: 'HEAD' }); if (r.ok) break; } catch (err) { /* not up yet */ }
    if (child.exitCode !== null || Date.now() - started > 10000) { child.kill(); throw new Error('the preview server did not start'); }
    await new Promise((r) => setTimeout(r, 100));
  }
  return { origin, stop: () => child.kill() };
}

/**
 * Open a page and collect what the browser complains about.
 * @param {import('playwright').Browser} browser
 * @param {string} url
 * @param {object} contextOptions Playwright context options
 */
async function open(browser, url, contextOptions) {
  const context = await browser.newContext(contextOptions);
  const page = await context.newPage();
  const problems = [];
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`${m.type()}: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('requestfailed', (r) => {
    const why = r.failure() ? r.failure().errorText : '';
    // A sound player stops a download itself once it has what it needs; that is not a fault.
    if (why === 'net::ERR_ABORTED' && /\.wav$/.test(new URL(r.url()).pathname)) return;
    problems.push(`request failed: ${r.url()} ${why}`);
  });
  // The site must never call another origin (CSP connect-src 'none'; CWE-829).
  const origin = new URL(url).origin;
  page.on('request', (r) => { if (!r.url().startsWith(origin) && !r.url().startsWith('data:')) problems.push(`request to another origin: ${r.url()}`); });
  await page.goto(url, { waitUntil: 'networkidle' });
  return { context, page, problems };
}

/**
 * Scroll through the whole page so lazy pictures load and sections reveal, then return to the top. It waits up to ten
 * seconds for pictures that are still loading; findBrokenImages then reports any that never arrived.
 */
async function walk(page, viewportHeight) {
  const height = await page.evaluate(() => document.documentElement.scrollHeight);
  for (let y = 0; y < height; y += Math.floor(viewportHeight * 0.7)) { await page.evaluate((yy) => window.scrollTo(0, yy), y); await page.waitForTimeout(70); }
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForFunction(() => [...document.images].every((i) => i.getClientRects().length === 0 || i.complete), null, { timeout: 10000 }).catch(() => {});
  await page.waitForTimeout(350);
}

/** Runs in the page: elements that stick out of the viewport sideways without being clipped by a parent. */
function findOverflow() {
  const width = document.documentElement.clientWidth;
  const out = [];
  for (const el of document.querySelectorAll('body *')) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    if (r.right <= width + 1 && r.left >= -1) continue;
    let p = el.parentElement; let clipped = false;
    while (p && p !== document.body) { if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(p).overflowX)) { clipped = true; break; } p = p.parentElement; }
    if (!clipped) out.push(`${el.tagName.toLowerCase()}.${String(el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className).slice(0, 30)}`);
  }
  return { scrollWidth: document.documentElement.scrollWidth, width, out: out.slice(0, 5) };
}

/**
 * Runs in the page: pictures that are on show but did not load. A picture inside a tab panel
 * that is not open is loaded lazily when its tab is chosen; the tab test checks those.
 */
function findBrokenImages() {
  return [...document.images].filter((i) => i.getClientRects().length > 0 && !(i.complete && i.naturalWidth > 0)).map((i) => i.getAttribute('src'));
}

/**
 * Runs in the page: text that is too faint against what is painted behind it (WCAG 1.4.3).
 * It reads the computed colours, blends see-through colours over what lies below, and uses
 * 3:1 for large type and 4.5:1 for the rest. Text set with a gradient fill, and text that
 * sits on a picture, cannot be judged from colours alone and is listed in `skipped`.
 */
function findFaintText() {
  const parse = (value) => {
    let m = /^rgba?\(([^)]+)\)$/.exec(value);
    if (m) { const p = m[1].split(/[,/\s]+/).filter(Boolean).map(Number); return { r: p[0], g: p[1], b: p[2], a: p[3] === undefined ? 1 : p[3] }; }
    m = /^color\(srgb ([^)]+)\)$/.exec(value);
    if (m) { const p = m[1].split(/[/\s]+/).filter(Boolean).map(Number); return { r: p[0] * 255, g: p[1] * 255, b: p[2] * 255, a: p[3] === undefined ? 1 : p[3] }; }
    return null;
  };
  const over = (top, under) => ({ r: top.r * top.a + under.r * (1 - top.a), g: top.g * top.a + under.g * (1 - top.a), b: top.b * top.a + under.b * (1 - top.a), a: 1 });
  const lum = (c) => { const f = (v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b); };
  const faint = []; let judged = 0; let skipped = 0;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const seen = new Set();
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!node.textContent.trim()) continue;
    const el = node.parentElement;
    if (!el || seen.has(el)) continue;
    seen.add(el);
    const style = getComputedStyle(el);
    const box = el.getBoundingClientRect();
    if (style.visibility === 'hidden' || style.display === 'none' || box.width < 2 || box.height < 2) continue;
    if (el.closest('.sr, [hidden], audio, [aria-hidden="true"]')) continue;
    // Gradient-filled display type and labels laid over a picture are judged by eye, not here.
    if (style.backgroundClip === 'text' || style.webkitBackgroundClip === 'text' || el.closest('.grad, .compare, .run-art, .float')) { skipped += 1; continue; }
    const layers = [];
    let opacity = 1;
    for (let p = el; p; p = p.parentElement) {
      const s = getComputedStyle(p);
      opacity *= Number(s.opacity);
      const bg = parse(s.backgroundColor);
      if (bg && bg.a > 0) { layers.push(bg); if (bg.a >= 0.999) break; }
    }
    // The canvas default when nothing opaque was found.
    let under = parse(getComputedStyle(document.documentElement).backgroundColor);
    if (!under || under.a === 0) under = { r: 255, g: 255, b: 255, a: 1 };
    for (let i = layers.length - 1; i >= 0; i -= 1) under = over(layers[i], under);
    const fg = parse(style.color);
    if (!fg) { skipped += 1; continue; }
    const shown = over({ ...fg, a: fg.a * opacity }, under);
    const [hi, lo] = [lum(shown), lum(under)].sort((a, b) => b - a);
    const ratio = (hi + 0.05) / (lo + 0.05);
    const size = parseFloat(style.fontSize);
    const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
    judged += 1;
    if (ratio < (large ? 3 : 4.5)) faint.push(`${ratio.toFixed(2)}:1 "${node.textContent.trim().slice(0, 36)}" (${el.tagName.toLowerCase()}.${String(el.className).slice(0, 24)}, ${Math.round(size)}px)`);
  }
  return { judged, skipped, faint: faint.slice(0, 8), count: faint.length };
}

(async () => {
  let server; let browser;
  try {
    server = await startServer();
    browser = await chromium.launch();
  } catch (err) {
    console.error(`test-browser.cjs: ${err.message}`);
    if (server) server.stop();
    process.exit(3);
  }
  const base = `${server.origin}/`;

  try {
    // ---- 1. The server sends the configured policy and hides the build files (CWE-538, CWE-22)
    {
      const r = await fetch(base);
      const csp = r.headers.get('content-security-policy') || '';
      record('response carries the content security policy with no unsafe source', r.status === 200 && csp.includes("script-src 'self'") && csp.includes("style-src 'self'") && csp.includes("connect-src 'none'") && !/unsafe|\*/.test(csp), csp);
      record('response carries nosniff, frame denial, a referrer policy and noindex', r.headers.get('x-content-type-options') === 'nosniff' && r.headers.get('x-frame-options') === 'DENY' && Boolean(r.headers.get('referrer-policy')) && /noindex/.test(r.headers.get('x-robots-tag') || ''), JSON.stringify([...r.headers]));
      const hidden = [];
      for (const path of ['tools/build.mjs', 'tools/package.json', 'src/lib.mjs', 'src/media.json', '.vercelignore', '.generated.json', 'README.md', '..%2f..%2fCLAUDE.md', '%2e%2e/%2e%2e/CLAUDE.md', 'assets/..%2f..%2f..%2fCLAUDE.md']) {
        const s = (await fetch(base + path)).status;
        if (s !== 404) hidden.push(`${path} -> ${s}`);
      }
      record('build files, dot-files and paths outside the site are not served', hidden.length === 0, hidden.join(', '));
      const post = await fetch(base, { method: 'POST' });
      record('the preview server answers only GET and HEAD', post.status === 405, `POST -> ${post.status}`);
    }

    // ---- 2. Every page at every width: no sideways scroll, no browser complaint, pictures load
    await sideBySide(PAGES.flatMap((p) => SIZES.map((size) => async (report) => {
      const { context, page, problems } = await open(browser, base + p.path, { viewport: { width: size.w, height: size.h }, colorScheme: 'dark', hasTouch: size.w < 800, isMobile: size.w < 800 });
      await walk(page, size.h);
      const overflow = await page.evaluate(findOverflow);
      report(`${p.key} at ${size.w} px: no sideways scrolling`, overflow.scrollWidth <= overflow.width && overflow.out.length === 0, JSON.stringify(overflow));
      const broken = await page.evaluate(findBrokenImages);
      report(`${p.key} at ${size.w} px: every picture loads`, broken.length === 0, broken.join(', '));
      report(`${p.key} at ${size.w} px: no browser error, policy violation or outside request`, problems.length === 0, problems.join(' | '));
      await context.close();
    })));

    // ---- 3. Readable text in both themes, on a laptop and on a phone (WCAG 1.4.3)
    await sideBySide(PAGES.flatMap((p) => ['dark', 'light'].flatMap((scheme) => [{ w: 1440, h: 900 }, { w: 390, h: 844 }].map((size) => async (report) => {
      // Reduced motion shows every section at once, so nothing is judged while it is still fading in.
      const { context, page } = await open(browser, base + p.path, { viewport: { width: size.w, height: size.h }, colorScheme: scheme, reducedMotion: 'reduce' });
      await walk(page, size.h);
      const c = await page.evaluate(findFaintText);
      report(`${p.key}, ${scheme} theme, ${size.w} px: text contrast (${c.judged} pieces of text judged, ${c.skipped} on gradients or pictures skipped)`, c.count === 0 && c.judged > 50, `${c.count} too faint: ${c.faint.join(' | ')}`);
      await context.close();
    }))));

    // ---- 4. Keyboard and controls, with scripts on
    {
      const { context, page, problems } = await open(browser, base, { viewport: { width: 1440, height: 900 }, colorScheme: 'dark' });
      // Skip link: first Tab stop, visible when focused, and it lands in the main content (WCAG 2.4.1).
      await page.keyboard.press('Tab');
      const skip = await page.evaluate(() => { const a = document.activeElement; const r = a.getBoundingClientRect(); return { cls: a.className, top: r.top, href: a.getAttribute('href') }; });
      record('home: the first Tab stop is a visible "skip to the content" link', skip.cls === 'skip' && skip.top >= 0 && skip.href === '#main', JSON.stringify(skip));
      await page.keyboard.press('Enter');
      await page.keyboard.press('Tab');
      const afterSkip = await page.evaluate(() => Boolean(document.activeElement.closest('main')));
      record('home: after the skip link, the next Tab stop is inside the main content', afterSkip, 'focus did not land in <main>');

      // Focus is visible on every kind of control (WCAG 2.4.7): walk the first 40 stops.
      await page.evaluate(() => { window.scrollTo(0, 0); document.activeElement.blur(); });
      const noRing = [];
      for (let i = 0; i < 40; i += 1) {
        await page.keyboard.press('Tab');
        const f = await page.evaluate(() => {
          const a = document.activeElement; if (!a || a === document.body) return null;
          // The browser's own sound player draws the ring on its inner buttons, not on the element.
          if (a.tagName === 'AUDIO') return null;
          const has = (e) => { const s = getComputedStyle(e); return s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) >= 2; };
          // A list row with one link draws the ring around the whole row.
          const row = a.closest('.row');
          return { tag: a.tagName.toLowerCase(), cls: String(a.className).slice(0, 30), ring: has(a) || Boolean(row && has(row)) };
        });
        if (f && !f.ring) noRing.push(`${f.tag}.${f.cls}`);
      }
      record('home: the first 40 Tab stops all show a focus ring', noRing.length === 0, noRing.join(', '));

      // Theme switch: named, toggles, and the choice survives a reload.
      const theme = page.locator('[data-theme-toggle]');
      const before = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
      const nameBefore = await theme.innerText();
      await theme.click();
      const after = await page.evaluate(() => ({ attr: document.documentElement.getAttribute('data-theme'), stored: window.localStorage.getItem('nexus-sites2-theme'), bg: getComputedStyle(document.body).backgroundColor }));
      const nameAfter = await theme.innerText();
      record('home: the theme button switches to the light theme and says what it will do next', before === null && after.attr === 'light' && after.stored === 'light' && nameBefore !== nameAfter && /dark/.test(nameAfter), JSON.stringify({ before, after, nameBefore, nameAfter }));
      await page.reload({ waitUntil: 'networkidle' });
      const kept = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
      record('home: the chosen theme is still set after a reload', kept === 'light', `data-theme is ${kept}`);
      // A stored value that is not one of the two themes is ignored (CWE-20).
      await page.evaluate(() => window.localStorage.setItem('nexus-sites2-theme', '"><img src=x onerror=alert(1)>'));
      await page.reload({ waitUntil: 'networkidle' });
      const bad = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
      record('home: a tampered stored theme value is ignored', bad === null, `data-theme is ${bad}`);
      await page.evaluate(() => window.localStorage.clear());

      // Sideways list of recorded runs: buttons move it; the "previous" button starts disabled.
      await page.locator('[data-scroller]').scrollIntoViewIfNeeded();
      const s0 = await page.evaluate(() => ({ left: document.querySelector('[data-scroller]').scrollLeft, prevDisabled: document.querySelector('[data-scroll="-1"]').disabled }));
      await page.locator('[data-scroll="1"]').click();
      await page.waitForTimeout(900);
      const s1 = await page.evaluate(() => document.querySelector('[data-scroller]').scrollLeft);
      record('home: the recorded-runs list moves with its buttons', s0.prevDisabled && s1 > s0.left + 50, JSON.stringify({ s0, s1 }));
      // The same list can be scrolled from the keyboard: it is focusable and named.
      const scroller = await page.evaluate(() => { const t = document.querySelector('[data-scroller]'); return { tab: t.tabIndex, name: t.getAttribute('aria-label') || t.getAttribute('aria-labelledby'), role: t.getAttribute('role') }; });
      record('home: the recorded-runs list is a focusable, named region', scroller.tab === 0 && Boolean(scroller.name), JSON.stringify(scroller));

      // The replay of the recorded run finishes and shows the whole transcript.
      await page.locator('[data-replay]').scrollIntoViewIfNeeded();
      await page.waitForTimeout(5200);
      const replay = await page.evaluate(() => { const steps = [...document.querySelectorAll('[data-replay] [data-step]')]; return { n: steps.length, on: steps.filter((s) => s.classList.contains('is-on')).length }; });
      record('home: the recorded run replays to the end', replay.n >= 4 && replay.on === replay.n, JSON.stringify(replay));
      record('home: no browser error while using the controls', problems.length === 0, problems.join(' | '));
      await context.close();
    }
    for (const key of ['models', 'desktop']) {
      const { context, page, problems } = await open(browser, `${base}${key}/`, { viewport: { width: 1440, height: 900 }, colorScheme: 'dark' });
      // Tabs follow the WAI-ARIA pattern: arrows move and select, Home and End jump, one tab stop.
      const first = page.locator('[data-tabs] [role="tab"]').first();
      await first.focus();
      const state = () => page.evaluate(() => {
        const tabs = [...document.querySelectorAll('[data-tabs] [role="tab"]')]; const panels = [...document.querySelectorAll('[data-tabs] [role="tabpanel"]')];
        return { selected: tabs.findIndex((t) => t.getAttribute('aria-selected') === 'true'), focused: tabs.indexOf(document.activeElement), shown: panels.map((p, i) => (p.hidden ? null : i)).filter((i) => i !== null), stops: tabs.filter((t) => t.tabIndex === 0).length, n: tabs.length, labelled: panels.every((p) => document.getElementById(p.getAttribute('aria-labelledby'))) };
      });
      const t0 = await state();
      await page.keyboard.press('ArrowDown'); const t1 = await state();
      await page.keyboard.press('End'); const t2 = await state();
      await page.keyboard.press('ArrowRight'); const t3 = await state();
      await page.keyboard.press('Home'); const t4 = await state();
      const ok = t0.selected === 0 && t0.stops === 1 && t0.labelled && t1.selected === 1 && t1.focused === 1 && t1.shown.join() === '1' && t2.selected === t0.n - 1 && t3.selected === 0 && t4.selected === 0 && t4.shown.join() === '0';
      record(`${key}: the numbered tabs work with the arrow, Home and End keys`, ok, JSON.stringify({ t0, t1, t2, t3, t4 }));
      // Pictures in a panel load when its tab is chosen.
      const lazy = [];
      for (let i = 0; i < t0.n; i += 1) {
        await page.locator('[data-tabs] [role="tab"]').nth(i).click();
        await page.locator('[data-tabs] [role="tabpanel"]').nth(i).scrollIntoViewIfNeeded();
        await page.waitForLoadState('networkidle');
        await page.waitForTimeout(250);
        const missing = await page.evaluate((n) => {
          const panel = document.querySelectorAll('[data-tabs] [role="tabpanel"]')[n];
          const pictures = [...panel.querySelectorAll('img')];
          return pictures.length === 0 ? ['(the panel has no picture)'] : pictures.filter((img) => !(img.complete && img.naturalWidth > 0)).map((img) => img.getAttribute('src'));
        }, i);
        if (missing.length) lazy.push(`tab ${i + 1}: ${missing.join(', ')}`);
      }
      record(`${key}: the pictures of every tab load when the tab is chosen`, lazy.length === 0, lazy.join(' | '));
      if (key === 'models') {
        // Before/after slider: a real range input with a name; arrow keys move the dividing line.
        const input = page.locator('[data-compare-input]').first();
        await input.focus();
        const c0 = await page.evaluate(() => { const b = document.querySelector('[data-compare]'); const i = b.querySelector('input'); return { pos: b.style.getPropertyValue('--pos'), name: i.labels[0] ? i.labels[0].textContent.trim() : '' }; });
        for (let i = 0; i < 5; i += 1) await page.keyboard.press('ArrowRight');
        const c1 = await page.evaluate(() => document.querySelector('[data-compare]').style.getPropertyValue('--pos'));
        record('models: the before/after slider has a name and moves with the arrow keys', c0.pos === '50%' && c1 === '55%' && c0.name.length > 10, JSON.stringify({ c0, c1 }));
        // Sound: every clip has controls, does not start by itself, loads, and has its words next to it.
        const clips = await page.evaluate(async () => {
          const out = [];
          for (const a of document.querySelectorAll('audio')) {
            const fig = a.closest('figure, .clip, li, div');
            const ready = await new Promise((done) => { a.addEventListener('loadedmetadata', () => done(true), { once: true }); a.addEventListener('error', () => done(false), { once: true }); a.preload = 'metadata'; a.load(); setTimeout(() => done(false), 8000); });
            out.push({ src: a.currentSrc || a.getAttribute('src'), controls: a.controls, autoplay: a.autoplay, paused: a.paused, ready, seconds: Number.isFinite(a.duration) ? Math.round(a.duration * 10) / 10 : 0, words: fig ? fig.textContent.trim().length : 0 });
          }
          return out;
        });
        record(`models: ${clips.length} sound clips have controls, stay silent until played, load, and show their words`, clips.length >= 4 && clips.every((c) => c.controls && !c.autoplay && c.paused && c.ready && c.seconds > 0.5 && c.words > 10), JSON.stringify(clips));
        // Questions open from the keyboard.
        const summary = page.locator('details summary').first();
        await summary.focus(); await page.keyboard.press('Enter');
        record('models: a question opens with the Enter key', await page.evaluate(() => document.querySelector('details').open), 'details stayed closed');
      }
      if (key === 'desktop') {
        // The copy button puts the command on the clipboard, text only.
        await context.grantPermissions(['clipboard-read', 'clipboard-write']);
        const copy = page.locator('[data-copy]').first();
        await copy.scrollIntoViewIfNeeded(); await copy.click();
        const clip = await page.evaluate(() => navigator.clipboard.readText());
        record('desktop: the copy button copies the command shown', /^git clone https:\/\/github\.com\/Shatoshinakamoto\/nexus-engine\.git/.test(clip.trim()), clip.slice(0, 120));
      }
      record(`${key}: no browser error while using the controls`, problems.length === 0, problems.join(' | '));
      await context.close();
    }

    // ---- 5. Phone menu
    {
      const { context, page, problems } = await open(browser, base, { viewport: { width: 390, height: 844 }, colorScheme: 'dark', hasTouch: true, isMobile: true });
      const toggle = page.locator('[data-nav-toggle]');
      const link = page.locator('[data-nav] a', { hasText: 'Models' }).first();
      const m0 = { expanded: await toggle.getAttribute('aria-expanded'), visible: await link.isVisible() };
      await toggle.click();
      const m1 = { expanded: await toggle.getAttribute('aria-expanded'), visible: await link.isVisible() };
      await page.keyboard.press('Escape');
      const m2 = { expanded: await toggle.getAttribute('aria-expanded'), visible: await link.isVisible(), focusBack: await page.evaluate(() => document.activeElement.hasAttribute('data-nav-toggle')) };
      record('phone: the menu button opens the menu, says so, and Escape closes it and returns focus', m0.expanded === 'false' && !m0.visible && m1.expanded === 'true' && m1.visible && m2.expanded === 'false' && !m2.visible && m2.focusBack, JSON.stringify({ m0, m1, m2 }));
      // Targets are big enough to tap (WCAG 2.5.8: at least 24 by 24 CSS pixels).
      await toggle.click();
      const small = await page.evaluate(() => [...document.querySelectorAll('header a, header button, .hero a.btn')].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && (r.width < 24 || r.height < 24); }).map((e) => `${e.tagName.toLowerCase()} ${e.textContent.trim().slice(0, 20)} ${Math.round(e.getBoundingClientRect().width)}x${Math.round(e.getBoundingClientRect().height)}`));
      record('phone: header and hero controls are at least 24 by 24 pixels', small.length === 0, small.join(', '));
      record('phone: no browser error while using the menu', problems.length === 0, problems.join(' | '));
      await context.close();
    }

    // ---- 5b. Every download button leads to what to know first (CWE-345)
    // SECURITY: the release has a known privacy fault, so its link and the whole note about it must be on the screen
    // together, on two laptop and two phone screens, whichever button was used.
    await sideBySide(PAGES.flatMap((p) => [{ w: 1440, h: 900 }, { w: 1280, h: 720 }, { w: 390, h: 844 }, { w: 360, h: 800 }].map((size) => async (report) => {
      const wrong = [];
      let count = 1;
      for (let i = 0; i < count; i += 1) {
        const { context, page, problems } = await open(browser, base + p.path, { viewport: { width: size.w, height: size.h }, colorScheme: 'dark', reducedMotion: 'reduce' });
        const buttons = page.locator('a[href$="#get"]');
        count = await buttons.count();
        if (count > 0) {
          if (!(await buttons.nth(i).isVisible())) await page.locator('[data-nav-toggle]').click(); // On a phone one of them is in the menu.
          await buttons.nth(i).click();
          await page.waitForLoadState('networkidle');
          await page.waitForTimeout(150);
          const seen = await page.evaluate(() => {
            const bar = document.querySelector('[data-top]').getBoundingClientRect().bottom;
            const whole = (e) => { const r = e.getBoundingClientRect(); return r.height > 0 && r.top >= bar && r.bottom <= window.innerHeight; };
            const link = document.querySelector('a[href*="/releases/tag/"]');
            const note = link && document.getElementById(link.getAttribute('aria-describedby'));
            return { at: window.location.hash, link: Boolean(link) && whole(link), note: Boolean(note) && whole(note) };
          });
          if (seen.at !== '#get' || !seen.link || !seen.note || problems.length > 0) wrong.push(`button ${i + 1}: ${JSON.stringify({ ...seen, problems })}`);
        }
        await context.close();
      }
      report(`${p.key} at ${size.w} px: every download button shows the release link together with the whole note on what to know first`, count >= 3 && wrong.length === 0, wrong.join(' | ') || `only ${count} buttons found`);
    })));
    // A small phone, or one held sideways, cannot show both at once. There the note must come first: it starts on the
    // screen after the jump and ends above the link, so nobody reaches the download without passing it.
    await sideBySide([{ w: 320, h: 568 }, { w: 375, h: 667 }, { w: 844, h: 390 }].map((size) => async (report) => {
      const { context, page } = await open(browser, `${base}#get`, { viewport: { width: size.w, height: size.h }, colorScheme: 'dark', reducedMotion: 'reduce' });
      const seen = await page.evaluate(() => {
        const link = document.querySelector('a[href*="/releases/tag/"]');
        const note = link && document.getElementById(link.getAttribute('aria-describedby'));
        if (!note) return null;
        const [l, n] = [link.getBoundingClientRect(), note.getBoundingClientRect()];
        return { noteStarts: Math.round(n.top), noteEnds: Math.round(n.bottom), linkStarts: Math.round(l.top), screenEnds: window.innerHeight };
      });
      report(`home at ${size.w} by ${size.h} px: the note on what to know first starts on the screen and stands above the download link`, Boolean(seen) && seen.noteStarts < seen.screenEnds && seen.noteEnds <= seen.linkStarts, JSON.stringify(seen));
      await context.close();
    }));

    // ---- 5c. A jump inside a page shows the beginning of the section
    // The header bar covers the top of the screen. After a jump the section's content must start below the bar and
    // close to it, and the section before it must be out of sight behind the bar.
    await sideBySide(PAGES.flatMap((p) => [{ w: 1440, h: 900 }, { w: 390, h: 844 }].map((size) => async (report) => {
      const { context, page } = await open(browser, base + p.path, { viewport: { width: size.w, height: size.h }, colorScheme: 'dark', reducedMotion: 'reduce' });
      const seen = await page.evaluate(async () => {
        const wrong = [];
        // A tab panel is a section with an id as well, but nothing links to it.
        const sections = [...document.querySelectorAll('main section[id]')].filter((s) => s.getAttribute('role') !== 'tabpanel');
        for (const s of sections) {
          window.location.hash = '';
          window.location.hash = s.id;
          await new Promise((done) => { requestAnimationFrame(() => requestAnimationFrame(done)); });
          const bar = document.querySelector('[data-top]').getBoundingClientRect().bottom;
          const top = s.getBoundingClientRect().top;
          const content = top + parseFloat(getComputedStyle(s).paddingTop);
          if (top > bar || content < bar + 8 || content > bar + 64) wrong.push(`#${s.id}: the section starts at ${Math.round(top)}, its content at ${Math.round(content)}, the bar ends at ${Math.round(bar)}`);
        }
        return { count: sections.length, wrong };
      });
      report(`${p.key} at ${size.w} px: a jump to any of its ${seen.count} sections shows the section from its beginning, just below the header bar`, seen.count >= 3 && seen.wrong.length === 0, seen.wrong.join(' | ') || `only ${seen.count} sections found`);
      await context.close();
    })));

    // ---- 6. Scripts switched off: everything is still there
    await sideBySide(PAGES.flatMap((p) => [{ w: 1440, h: 900 }, { w: 390, h: 844 }].map((size) => async (report) => {
      const { context, page, problems } = await open(browser, base + p.path, { viewport: { width: size.w, height: size.h }, colorScheme: 'dark', javaScriptEnabled: false });
      const info = await page.evaluate(() => {
        const visible = (e) => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && Number(s.opacity) > 0.99; };
        const cw = document.documentElement.clientWidth;
        return {
          noJs: document.documentElement.classList.contains('no-js'),
          hiddenPanels: [...document.querySelectorAll('[role="tabpanel"]')].filter((e) => !visible(e)).length,
          hiddenSections: [...document.querySelectorAll('.reveal')].filter((e) => !visible(e)).length,
          navLinks: [...document.querySelectorAll('[data-nav] ul a')].filter(visible).length,
          deadButtons: [...document.querySelectorAll('button')].filter(visible).map((b) => b.textContent.trim().slice(0, 20)),
          transcript: [...document.querySelectorAll('[data-replay] [data-step]')].filter((e) => !visible(e)).length,
          overflow: document.documentElement.scrollWidth - cw,
        };
      });
      // The only button left without scripts is the phone menu button, which the style sheet replaces with an always-open menu.
      const dead = info.deadButtons.filter((b) => b !== 'Menu');
      report(`${p.key} without scripts at ${size.w} px: every tab panel and section is shown, the menu links are reachable, no dead buttons`, info.noJs && info.hiddenPanels === 0 && info.hiddenSections === 0 && info.navLinks >= 5 && dead.length === 0 && info.transcript === 0 && info.overflow <= 0, JSON.stringify(info));
      report(`${p.key} without scripts at ${size.w} px: no browser error`, problems.length === 0, problems.join(' | '));
      await context.close();
    })));

    // ---- 7. Reduced motion: nothing fades, slides or types
    await sideBySide(PAGES.map((p) => async (report) => {
      const { context, page } = await open(browser, base + p.path, { viewport: { width: 1440, height: 900 }, colorScheme: 'dark', reducedMotion: 'reduce' });
      const info = await page.evaluate(() => ({
        revealClass: document.documentElement.classList.contains('js-reveal'),
        faded: [...document.querySelectorAll('.reveal')].filter((e) => Number(getComputedStyle(e).opacity) < 0.99).length,
        smooth: getComputedStyle(document.documentElement).scrollBehavior,
        moving: [...document.querySelectorAll('body *')].filter((e) => { const s = getComputedStyle(e); return s.animationName !== 'none' && parseFloat(s.animationDuration) > 0.01 && s.animationIterationCount === 'infinite'; }).length,
        transcriptHidden: [...document.querySelectorAll('[data-replay] [data-step]')].filter((e) => Number(getComputedStyle(e).opacity) < 0.99).length,
      }));
      report(`${p.key} with reduced motion: sections are shown at once and nothing loops`, !info.revealClass && info.faded === 0 && info.smooth === 'auto' && info.moving === 0 && info.transcriptHidden === 0, JSON.stringify(info));
      await context.close();
    }));

    // ---- 8. The not-found page works at any depth
    {
      const r = await fetch(`${base}no/such/page/`);
      const { context, page, problems } = await open(browser, `${base}no/such/page/`, { viewport: { width: 1024, height: 768 }, colorScheme: 'dark' });
      const info = await page.evaluate(() => ({ h1: document.querySelectorAll('h1').length, styled: getComputedStyle(document.body).fontFamily.includes('Inter'), homeHref: document.querySelector('main a') ? document.querySelector('main a').getAttribute('href') : '' }));
      record('a path that does not exist gets the styled not-found page with links from the site root', r.status === 404 && info.h1 === 1 && info.styled && info.homeHref.startsWith('/') && problems.filter((x) => !/404/.test(x)).length === 0, JSON.stringify({ status: r.status, info, problems }));
      await context.close();
    }

    // ---- 9. Screenshots (only with --shots)
    if (shotsDir) {
      for (const s of SHOTS) {
        const { context, page } = await open(browser, base + s.page, { viewport: { width: s.w, height: s.h }, deviceScaleFactor: s.scale || 2, colorScheme: s.scheme, hasTouch: s.w < 800, isMobile: s.w < 800 });
        if (s.full) await walk(page, s.h);
        await page.waitForTimeout(s.page === '' ? 4600 : 900);      // let the recorded run finish typing on the home page
        // SECURITY: the file name comes from the fixed list above, never from input (CWE-22).
        await page.screenshot({ path: join(shotsDir, `${s.name}.png`), fullPage: Boolean(s.full) });
        await context.close();
      }
      console.log(`saved ${SHOTS.length} screenshots in ${shotsDir}`);
    }
  } catch (err) {
    record('the test run itself', false, err.stack || err.message);
  } finally {
    await browser.close();
    server.stop();
  }

  const failed = results.filter((r) => !r.ok);
  const summary = { tool: 'sites2/tools/test-browser.cjs', total: results.length, passed: results.length - failed.length, failed: failed.length, results };
  // SECURITY: the report holds check names and page facts only; no environment data is written.
  if (jsonFile) writeFileSync(jsonFile, `${JSON.stringify(summary, null, 2)}\n`);
  console.log(`test-browser.cjs: ${summary.passed} of ${summary.total} passed`);
  process.exit(failed.length ? 1 : 0);
})();
