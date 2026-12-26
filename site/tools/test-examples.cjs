#!/usr/bin/env node
/**
 * File: site/tools/test-examples.cjs
 * Purpose: End-to-end test of the example web apps (site/examples/apps/*) and one live API panel against a REAL
 *          running NEXUS runtime, in headless Chromium. It clicks through each app the way a reader would and fails
 *          if any app shows an error, logs a console error, or violates the content security policy.
 *
 * Usage:   node test-examples.cjs <screenshot-dir> [--site http://127.0.0.1:8765] [--model NAME]
 *          Needs: the site served on loopback (node serve.mjs --port 8765), a runtime on 127.0.0.1:11436 with the
 *          model loaded by name, and Playwright with Chromium available to require('playwright').
 * Exit codes: 0 every check passed; 1 at least one failed (results JSON is printed either way).
 *
 * Trust boundary: drives pages served from loopback that call a loopback runtime; nothing leaves the machine.
 * Security: test-only; it asserts the apps' own controls (CSP-clean, text-only rendering) by checking for console
 *          and page errors (a CSP violation is logged as a console error).
 * Dependencies: playwright (test environment only; not a site dependency, not shipped).
 */
'use strict';
const { chromium } = require('playwright');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i === -1 ? d : args[i + 1]; };
const SITE_BASE = opt('--site', 'http://127.0.0.1:8765');
// SECURITY: only a loopback site is tested (the apps refuse other origins anyway).
if (!/^http:\/\/(127\.0\.0\.1|localhost):\d{1,5}$/.test(SITE_BASE)) { console.error('--site must be loopback'); process.exit(2); }
const MODEL = opt('--model', 'qwen2.5-0.5b-instruct-q4_k_m');
const SITE = `${SITE_BASE}/examples/apps/`;
const out = args[0] && !args[0].startsWith('--') ? args[0] : '.';
(async () => {
  const browser = await chromium.launch();
  const results = {};
  const page = async (name) => {
    const ctx = await browser.newContext({ viewport: { width: 1000, height: 900 } });
    const p = await ctx.newPage();
    const errors = [];
    p.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
    p.on('pageerror', (e) => errors.push(String(e)));
    await p.goto(SITE + name + '/');
    if (name === 'hello') await p.click('#connect');
    await p.waitForFunction(() => document.querySelector('select#model')?.options.length > 0, null, { timeout: 15000 });
    await p.selectOption('#model', MODEL);
    return { p, errors, ctx };
  };
  const t = (p, sel) => p.locator(sel).innerText();

  // hello
  { const { p, errors, ctx } = await page('hello');
    await p.click('#connect'); await p.waitForTimeout(500);
    await p.selectOption('#model', MODEL);
    await p.click('#ask');
    await p.waitForFunction(() => /Done|HTTP|Could not/.test(document.querySelector('#askStatus').textContent), null, { timeout: 180000 });
    results.hello = { status: await t(p, '#askStatus'), reply: await t(p, '#reply'), errors };
    await p.screenshot({ path: `${out}/app-hello.png`, fullPage: true }); await ctx.close(); }

  // chat-stream: two turns
  { const { p, errors, ctx } = await page('chat-stream');
    await p.fill('#maxTokens', '80');
    await p.click('#send');
    await p.waitForFunction(() => /finished|HTTP|could not|stopped/i.test(document.querySelector('#status').textContent), null, { timeout: 180000 });
    const s1 = await t(p, '#status');
    await p.fill('#prompt', 'Now say the first tip again in five words.');
    await p.click('#send');
    await p.waitForFunction(() => /finished|HTTP|could not|stopped/i.test(document.querySelector('#status').textContent) && document.querySelectorAll('#log .reply').length === 4, null, { timeout: 180000 });
    results.chatStream = { s1, s2: await t(p, '#status'), log: await t(p, '#log'), wireLines: (await t(p, '#wire')).split('\n').length, errors };
    await p.screenshot({ path: `${out}/app-chat-stream.png`, fullPage: true }); await ctx.close(); }

  // mid-prompt-inject
  { const { p, errors, ctx } = await page('mid-prompt-inject');
    await p.click('#start');
    await p.waitForFunction(() => !document.querySelector('#send').disabled, null, { timeout: 60000 });
    await p.waitForTimeout(2500);
    await p.click('#send');
    await p.waitForFunction(() => /Finished|HTTP|Could not|Stopped/.test(document.querySelector('#status').textContent), null, { timeout: 180000 });
    results.inject = { status: await t(p, '#status'), inj: await t(p, '#injStatus'), reply: await t(p, '#reply'), errors };
    await p.screenshot({ path: `${out}/app-inject.png`, fullPage: true }); await ctx.close(); }

  // semantic-search
  { const { p, errors, ctx } = await page('semantic-search');
    await p.click('#index');
    await p.waitForFunction(() => !document.querySelector('#search').disabled || /HTTP|Could not/.test(document.querySelector('#idxStatus').textContent), null, { timeout: 180000 });
    await p.click('#search');
    await p.waitForFunction(() => /Ranked|HTTP|Could not/.test(document.querySelector('#status').textContent), null, { timeout: 180000 });
    results.search = { idx: await t(p, '#idxStatus'), status: await t(p, '#status'), top: (await t(p, '#results')).split('\n').slice(0, 6), errors };
    await p.screenshot({ path: `${out}/app-search.png`, fullPage: true }); await ctx.close(); }

  // sweep: incremental, two calls
  { const { p, errors, ctx } = await page('sweep');
    await p.selectOption('#mode', 'incremental');
    await p.click('#run');
    await p.waitForFunction(() => /One cycle|Finished|HTTP|Could not/.test(document.querySelector('#status').textContent), null, { timeout: 300000 });
    const s1 = await t(p, '#status');
    if (!(await p.locator('#cont').isDisabled())) {
      await p.click('#cont');
      await p.waitForFunction(() => document.querySelectorAll('#cycles tr').length >= 2 || /HTTP|Could not/.test(document.querySelector('#status').textContent), null, { timeout: 300000 });
    }
    results.sweep = { s1, s2: await t(p, '#status'), answer: await t(p, '#answer'), rows: await t(p, '#cycles'), errors };
    await p.screenshot({ path: `${out}/app-sweep.png`, fullPage: true }); await ctx.close(); }

  // A live "Run against my engine" panel on a tutorial page.
  { const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const p = await ctx.newPage(); const errors = [];
    p.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
    p.on('pageerror', (e) => errors.push(String(e)));
    await p.goto(`${SITE_BASE}/tutorials/first-chat.html`);
    const btn = p.locator('[data-live-run]').first();
    await btn.scrollIntoViewIfNeeded(); await btn.click();
    await p.waitForFunction(() => { const s = document.querySelector('.live-status'); return s && /Done|HTTP \d|error|fail/i.test(s.textContent) && !/Sending/.test(s.textContent); }, null, { timeout: 180000 });
    results.livePanel = { status: await p.locator('.live-status').first().innerText(), errors };
    await ctx.close(); }

  await browser.close();
  const checks = {
    hello: /^Done in/.test(results.hello.status) && results.hello.reply.length > 0,
    chatStream: /^Finished/.test(results.chatStream.s1) && /^Finished/.test(results.chatStream.s2),
    inject: /Injections applied at token positions: \d/.test(results.inject.status),
    search: /^Ranked/.test(results.search.status),
    sweep: /One cycle|Finished/.test(results.sweep.s1) && /One cycle|Finished/.test(results.sweep.s2),
    livePanel: /HTTP 200/.test(results.livePanel.status),
    noErrors: Object.values(results).every((r) => r.errors.length === 0),
  };
  console.log(JSON.stringify({ results, checks }, null, 2));
  const failed = Object.entries(checks).filter(([, ok]) => !ok).map(([k]) => k);
  console.log(failed.length ? `FAILED: ${failed.join(', ')}` : `PASSED: ${Object.keys(checks).length} checks`);
  process.exit(failed.length ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
