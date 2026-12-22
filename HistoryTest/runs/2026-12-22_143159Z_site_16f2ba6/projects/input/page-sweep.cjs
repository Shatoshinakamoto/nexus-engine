// Usage: node page-sweep.cjs <base url> <file with one page path per line> <out json> [shot dir]
// Opens every page at desktop and phone size; records console errors, failed requests, elements past the right edge,
// images that did not load and raw math or fence marks left in the text.
const fs = require('fs'); const path = require('path');
const { chromium, devices } = require('playwright');
(async () => {
  const [base, list, out, shots] = process.argv.slice(2);
  const pages = fs.readFileSync(list, 'utf8').split('\n').map((s) => s.trim()).filter(Boolean);
  if (shots) fs.mkdirSync(shots, { recursive: true });
  const browser = await chromium.launch({ args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--ignore-gpu-blocklist'] });
  const rows = [];
  for (const vp of ['desktop', 'phone']) {
    const ctx = await browser.newContext(vp === 'phone' ? { ...devices['iPhone 13'], deviceScaleFactor: 1 } : { viewport: { width: 1440, height: 900 } });
    let i = 0;
    const work = async () => {
      while (i < pages.length) {
        const p = pages[i++]; const page = await ctx.newPage(); const errs = [];
        page.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 200)); });
        page.on('pageerror', (e) => errs.push(String(e).slice(0, 200)));
        page.on('response', (r) => { if (r.status() >= 400) errs.push(`${r.status()} ${r.url()}`); });
        try {
          await page.goto(`${base}/${p}`, { waitUntil: 'load', timeout: 45000 });
          await page.waitForTimeout(250);
          const r = await page.evaluate(() => {
            const w = document.documentElement.clientWidth; const wide = [];
            if (document.documentElement.scrollWidth > w + 1) for (const el of document.querySelectorAll('body *')) {
              const b = el.getBoundingClientRect(); if (b.right <= w + 1 || !b.width) continue;
              let q = el.parentElement, boxed = false;
              while (q && q !== document.body) { if (/(auto|scroll|hidden)/.test(getComputedStyle(q).overflowX)) { boxed = true; break; } q = q.parentElement; }
              if (!boxed && wide.length < 4) wide.push(`${el.tagName}.${String(el.className).slice(0, 40)} ${Math.round(b.right)} ${(el.textContent || '').trim().slice(0, 40)}`);
            }
            const main = document.querySelector('main'); const text = main ? main.innerText : '';
            return { over: document.documentElement.scrollWidth - w, wide, img: [...document.images].filter((x) => x.complete && !x.naturalWidth && x.loading !== 'lazy').map((x) => x.src).slice(0, 3), raw: (text.match(/^:::\w+|^```|\$\$|\*\*[A-Za-z][^*\n]{0,40}\*\*/gm) || []).slice(0, 3), h1: document.querySelectorAll('main h1').length };
          });
          if (shots) await page.screenshot({ path: path.join(shots, `${p.replace(/[^a-z0-9]+/gi, '_')}.${vp}.png`), fullPage: true });
          rows.push({ p, vp, errs, ...r });
        } catch (e) { rows.push({ p, vp, errs: [...errs, `FAILED ${String(e).slice(0, 150)}`], over: 0, wide: [], img: [], raw: [], h1: 0 }); }
        await page.close();
      }
    };
    await Promise.all([work(), work(), work(), work()]);
    await ctx.close();
  }
  await browser.close();
  fs.writeFileSync(out, JSON.stringify(rows, null, 1));
  const bad = rows.filter((r) => r.errs.length || r.over > 0 || r.img.length || r.raw.length || r.h1 !== 1);
  console.log(`${rows.length} views, ${bad.length} with findings`);
  for (const b of bad.slice(0, 40)) console.log(JSON.stringify(b));
})();
