// =============================================================================
// File: scripts/research/mirage/official_sandbox_reference.js
// Purpose: Gets reference outputs from Cactus's OWN Mirage engine by driving the public in-browser sandbox on
//          https://cactuscompute.com/blog/mirage (their WebAssembly build runs inside headless Chromium; the image
//          never leaves the browser, per the page). Used to pin and verify NEXUS's native port. Research tool.
// Usage:   NODE_PATH=$(npm root -g) node official_sandbox_reference.js out.json IMAGE [IMAGE...]
// Inputs:  local image files (uploaded only into the page's own in-browser engine). Outputs: out.json.
// Security: runs a public web page in the sandboxed Playwright Chromium; no credentials; use only public or
//          synthetic test images (never personal photos).
// Dependencies: playwright (pre-installed in the cloud image; not a project dependency).
// =============================================================================
const { chromium } = require('playwright');
const fs = require('fs');
(async () => {
  const [out, ...imgs] = process.argv.slice(2);
  const b = await chromium.launch();
  const p = await b.newPage();
  const logs = [];
  p.on('console', m => logs.push(m.text()));
  await p.goto('https://cactuscompute.com/blog/mirage', { waitUntil: 'networkidle', timeout: 120000 });
  const results = {};
  for (const img of imgs) {
    const input = await p.$('input[type=file]');
    if (!input) { console.log('no file input'); break; }
    await input.setInputFiles(img);
    let txt = '';
    for (let i = 0; i < 120; i++) {
      await p.waitForTimeout(2000);
      txt = await p.evaluate(() => {
        const pre = [...document.querySelectorAll('pre, code')].map(e => e.innerText).filter(t => t.includes('{'));
        return pre.join('\n----\n');
      });
      if (txt.includes('"bbox"') || txt.includes('"scene"')) break;
    }
    results[img] = txt;
    console.log(img, txt.length);
  }
  fs.writeFileSync(out, JSON.stringify({ results, logs: logs.slice(-50) }, null, 1));
  await b.close();
})();
