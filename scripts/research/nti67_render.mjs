// =============================================================================
// File: scripts/research/nti67_render.mjs
// Scope: NTI-67 study helper for scripts/research/nti67_screenshot_to_code.py (the Python side has no Playwright).
// Purpose: render one HTML file to one PNG at 768 x 512 with the pre-installed Playwright Chromium.
// Inputs: argv[2] = HTML file (may be UNTRUSTED model output), argv[3] = PNG path to write.
// Security controls: JavaScript disabled in the page (CWE-79/CWE-94); every request the page makes is aborted, so
//   untrusted HTML cannot reach the network (CWE-918); fresh browser per call; 15 s load timeout (CWE-400).
// Dependencies: playwright (pre-installed in the cloud image, resolved via NODE_PATH); no new package.
// =============================================================================
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const [htmlPath, pngPath] = process.argv.slice(2);
if (!htmlPath || !pngPath) {
  console.error("usage: nti67_render.mjs IN.html OUT.png");
  process.exit(2);
}
const html = readFileSync(htmlPath, "utf8");
const browser = await chromium.launch();
try {
  const ctx = await browser.newContext({ viewport: { width: 768, height: 512 }, javaScriptEnabled: false, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  // SECURITY: abort all sub-requests (images, fonts, CSS, beacons): no network from model HTML (CWE-918).
  await page.route("**/*", (route) => route.abort());
  await page.setContent(html, { waitUntil: "load", timeout: 15000 });
  await page.screenshot({ path: pngPath, clip: { x: 0, y: 0, width: 768, height: 512 } });
} finally {
  await browser.close();
}
