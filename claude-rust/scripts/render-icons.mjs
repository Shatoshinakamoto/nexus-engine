#!/usr/bin/env node
/**
 * File: claude-rust/scripts/render-icons.mjs
 * Purpose: Renders the app icons of claude-rust (the Tauri variant of NEXUS Desktop) from the one source drawing
 *          src-tauri/icons/icon.svg: the PNG sizes Tauri and the Linux bundles use, a Windows .ico and a macOS
 *          .icns. Tauri embeds icons/icon.png as the window icon at compile time (and needs icons/icon.ico on
 *          Windows), so the rendered files are committed; run this script again after changing the drawing.
 * Usage:   node claude-rust/scripts/render-icons.mjs [--check]
 *          --check  render into memory and exit 1 when a committed file differs (CI drift check); writes nothing.
 * Inputs:  src-tauri/icons/icon.svg (trusted, in this repository).
 * Outputs: src-tauri/icons/{32x32.png, 64x64.png, 128x128.png, 128x128@2x.png, icon.png, icon.ico, icon.icns}.
 * Security:
 *  - The drawing is rendered by headless Chromium from a data: URL in a page with JavaScript disabled and no
 *    network access (every request other than the data: URL is aborted), so the SVG cannot run code or fetch
 *    anything while it is drawn (CWE-829).
 *  - Output paths are fixed in this file; nothing is written outside src-tauri/icons/ (CWE-22).
 *  - The .ico and .icns containers are written by the short encoders below (PNG payloads, sizes checked), so no
 *    image-conversion package is added to the toolchain (CLAUDE.md section 2, minimise dependencies).
 * Dependencies: playwright with its Chromium (pre-installed in the development container, resolved with
 *               require, as in claude-ui/tests/ui-smoke.mjs); Node.js 22 standard library.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const iconsDir = resolve(here, "..", "src-tauri", "icons");
const check = process.argv.includes("--check");

/** PNG files: name → edge length in pixels. icon.png is the 512 px master Tauri and the Linux bundles read. */
const PNGS = { "32x32.png": 32, "64x64.png": 64, "128x128.png": 128, "128x128@2x.png": 256, "icon.png": 512 };
/** Sizes inside icon.ico (Windows picks the nearest for the taskbar, title bar, Explorer and installers). */
const ICO_SIZES = [16, 24, 32, 48, 64, 128, 256];
/** icns entry types with PNG payloads: type → edge length (Apple's "ic07" … "ic14" PNG types). */
const ICNS_TYPES = [
  ["ic11", 32], // 16 pt @2x
  ["ic12", 64], // 32 pt @2x
  ["ic07", 128],
  ["ic13", 256], // 128 pt @2x
  ["ic08", 256],
  ["ic14", 512], // 256 pt @2x
  ["ic09", 512],
  ["ic10", 1024], // 512 pt @2x
];

/**
 * Renders the drawing at one size.
 * @param {import("playwright").Page} page a page with JavaScript off and requests blocked
 * @param {string} svg the SVG text
 * @param {number} size edge length in pixels
 * @returns {Promise<Buffer>} PNG bytes with a transparent background
 */
async function render(page, svg, size) {
  await page.setViewportSize({ width: size, height: size });
  const img = `data:image/svg+xml;base64,${Buffer.from(svg).toString("base64")}`;
  // The <img> is scaled by the browser, which resamples the vector drawing at the target size (crisp at 16 px).
  await page.setContent(
    `<!doctype html><html><head><style>html,body{margin:0;background:transparent}img{display:block;width:${size}px;height:${size}px}</style></head><body><img src="${img}" alt=""></body></html>`,
  );
  await page.waitForFunction(() => document.images[0]?.complete === true, undefined, { timeout: 10_000 }).catch(() => undefined);
  return page.screenshot({ omitBackground: true, clip: { x: 0, y: 0, width: size, height: size } });
}

/** Reads the width and height from a PNG's IHDR chunk (used to check every payload before it is packed). */
function pngSize(png) {
  if (png.readUInt32BE(0) !== 0x89504e47 || png.toString("ascii", 12, 16) !== "IHDR") throw new Error("not a PNG");
  return [png.readUInt32BE(16), png.readUInt32BE(20)];
}

/**
 * Packs PNG images into an .ico file (ICONDIR, one ICONDIRENTRY per image, then the PNG data; Windows Vista and
 * later read PNG payloads at every size).
 * @param {Array<[number, Buffer]>} images [edge length, PNG bytes], at most 256 px each
 */
function encodeIco(images) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type 1 = icon
  header.writeUInt16LE(images.length, 4);
  const entries = [];
  let offset = 6 + 16 * images.length;
  for (const [size, png] of images) {
    const [w, h] = pngSize(png);
    if (w !== size || h !== size || size > 256) throw new Error(`ico image ${size} has size ${w}x${h}`);
    const e = Buffer.alloc(16);
    e.writeUInt8(size === 256 ? 0 : size, 0); // 0 means 256
    e.writeUInt8(size === 256 ? 0 : size, 1);
    e.writeUInt8(0, 2); // no palette
    e.writeUInt8(0, 3); // reserved
    e.writeUInt16LE(1, 4); // colour planes
    e.writeUInt16LE(32, 6); // bits per pixel
    e.writeUInt32LE(png.length, 8);
    e.writeUInt32LE(offset, 12);
    offset += png.length;
    entries.push(e);
  }
  return Buffer.concat([header, ...entries, ...images.map(([, png]) => png)]);
}

/**
 * Packs PNG images into an .icns file: the "icns" magic and total length, then one (type, length, data) element
 * per image, all big-endian.
 * @param {Array<[string, number, Buffer]>} images [four-letter type, edge length, PNG bytes]
 */
function encodeIcns(images) {
  const parts = images.map(([type, size, png]) => {
    const [w, h] = pngSize(png);
    if (w !== size || h !== size || type.length !== 4) throw new Error(`icns ${type} has size ${w}x${h}`);
    const head = Buffer.alloc(8);
    head.write(type, 0, "ascii");
    head.writeUInt32BE(8 + png.length, 4);
    return Buffer.concat([head, png]);
  });
  const head = Buffer.alloc(8);
  head.write("icns", 0, "ascii");
  head.writeUInt32BE(8 + parts.reduce((n, p) => n + p.length, 0), 4);
  return Buffer.concat([head, ...parts]);
}

async function main() {
  const svg = readFileSync(join(iconsDir, "icon.svg"), "utf8");
  const browser = await chromium.launch();
  try {
    // SECURITY: no JavaScript in the rendering page, and no request leaves the page except the inline drawing.
    const context = await browser.newContext({ javaScriptEnabled: false, deviceScaleFactor: 1 });
    await context.route("**/*", (route) => (route.request().url().startsWith("data:") ? route.continue() : route.abort()));
    const page = await context.newPage();
    const cache = new Map();
    const at = async (size) => {
      if (!cache.has(size)) cache.set(size, await render(page, svg, size));
      return cache.get(size);
    };
    const outputs = {};
    for (const [name, size] of Object.entries(PNGS)) outputs[name] = await at(size);
    outputs["icon.ico"] = encodeIco(await Promise.all(ICO_SIZES.map(async (s) => [s, await at(s)])));
    outputs["icon.icns"] = encodeIcns(await Promise.all(ICNS_TYPES.map(async ([t, s]) => [t, s, await at(s)])));

    let drift = 0;
    for (const [name, bytes] of Object.entries(outputs)) {
      const path = join(iconsDir, name);
      if (check) {
        let current = null;
        try {
          current = readFileSync(path);
        } catch {
          current = null;
        }
        if (!current || !current.equals(bytes)) {
          drift += 1;
          console.error(`differs: ${name}`);
        }
      } else {
        writeFileSync(path, bytes);
        console.log(`wrote ${name} (${bytes.length} bytes)`);
      }
    }
    if (check && drift > 0) {
      console.error(`${drift} icon file(s) differ from icon.svg; run node claude-rust/scripts/render-icons.mjs`);
      process.exitCode = 1;
    } else if (check) console.log("icons match icon.svg");
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
