#!/usr/bin/env node
/**
 * File: claude-ui/scripts/contrast-check.mjs
 * Purpose: Checks WCAG 2.2 contrast for every text/background token pair the UI uses, in the light and dark
 *          themes defined in src/styles/tokens.css (pattern from TandemForge). Run in CI and before releases.
 * Usage:   node scripts/contrast-check.mjs        (exit 0 when every pair passes, 1 otherwise)
 * Rules:   text pairs need 4.5:1 (SC 1.4.3, all UI text here is under 18.66px bold / 24px regular);
 *          non-text pairs (focus ring, status dots, switch track) need 3:1 (SC 1.4.11).
 * Inputs:  src/styles/tokens.css. Outputs: a table on stdout.
 * Security: none (reads one local file).
 * Dependencies: none.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const css = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../src/styles/tokens.css"), "utf8");

/** Collects `--name: #hex` declarations from the first block whose selector matches `selector`. */
function tokens(selector) {
  const start = css.indexOf(selector);
  if (start < 0) throw new Error(`selector not found: ${selector}`);
  const body = css.slice(css.indexOf("{", start) + 1, css.indexOf("}", start));
  const out = {};
  for (const m of body.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b/g)) out[m[1]] = m[2];
  return out;
}

const light = tokens(':root[data-theme="light"]');
const dark = { ...light, ...tokens(':root[data-theme="dark"]') };

function luminance(hex) {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
const ratio = (a, b) => {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

const SURFACES = ["bg", "surface", "surface-2", "surface-hover", "surface-active"];
const TEXT = [];
for (const fg of ["text", "text-2", "text-3"]) for (const bg of SURFACES) TEXT.push([fg, bg]);
TEXT.push(
  ["accent-text", "accent-soft"], ["accent-text", "surface"], ["accent-text", "bg"],
  ["text-on-accent", "accent"], ["text-on-accent", "accent-hover"],
  ["ok", "ok-soft"], ["warn", "warn-soft"], ["danger", "danger-soft"], ["info", "info-soft"],
  ["ok", "surface"], ["warn", "surface"], ["danger", "surface"], ["info", "surface"],
  ["text", "warn-soft"], ["text", "code-bg"], ["text-2", "code-bg"],
);
const NON_TEXT = [["accent", "surface"], ["ok", "surface"], ["danger", "surface"], ["border-strong", "surface"]];

let failed = 0;
for (const [name, t] of [["light", light], ["dark", dark]]) {
  console.log(`\n${name} theme`);
  for (const [pairs, min, kind] of [[TEXT, 4.5, "text"], [NON_TEXT, 3, "non-text"]]) {
    for (const [fg, bg] of pairs) {
      if (!t[fg] || !t[bg]) {
        console.log(`  MISSING  ${fg} on ${bg}`);
        failed++;
        continue;
      }
      const r = ratio(t[fg], t[bg]);
      // The border is decorative next to text labels, so it is reported but not required (SC 1.4.11 exception).
      const required = !(kind === "non-text" && fg === "border-strong");
      const ok = r >= min || !required;
      if (!ok) failed++;
      console.log(`  ${ok ? "pass" : "FAIL"}  ${r.toFixed(2).padStart(5)}:1  ${fg} on ${bg} (${kind}, needs ${min}:1${required ? "" : ", informational"})`);
    }
  }
}
console.log(failed ? `\n${failed} pair(s) below WCAG 2.2 AA` : "\nAll pairs meet WCAG 2.2 AA");
process.exit(failed ? 1 : 0);
