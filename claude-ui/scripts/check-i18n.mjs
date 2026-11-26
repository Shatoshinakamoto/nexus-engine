// =============================================================================
// File: claude-ui/scripts/check-i18n.mjs
// Purpose: The missing/unused-key check for the desktop string catalog (desktop redesign
//          plan row `P36`, 2026-11-26). Fails when:
//            1. a component renders `t("some.key")` whose key is not in src/strings/en.ts
//               (missing), or
//            2. a catalog key is never rendered anywhere in src/ (unused), or
//            3. two keys hold the same text, or a value is empty, or a value carries
//               markup-looking text ("<", ">", "javascript:") that must never ship (CWE-79).
//          Plain strings only: values are rendered by React, which escapes them, but the
//          catalog itself must not invite markup in the first place.
// Inputs:  src/strings/en.ts and every src/**/*.{ts,tsx} file.
// Outputs: `OK` plus counts, or one FAIL line per problem; exit code 0/1.
// Usage:   node scripts/check-i18n.mjs   (npm run check:i18n)
// Security: repository-local reads only; no network, no evaluation of scanned files.
// =============================================================================

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const uiRoot = join(here, "..");
const catalogPath = join(uiRoot, "src", "strings", "en.ts");

// Extract the catalog keys and values with a line-oriented scan of the `as const` block.
// The catalog is hand-reviewed data, so the scan is deliberately strict and fails loudly
// when it cannot see the shape it expects.
const catalogText = readFileSync(catalogPath, "utf8");
const block = catalogText.match(/export const EN_STRINGS = \{([\s\S]*?)\} as const;/);
if (!block) {
  console.error("FAIL: could not find `export const EN_STRINGS = { ... } as const;` in src/strings/en.ts");
  process.exit(1);
}
const entries = [...block[1].matchAll(/"([^"]+)"\s*:\s*\n?\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')/g)];
if (entries.length === 0) {
  console.error("FAIL: no string entries found in the EN_STRINGS block of src/strings/en.ts");
  process.exit(1);
}
const catalog = new Map(entries.map((m) => [m[1], m[2] ?? m[3] ?? ""]));

// Every t("key") / t('key') call site in the source tree (tests included, so a key used
// only by a test still counts as used).
const srcDir = join(uiRoot, "src");
const files = [];
const walk = (dir) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (/\.(ts|tsx)$/.test(e.name) && p !== catalogPath) files.push(p);
  }
};
walk(srcDir);
const used = new Map(); // key -> first file that used it
for (const f of files) {
  const text = readFileSync(f, "utf8");
  for (const m of text.matchAll(/\bt\(\s*["'`]([^"'`]+)["'`]/g)) {
    if (!used.has(m[1])) used.set(m[1], f);
  }
}

const problems = [];
// 1. Missing: used but not defined.
for (const [key, file] of used) {
  if (!catalog.has(key)) {
    problems.push(`missing key "${key}" (used in ${file.replace(uiRoot, ".")})`);
  }
}
// 2. Unused: defined but never rendered.
for (const key of catalog.keys()) {
  if (!used.has(key)) {
    problems.push(`unused key "${key}" (defined in src/strings/en.ts, rendered nowhere)`);
  }
}
// 3. Shape: empty, duplicate or markup-carrying values.
const seenValues = new Map();
for (const [key, value] of catalog) {
  if (value.length === 0) problems.push(`empty value for "${key}"`);
  if (/[<>]/.test(value) || /javascript:/i.test(value)) {
    problems.push(`markup-like value for "${key}"; catalog strings are plain text (CWE-79)`);
  }
  if (seenValues.has(value)) {
    problems.push(`duplicate value for "${key}" (same text as "${seenValues.get(value)}")`);
  } else {
    seenValues.set(value, key);
  }
}

if (problems.length > 0) {
  for (const p of problems) console.error(`FAIL: ${p}`);
  console.error(`check-i18n: ${problems.length} problem(s), ${catalog.size} keys, ${used.size} rendered`);
  process.exit(1);
}
console.log(`OK: ${catalog.size} catalog keys, ${used.size} rendered, no missing or unused keys`);
