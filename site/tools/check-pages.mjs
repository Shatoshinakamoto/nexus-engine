#!/usr/bin/env node
/**
 * File: site/tools/check-pages.mjs
 * Purpose: Checks the hand-written pages (guides, tutorials, examples and the start pages of these sections). Use it
 *          while writing a page: it needs no build and starts no server.
 * Usage:   node site/tools/check-pages.mjs [--only <section>/<id>] [--json]
 * Inputs:  site/content and the repository files that pages name. Read only, no network.
 * Exit codes: 0 no problem; 1 at least one problem; 2 wrong usage.
 * Security: arguments are matched against fixed patterns before use (CWE-20, CWE-22). The rules are in
 *          lib/page-checks.mjs.
 * Dependencies: the pinned packages in site/tools/package.json, through the generators.
 */
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkPages } from './lib/page-checks.mjs';

const args = process.argv.slice(2);
let only = ''; let json = false;
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === '--json') json = true;
  else if (args[i] === '--only' && /^(learn|tutorials|examples)\/[a-z0-9-]+$/.test(args[i + 1] || '')) { only = args[i + 1]; i += 1; } else {
    console.error('usage: node site/tools/check-pages.mjs [--only <learn|tutorials|examples>/<id>] [--json]');
    process.exit(2);
  }
}
const res = checkPages({ siteDir: resolve(dirname(fileURLToPath(import.meta.url)), '..'), only });
if (json) console.log(JSON.stringify(res, null, 1));
else {
  for (const p of res.problems) console.log(`${p.file}: ${p.msg}`);
  console.log(`check-pages: ${res.checked.length} page(s) checked, ${res.problems.length} problem(s)`);
}
process.exit(res.problems.length ? 1 : 0);
