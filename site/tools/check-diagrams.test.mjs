/**
 * File: site/tools/check-diagrams.test.mjs
 * Purpose: Tests that the site checker (check.mjs) fails when a diagram could not be drawn at build time. Such a
 *          diagram is shown to readers as raw source text, which is a fault on a public page.
 * Run:     node --test site/tools/check-diagrams.test.mjs
 * Inputs:  a throw-away copy of the checker and a tiny stand-in site under the system temp folder (mkdtemp,
 *          removed afterwards). The real site folder is not touched.
 * Security: the mark file's text is attacker-influenced documentation text; the test confirms that control
 *           characters in it do not reach the report (CWE-117, NIST SP 800-53 SI-10) and that the report is bounded.
 * Dependencies: Node.js built-in test runner and modules only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const TOOLS = dirname(fileURLToPath(import.meta.url));

/**
 * Make a stand-in site with a copy of the checker.
 * @returns {{root: string, run: () => {status: number, report: object}}} the folder and a function that runs the check
 */
function standIn() {
  const root = mkdtempSync(join(tmpdir(), 'engine-site-check-'));
  mkdirSync(join(root, 'tools'));
  mkdirSync(join(root, 'diagrams'));
  for (const f of ['check.mjs', 'ecosystem.mjs', 'ecosystem.json']) copyFileSync(join(TOOLS, f), join(root, 'tools', f));
  copyFileSync(join(TOOLS, '..', 'vercel.json'), join(root, 'vercel.json'));
  // The checker takes this file as the sign that the site was built.
  writeFileSync(join(root, '.generated.json'), '[]\n');
  writeFileSync(join(root, 'index.html'), '<!doctype html><html lang="en"><head><title>Stand-in</title></head><body><h1>Stand-in</h1></body></html>\n');
  const run = () => {
    const r = spawnSync(process.execPath, [join(root, 'tools', 'check.mjs'), '--json'], { encoding: 'utf8' });
    return { status: r.status, report: JSON.parse(r.stdout) };
  };
  return { root, run };
}

test('a diagram that was not drawn fails the site check, and the report is cleaned and bounded', () => {
  const s = standIn();
  try {
    const before = s.run().report.problems.filter((p) => p.kind === 'diagram');
    assert.deepEqual(before, []);
    writeFileSync(join(s.root, 'diagrams', '00000000000000aa.failed'), `page.evaluate: Error: Parse error on line 2:\nsource starts: flowchart LR / A[x (y)] --> B\u0007\u001b[31m ${'z'.repeat(600)}\nthird line is not printed\n`);
    const res = s.run();
    assert.equal(res.status, 1);
    const hits = res.report.problems.filter((p) => p.kind === 'diagram');
    assert.equal(hits.length, 1);
    assert.equal(hits[0].file, 'diagrams/00000000000000aa.failed');
    assert.match(hits[0].msg, /could not be drawn and shows as raw text: page\.evaluate: Error: Parse error on line 2: \| source starts: flowchart LR/);
    assert.ok(!/[\u0000-\u001f\u007f]/.test(hits[0].msg), 'no control character in the report');
    assert.ok(!hits[0].msg.includes('third line'));
    assert.ok(hits[0].msg.length < 320, String(hits[0].msg.length));
  } finally { rmSync(s.root, { recursive: true, force: true }); }
});

test('a drawn diagram (no mark) is not reported, and --links-only skips the diagram check', () => {
  const s = standIn();
  try {
    writeFileSync(join(s.root, 'diagrams', '00000000000000bb-dark.svg'), '<svg xmlns="http://www.w3.org/2000/svg"></svg>\n');
    assert.deepEqual(s.run().report.problems.filter((p) => p.kind === 'diagram'), []);
    writeFileSync(join(s.root, 'diagrams', '00000000000000cc.failed'), 'error\nsource starts: x\n');
    const r = spawnSync(process.execPath, [join(s.root, 'tools', 'check.mjs'), '--json', '--links-only'], { encoding: 'utf8' });
    assert.deepEqual(JSON.parse(r.stdout).problems.filter((p) => p.kind === 'diagram'), []);
  } finally { rmSync(s.root, { recursive: true, force: true }); }
});

test('no diagram of the real site is left undrawn', () => {
  const r = spawnSync(process.execPath, [join(TOOLS, 'check.mjs'), '--json'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  assert.deepEqual(JSON.parse(r.stdout).problems.filter((p) => p.kind === 'diagram'), []);
});
