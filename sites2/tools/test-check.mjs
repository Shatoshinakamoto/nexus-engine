#!/usr/bin/env node
/**
 * File: sites2/tools/test-check.mjs
 * Purpose: prove that sites2/tools/check.mjs really refuses what it says it refuses. A checker
 *          that always prints "passed" is worse than none, so this test hands it one broken
 *          copy of the site after another (an inline script, a link to a host that is not
 *          allowed, a picture that was swapped, a weakened security header, ...) and fails
 *          unless every one is rejected with the expected message. Two more cases change the
 *          repository around the copy. One guards a fault that was found on 2026-12-22: the
 *          pages once quoted a live count of archived test runs and went stale when other work
 *          added runs, so the copied build.mjs is given a repository with more test runs and
 *          feature pages and must still find the committed pages up to date. The other renames
 *          a sister site in the list that all NEXUS sites share, which both tools must notice.
 *
 * Usage:   node sites2/tools/test-check.mjs
 * Exit codes: 0 the clean copy passed, every broken copy was refused, the build stayed up to
 *             date in the grown repository and the renamed sister site was noticed; 1 otherwise;
 *             2 unknown argument.
 *
 * How it works: it builds a scratch tree in the system temp folder. sites2/ is copied there
 *          (without node_modules); every other top-level entry of the repository is a
 *          symbolic link back to the real one, so link checks against site/, docs/ and
 *          HistoryTest/ still work. Each case edits the copy, runs the copied check.mjs and
 *          restores the copy. The real sites2/ folder is never written.
 *
 * Inputs:  the repository (read only). Outputs: a report on standard output; a scratch
 *          folder that is removed at the end.
 *
 * Trust boundary: none crossed; it runs this repository's own tool on this repository's own
 *          files.
 *
 * Security controls:
 *   - CWE-377: the scratch folder comes from mkdtemp (unpredictable name, owner-only).
 *   - CWE-78: the child process is started without a shell, with a fixed argument list
 *     (the Node binary that runs this test, and the path of the copied checker).
 *   - CWE-59: the links in the scratch tree point at this repository only, and the test
 *     writes only inside its own scratch folder. A link is taken away with unlink, which
 *     cannot remove what it points at.
 *   - NIST SSDF PW.8 / SA-11: negative tests for each security check (malicious input).
 *
 * Dependencies: Node.js 22 standard library only.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO = resolve(SITE, '..');

// SECURITY: no arguments (CWE-20).
if (process.argv.length > 2) { console.error('test-check.mjs: this tool takes no options'); process.exit(2); }

const scratch = mkdtempSync(join(tmpdir(), 'sites2-check-'));
const copy = join(scratch, 'sites2');
let failed = 0;

/**
 * Run the copied checker.
 * @returns {{code: number|null, out: string}} exit code and everything it printed
 */
function runCheck() {
  // SECURITY: no shell, fixed arguments (CWE-78).
  const r = spawnSync(process.execPath, [join(copy, 'tools', 'check.mjs')], { encoding: 'utf8', timeout: 60000 });
  return { code: r.status, out: `${r.stdout || ''}${r.stderr || ''}` };
}

/** Read a file of the copy. */
const read = (rel) => readFileSync(join(copy, rel), 'utf8');
/** Write a file of the copy. */
const write = (rel, text) => writeFileSync(join(copy, rel), text);

/**
 * Record a page edit in .generated.json, so the checker's hash test does not hide the
 * check a case is really about.
 * @param {string} rel page path inside sites2/
 */
function rehash(rel) {
  const generated = JSON.parse(read('.generated.json'));
  const text = readFileSync(join(copy, rel));
  for (const f of generated.files) if (f.file === rel) { f.sha256 = createHash('sha256').update(text).digest('hex'); f.bytes = text.length; }
  write('.generated.json', `${JSON.stringify(generated, null, 2)}\n`);
}

/**
 * Edit one page of the copy and keep its recorded hash in step.
 * @param {string} rel page path
 * @param {(html: string) => string} edit the change
 */
function editPage(rel, edit) {
  const before = read(rel);
  const after = edit(before);
  if (after === before) throw new Error(`the edit did not change ${rel}`);
  write(rel, after);
  rehash(rel);
}

/** Replace the first match and fail loudly when there is none (a silent no-op would fake a pass). */
function swap(text, from, to) {
  const out = text.replace(from, to);
  if (out === text) throw new Error(`pattern not found: ${from}`);
  return out;
}

/**
 * Replace a link of the scratch tree by a real folder whose entries link to the entries of the real one, so a
 * case can add or replace files there without touching the repository.
 * @param {string[]} parts folder below the repository root, two names long, for example ['HistoryTest', 'runs']
 * @returns {string} the new real folder inside the scratch tree
 * Security: only links are removed and only the scratch tree is written (CWE-59).
 */
function grow(parts) {
  // SECURITY: unlink removes the link itself and fails on a real folder, so the repository cannot be touched.
  unlinkSync(join(scratch, parts[0]));
  const real = join(REPO, ...parts);
  const mine = join(scratch, ...parts);
  mkdirSync(mine, { recursive: true });
  for (const name of readdirSync(join(REPO, parts[0]))) if (name !== parts[1]) symlinkSync(join(REPO, parts[0], name), join(scratch, parts[0], name));
  for (const name of readdirSync(real)) symlinkSync(join(real, name), join(mine, name));
  return mine;
}

/**
 * Ask the copied builder whether the copied pages are up to date.
 * @returns {{code: number|null, out: string}} exit code and everything it printed
 */
function runBuildCheck() {
  // SECURITY: no shell, fixed arguments (CWE-78).
  const r = spawnSync(process.execPath, [join(copy, 'tools', 'build.mjs'), '--check'], { encoding: 'utf8', timeout: 60000 });
  return { code: r.status, out: `${r.stdout || ''}${r.stderr || ''}` };
}

/** The list all NEXUS sites share, as it is in the repository. */
const sharedList = () => JSON.parse(readFileSync(join(REPO, 'site', 'tools', 'ecosystem.json'), 'utf8'));
/** Its first sister site, read from the list so the cases survive a new name. */
const sister = () => sharedList().sites.find((s) => s.id !== 'engine');

/** Address of the release the copy links to, read from the copy so the cases survive a new release. */
const releaseUrl = () => /href="(https:[^"]*\/releases\/tag\/[^"]+)"/.exec(read('index.html'))[1];

/**
 * The broken copies. `expect` is text the checker must print when it refuses the copy.
 * @type {{name: string, expect: string, apply: () => void}[]}
 */
const CASES = [
  { name: 'page edited by hand (hash no longer matches)', expect: 'does not match its SHA-256 in .generated.json',
    apply: () => write('index.html', swap(read('index.html'), '</body>', '<p>extra</p></body>')) },
  { name: 'inline script', expect: 'has an inline <script>',
    apply: () => editPage('index.html', (h) => swap(h, '</body>', '<script>document.title = "x"</script></body>')) },
  { name: 'style element', expect: 'has a <style> element',
    apply: () => editPage('index.html', (h) => swap(h, '</head>', '<style>body{color:red}</style></head>')) },
  { name: 'style attribute', expect: 'has a style attribute',
    apply: () => editPage('models/index.html', (h) => swap(h, '<main', '<main style="color:red"')) },
  { name: 'event-handler attribute', expect: 'has an event-handler attribute (onclick)',
    apply: () => editPage('desktop/index.html', (h) => swap(h, '<main', '<main onclick="x()"')) },
  { name: 'script-scheme link', expect: 'contains the text "javascript:"',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="javascript:void(0)">x</a></main>')) },
  { name: 'script from another origin', expect: 'loads from another origin',
    apply: () => editPage('index.html', (h) => swap(h, '</body>', '<script src="https://example.com/x.js"></script></body>')) },
  { name: 'picture from another origin', expect: 'loads from another origin',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<img src="https://example.com/x.png" alt="x" width="1" height="1"></main>')) },
  { name: 'link to a host that is not on the allow-list', expect: 'not on the allow-list',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="https://example.com/" rel="noopener noreferrer">x</a></main>')) },
  { name: 'look-alike host (allow-listed name used as a prefix)', expect: 'not on the allow-list',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="https://nexus-engine-docs-sigma.vercel.app.example.com/" rel="noopener noreferrer">x</a></main>')) },
  { name: 'outbound link without rel', expect: 'outbound link without rel="noopener noreferrer"',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="https://github.com/Shatoshinakamoto/nexus-engine">x</a></main>')) },
  { name: 'docs-site link with no page behind it', expect: 'docs-site link has no page behind it',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="https://nexus-engine-docs-sigma.vercel.app/learn/no-such-page.html" rel="noopener noreferrer">x</a></main>')) },
  { name: 'GitHub link to a path that is not in the repository', expect: 'points at a path that is not in the repository',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/features/no-such-feature.md" rel="noopener noreferrer">x</a></main>')) },
  { name: 'GitHub link that climbs out of the repository', expect: 'points at a path that is not in the repository',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/../../etc/hostname" rel="noopener noreferrer">x</a></main>')) },
  { name: 'broken internal link', expect: 'broken link or missing file',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="pricing/">x</a></main>')) },
  { name: 'internal link that climbs out of the site', expect: 'broken link or missing file',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="../CLAUDE.md">x</a></main>')) },
  { name: 'link to an unpublished build file', expect: 'links to a file that is not published',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="tools/build.mjs">x</a></main>')) },
  { name: 'link to a fragment that does not exist', expect: 'which does not exist in',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<a href="models/#no-such-section">x</a></main>')) },
  { name: 'picture without a text alternative', expect: 'has no alt attribute',
    apply: () => editPage('models/index.html', (h) => swap(h, /(<img[^>]*?) alt="[^"]*"/, '$1')) },
  { name: 'second h1', expect: 'h1 elements; there must be exactly one',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<h1>Again</h1></main>')) },
  { name: 'iframe', expect: 'has a <iframe> element',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<iframe src="models/"></iframe></main>')) },
  { name: 'form', expect: 'has a <form> element',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<form action="models/"></form></main>')) },
  { name: 'sound that plays by itself', expect: 'must have controls and must not autoplay',
    apply: () => editPage('models/index.html', (h) => swap(h, '<audio ', '<audio autoplay ')) },
  { name: 'e-mail address in a page', expect: 'looks like an e-mail address',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<p>someone@example.org</p></main>')) },
  { name: 'home-folder path in a page', expect: 'contains a home-folder path',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<p>/home/builder/models/x.gguf</p></main>')) },
  { name: 'private network address in a page', expect: 'contains a private network address',
    apply: () => editPage('index.html', (h) => swap(h, '</main>', '<p>192.168.1.20</p></main>')) },
  { name: 'media file swapped after it was recorded', expect: 'does not match its SHA-256 in the manifest',
    apply: () => writeFileSync(join(copy, 'assets', 'media', 'sdxl-fox-nexus.webp'), Buffer.concat([readFileSync(join(copy, 'assets', 'media', 'sdxl-fox-nexus.webp')), Buffer.from([0])])) },
  { name: 'media file that nobody recorded', expect: 'is not in the provenance manifest',
    apply: () => writeFileSync(join(copy, 'assets', 'media', 'unrecorded.png'), Buffer.from([137, 80, 78, 71])) },
  { name: 'style sheet import', expect: 'has an @import',
    apply: () => write('assets/site.css', `@import url("https://example.com/x.css");\n${read('assets/site.css')}`) },
  { name: 'style sheet picture from another origin', expect: 'url() points outside the site',
    apply: () => write('assets/site.css', `${read('assets/site.css')}\n.x { background: url("https://example.com/x.png"); }\n`) },
  { name: 'text colour too faint to read', expect: 'text needs 4.5:1',
    apply: () => write('assets/site.css', swap(read('assets/site.css'), '--muted: #8189a6;', '--muted: #3a4055;')) },
  { name: 'script that builds HTML from a string', expect: 'uses innerHTML',
    apply: () => write('assets/site.js', `${read('assets/site.js')}\ndocument.body.innerHTML = '';\n`) },
  { name: 'script that calls the network', expect: 'uses fetch()',
    apply: () => write('assets/site.js', `${read('assets/site.js')}\nfetch('/x');\n`) },
  { name: 'script that evaluates text', expect: 'uses eval()',
    apply: () => write('assets/theme.js', `${read('assets/theme.js')}\neval('1');\n`) },
  { name: "policy that allows inline script", expect: 'has an unsafe or wildcard source',
    apply: () => write('vercel.json', swap(read('vercel.json'), "script-src 'self'", "script-src 'self' 'unsafe-inline'")) },
  { name: 'policy that allows any picture host', expect: 'the content security policy must contain: img-src',
    apply: () => write('vercel.json', swap(read('vercel.json'), "img-src 'self'", 'img-src *')) },
  { name: 'policy that lets the page be framed', expect: "the content security policy must contain: frame-ancestors 'none'",
    apply: () => write('vercel.json', swap(read('vercel.json'), " frame-ancestors 'none';", '')) },
  { name: 'missing nosniff header', expect: 'header X-Content-Type-Options is missing',
    apply: () => write('vercel.json', swap(read('vercel.json'), /\s*\{ "key": "X-Content-Type-Options", "value": "nosniff" \},/, '')) },
  { name: 'prototype allowed into search engines', expect: 'X-Robots-Tag must keep noindex',
    apply: () => write('vercel.json', swap(read('vercel.json'), 'noindex, nofollow', 'all')) },
  { name: 'rewrite added to the host configuration', expect: 'has a rewrite, redirect, function or build command',
    apply: () => write('vercel.json', swap(read('vercel.json'), '"cleanUrls": false,', '"cleanUrls": false, "rewrites": [{ "source": "/x", "destination": "https://example.com/" }],')) },
  { name: 'automatic deployment on every push switched on', expect: 'git.deploymentEnabled must be false',
    apply: () => write('vercel.json', swap(read('vercel.json'), '"deploymentEnabled": false', '"deploymentEnabled": true')) },
  { name: 'automatic deployment setting removed', expect: 'git.deploymentEnabled must be false',
    apply: () => write('vercel.json', swap(read('vercel.json'), /\s*"git": \{ "deploymentEnabled": false \},/, '')) },
  { name: 'more test runs claimed than the repository has', expect: 'or more test runs, but HistoryTest/runs/ has',
    apply: () => write('src/facts.mjs', swap(read('src/facts.mjs'), /testRuns: \d+/, 'testRuns: 99999999')) },
  { name: 'more feature pages claimed than the repository has', expect: 'or more feature pages, but docs/features/ has',
    apply: () => write('src/facts.mjs', swap(read('src/facts.mjs'), /featurePages: \d+/, 'featurePages: 99999999')) },
  { name: 'a claimed count that is not a whole number above zero', expect: 'the lower bounds must be whole numbers above zero',
    apply: () => write('src/facts.mjs', swap(read('src/facts.mjs'), /testRuns: \d+/, 'testRuns: 0')) },
  { name: 'a page quoting more test runs than the checked bound', expect: 'test runs, but the lower bound in src/facts.mjs is',
    apply: () => editPage('index.html', (h) => swap(h, /<dt>[\d,]+\+<\/dt><dd>test runs/, '<dt>99,999+</dt><dd>test runs')) },
  { name: 'a page quoting more feature pages than the checked bound', expect: 'feature pages, but the lower bound in src/facts.mjs is',
    apply: () => editPage('index.html', (h) => swap(h, /<dt>[\d,]+\+<\/dt><dd>feature pages/, '<dt>99,999+</dt><dd>feature pages')) },
  { name: 'a page quoting a count that nothing checks', expect: 'for something that has no lower bound in src/facts.mjs',
    apply: () => editPage('index.html', (h) => swap(h, '<dd>test runs archived', '<dd>test runs and 40+ providers archived')) },
  { name: 'a new release linked while the words still describe the old one', expect: 'but the release it links to is',
    apply: () => editPage('index.html', (h) => swap(h, '/releases/tag/v0.1.0-alpha.', '/releases/tag/v0.1.0-alpha.9')) },
  { name: 'two pages that link different releases', expect: 'different releases',
    apply: () => editPage('models/index.html', (h) => swap(h, 'href="../index.html#get"', `href="${releaseUrl()}9" rel="noopener noreferrer"`)) },
  { name: 'a warning that is about another release than the one linked', expect: 'but the release it links to is',
    apply: () => editPage('index.html', (h) => swap(h, /<span class="announce-tag">Alpha \d+<\/span><span>Two/, '<span class="announce-tag">Alpha 99</span><span>Two')) },
  { name: 'a download button that skips what to know first', expect: 'links the release without the note',
    apply: () => editPage('models/index.html', (h) => swap(h, 'href="../index.html#get">Get the alpha', `href="${releaseUrl()}" rel="noopener noreferrer">Get the alpha`)) },
  { name: 'the note about the release moved below the download button', expect: 'links the release before the note',
    apply: () => editPage('index.html', (h) => {
      const [note] = /<p class="notice" id="alpha-\d+"[\s\S]*?<\/p>/.exec(h);
      return swap(swap(h, note, ''), /(<a [^>]*\/releases\/tag\/[\s\S]*?<\/div>)/, `$1${note.replaceAll('$', '$$$$')}`);
    }) },
  { name: 'the note about the release taken away', expect: '" points at an id that does not exist',
    apply: () => editPage('index.html', (h) => swap(h, /<p class="notice" id="alpha-\d+"[\s\S]*?<\/p>/, '')) },
  { name: 'a sister site missing from one page', expect: 'as the list all NEXUS sites share does',
    apply: () => editPage('desktop/index.html', (h) => swap(h, `<li><a href="${sister().docs}" rel="noopener noreferrer">${sister().name}</a></li>`, '')) },
  { name: 'a sister site named differently than on the shared list', expect: `does not link ${sister().name} at`,
    apply: () => editPage('index.html', (h) => swap(h, `>${sister().name}</a>`, '>Another name</a>')) },
  { name: 'build tools no longer kept off the host', expect: '.vercelignore: must list tools',
    apply: () => write('.vercelignore', read('.vercelignore').split('\n').filter((l) => l.trim() !== 'tools').join('\n')) },
  { name: 'unexpected file in the site folder', expect: 'is not an expected file or folder',
    apply: () => write('notes.txt', 'x\n') },
];

try {
  // The scratch tree: a real copy of sites2/ and links to everything else in the repository.
  cpSync(SITE, copy, { recursive: true, filter: (src) => !src.includes(`${join('tools', 'node_modules')}`) });
  for (const name of readdirSync(REPO)) if (name !== 'sites2' && name !== '.git') symlinkSync(join(REPO, name), join(scratch, name));

  const clean = runCheck();
  const cleanOk = clean.code === 0 && clean.out.includes('all checks passed');
  console.log(`${cleanOk ? 'PASS' : 'FAIL'}  the unchanged copy passes`);
  if (!cleanOk) { failed += 1; console.log(clean.out); }

  for (const c of CASES) {
    // Start every case from the unchanged site, so one broken copy cannot hide another.
    rmSync(copy, { recursive: true, force: true });
    cpSync(SITE, copy, { recursive: true, filter: (src) => !src.includes(`${join('tools', 'node_modules')}`) });
    let ok = false; let detail = '';
    try {
      c.apply();
      const r = runCheck();
      ok = r.code === 1 && r.out.includes(c.expect);
      if (!ok) detail = `exit ${r.code}; expected to read "${c.expect}"; got:\n${r.out.split('\n').filter((l) => l.startsWith('FAIL')).slice(0, 6).join('\n')}`;
    } catch (err) {
      detail = `the case could not be set up: ${err.message}`;
    }
    console.log(`${ok ? 'PASS' : 'FAIL'}  refuses: ${c.name}`);
    if (!ok) { failed += 1; console.log(`      ${detail}`); }
  }

  // Regression case (CWE-345, NIST CM-3): the committed pages must not depend on how many test runs or feature
  // pages the repository has. Rebuild two folders of the scratch tree as real folders that hold links to
  // everything the repository has plus extra entries, then ask the copied builder whether the pages are stale.
  rmSync(copy, { recursive: true, force: true });
  cpSync(SITE, copy, { recursive: true, filter: (src) => !src.includes(`${join('tools', 'node_modules')}`) });
  let grownOk = false; let grownDetail = '';
  try {
    const runs = grow(['HistoryTest', 'runs']);
    for (let i = 0; i < 150; i += 1) mkdirSync(join(runs, `2099-01-01_000000Z_extra_0000000-${i}`));
    const features = grow(['docs', 'features']);
    for (let i = 0; i < 15; i += 1) writeFileSync(join(features, `extra-page-${i}.md`), '# Extra page\n');
    const r = runBuildCheck();
    grownOk = r.code === 0 && r.out.includes('files up to date');
    if (!grownOk) grownDetail = `exit ${r.code}; got:\n${r.out.split('\n').slice(0, 8).join('\n')}`;
  } catch (err) {
    grownDetail = `the case could not be set up: ${err.message}`;
  }
  console.log(`${grownOk ? 'PASS' : 'FAIL'}  the pages stay up to date when the repository gains 150 test runs and 15 feature pages`);
  if (!grownOk) { failed += 1; console.log(`      ${grownDetail}`); }

  // The other way round (CWE-345): a sister site that is renamed in the shared list must not go unnoticed. The
  // builder has to call the committed pages out of date, and the checker has to name the site that is missing.
  let renamedOk = false; let renamedDetail = '';
  try {
    const list = join(grow(['site', 'tools']), 'ecosystem.json');
    const changed = sharedList();
    changed.sites.find((s) => s.id === sister().id).name = 'Renamed Project';
    // SECURITY: the entry is still a link to the real list, so take the link away before writing (CWE-59).
    unlinkSync(list);
    writeFileSync(list, JSON.stringify(changed));
    const built = runBuildCheck();
    const checked = runCheck();
    renamedOk = built.code === 1 && built.out.includes('stale: sites2/index.html') && checked.code === 1 && checked.out.includes('does not link Renamed Project at');
    if (!renamedOk) renamedDetail = `build exit ${built.code}, check exit ${checked.code}; got:\n${`${built.out}${checked.out}`.split('\n').slice(0, 10).join('\n')}`;
  } catch (err) {
    renamedDetail = `the case could not be set up: ${err.message}`;
  }
  console.log(`${renamedOk ? 'PASS' : 'FAIL'}  a sister site renamed in the shared list is noticed by both tools`);
  if (!renamedOk) { failed += 1; console.log(`      ${renamedDetail}`); }
} finally {
  // SECURITY: remove the scratch tree (the links are removed, never what they point at).
  rmSync(scratch, { recursive: true, force: true });
}

// The unchanged copy, every broken copy, the grown repository and the renamed sister site.
const total = CASES.length + 3;
console.log(`test-check.mjs: ${total - failed} of ${total} passed`);
process.exit(failed ? 1 : 0);
