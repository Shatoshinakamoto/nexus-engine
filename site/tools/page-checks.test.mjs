/**
 * File: site/tools/page-checks.test.mjs
 * Purpose: Tests of the rules for hand-written pages and of the reader for the options of the Rust programs. The rules
 *          must refuse what the code does not have, and must leave a true page alone.
 * Run:     node --test site/tools/*.test.mjs
 * Security: no network, no program is started; hostile text is only passed to pure functions (CWE-1333, CWE-22).
 * Dependencies: Node.js built-in modules, the pinned packages of site/tools through the generators.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkPages, handWritten, readKnown, textProblems } from './lib/page-checks.mjs';
import { optionNames, rustOptions, rustPrograms } from './lib/rustflags.mjs';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO = resolve(SITE, '..');
const known = readKnown(REPO);
const META = { title: 'T', description: 'D', group: 'G', order: '1', status: 'tested', status_note: 'N.' };
const page = (body, meta = {}) => ({ file: 'learn/x.page', meta: { ...META, ...meta }, body: `# T\n\n:::plain\nA\n:::\n\n:::honest\nB\n:::\n\n[code](repo:README.md)\n\n${body}` });
const problems = (body, meta) => textProblems(page(body, meta), known);
const has = (body, part, meta) => assert.ok(problems(body, meta).some((m) => m.includes(part)), `${part} expected in ${JSON.stringify(problems(body, meta))}`);
const clean = (body, meta) => assert.deepEqual(problems(body, meta), []);

test('programs and their options are read from the source', () => {
  const programs = rustPrograms(REPO);
  for (const n of ['nexus-runtime', 'nexus-proxy', 'nexus-fit', 'nexus-catalog', 'nexus-develop']) assert.ok(programs.has(n), n);
  assert.equal(programs.get('nexus-fit'), 'crates/nexus-runtime');
  const options = rustOptions(REPO);
  for (const f of ['host', 'port', 'escalate-below', 'help']) assert.ok(options.get('nexus-runtime').has(f), f);
  assert.ok(!options.get('nexus-runtime').has('make-coffee'));
});

test('option names: fields, given names, aliases and usage texts', () => {
  const set = new Set();
  optionNames(`
    /// The port.
    #[arg(long, value_parser = ["a", "b"], default_value_t = f(1))]
    // why
    #[serde(default)]
    pub max_new: usize,
    #[arg(short, long = "file-name", alias = "path-name")]
    f: String,
    #[arg(short)]
    not_long: bool,
    let usage = "tool run [--dry-run] FILE"; if a == "--by-hand" {}
  `, set);
  assert.deepEqual([...set].sort(), ['by-hand', 'dry-run', 'file-name', 'max-new', 'path-name']);
});

test('what exists is accepted', () => {
  clean('```sh\ncargo run --release -p nexus-runtime -- serve --host 127.0.0.1 --port 11436\nnexus-runtime serve \\\n  --port 11436\ncurl -s http://127.0.0.1:11436/v1/models | python3 -m json.tool\ncp target/release/nexus-runtime /tmp/ --verbose\n```\n\n`GET /v1/models`, `NEXUS_MATVEC_POOL`, 127.0.0.1.');
  clean('```live GET runtime /v1/models\n```');
  clean('[a](../tutorials/first-chat.html) [b](glossary.html) [c](https://example.org/)', { ref: 'README.md', tutorial: 'first-chat' });
});

test('commands, options, routes, scripts and variables that do not exist are refused', () => {
  has('`nexus-runtime serve --make-coffee`', 'nexus-runtime has no option --make-coffee');
  has('```sh\ncargo run -p nexus-runtime -- serve \\\n  --make-tea\n```', 'nexus-runtime has no option --make-tea');
  has('`cargo test -p nexus-not-there`', 'there is no crate "nexus-not-there"');
  has('`./nexus-not-there --run`', 'there is no program "nexus-not-there"');
  has('`python3 scripts/not_there.py`', 'script does not exist');
  has('`npm run not-there`', 'npm script does not exist');
  has('`GET /v1/not/there/at/all`', 'no server answers');
  has('`NEXUS_NOT_THERE_AT_ALL`', 'environment variable is not read anywhere');
});

test('blocks run with the real generators, live panels need a real route', () => {
  has('```gen struct NotAStructAnywhere\n```', 'gen struct NotAStructAnywhere');
  has('```gen roadmap\n```', 'this generator is not for a guide');
  has('```live GET runtime /v1/not-there\n```', 'has no route');
  has('```live GET somewhere /v1/models\n```', 'talks to runtime or proxy');
  has('```live POST runtime /v1/chat/completions\n{"a":\n```', 'is not JSON');
});

test('header, links and boxes', () => {
  has('', 'unknown header line: colour', { colour: 'red' });
  has('', 'status must be one of', { status: 'verified' });
  has('', 'ref does not exist', { ref: '../../etc/passwd' });
  has('', 'lab does not exist', { lab: '../x' });
  has('[x](repo:not/there.rs)', 'link to a missing path');
  has('[x](not-there.html)', 'link to a missing page');
  has('[x](../../../../etc/passwd)', 'link leaves the site');
  has('[x](javascript:alert)', 'this kind of link is not allowed');
  has(':::plain\nA', 'a ::: box is not closed');
  has(':::nonsense\nA\n:::', 'unknown box');
  const sample = (title) => `\`\`\`text${title}\nA\n\`\`\`\n`;
  has(`:::tabs\n@tab Linux\n${sample('')}@tab Windows\n${sample('')}:::`, 'a line begins with @');
  has(`:::tabs\n${sample(' title="Linux"')}${sample('')}:::`, 'has no title=');
  has(`:::tabs\n${sample(' title="Linux"')}:::`, 'needs at least two code samples');
  clean(`:::tabs\n${sample(' title="Linux"')}${sample(' title="Windows"')}:::`);
  const bad = textProblems({ file: 'learn/x.page', meta: { title: 'T', description: 'D' }, body: 'Text.' }, known);
  for (const part of [':::plain', ':::honest', 'the header has no status', 'no source file', 'no heading']) assert.ok(bad.some((m) => m.includes(part)), part);
});

test('wording, private names, addresses and secrets are refused', () => {
  has('It is fast \u2014 very fast.', 'a long dash');
  has('Seamlessly routed.', 'promises too much');
  has('It is FIPS compliant.', 'compliance claim');
  has('Row NRT-12 is done.', 'a plan row id');
  clean('Kairos-IDE is under AGPL-3.0-only.');
  has('See nexus-p2p-private.', 'private repository');
  has('Use 10.1.2.3.', 'network address 10.1.2.3');
  has('```sh\ncurl -H "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789ABCD"\n```', 'real token or key');
  clean('Computers find each other through 239.255.78.83.');
});

test('a very long hostile page is answered at once', () => {
  const t = Date.now();
  assert.deepEqual(problems('`'.repeat(200000)), ['the page is larger than 128 KiB']);
  problems('nexus-runtime --a '.repeat(6000)); problems('`GET /'.repeat(20000)); problems(':::'.repeat(30000)); problems('$'.repeat(100000));
  assert.ok(Date.now() - t < 6000);
});

test('every page of the site follows the rules', () => {
  assert.ok(handWritten(SITE).length > 80); // an empty folder would pass without being looked at
  assert.deepEqual(checkPages({ siteDir: SITE }).problems, []);
});
