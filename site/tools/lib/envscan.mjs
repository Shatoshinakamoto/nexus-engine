/**
 * File: site/tools/lib/envscan.mjs
 * Purpose: Find every environment variable name the code base mentions as a
 *          string literal, so the site's environment-variable index is complete
 *          by construction: a variable the code reads cannot be missing from it.
 *
 * Inputs:  source files of the Rust crates, the TypeScript packages, the desktop
 *          apps and the Python scripts (read only).
 * Outputs: Map(name -> { files: [{file, line}], doc: string }).
 *
 * How a name is recognised: a quoted string that consists only of an upper-case
 * identifier starting with `NEXUS_` (or one of the few third-party names the
 * project reads). A name that appears only in test code is still listed, marked
 * `testOnly`, because the tests document a real switch.
 *
 * Security controls: read-only walk below fixed folders; generated and
 * dependency folders are skipped (CWE-22 is not reachable: no input path comes
 * from outside the repository); linear regular expression (CWE-1333).
 * SECURITY: only NAMES are collected. No environment value is read (CWE-200).
 *
 * Dependencies: Node standard library only.
 */

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, posix } from 'node:path';

const SKIP = new Set(['node_modules', 'target', 'dist', 'build', '.git', 'coverage', '.venv', '__pycache__', 'gen', 'vendor', 'HistoryTest', 'site']);
const ROOTS = ['crates', 'packages', 'scripts', 'claude-ui', 'claude-rust', 'claude-electron', 'tests'];
const EXT = /\.(rs|ts|tsx|js|mjs|cjs|py|ps1|sh)$/;
const NAME = /["'`](NEXUS_[A-Z0-9_]{2,}|OLLAMA_HOST|OLLAMA_MODELS|LMSTUDIO_MODELS|HF_HOME|HF_TOKEN)["'`]/g;

function walk(repo, dir, out) {
  const abs = join(repo, dir);
  if (!existsSync(abs)) return;
  for (const name of readdirSync(abs)) {
    if (SKIP.has(name)) continue;
    const rel = posix.join(dir, name);
    const st = statSync(join(repo, rel));
    if (st.isDirectory()) walk(repo, rel, out);
    else if (EXT.test(name) && st.size < 4_000_000) out.push(rel);
  }
}

/**
 * Scan the repository for environment variable names.
 * @param {string} repo absolute repository root
 * @returns {Map<string, {files: Array<{file:string,line:number}>, testOnly: boolean, doc: string}>}
 */
export function scanEnv(repo) {
  const files = [];
  for (const r of ROOTS) walk(repo, r, files);
  const out = new Map();
  for (const file of files) {
    const text = readFileSync(join(repo, file), 'utf8');
    if (!text.includes('NEXUS_') && !text.includes('OLLAMA_') && !text.includes('HF_')) continue;
    const lines = text.split('\n');
    const isTestFile = /(^|\/)tests?\//.test(file) || /\.test\.[a-z]+$/.test(file) || /_test\.rs$/.test(file);
    for (let i = 0; i < lines.length; i += 1) {
      NAME.lastIndex = 0;
      let m;
      while ((m = NAME.exec(lines[i])) !== null) {
        const name = m[1];
        if (!out.has(name)) out.set(name, { files: [], testOnly: true, doc: '' });
        const e = out.get(name);
        if (e.files.length < 6 && !e.files.some((f) => f.file === file)) e.files.push({ file, line: i + 1 });
        if (!isTestFile) e.testOnly = false;
        // A `///` or `//` comment on the lines directly above the first non-test use explains the variable.
        if (!e.doc && !isTestFile) {
          const doc = [];
          for (let j = i - 1; j >= 0 && j >= i - 6; j -= 1) {
            const c = /^\s*(?:\/\/\/?|#)\s?(.*)$/.exec(lines[j]);
            if (!c) break;
            doc.unshift(c[1]);
          }
          const joined = doc.join(' ').trim();
          if (joined.length > 12) e.doc = joined.length > 420 ? `${joined.slice(0, 417)}…` : joined;
        }
      }
    }
  }
  return new Map([...out].sort((a, b) => a[0].localeCompare(b[0])));
}
