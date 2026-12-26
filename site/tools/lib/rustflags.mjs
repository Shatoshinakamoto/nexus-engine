/**
 * File: site/tools/lib/rustflags.mjs
 * Purpose: Lists the programs of the Rust workspace and the options each of them knows, read from the source, so the
 *          page checker can refuse a command that does not exist. Used by lib/page-checks.mjs.
 * Inputs:  Cargo.toml and src/**.rs of every crate below crates/ and of the two desktop crates below claude-rust/ (text).
 *          Read only; nothing is built or started.
 * Outputs: a map from program name to the set of its long option names.
 * How an option is recognised: a field with `#[arg(long)]` (clap turns `next_model` into `--next-model`), an explicit
 *          `long = "name"` or alias, or a string that begins with `--name` (programs that read their arguments by hand).
 * Limits:  the set belongs to the whole program, not to one sub-command, and a name in an error text counts as known.
 *          So the check finds invented options, not every option in the wrong place.
 * Security controls: fixed folders only, links and files above 4 MB are skipped (CWE-59, CWE-400); the patterns have no
 *          nested repeats (CWE-1333).
 * Dependencies: Node.js built-in modules, api.mjs (bracket matching).
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { closeOf, loadSources } from './api.mjs';

/** Crates outside `crates/` that also make programs (nexus-develop, nexus-settings, the desktop app). */
const DESKTOP = ['claude-rust/core', 'claude-rust/src-tauri'];

/**
 * Text files below one folder, read into a map (path relative to the repository to text).
 * @param {string} repo repository root
 * @param {string} dir folder relative to it
 * @param {RegExp} name which file names to read
 * @param {Map<string, string>} into result
 */
export function readTree(repo, dir, name, into) {
  if (!existsSync(join(repo, dir))) return;
  for (const e of readdirSync(join(repo, dir), { withFileTypes: true })) {
    const rel = `${dir}/${e.name}`;
    // SECURITY: a link is neither a directory nor a file here, so it is never followed (CWE-59); huge files are skipped (CWE-400).
    if (e.isDirectory()) { if (!['node_modules', 'target', 'dist', 'gen'].includes(e.name)) readTree(repo, rel, name, into); } else if (e.isFile() && name.test(e.name) && statSync(join(repo, rel)).size < 4_000_000) into.set(rel, readFileSync(join(repo, rel), 'utf8'));
  }
}

/**
 * Programs of the workspace.
 * @param {string} repo repository root
 * @returns {Map<string, string>} program name to crate folder (relative to the repository)
 */
export function rustPrograms(repo) {
  const out = new Map(); const root = join(repo, 'crates');
  const crates = existsSync(root) ? readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => `crates/${e.name}`) : [];
  for (const crate of [...crates, ...DESKTOP]) {
    const toml = join(repo, crate, 'Cargo.toml');
    if (!existsSync(toml)) continue;
    const text = readFileSync(toml, 'utf8');
    const named = new Set();
    // [[bin]] sections name a program and usually its file.
    for (const part of text.split(/^\[\[bin\]\]/m).slice(1)) {
      const body = part.split(/^\[/m)[0];
      const name = /^name\s*=\s*"([A-Za-z0-9_-]+)"/m.exec(body); const path = /^path\s*=\s*"([^"]+)"/m.exec(body);
      if (name) { out.set(name[1], crate); if (path) named.add(path[1]); }
    }
    // Without a section Cargo names the program after the package or after the file in src/bin.
    const pkg = /^\[package\][\s\S]*?^name\s*=\s*"([A-Za-z0-9_-]+)"/m.exec(text);
    if (pkg && existsSync(join(repo, crate, 'src/main.rs')) && !named.has('src/main.rs')) out.set(pkg[1], crate);
    const bin = join(repo, crate, 'src/bin');
    if (existsSync(bin)) for (const f of readdirSync(bin)) if (f.endsWith('.rs') && !named.has(`src/bin/${f}`)) out.set(f.slice(0, -3), crate);
  }
  return out;
}

/**
 * Long option names that one Rust file mentions.
 * @param {string} text source text
 * @param {Set<string>} into receives the names, without the two dashes
 */
export function optionNames(text, into) {
  for (const m of text.matchAll(/["`]--([a-z][a-z0-9-]*)/g)) into.add(m[1]);
  // A usage text lists several options in one string: "serve [--port N] [--host H]".
  for (const m of text.matchAll(/[\s[(|]--([a-z][a-z0-9-]*)/g)) into.add(m[1]);
  const attr = /#\[(?:arg|clap)\(/g;
  for (let m = attr.exec(text); m; m = attr.exec(text)) {
    const end = closeOf(text, m.index + m[0].length, '(', ')');
    const inner = text.slice(m.index + m[0].length, end);
    for (const a of inner.matchAll(/\b(?:long|alias|visible_alias)\s*=\s*"([a-z][a-z0-9-]*)"/g)) into.add(a[1]);
    if (!/\blong\b(?!\s*=)/.test(inner)) continue;
    // The field stands after the attribute; comments and further attributes may come between.
    let rest = text.slice(end + 2, end + 2 + 4000).trimStart();
    for (let k = 0; k < 40; k += 1) {
      if (rest.startsWith('//')) rest = rest.slice(rest.indexOf('\n') + 1).trimStart();
      else if (rest.startsWith('#[')) rest = rest.slice(closeOf(rest, 2, '[', ']') + 1).trimStart();
      else break;
    }
    const field = /^(?:pub(?:\([a-z]+\))?\s+)?(?:r#)?([a-z_][a-z0-9_]*)\s*:/.exec(rest);
    if (field) into.add(field[1].replace(/_/g, '-'));
  }
}

/**
 * Programs with their options.
 * @param {string} repo repository root
 * @param {Map<string, string>} [sources] result of loadSources, when the caller has it already
 * @returns {Map<string, Set<string>>}
 */
export function rustOptions(repo, sources = loadSources(repo)) {
  const byCrate = new Map(); const out = new Map();
  for (const [program, crate] of rustPrograms(repo)) {
    if (!byCrate.has(crate)) {
      const set = new Set(['help', 'version']);
      const own = new Map([...sources].filter(([file]) => file.startsWith(`${crate}/src/`)));
      if (!own.size) readTree(repo, `${crate}/src`, /\.rs$/, own);
      for (const text of own.values()) optionNames(text, set);
      byCrate.set(crate, set);
    }
    out.set(program, byCrate.get(crate));
  }
  return out;
}
