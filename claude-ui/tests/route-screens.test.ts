/**
 * File: claude-ui/tests/route-screens.test.ts
 * Purpose: a list of every route of the runtime and the proxy and the screen where a person reaches it (easy-use plan
 *          row UIX-26). A route without a screen needs a reason in tests/fixtures/route-reasons.json, so a new route
 *          cannot stay hidden unnoticed. The list for people is docs/files/route-screens.md.
 * Inputs: crates/nexus-{runtime,proxy}/src/server.rs, src/shared/endpoints.ts, the source files of the window, and the
 *         reasons file. All are files of this repository.
 * Outputs: `UPDATE_ROUTE_SCREENS=1` writes the list again; without it the test compares.
 * Security: a reason never makes a route callable: the window can call only what shared/endpoints.ts allows (CWE-749).
 */

import assert from "node:assert/strict";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const UI = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO = resolve(UI, "..");
const LIST = join(REPO, "docs/files/route-screens.md");
const read = (p: string) => readFileSync(p, "utf8");

interface Reason {
  /** program: for other programs. developer: for code and test tools. twin: a screen uses another route for it. open: a screen is planned. */
  kind: "program" | "developer" | "twin" | "open";
  why: string;
  /** For "open": the plan row that will give it a screen. */
  row?: string;
  /** Paths; a trailing `*` covers everything below. The more exact entry wins. */
  routes: string[];
}

/** Routes as "METHOD path"; one path can have several methods. */
function routes(server: string): string[] {
  const text = read(join(REPO, `crates/${server}/src/server.rs`));
  const out = new Set<string>();
  for (const m of text.matchAll(/\.route\(\s*"([^"]+)"\s*,/g)) {
    // The handlers up to the matching bracket: `get(a).post(b)`.
    let depth = 1;
    let end = m.index + m[0].length;
    for (; depth > 0 && end < text.length; end++) depth += text[end] === "(" ? 1 : text[end] === ")" ? -1 : 0;
    const handlers = text.slice(m.index + m[0].length, end);
    for (const h of handlers.matchAll(/(?:^|[\s.:])(get|post|put|delete|patch)\(/g)) out.add(`${h[1].toUpperCase()} ${m[1]}`);
  }
  return [...out].sort();
}

/** A path with every variable part as `*`, so `:id`, `{id}` and `${id}` compare equal. */
const shape = (path: string) => path.split("?")[0].replace(/\$\{[^}]*\}/g, "*").replace(/[:{][^/]+/g, "*");

/** Path shape to the actions that use it, read from the text of the endpoint tables. */
function actionsByPath(): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  const text = read(join(UI, "src/shared/endpoints.ts"));
  const entries = [...text.matchAll(/^ {2}(\w+): /gm)];
  entries.forEach((e, i) => {
    const block = text.slice(e.index, entries[i + 1]?.index ?? text.length);
    // The path ends at its closing quote, at "?" or where a computed tail such as `${q ? "?" : ""}` begins.
    for (const p of block.matchAll(/["`](\/[A-Za-z](?:[^"`\s?$]|\$\{[^}\s]*\})*)(?=["`?]|\$\{)/g)) {
      const key = shape(p[1]);
      out.set(key, (out.get(key) ?? new Set()).add(e[1]));
    }
  });
  return out;
}

/** Source file (relative to src) to its text. */
function sources(): Map<string, string> {
  const out = new Map<string, string>();
  for (const f of readdirSync(join(UI, "src"), { recursive: true, encoding: "utf8" })) if (/\.tsx?$/.test(f)) out.set(f.replaceAll("\\", "/"), read(join(UI, "src", f)));
  return out;
}

/** A helper that more pages than this load says nothing about one page. */
const FEW = 6;

/** Action to the screens that use it: the files that name it, followed up through their imports to a view. */
function screensOf(files: Map<string, string>): (action: string) => string[] {
  const importedBy = new Map<string, string[]>();
  for (const [f, text] of files) {
    for (const m of text.matchAll(/from "(\.[^"]+)"/g)) {
      const target = join(dirname(f), m[1]).replaceAll("\\", "/");
      for (const c of [target, `${target}.ts`, `${target}.tsx`]) if (files.has(c)) importedBy.set(c, [...(importedBy.get(c) ?? []), f]);
    }
  }
  const isScreen = (f: string) => /^(views|p2p)\/[A-Z]\w*\.tsx$/.test(f);
  const skip = /^(bridge\/|shared\/(endpoints|playground)|App\.tsx|main\.tsx|layout\/)/;
  const cache = new Map<string, Set<string>>();
  const up = (f: string, seen: Set<string>): Set<string> => {
    const known = cache.get(f);
    if (known) return known;
    if (isScreen(f)) return new Set([basename(f, ".tsx")]);
    const found = new Set<string>();
    for (const p of importedBy.get(f) ?? []) {
      if (seen.has(p) || skip.test(p)) continue;
      seen.add(p);
      for (const s of up(p, seen)) found.add(s);
    }
    return found;
  };
  return (action) => {
    const sets: Set<string>[] = [];
    for (const [f, text] of files) if (!skip.test(f) && new RegExp(`["'\`]${action}["'\`]`).test(text)) sets.push(up(f, new Set([f])));
    // A word such as "models" also stands in helpers that every page loads; the files of a few pages say more.
    const near = sets.filter((s) => s.size > 0 && s.size <= FEW);
    if (near.length === 0 && sets.some((s) => s.size > 0)) return ["many pages"];
    return [...new Set(near.flatMap((s) => [...s]))].sort();
  };
}

const reasons = JSON.parse(read(join(UI, "tests/fixtures/route-reasons.json"))) as Reason[];
const covers = (pattern: string, path: string) => (pattern.endsWith("*") ? path.startsWith(pattern.slice(0, -1)) : pattern === path);
const reasonFor = (path: string) => reasons.flatMap((r) => r.routes.filter((p) => covers(p, path)).map((p) => ({ r, p }))).sort((a, b) => b.p.length - a.p.length)[0];

test("UIX-26: every route has a screen or a reason, and the list says so", () => {
  const actions = actionsByPath();
  const screens = screensOf(sources());
  const all = (["nexus-proxy", "nexus-runtime"] as const).flatMap((server) => routes(server).map((route) => ({ server, route })));
  assert.ok(all.length > 550, `only ${all.length} routes were found: the reader no longer fits server.rs`);
  const used = new Set<string>();
  const rows: string[] = [];
  const missing: string[] = [];
  const count = { screen: 0, program: 0, developer: 0, twin: 0, open: 0 };
  for (const { server, route } of all) {
    const path = route.slice(route.indexOf(" ") + 1);
    const at = [...new Set([...(actions.get(shape(path)) ?? [])].flatMap(screens))].sort();
    const found = reasonFor(path);
    if (at.length > 0) {
      count.screen++;
      rows.push(`| \`${route}\` | ${server.slice(6)} | ${at.join(", ")} |`);
    } else if (found) {
      used.add(found.p);
      count[found.r.kind]++;
      rows.push(`| \`${route}\` | ${server.slice(6)} | ${found.r.kind === "open" ? `open, ${found.r.row}: ` : ""}${found.r.why} |`);
    } else missing.push(route);
  }
  assert.deepEqual(missing, [], "these routes have no screen: use them in one, or add a reason to tests/fixtures/route-reasons.json");
  const stale = reasons.flatMap((r) => r.routes).filter((p) => !used.has(p));
  assert.deepEqual(stale, [], "these reasons are not needed any more");
  const plan = read(join(REPO, "docs/roadmap/EASY-USE-INTERFACE-PLAN.md"));
  for (const r of reasons) assert.equal(r.kind === "open", r.row !== undefined && plan.includes(`| ${r.row} |`), `${r.why}: an open route names a row of the plan`);

  const text = [
    "# Every route and where a person reaches it",
    "",
    "> Written by `claude-ui/tests/route-screens.test.ts` (plan row UIX-26). Do not edit it by hand: change",
    "> `claude-ui/tests/fixtures/route-reasons.json`, then run",
    "> `UPDATE_ROUTE_SCREENS=1 npx tsx --test tests/route-screens.test.ts` in `claude-ui`.",
    "",
    "The test fails when a new route has neither a screen nor a reason. Screens are the pages of NEXUS Desktop; the API page",
    "can also send every allowed call by hand. A reason is an explanation only. It gives no access: the window can call only",
    "the routes in `claude-ui/src/shared/endpoints.ts` (CWE-749).",
    "",
    `| Reached | Routes |\n|---|---|\n| On a screen | ${count.screen} |\n| A screen uses another route for the same thing | ${count.twin} |\n| For other programs | ${count.program} |\n| For developers | ${count.developer} |\n| Open: a screen is planned | ${count.open} |`,
    "",
    "| Route | Service | Screen, or why there is none |",
    "|---|---|---|",
    ...rows,
    "",
  ].join("\n");
  if (process.env.UPDATE_ROUTE_SCREENS === "1") writeFileSync(LIST, text);
  assert.equal(read(LIST), text, "run the test with UPDATE_ROUTE_SCREENS=1");
});
