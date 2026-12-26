/**
 * File: claude-ui/tests/text-box-gate.test.ts
 * Purpose: Keeps the "pick, don't type" rule (CCR-3, roadmap UIX-07): a number is never a bare text box, and every
 *          single-line box that offers nothing to pick is listed in fixtures/text-boxes.json with the kind of thing only
 *          the person can know. A new bare box fails here, so its author chooses: a picker, or a reason.
 *          After a deliberate change: `UPDATE_TEXT_BOXES=1 npx tsx --test tests/text-box-gate.test.ts`, then set the kind of
 *          each entry marked "?" by hand.
 * Security: reads the app's own source only.
 */

import assert from "node:assert/strict";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { test } from "node:test";

/** What may stay free text: a name the person makes up, words to look for, prose, an address or id from elsewhere, a command. */
const KINDS = new Set(["name", "search", "words", "address", "id", "command", "picker"]);
const SRC = new URL("../src/", import.meta.url);
const FIXTURE = new URL("./fixtures/text-boxes.json", import.meta.url);
/** Files that are the controls themselves. */
const CONTROLS = new Set(["components/ui.tsx", "components/pickers.tsx", "components/SchemaForm.tsx"]);

/** The end of a JSX opening tag that starts at `from`: the first ">" outside braces and quotes that is not an arrow. */
function tagAt(text: string, from: number): string {
  let depth = 0;
  let quote = "";
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (quote) quote = c === quote ? "" : quote;
    else if (c === '"' || c === "`") quote = c;
    else if (c === "{") depth++;
    else if (c === "}") depth--;
    else if (c === ">" && depth === 0) return text.slice(from, i + 1);
  }
  return text.slice(from);
}

function boxes(): { key: string; tag: string }[] {
  const out: { key: string; tag: string }[] = [];
  for (const file of (readdirSync(SRC, { recursive: true }) as string[]).map((f) => f.replaceAll("\\", "/")).filter((f) => f.endsWith(".tsx") && !CONTROLS.has(f)).sort()) {
    const text = readFileSync(new URL(file, SRC), "utf8");
    for (const m of text.matchAll(/<(?:Input|input)\b/g)) {
      const tag = tagAt(text, m.index);
      if (/type="(?:checkbox|radio|range|file|password|color|hidden)"/.test(tag)) continue;
      const name = /(?:aria-label|id|placeholder)=(?:"([^"]*)"|\{`([^`]*)`\}|\{(\w+)\})/.exec(tag);
      out.push({ key: `${file} ${name?.[1] ?? name?.[2] ?? name?.[3] ?? "unnamed"}`, tag });
    }
  }
  return out;
}

test("no number is a bare text box", () => {
  const bad = boxes().filter((b) => /type="number"|inputMode="(?:numeric|decimal)"/.test(b.tag)).map((b) => b.key);
  assert.deepEqual(bad, [], "use NumberInput");
});

test("every box that offers nothing to pick is listed with its kind", () => {
  const found = [...new Set(boxes().map((b) => b.key))].sort();
  const listed = JSON.parse(readFileSync(FIXTURE, "utf8")) as Record<string, string>;
  if (process.env.UPDATE_TEXT_BOXES === "1") {
    writeFileSync(FIXTURE, `${JSON.stringify(Object.fromEntries(found.map((k) => [k, listed[k] ?? "?"])), null, 2)}\n`);
    return;
  }
  assert.deepEqual(found.filter((k) => !Object.hasOwn(listed, k)), [], "new bare text boxes: offer choices (ComboInput, FolderInput, NumberInput) or list them");
  assert.deepEqual(Object.keys(listed).filter((k) => !found.includes(k)), [], "listed, but gone: remove them from the list");
  assert.deepEqual(Object.entries(listed).filter(([, kind]) => !KINDS.has(kind)), [], "unknown kind");
});
