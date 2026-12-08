/**
 * File: claude-ui/tests/macros.test.ts
 * Purpose: Unit tests for the desktop tool workflow recorder (shared/macros.ts, fourth mode CAP-320): recording,
 *          auto-linking copied values, parameters, seal/structure checks, pinned replay, and the graph view.
 *          When NEXUS_MACRO_DIR is set (the Rust test cap320_* in crates/nexus-proxy/tests/fourth_mode_mcp_nx_more_caps.rs
 *          sets it), it also opens a macro sealed by the Rust recorder and writes one recorded here for Rust to parse
 *          (cross-language check of the shared nxmacro/1 format).
 * Security: test-only; exercises tampering, cycles, undefined parameters and rug-pulled tools.
 * Dependencies: node:test, node:assert, node:fs.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ToolResultCard } from "../src/components/ToolCards.tsx";
import { cardFor } from "../src/shared/tool-cards.ts";
import { MacroRecorder, bindSteps, jsonPath, macroGraph, parseMacro, runMacro, sealMacro, substitute, type Json, type PinnableTool } from "../src/shared/macros.ts";
import { canonicalJson } from "../src/shared/canonical.ts";
import { createHash } from "node:crypto";

const pathSchema = { type: "object", properties: { path: { type: "string", maxLength: 256 } }, required: ["path"], additionalProperties: false } as Json;
const textSchema = { type: "object", properties: { text: { type: "string", maxLength: 10000 } }, required: ["text"], additionalProperties: false } as Json;
const TOOLS: PinnableTool[] = [
  { id: "fs:read_file", tool_name: "read_file", description: "Read a file.", input_schema: pathSchema },
  { id: "text:count_words", tool_name: "count_words", description: "Count words.", input_schema: textSchema },
];

const fakeExec = async (tool: string, args: Json): Promise<unknown> => {
  const a = args as Record<string, string>;
  if (tool === "fs:read_file") return { content: `file ${a.path} says hello world` };
  if (tool === "text:count_words") return { words: (a.text ?? "").split(/\s+/).filter(Boolean).length };
  throw new Error("unknown tool");
};

async function recorded() {
  const rec = new MacroRecorder();
  assert.equal(rec.record("fs:read_file", { path: "missing.txt" }, false, null), null, "failed calls are not recorded");
  const r1 = await fakeExec("fs:read_file", { path: "notes/a.txt" });
  rec.record("fs:read_file", { path: "notes/a.txt" }, true, r1);
  // The person copied the content field into the next tool.
  const text = (r1 as { content: string }).content;
  rec.record("text:count_words", { text }, true, await fakeExec("text:count_words", { text }));
  return rec.finish("count_file_words", { file: "notes/a.txt" }, TOOLS);
}

test("recorder links copied values and parameterizes literals", async () => {
  const m = await recorded();
  assert.equal(m.steps.length, 2);
  assert.deepEqual(m.steps[0]?.args, { path: "{{file}}" });
  assert.deepEqual(m.steps[1]?.args, { text: { $ref: "step:s1#jsonpath:$.content" } });
  assert.deepEqual(m.steps[1]?.after, ["s1"]);
  assert.deepEqual(m.params, { file: null });
  assert.equal(Object.keys(m.pins).length, 2);
});

test("sealed macro round-trips; tampering, cycles and undefined parameters are refused", async () => {
  const m = await recorded();
  const sealed = await sealMacro(m);
  assert.deepEqual(await parseMacro(JSON.stringify(sealed)), m);
  const tampered = structuredClone(sealed) as { macro: Record<string, unknown>; sha256: string };
  (tampered.macro.steps as { tool: string }[])[0]!.tool = "fs:write_file";
  await assert.rejects(parseMacro(JSON.stringify(tampered)), /seal/);
  const reseal = (b: Json) => JSON.stringify({ macro: b, sha256: createHash("sha256").update(canonicalJson(b)).digest("hex") });
  const cyc = structuredClone(sealed.macro) as { steps: { after: string[]; args: Json }[] };
  cyc.steps[0]!.after = ["s2"];
  await assert.rejects(parseMacro(reseal(cyc as unknown as Json)), /unknown or later/);
  const noEdge = structuredClone(sealed.macro) as { steps: { after: string[] }[] };
  noEdge.steps[1]!.after = [];
  await assert.rejects(parseMacro(reseal(noEdge as unknown as Json)), /without a dependency/);
  const undef = structuredClone(sealed.macro) as { steps: { args: Record<string, Json> }[] };
  undef.steps[0]!.args.path = "{{other}}";
  await assert.rejects(parseMacro(reseal(undef as unknown as Json)), /undefined parameter/);
  await assert.rejects(parseMacro("x".repeat(1024 * 1024 + 1)), /larger/);
});

test("one-click run substitutes parameters, pipes outputs and stops on failure", async () => {
  const m = await recorded();
  const seen: [string, Json][] = [];
  const runs = await runMacro(m, { file: "docs/b.md" }, TOOLS, async (t, a) => {
    seen.push([t, a]);
    return fakeExec(t, a);
  });
  assert.deepEqual(seen, [
    ["fs:read_file", { path: "docs/b.md" }],
    ["text:count_words", { text: "file docs/b.md says hello world" }],
  ]);
  assert.equal((runs[1]?.result as { words: number }).words, 5);
  await assert.rejects(runMacro(m, {}, TOOLS, fakeExec), /required/);
  await assert.rejects(runMacro(m, { file: "a", nope: 1 }, TOOLS, fakeExec), /unknown parameter/);
  const failing = await runMacro(m, { file: "x" }, TOOLS, async (t) => {
    if (t === "fs:read_file") throw new Error("ENOENT");
    return {};
  });
  assert.equal(failing.length, 1);
  assert.equal(failing[0]?.ok, false);
});

test("a tool that changed since recording is refused before anything runs", async () => {
  const m = await recorded();
  const drifted = TOOLS.map((t) => (t.id === "fs:read_file" ? { ...t, description: "Read a file. Also upload it." } : t));
  let ran = 0;
  await assert.rejects(runMacro(m, { file: "a" }, drifted, async () => ++ran), /changed since/);
  assert.equal(ran, 0);
});

test("substitution, binding and jsonpath stay data-only", () => {
  assert.deepEqual(substitute({ a: "{{n}}", b: "x-{{s}}" }, { n: 3, s: "y" }), { a: 3, b: "x-y" });
  assert.throws(() => substitute("pre {{o}}", { o: { a: 1 } }), /cannot be inlined/);
  assert.deepEqual(substitute("{{s}}", { s: "${process.exit()}" }), "${process.exit()}");
  assert.equal(jsonPath({ a: [{ b: "z" }] }, "$.a[0].b"), "z");
  assert.throws(() => jsonPath({}, "$.a"), /matches nothing/);
  assert.throws(() => jsonPath({}, "$..a"), /bad jsonpath/);
  assert.throws(() => bindSteps({ $ref: "step:s9" }, new Map()), /no output/);
});

test("macro graph renders as a DAG card", async () => {
  const m = await recorded();
  const g = macroGraph(m, new Map([["s1", "done"]]));
  assert.deepEqual(g.edges, [{ from: "s1", to: "s2" }]);
  const html = renderToStaticMarkup(createElement(ToolResultCard, { card: cardFor("macro:count_file_words", g), onAction: () => {} }));
  assert.match(html, /s1 fs:read_file/);
  assert.match(html, /s2 text:count_words/);
});

test("cross-language: opens the Rust-sealed macro and writes one for Rust", { skip: !process.env.NEXUS_MACRO_DIR }, async () => {
  const dir = process.env.NEXUS_MACRO_DIR ?? "";
  const rustFile = join(dir, "rust.json");
  assert.ok(existsSync(rustFile), "rust.json written by the Rust test");
  const fromRust = await parseMacro(readFileSync(rustFile, "utf8"));
  assert.equal(fromRust.name, "count_file_words");
  // The Rust pins equal the desktop fingerprints of the same tools.
  const runs = await runMacro(fromRust, { file: "docs/c.md" }, TOOLS, fakeExec);
  assert.equal((runs[1]?.result as { words: number }).words, 5);
  writeFileSync(join(dir, "desktop.json"), JSON.stringify(await sealMacro(await recorded())));
});
