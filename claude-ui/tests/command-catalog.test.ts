/**
 * File: claude-ui/tests/command-catalog.test.ts
 * Purpose: SHP-22 in the desktop: the command table names every action of the bridge types, the palette offers each one or
 *          the table says why not, and a filled-in form becomes the right payload.
 * Security: a name outside the table opens nothing (CWE-749); hostile field values and labels stay text (CWE-79, CWE-20);
 *           a preset cannot add fields that the command does not have (CWE-915).
 */
import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ArgField, argLabel } from "../src/components/CommandForm";
import { buildPayload, COMMANDS, findCommand, MAX_FIELD, paletteCommands, palettePlace, presetValues, type CatalogCommand } from "../src/lib/commandCatalog";
import { getState, openCommand } from "../src/lib/store";

/** The names of a union type in a source file. */
const union = (file: string, type: string): string[] => {
  const src = readFileSync(new URL(`../src/bridge/${file}`, import.meta.url), "utf8");
  const body = src.slice(src.indexOf(`export type ${type} =`)).replace(/\/\/.*$/gm, "").split(";")[0]!;
  return [...body.matchAll(/\| "(\w+)"/g)].map((m) => m[1]!);
};
/** The sections of the Develop tab. */
const SECTIONS = [...readFileSync(new URL("../src/lib/develop.ts", import.meta.url), "utf8").match(/export type DevSection =([^;]+);/)![1]!.matchAll(/"(\w+)"/g)].map((m) => m[1]!);
const ids = (...areas: CatalogCommand["area"][]) => COMMANDS.filter((c) => areas.includes(c.area)).map((c) => c.id).sort();

test("every action of the bridge is in the table, and the table names no other", () => {
  assert.deepEqual(union("develop-types.ts", "DevelopAction").sort(), ids("board", "window"));
  assert.deepEqual(union("coord-types.ts", "CoordAction").sort(), ids("coord"));
});

test("the palette has each command or a reason", () => {
  for (const c of COMMANDS) {
    if ("missing" in c.palette) assert.ok(c.palette.missing.length > 10, c.id);
    else if (c.palette.at !== "form") assert.ok(SECTIONS.includes(c.palette.at), `${c.id}: ${c.palette.at}`);
    // A form can only send what the generic form knows how to send.
    if (palettePlace(c) === "form") assert.ok(c.area === "board" || c.area === "coord", c.id);
  }
  assert.ok(paletteCommands().length > 80);
});

test("a form becomes a payload of the right types", () => {
  const c = findCommand("checkAdd")!;
  const r = buildPayload(c, { projectId: "pj_1", name: " Unit ", argv: "cargo\ntest\n\n--test=a, b", timeoutSecs: "60" });
  assert.deepEqual(r, { ok: true, payload: { projectId: "pj_1", name: "Unit", argv: ["cargo", "test", "--test=a, b"], timeoutSecs: 60 } });
  assert.deepEqual(buildPayload(c, { projectId: "pj_1", argv: "x" }), { ok: false, field: "name" });
  assert.deepEqual(buildPayload(c, { projectId: "pj_1", name: "a", argv: "x", timeoutSecs: "1e99" }), { ok: false, field: "timeoutSecs" });
  assert.deepEqual(buildPayload(c, { projectId: "pj_1", name: "a".repeat(MAX_FIELD + 1), argv: "x" }), { ok: false, field: "name" });
  const move = findCommand("itemMove")!;
  assert.deepEqual(buildPayload(move, { id: "it_1", state: "deleted" }), { ok: false, field: "state" });
  // A needed switch is sent as "off", an optional one only when it is on.
  assert.deepEqual(buildPayload(findCommand("resourceSet")!, { resourceId: "rs_1" }), { ok: true, payload: { resourceId: "rs_1", takeover: false } });
  assert.deepEqual(buildPayload(findCommand("statusSet")!, { threadId: "th_1", progress: "{" }), { ok: false, field: "progress" });
  assert.deepEqual(buildPayload(findCommand("queueOrder")!, { resourceId: "rs_1", order: "a, b\nc" }), { ok: true, payload: { resourceId: "rs_1", order: ["a", "b", "c"] } });
});

test("a preset fills in known fields only", () => {
  const c = findCommand("itemAdd")!;
  const v = presetValues(c, { title: "Look", priority: 3, evil: "x", detail: { a: 1 }, __proto__: { polluted: true } } as Record<string, unknown>);
  assert.deepEqual(v, { title: "Look", priority: "3" });
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("only commands of the table open", () => {
  for (const bad of ["", "constructor", "__proto__", "show; rm -rf", "send", "eventsWait"]) assert.equal(openCommand(bad), false, bad);
  assert.equal(getState().commandForm, null);
  assert.equal(openCommand("itemAdd", { title: "T" }), true);
  assert.deepEqual(getState().commandForm, { id: "itemAdd", preset: { title: "T" } });
  assert.equal(openCommand("checkRun"), true);
  assert.equal(getState().view, "develop");
  assert.equal(getState().developSection, "checks");
});

test("fields render as text, with a label and the needed mark", () => {
  const evil = "\"><img src=x onerror=alert(1)>";
  const h = (kind: "text" | "long" | "choice" | "flag" | "project", value: string | boolean) =>
    renderToStaticMarkup(createElement(ArgField, { arg: { name: "docsFolder", kind, required: true, choices: [evil] }, value, projects: [{ id: "pj_1", name: evil } as never], onChange: () => {} }));
  for (const k of ["text", "long", "choice", "project"] as const) {
    assert.doesNotMatch(h(k, evil), /<img/, k);
    assert.match(h(k, ""), /Docs folder \*/, k);
  }
  assert.match(h("flag", true), /aria-checked="true"/);
  assert.equal(argLabel("timeoutSecs"), "Timeout secs");
});
