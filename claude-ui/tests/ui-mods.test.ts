/**
 * File: claude-ui/tests/ui-mods.test.ts
 * Purpose: SHP-21 in the desktop: what a UI mod draws, what its commands open, and the preview's switch.
 * Security: hostile texts are text (CWE-79); a name outside the catalog has no button (CWE-749); a mod that is off draws
 *          nothing; a label never hides the real command (CWE-451); a model sees nothing (AC-6).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { UiMod, UiModsList } from "../src/bridge/ui-mods-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { ModBlocks, ModRow, ModStatusItems } from "../src/components/UiMods";
import { loadModPanels, modCommands, modPanels, modStatus, readMods } from "../src/lib/uiMods";

const mod = (over: Partial<UiMod> = {}): UiMod => ({ version: 1, title: "M", status: [], panels: [], commands: [], ...over });
const list = (m: UiMod, on = true): UiModsList => ({
  folder: "/x", leftOut: 0, mods: [{ name: "m", title: m.title, sha256: "0", on, changed: false, error: "", words: [], mod: m }],
});

test("a mod that is off, or a wrong answer, draws nothing", () => {
  const m = mod({ status: [{ text: "x" }], panels: [{ id: "p", title: "P", blocks: [{ text: "x" }] }], commands: [{ label: "L", command: "itemAdd" }] });
  for (const l of [list(m, false), null, readMods({ mods: "x" }), readMods(undefined)]) {
    assert.equal(modStatus(l).length + modPanels(l).length + modCommands(l).length, 0);
  }
  assert.deepEqual(modPanels(list(m)).map((p) => p.key), ["m/p"]);
});

test("commands outside the catalog are not offered", () => {
  const l = list(mod({ status: [{ text: "a", command: "nope" }], commands: [{ label: "bad", command: "constructor" }, { label: "good", command: "itemAdd" }] }));
  assert.deepEqual(modCommands(l).map((c) => c.label), ["good"]);
  assert.doesNotMatch(renderToStaticMarkup(createElement(ModStatusItems, { list: l, waiting: 0, running: 0 })), /<button/);
});

test("texts are text, counters are numbers, and the real command is named", () => {
  const evil = "<img src=x onerror=alert(1)>";
  const s = renderToStaticMarkup(createElement(ModStatusItems, { list: list(mod({ status: [{ text: evil, show: "running", command: "needsYou" }] })), waiting: 9, running: 2 }));
  assert.match(s, /&gt;: 2</);
  assert.doesNotMatch(s, /<img/);
  assert.match(s, /title="[^"]*Show what needs you/);
  const b = renderToStaticMarkup(
    createElement(ModBlocks, { from: "M", blocks: [{ heading: evil }, { text: evil }, { list: [evil] }, { button: { label: evil, command: "itemAdd" } }, { html: evil } as never] }),
  );
  assert.doesNotMatch(b, /<img/);
  assert.match(b, /title="[^"]*Add a plan item/);
});

test("a file with an error cannot be switched on, and a changed one says so", () => {
  const row = { name: "m", title: "", sha256: "0", on: false, changed: true, error: "The mod adds nothing.", words: [], mod: null };
  const h = renderToStaticMarkup(createElement(ModRow, { m: row, busy: false, set: () => {} }));
  assert.match(h, /disabled/);
  assert.match(h, /The mod adds nothing\./);
  assert.match(h, /file changed/);
});

test("the saved panels are read with limits", () => {
  assert.deepEqual(loadModPanels(null), []);
  assert.deepEqual(loadModPanels('{"a":1}'), []);
  assert.deepEqual(loadModPanels(JSON.stringify(["m/p", 5, "x".repeat(200)])), ["m/p"]);
});

test("the preview: off at first, on with its hash only, never for a model", () => {
  const act = (a: "uiModsList" | "uiModsSet", p = {}, as: "person" | "model" = "person") => mockDevelopAct(a, p, as) as unknown as { ok: boolean; value: UiModsList };
  assert.equal(act("uiModsList", {}, "model").ok, false);
  const m = act("uiModsList").value.mods.find((x) => x.name === "release")!;
  assert.deepEqual([m.on, m.mod], [false, null]);
  assert.equal(act("uiModsSet", { name: "release", on: true, sha256: "0" }).ok, false);
  assert.equal(modPanels(act("uiModsSet", { name: "release", on: true, sha256: m.sha256 }).value).length, 1);
  assert.equal(modPanels(act("uiModsSet", { name: "release", on: false }).value).length, 0);
});
