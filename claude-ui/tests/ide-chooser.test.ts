/**
 * File: claude-ui/tests/ide-chooser.test.ts
 * Purpose: Tests of the IDE page (plan FQK-3, FQK-4): it is in the menu for everyone, a public build shows one IDE and
 *          no Kairos text, every state has words and an unknown one never reads as found, and the buttons follow the
 *          app's answer.
 * Security: checks that a hostile path or reason shows as text (CWE-79) and that the browser preview starts nothing.
 * Dependencies: node:test, node:assert, react and react-dom/server.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createMockBridge } from "../src/bridge/mock";
import type { IdeStatus, IdeTile } from "../src/bridge/types";
import { NAV } from "../src/layout/nav";
import { BridgeProvider } from "../src/lib/bridge-context";
import { IDE_FACTS, IDE_PAGE_SENTENCE, ideStateLabel, whyNotOpen } from "../src/lib/ideChooser";
import { DEVELOPER_ONLY_VIEWS, normalizeLayoutPrefs, visibleNavItems } from "../src/lib/layoutPrefs";
import { IdeChooserView, Tile } from "../src/views/IdeChooser";

const TILE: IdeTile = { id: "nexus-p2p-ide", chosen: true, canChoose: false, state: "found", reason: null, path: "/usr/bin/p2p-ide", picked: false, canOpen: true };
const KAIROS: IdeTile = { id: "kairos", chosen: false, canChoose: false, state: "commandFound", reason: null, path: null, picked: false, canOpen: false };

function status(tiles: IdeTile[], extra: Partial<IdeStatus> = {}): IdeStatus {
  return { chosen: "nexus-p2p-ide", damaged: false, admin: false, othersAllowed: false, showOther: false, tiles, ...extra };
}

/** One tile as HTML. */
function html(tile: IdeTile, extra: Partial<IdeStatus> = {}): string {
  const el = createElement(Tile, { tile, status: status([tile], extra), busy: false, run: async () => {}, onOpen: () => {} });
  return renderToStaticMarkup(createElement(BridgeProvider, { bridge: createMockBridge(), children: el }));
}

/** The opening tag of the button with this text. */
function button(page: string, text: string): string | undefined {
  return page.match(/<button[^>]*>(?:(?!<\/button>).)*<\/button>/gs)?.find((b) => b.includes(text))?.match(/^<button[^>]*>/)?.[0];
}

test("the IDE page is in the menu without developer mode", () => {
  assert.ok(NAV.find((n) => n.id === "ide")?.description?.startsWith("Choose the IDE"));
  assert.equal(DEVELOPER_ONLY_VIEWS.has("ide"), false);
  const ids = visibleNavItems(normalizeLayoutPrefs({ displayMode: "power" })).map((n) => n.id);
  assert.ok(ids.includes("ide"));
});

test("the browser preview shows one IDE and starts nothing", async () => {
  const { ide } = createMockBridge();
  const r = await ide.get();
  assert.ok(r.ok);
  assert.deepEqual(r.status.tiles.map((t) => t.id), ["nexus-p2p-ide"]);
  assert.equal(r.status.othersAllowed, false);
  assert.equal((await ide.select("nexus-p2p-ide")).ok, true);
  for (const refused of [ide.select("kairos"), ide.setShowOther(true), ide.pickPath("file"), ide.pickPath("usual"), ide.open("nexus-p2p-ide")]) assert.equal((await refused).ok, false);
});

test("the first paint names the page and not the second IDE", () => {
  const page = renderToStaticMarkup(createElement(BridgeProvider, { bridge: createMockBridge(), children: createElement(IdeChooserView) }));
  assert.ok(page.includes("Choose your IDE") && page.includes(IDE_PAGE_SENTENCE) && page.includes("Share this project"));
  assert.ok(!page.includes("Kairos"));
});

test("every state has words, and an unknown one never reads as found", () => {
  const label = (state: string) => ideStateLabel({ ...TILE, state: state as IdeTile["state"] }).label;
  assert.deepEqual(["found", "notFound", "unsafe", "commandFound", "unknown", "", "toString"].map(label), [
    "Found",
    "Not found",
    "Found, but not safe to open",
    "Command files found",
    "Unknown",
    "Unknown",
    "Unknown",
  ]);
});

test("Open follows the app's answer, and a closed one says why", () => {
  assert.equal(whyNotOpen(TILE, false), null);
  const off = { ...TILE, canOpen: false };
  assert.match(whyNotOpen({ ...off, chosen: false, state: "found" }, false) ?? "", /Choose this IDE first/);
  assert.match(whyNotOpen(off, true) ?? "", /administrator rights/);
  assert.match(whyNotOpen({ ...off, state: "notFound" }, false) ?? "", /choose its program file/);
  assert.match(whyNotOpen({ ...off, state: "notFound", picked: true }, false) ?? "", /not there any more/);
  assert.equal(whyNotOpen({ ...off, state: "unsafe", reason: "Others can change it." }, false), "Others can change it.");
  assert.equal(button(html(TILE), "Open")?.includes("disabled"), false);
  assert.equal(button(html(off), "Open")?.includes("disabled"), true);
});

test("the buttons of our own tile", () => {
  const chosen = html(TILE);
  assert.ok(chosen.includes("Your IDE") && chosen.includes("The usual place: ") && chosen.includes("Default · Apache-2.0 · Made by this project"));
  assert.equal(button(chosen, "as my IDE"), undefined);
  assert.equal(button(chosen, "Use the usual place"), undefined);
  assert.ok(button(html({ ...TILE, picked: true }), "Use the usual place"));
  assert.ok(button(html({ ...TILE, chosen: false, canChoose: true, canOpen: false }), "Use NEXUS P2P IDE as my IDE"));
});

test("the Kairos tile warns, names its licence and has no Open button", () => {
  const page = html(KAIROS, { showOther: true, othersAllowed: true });
  for (const words of ["AGPL-3.0-only", "Separate program by haelyra, not part of NEXUS", "Command files found", "no desktop app package yet", "no sandbox of its own", "Offline Mode does not bind it", "not affiliated with or endorsed by its author", "We have not run it"])
    assert.ok(page.includes(words), words);
  assert.equal(button(page, "Open"), undefined);
  assert.equal(button(page, "Choose the program file"), undefined);
  assert.equal(button(page, "as my IDE"), undefined);
  assert.ok(button(html({ ...KAIROS, canChoose: true, state: "unknown" }), "Use Kairos as my IDE"));
});

test("links are fixed and go to the two projects", () => {
  for (const facts of Object.values(IDE_FACTS)) assert.match(facts.link.url, /^https:\/\/github\.com\/(Shatoshinakamoto\/nexus-p2p-ide|haelyra\/Kairos-IDE\/)/);
});

test("a hostile path and reason show as text", () => {
  const page = html({ ...TILE, canOpen: false, state: "unsafe", path: "/tmp/<img src=x onerror=1>", reason: "<script>1</script>" });
  assert.ok(!page.includes("<img") && !page.includes("<script"));
  assert.ok(page.includes("&lt;img") && page.includes("&lt;script&gt;"));
});
