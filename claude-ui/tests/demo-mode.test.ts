/**
 * File: claude-ui/tests/demo-mode.test.ts
 * Purpose: SHP-23: the switch, the wall and the journal of demo mode, and its scripted backend.
 * Security: real storage and the network are out of reach (fails closed); no key in the journal (CWE-532); a link into the
 *          desktop cannot switch the demo on.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createDemoBridge, describeArgs, journaled, wouldOf } from "../src/bridge/demoBridge";
import { BRIDGE_METHODS } from "../src/bridge/methods";
import { demoStep, mockCoordGet } from "../src/bridge/mockCoord";
import { DemoBanner } from "../src/components/DemoMode";
import { buildWall, clearJournal, demoOn, MAX_JOURNAL, note, readJournal, startDemoMode, wanted } from "../src/lib/demoMode";

test("the switch: a flag of this window, or the address outside the desktop", () => {
  assert.equal(wanted(null, "", false), "off");
  assert.equal(wanted(null, "?demo", false), "on");
  assert.equal(wanted(null, "?demo=still", false), "still");
  assert.equal(wanted(null, "?demo", true), "off");
  assert.equal(wanted("1", "", true), "on");
  assert.equal(wanted("yes", "", true), "off");
});

/** A window with a real-looking storage and connections that fail the test when they are used. */
const fakeWindow = () => {
  const never = () => assert.fail("the real thing was used");
  const real = { getItem: never, setItem: never };
  return { localStorage: real, fetch: never, open: never, XMLHttpRequest: never, WebSocket: never, navigator: { sendBeacon: never }, location: { search: "?demo" }, sessionStorage: { getItem: () => null }, document: { title: "" } };
};

test("the wall: storage is memory, and no connection opens", async () => {
  clearJournal();
  const w = fakeWindow() as unknown as Window & typeof globalThis;
  buildWall(w as unknown as Record<string, unknown>);
  w.localStorage.setItem("a", "1");
  assert.equal(w.localStorage.getItem("a"), "1");
  assert.equal(w.localStorage.getItem("b"), null);
  await assert.rejects(async () => w.fetch("https://example.test"));
  for (const n of ["XMLHttpRequest", "WebSocket", "EventSource", "RTCPeerConnection"] as const) assert.throws(() => new (w as unknown as Record<string, new (u: string) => unknown>)[n]!("wss://example.test"));
  assert.equal(w.open("https://example.test"), null);
  assert.equal(w.navigator.sendBeacon("https://example.test"), false);
  assert.ok(readJournal().every((l) => l.would === "internet"));
  assert.equal(readJournal().length, 7);
});

test("a wall that cannot be built stops the app", () => {
  const w = fakeWindow();
  Object.defineProperty(w, "fetch", { value: w.fetch, configurable: false, writable: false });
  assert.equal(startDemoMode(w as unknown as Window & typeof globalThis), "failed");
  assert.equal(demoOn(), false);
  assert.equal(startDemoMode({ ...fakeWindow(), location: { search: "" } } as unknown as Window & typeof globalThis), "off");
});

test("the journal counts the same thing once and has an end", () => {
  clearJournal();
  for (let i = 0; i < 5; i++) note("save", "same");
  assert.deepEqual([readJournal().length, readJournal()[0]!.count], [1, 5]);
  for (let i = 0; i < MAX_JOURNAL + 20; i++) note("save", `n${i}`);
  assert.equal(readJournal().length, MAX_JOURNAL);
});

test("keys, passwords and chats are not noted", () => {
  assert.equal(describeArgs("secrets.set", ["HF_TOKEN", "value-of-the-key"]), "HF_TOKEN");
  assert.equal(describeArgs("vault.write", ["conversations", [{ text: "private" }]]), "conversations");
  assert.doesNotMatch(describeArgs("connections.save", [{ name: "x", apiKey: "value-of-the-key", nested: { password: "value-of-the-key" } }]), /value-of/);
});

test("what changes something is noted, a look is not; an unknown method is", () => {
  assert.equal(wouldOf("services.start"), "program");
  assert.equal(wouldOf("develop.act", "needsYou"), null);
  assert.equal(wouldOf("develop.act", "itemAdd"), "develop");
  assert.equal(wouldOf("web.search"), "internet");
  assert.equal(wouldOf("proxy.call", "toolsExecute"), "run");
  assert.equal(wouldOf("brandNew.thing"), "other");
  for (const m of BRIDGE_METHODS.filter((x) => /set$|save|remove|write|delete|start$|stop$|apply|install|load$|eject/i.test(x))) assert.notEqual(wouldOf(m), null, m);
});

test("the wrapped bridge answers with demo data and notes the change", async () => {
  clearJournal();
  const b = createDemoBridge(false);
  assert.equal(b.kind, "mock");
  assert.equal(b.services.list, b.services.list, "the same function each time");
  await b.services.list();
  assert.equal(readJournal().length, 0);
  await b.services.stop("proxy");
  await b.develop.act("projectCreate", { name: "Shop" });
  const texts = readJournal().map((l) => l.what);
  assert.ok(texts.some((x) => x.startsWith("services.stop") && x.includes("proxy")), String(texts));
  assert.ok(texts.some((x) => x.startsWith("develop.act") && x.includes("Shop")), String(texts));
  // `this` stays the inner object.
  assert.equal(journaled({ n: 2, twice(): number { return this.n * 2; } }).twice(), 4);
});

test("the script: a question, a finished thread, a decision", () => {
  const before = mockCoordGet().coord;
  [0, 1, 2, 3].forEach(demoStep);
  const after = mockCoordGet().coord;
  assert.equal(after.messages.filter((m) => m.to === "person" && m.kind === "question").length, before.messages.filter((m) => m.to === "person" && m.kind === "question").length + 1);
  assert.equal(after.roles.filter((r) => r.status === "done").length, 1);
  assert.equal(after.decisions.length, before.decisions.length + 1);
});

test("the label is there with the way out", () => {
  const h = renderToStaticMarkup(createElement(DemoBanner));
  assert.match(h, /Demo mode/);
  assert.match(h, /Leave the demo/);
});
