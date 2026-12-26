/**
 * File: claude-ui/tests/page-pick.test.ts
 * Purpose: SHP-7 checks for pointing at a web page: a pointer place becomes a pixel inside the picture, a short press is a
 *          point and a long one an area, the keyboard can do the same, and the window side only fills the message box.
 * Security: CWE-20 (places stay inside), CWE-79 (page text as text), CWE-862 (nothing is sent or approved from the window).
 * Dependencies: node:test, node:assert (run with tsx, see package.json "test").
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { boxOf, moveCross, pressMeans, shareOf, spotAt } from "../src/lib/pagePick";
import { pickTitle } from "../src/components/develop/PagePicker";
import { wouldOf } from "../src/bridge/demoBridge";

const size = { width: 1280, height: 800 };

test("a pointer place becomes a pixel of the picture, also when it is shown smaller", () => {
  const shown = { left: 100, top: 50, width: 640, height: 400 };
  assert.deepEqual(spotAt({ x: 420, y: 250 }, shown, size), { x: 640, y: 400 });
  assert.deepEqual(spotAt({ x: 0, y: 0 }, shown, size), { x: 0, y: 0 });
  assert.deepEqual(spotAt({ x: 9999, y: 9999 }, shown, size), { x: 1279, y: 799 });
  assert.deepEqual(spotAt({ x: 1, y: 1 }, { left: 0, top: 0, width: 0, height: 0 }, size), { x: 1279, y: 799 });
});

test("a short press is a point, a long one an area in any direction", () => {
  assert.deepEqual(pressMeans({ x: 10, y: 10 }, { x: 13, y: 200 }), { op: "point", x: 10, y: 10 });
  assert.deepEqual(pressMeans({ x: 50, y: 60 }, { x: 10, y: 20 }), { op: "region", x: 10, y: 20, w: 40, h: 40 });
  assert.deepEqual(boxOf({ x: 5, y: 9 }, { x: 1, y: 2 }), { x: 1, y: 2, w: 4, h: 7 });
  assert.deepEqual(shareOf({ x: 640, y: 200, w: 128, h: 80 }, size), { left: "50%", top: "25%", width: "10%", height: "10%" });
});

test("the keyboard moves a cross and stays inside", () => {
  assert.deepEqual(moveCross({ x: 5, y: 5 }, "ArrowLeft", false, size), { x: 0, y: 5 });
  assert.deepEqual(moveCross({ x: 5, y: 5 }, "ArrowDown", true, size), { x: 5, y: 6 });
  assert.deepEqual(moveCross({ x: 1279, y: 799 }, "ArrowRight", false, size), { x: 1279, y: 799 });
  assert.equal(moveCross({ x: 5, y: 5 }, "Tab", false, size), null);
});

test("a place has a name to show, and the window sends nothing by itself", () => {
  const p = { id: 1, url: "", selector: "#a", tag: "button", role: "", name: "", text: "", html: "", rect: { x: 0, y: 0, w: 1, h: 1 }, crop: "" };
  assert.equal(pickTitle({ ...p, name: "Save" }), "Save");
  assert.equal(pickTitle({ ...p, text: "x".repeat(500) }).length, 80);
  assert.equal(pickTitle(p), "#a");
  assert.equal(pickTitle({ ...p, selector: "" }), "button");
  const src = readFileSync(new URL("../src/components/develop/PagePicker.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(src, /dangerouslySetInnerHTML|innerHTML|chat\.(send|stream)/);
  assert.equal(wouldOf("browse.pick"), "run");
});
