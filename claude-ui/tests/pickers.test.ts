/**
 * File: claude-ui/tests/pickers.test.ts
 * Purpose: UIX-07: the rules behind the pickers, steppers and the shortcut button.
 * Security: covers the caps on choices that come from a service (CWE-20, CWE-400), that typed text is never a pattern
 *           (CWE-1333), and that a recorded shortcut is one the settings accept.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_CHOICES, MAX_CHOICE_CHARS, MAX_SHOWN, cleanChoices, matchChoices, moveActive, splitList, stepNumber, toggleInList, typedPart } from "../src/lib/pickers.ts";
import { SHORTCUT_CHOICES, shortcutFrom, type KeyPress } from "../src/lib/shortcut.ts";
import { defaultConfig, validateConfig } from "../src/shared/config.ts";

test("choices from a service are cleaned and capped", () => {
  const hostile = ["a", "a", "", "x".repeat(MAX_CHOICE_CHARS + 1), null, 7, { value: 3 }, { value: "", label: "Automatic" }, { value: "" }] as never[];
  assert.deepEqual(cleanChoices(hostile), [{ value: "a" }, { value: "", label: "Automatic" }]);
  assert.equal(cleanChoices(Array.from({ length: MAX_CHOICES + 50 }, (_, i) => `m${i}`)).length, MAX_CHOICES);
});

test("typing narrows the list, best match first; opening it shows everything", () => {
  const all = [{ value: "big-llama" }, { value: "llama" }, { value: "qwen", detail: "not a llama" }, { value: "phi" }];
  assert.deepEqual(matchChoices(all, "llama", false).map((c) => c.value), ["llama", "big-llama", "qwen"]);
  assert.equal(matchChoices(all, "llama", true).length, 4);
  assert.equal(matchChoices(Array.from({ length: 500 }, (_, i) => ({ value: String(i) })), "", false).length, MAX_SHOWN);
});

test("typed text is plain text, never a pattern", () => {
  assert.deepEqual(matchChoices([{ value: "a+b" }, { value: "aab" }], "a+b", false), [{ value: "a+b" }]);
  assert.deepEqual(matchChoices([{ value: "a" }], "(a+)+$", false), []);
});

test("lists: add, complete a half-typed entry, take out", () => {
  assert.equal(toggleInList("", "MIT", "comma"), "MIT");
  assert.equal(toggleInList("Apache-2.0, mi", "MIT", "comma"), "Apache-2.0, MIT");
  assert.equal(toggleInList("Apache-2.0, MIT", "Apache-2.0", "comma"), "MIT");
  assert.equal(toggleInList("a b ", "c", "space"), "a b c");
  assert.equal(typedPart("a, b, cc", "comma"), "cc");
  assert.deepEqual(splitList(" a,, b\nc ", "comma"), ["a", "b", "c"]);
});

test("arrow keys wrap", () => {
  assert.deepEqual([moveActive(-1, 1, 3), moveActive(-1, -1, 3), moveActive(2, 1, 3), moveActive(0, -1, 3), moveActive(0, 1, 0)], [0, 2, 0, 2, -1]);
});

test("steppers stay inside the limits and leave no rounding noise", () => {
  assert.equal(stepNumber("0.2", 1, { step: 0.1 }), "0.3");
  assert.equal(stepNumber("0.125", 1, { step: 0.1 }), "0.225");
  assert.equal(stepNumber("65535", 1, { max: 65535 }), "65535");
  assert.equal(stepNumber("1", -1, { min: 1 }), "1");
  assert.equal(stepNumber("", 1, { min: 4 }), "4");
  assert.equal(stepNumber("abc", 1, {}), "0");
});

test("pressed keys become a shortcut the settings accept", () => {
  const press = (code: string, mods: Partial<KeyPress> = {}): KeyPress => ({ key: "x", code, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, ...mods });
  const good = [shortcutFrom(press("Space", { ctrlKey: true, shiftKey: true })), shortcutFrom(press("KeyN", { metaKey: true, altKey: true })), shortcutFrom(press("F12", { altKey: true })), shortcutFrom(press("Digit7", { ctrlKey: true }))];
  assert.deepEqual(good, ["CommandOrControl+Shift+Space", "CommandOrControl+Alt+N", "Alt+F12", "CommandOrControl+7"]);
  for (const quickAsk of [...good, ...SHORTCUT_CHOICES]) assert.ok(validateConfig({ ...defaultConfig(), shortcuts: { quickAsk } }).ok, String(quickAsk));
  // One letter, Shift alone, modifiers alone and keys outside the list give nothing.
  for (const p of [press("KeyA"), press("KeyA", { shiftKey: true }), press("ControlLeft", { ctrlKey: true }), press("Enter", { ctrlKey: true }), press("F13", { altKey: true })]) assert.equal(shortcutFrom(p), null);
});
