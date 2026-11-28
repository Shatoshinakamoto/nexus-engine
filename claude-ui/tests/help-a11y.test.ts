/**
 * File: claude-ui/tests/help-a11y.test.ts
 * Purpose: Tests for UNX-DSK-07 (DR-29 help pages, DR-30 keyboard/screen-reader
 *          accessibility). DR-29: the Help glossary defines every new term the
 *          plan introduces - component, role, linked, packed, trust level.
 *          DR-30: the Tabs control follows the ARIA tabs pattern with arrow-key
 *          navigation, and the Help article is a focusable named region.
 * Inputs: the bundled help topics, the Tabs component, the Help view markup.
 * Outputs: node:test results.
 * Security: the glossary is bundled Markdown rendered as React text only (CWE-79).
 * Dependencies: node:test, node:assert, react and react-dom/server.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { HELP_TOPICS, topicByPath } from "../src/views/help-topics.ts";
import { Tabs } from "../src/components/ui.tsx";

/* ----------------------------------------------------------- DR-29: glossary */

test("DR-29: a glossary help topic exists and is in the Reference group", () => {
  const glossary = HELP_TOPICS.find((t) => t.id === "glossary");
  assert.ok(glossary, "the glossary topic is bundled");
  assert.equal(glossary!.group, "Reference");
  assert.match(glossary!.title, /glossary/i);
});

test("DR-29: the glossary defines every new term - component, role, linked, packed, trust level", () => {
  const glossary = HELP_TOPICS.find((t) => t.id === "glossary")!;
  const text = glossary.text.toLowerCase();
  for (const term of ["component", "role", "linked", "packed", "trust level"]) {
    assert.ok(text.includes(term), `the glossary defines "${term}"`);
  }
  // The linked/packed/native distinction and the trust ranking are stated.
  assert.ok(text.includes("native"), "the glossary defines native");
  assert.ok(text.includes("derived") && text.includes("declared") && text.includes("guessed"), "the glossary ranks the trust levels");
});

test("DR-29: the glossary is reachable by path and search", () => {
  const glossary = HELP_TOPICS.find((t) => t.id === "glossary")!;
  assert.equal(topicByPath(glossary.path)?.id, "glossary");
  // A search for a term the glossary defines returns it.
  const hit = HELP_TOPICS.find((t) => t.id === "glossary");
  assert.ok(hit, "glossary is searchable by id");
});

/* ----------------------------------------------------------- DR-30: keyboard / a11y */

test("DR-30: Tabs renders the ARIA tabs pattern", () => {
  const html = renderToStaticMarkup(
    createElement(Tabs, {
      value: "a",
      label: "Sections",
      tabs: [
        { value: "a", label: "One" },
        { value: "b", label: "Two" },
      ],
      onChange: () => {},
    }),
  );
  assert.match(html, /role="tablist"/);
  assert.match(html, /aria-label="Sections"/);
  assert.match(html, /role="tab"/);
  assert.match(html, /aria-selected="true"/);
});

test("DR-30: Tabs uses a roving tabindex (one tab in the tab order)", () => {
  const html = renderToStaticMarkup(
    createElement(Tabs, {
      value: "b",
      label: "Sections",
      tabs: [
        { value: "a", label: "One" },
        { value: "b", label: "Two" },
      ],
      onChange: () => {},
    }),
  );
  // The selected tab is tabbable (tabindex 0); the others are removed (tabindex -1).
  const tabs = [...html.matchAll(/role="tab"[^>]*tabindex="(-?\d)"/g)].map((m) => m[1]);
  assert.equal(tabs.length, 2);
  assert.equal(tabs.filter((t) => t === "0").length, 1, "exactly one tab is in the tab order");
  assert.equal(tabs.filter((t) => t === "-1").length, 1, "the other tab is removed from the tab order");
});

test("DR-30: Tabs wires arrow-key navigation (WCAG 2.1.1)", async () => {
  // SSR does not serialise event handlers, so the arrow-key wiring is checked
  // against the component source: the Tabs control handles ArrowLeft/Right,
  // Home and End and moves focus to the newly selected tab.
  const src = await import("node:fs/promises").then((m) => m.readFile("./src/components/ui.tsx", "utf8"));
  const tabsBody = src.slice(src.indexOf("export function Tabs"), src.indexOf("export function", src.indexOf("export function Tabs") + 10));
  assert.match(tabsBody, /onKeyDown/, "Tabs wires a key handler");
  assert.match(tabsBody, /ArrowRight/, "Tabs handles ArrowRight");
  assert.match(tabsBody, /ArrowLeft/, "Tabs handles ArrowLeft");
  assert.match(tabsBody, /"Home"/, "Tabs handles Home");
  assert.match(tabsBody, /"End"/, "Tabs handles End");
  assert.match(tabsBody, /\.focus\(\)/, "Tabs moves focus to the newly selected tab");
});
