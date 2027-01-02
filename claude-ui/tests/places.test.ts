/**
 * File: claude-ui/tests/places.test.ts
 * Purpose: UIX-10 gate: the list of tabs in src/lib/places.ts matches the tabs the screens really have, so search and
 *          Home can always reach a tab; and `goTo` opens listed tabs only.
 * Security: covers the allow-list behind `goTo` (CWE-20), with inherited names such as "constructor" (CWE-1321).
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { GOALS, goalsFor } from "../src/lib/goals.ts";
import { PLACES, goTo, isTab, type Area } from "../src/lib/places.ts";
import { getState, setState } from "../src/lib/store.ts";

/** The view file of each group, and the text just before its list of tabs. */
const SOURCE: Record<Exclude<Area, "develop">, [file: string, from: string]> = {
  models: ["Models", 'label="Model sections"'],
  workshop: ["ModelWorkshop", 'label="Workshop step"'],
  tools: ["Tools", 'label="Tool sections"'],
  workflows: ["Workflows", 'label="Workflow sections"'],
  memory: ["Memory", 'label="Memory sections"'],
  runtime: ["Runtime", "const tabs = useMemo("],
  router9: ["Router9", "<Tabs<TabId>"],
  omniroute: ["OmniRoute", 'label="OmniRoute and comparison sections"'],
  activity: ["Activity", 'label="Activity sections"'],
  studio: ["Studio", 'label="Studio sections"'],
  help: ["Help", 'label="Help sections"'],
  settings: ["Settings", 'description: string }[] = ['],
};

test("the list of tabs matches every screen, ids and labels", () => {
  for (const [area, [file, from]] of Object.entries(SOURCE) as [Exclude<Area, "develop">, [string, string]][]) {
    const text = readFileSync(new URL(`../src/views/${file}.tsx`, import.meta.url), "utf8");
    const start = text.indexOf(from);
    assert.ok(start > 0, `${file}: "${from}" not found`);
    const block = text.slice(start, text.indexOf("]", text.indexOf("{ ", start)));
    const found = Object.fromEntries([...block.matchAll(/\{ (?:value|id): "([^"]+)"(?: as const)?, label: "([^"]+)"/g)].map((m) => [m[1], m[2]]));
    assert.deepEqual({ ...PLACES[area].tabs }, found, area);
  }
});

test("each group is wired to its screen with useTab", () => {
  for (const [area, [file]] of [...Object.entries(SOURCE), ["develop", ["Develop"]] as [string, string[]]].filter(([a]) => a !== "models")) {
    assert.match(readFileSync(new URL(`../src/views/${file}.tsx`, import.meta.url), "utf8"), new RegExp(`useTab(<[^(]*>)?\\("${area}", `), area);
  }
  // Models keeps its tab in the store, which `goTo` sets.
  assert.match(readFileSync(new URL("../src/views/Models.tsx", import.meta.url), "utf8"), /s\.modelsTab/);
});

test("goTo opens the screen, its tab and the tab around it", () => {
  setState({ view: "home", wantedTabs: {} });
  goTo("workshop", "catdb");
  assert.equal(getState().view, "models");
  assert.equal(getState().modelsTab, "workshop");
  assert.deepEqual({ ...getState().wantedTabs }, { workshop: "catdb" });
});

test("a tab that is not listed only opens the screen", () => {
  for (const bad of ["constructor", "__proto__", "nope", ""]) {
    setState({ view: "home", wantedTabs: {} });
    goTo("tools", bad);
    assert.equal(getState().view, "tools");
    assert.deepEqual({ ...getState().wantedTabs }, {}, bad);
    assert.equal(isTab("tools", bad), false);
  }
});

test("goals: unique ids, more at each level, and Simple shows only screens that open", () => {
  assert.equal(new Set(GOALS.map((g) => g.id)).size, GOALS.length);
  assert.ok(goalsFor("simple").length >= 5);
  assert.ok(goalsFor("simple").length < goalsFor("power").length);
  assert.equal(goalsFor("advanced").length, GOALS.length);
  // Running a goal opens a screen or a chat and nothing else.
  for (const g of GOALS) {
    setState({ view: "home", workspace: "nexus", wantedTabs: {} });
    g.run("llama3.2");
    assert.ok(getState().view !== "home" || getState().workspace === "p2p", g.id);
  }
  setState({ view: "home", workspace: "nexus", wantedTabs: {} });
});
