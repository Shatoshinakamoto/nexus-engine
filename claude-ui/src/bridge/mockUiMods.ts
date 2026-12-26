/**
 * File: claude-ui/src/bridge/mockUiMods.ts
 * Purpose: the UI mods of the browser preview (SHP-21): one good mod, off, and one broken file.
 * Inputs: uiMods* actions of mockDevelop. Outputs: the shapes of claude-rust core/src/ui_mods.rs; kept in memory.
 * Security: person only, as in the shell (NIST AC-6).
 */
import type { DevelopAction, DevelopActResult } from "./develop-types";
import type { UiMod, UiModsList } from "./ui-mods-types";

const MOD: UiMod = {
  version: 1,
  title: "Release week",
  status: [{ text: "Release week", show: "running", command: "needsYou" }],
  panels: [
    {
      id: "release",
      title: "Release list",
      blocks: [
        { heading: "Before the release" },
        { list: ["All checks pass", "The changelog is written"] },
        { button: { label: "Add a task", command: "itemAdd", with: { kind: "todo", title: "Release: " } } },
      ],
    },
  ],
  commands: [{ label: "Release: add a task", command: "itemAdd", with: { kind: "todo", title: "Release: " } }],
};
const HASH = "a".repeat(64);
let on = false;

const list = (): UiModsList => ({
  folder: "/demo/data/mods",
  leftOut: 0,
  mods: [
    { name: "broken", title: "", sha256: "b".repeat(64), on: false, changed: false, error: "The mod adds nothing.", words: [], mod: null },
    {
      name: "release",
      title: MOD.title,
      sha256: HASH,
      on,
      changed: false,
      error: "",
      words: ['Status bar: "Release week", opens: Show what needs you', 'Side panel: "Release list"', '  Button "Add a task", opens: Add a plan item, to-do, goal or roadmap line'],
      mod: on ? MOD : null,
    },
  ],
});

/** Answers one UI mod action, or undefined when `action` is another one. */
export function mockUiMods(action: DevelopAction, p: Record<string, unknown>, model: boolean): DevelopActResult | undefined {
  if (action !== "uiModsList" && action !== "uiModsSet") return undefined;
  const fail = (error: string) => ({ ok: false, error, code: "E_BAD_REQUEST" }) as DevelopActResult;
  if (model) return fail("Only the person can do that.");
  if (action === "uiModsSet") {
    if (p.name !== "release") return fail("Unknown mod.");
    if (p.on === true && p.sha256 !== HASH) return fail("The mod changed meanwhile. Look at it again.");
    on = p.on === true;
  }
  return { ok: true, value: list() } as unknown as DevelopActResult;
}
