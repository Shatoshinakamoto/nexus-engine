/**
 * File: claude-ui/src/lib/uiMods.ts
 * Purpose: SHP-21 in the desktop: reads the UI mods from the shell into the store, and gives the status bar, the side
 *          panels and the command palette the parts of the mods that are on.
 * Security: the shell checks the whole format; this only draws mods that are on. A command goes through
 *          store.openCommand, which knows catalog commands only and never presses a button (CWE-749, NIST AC-3).
 */
import type { Bridge } from "../bridge/types";
import type { ModPanel, ModStatus, UiModsList } from "../bridge/ui-mods-types";
import { findCommand, palettePlace } from "./commandCatalog";
import { setState } from "./store";

/** Takes an answer of the shell; null when it is not a list of mods. */
export function readMods(v: unknown): UiModsList | null {
  const l = v as UiModsList | null | undefined;
  return l && Array.isArray(l.mods) ? l : null;
}

/** Loads the mods into the store. A list that cannot be read takes all mods away (fails closed). */
export async function loadUiMods(bridge: Bridge): Promise<void> {
  const r = await bridge.develop.act("uiModsList", {}).catch(() => null);
  setState({ uiMods: r?.ok ? readMods(r.value) : null });
}

const active = (l: UiModsList | null) => (l?.mods ?? []).flatMap((m) => (m.on && m.mod ? [{ name: m.name, mod: m.mod }] : []));
/** Only what the window can open; the shell checked it, and its table may be another version. */
const opens = (id: string | undefined): boolean => {
  const c = findCommand(id);
  return !!c && palettePlace(c) !== null;
};

export interface OpenPanel extends ModPanel {
  /** `<mod>/<panel>`: the same id may be in two mods. */
  key: string;
}
export const modPanels = (l: UiModsList | null): OpenPanel[] => active(l).flatMap(({ name, mod }) => mod.panels.map((p) => ({ ...p, key: `${name}/${p.id}` })));

export const modCommands = (l: UiModsList | null) =>
  active(l).flatMap(({ name, mod }) => mod.commands.filter((c) => opens(c.command)).map((c, i) => ({ ...c, key: `${name}/${i}`, from: mod.title })));

export const modStatus = (l: UiModsList | null) =>
  active(l).flatMap(({ name, mod }) => mod.status.map((s: ModStatus, i) => ({ ...s, key: `${name}/${i}`, from: mod.title, command: opens(s.command) ? s.command : undefined })));

/** Which mod panels are open, from localStorage (untrusted: at most 16 short texts). */
export function loadModPanels(raw: string | null): string[] {
  try {
    const v = JSON.parse(raw ?? "") as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length <= 100).slice(0, 16) : [];
  } catch {
    return [];
  }
}
