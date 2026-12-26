/**
 * File: claude-ui/src/bridge/ui-mods-types.ts
 * Purpose: the answer of `develop.act uiModsList` (SHP-21, claude-rust core/src/ui_mods.rs).
 * Security: types only. Every text comes from a file that anybody may have written: show it as text (CWE-79).
 */

export type ModPreset = Record<string, string | number | boolean>;
/** A catalog command under the mod's own label. */
export interface ModCommand {
  label: string;
  command: string;
  with?: ModPreset;
}
export interface ModStatus {
  text: string;
  show?: "waiting" | "running";
  command?: string;
  with?: ModPreset;
}
export type ModBlock = { heading: string } | { text: string } | { list: string[] } | { button: ModCommand } | { rail: Record<string, never> };
export interface ModPanel {
  id: string;
  title: string;
  blocks: ModBlock[];
}
export interface UiMod {
  version: 1;
  title: string;
  status: ModStatus[];
  panels: ModPanel[];
  commands: ModCommand[];
}
export interface UiModRow {
  /** File name without `.json`. */
  name: string;
  title: string;
  sha256: string;
  on: boolean;
  /** It was on, and the file changed since. */
  changed: boolean;
  /** Why the file is not a mod; "" = it is one. */
  error: string;
  /** What it adds, with the real name of every command. */
  words: string[];
  /** Only for a mod that is on. */
  mod: UiMod | null;
}
export interface UiModsList {
  folder: string;
  leftOut: number;
  mods: UiModRow[];
}
