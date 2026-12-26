/**
 * File: claude-ui/src/lib/commandCatalog.ts
 * Purpose: SHP-22 in the desktop: reads the one command table (`shared/command-catalog.json`, written by
 *          `nexus-develop commands --file` from claude-rust core/src/command_catalog.rs) and turns it into palette
 *          entries and into the payload of a command form.
 * Inputs: the generated table; what a person typed into a form. Outputs: palette entries and action payloads.
 * Security: only commands of the table can be named, from the palette or from a UI mod (allow-list, CWE-749). The shell
 *          checks rights and every value again; nothing here gives a right (NIST AC-3, AC-6).
 */

import catalog from "../shared/command-catalog.json";
import type { DevSection } from "./develop";

export type ArgKind = "text" | "long" | "id" | "ids" | "list" | "int" | "flag" | "json" | "project" | "choice";
export interface CommandArg {
  name: string;
  kind: ArgKind;
  required: boolean;
  choices?: string[];
}
type Place = { at: string } | { missing: string };
export interface CatalogCommand {
  id: string;
  area: "board" | "coord" | "window" | "guards" | "program";
  title: string;
  personOnly: boolean;
  args: CommandArg[];
  cli: Place;
  mcp: Place;
  palette: Place;
}

export const COMMANDS = catalog.commands as unknown as CatalogCommand[];

/** Largest text in one field of a form. */
export const MAX_FIELD = 64 * 1024;

export function findCommand(id: unknown): CatalogCommand | undefined {
  return typeof id === "string" ? COMMANDS.find((c) => c.id === id) : undefined;
}

/** Where the palette sends a command: its form, a section of the Develop tab, or nowhere. */
export function palettePlace(c: CatalogCommand): "form" | DevSection | null {
  return "at" in c.palette ? (c.palette.at as "form" | DevSection) : null;
}

/** The commands the palette shows, in table order. */
export const paletteCommands = (): CatalogCommand[] => COMMANDS.filter((c) => palettePlace(c) !== null);

export type FormValues = Record<string, string | boolean>;

/** Splits "a, b" or lines into a list without empty parts. */
const parts = (s: string, sep: RegExp): string[] => s.split(sep).map((x) => x.trim()).filter(Boolean);

/**
 * The payload of a filled-in form.
 * @returns the payload, or the name of the field that is missing or wrong. Empty optional fields are left out.
 */
export function buildPayload(c: CatalogCommand, values: FormValues): { ok: true; payload: Record<string, unknown> } | { ok: false; field: string } {
  const payload: Record<string, unknown> = {};
  for (const a of c.args) {
    const v = values[a.name];
    if (a.kind === "flag") {
      if (typeof v === "boolean" && (v || a.required)) payload[a.name] = v;
      else if (a.required) payload[a.name] = false;
      continue;
    }
    const text = typeof v === "string" ? v : "";
    if (text.length > MAX_FIELD) return { ok: false, field: a.name };
    if (!text.trim()) {
      if (a.required) return { ok: false, field: a.name };
      continue;
    }
    switch (a.kind) {
      case "int": {
        const n = Number(text.trim());
        if (!Number.isSafeInteger(n)) return { ok: false, field: a.name };
        payload[a.name] = n;
        break;
      }
      case "ids":
        payload[a.name] = parts(text, /[\s,]+/);
        break;
      // One entry per line, so an argument of a command may hold spaces and commas.
      case "list":
        payload[a.name] = parts(text, /\r?\n/);
        break;
      case "json":
        try {
          payload[a.name] = JSON.parse(text);
        } catch {
          return { ok: false, field: a.name };
        }
        break;
      case "choice":
        if (!a.choices?.includes(text)) return { ok: false, field: a.name };
        payload[a.name] = text;
        break;
      case "long":
        payload[a.name] = text;
        break;
      default:
        payload[a.name] = text.trim();
    }
  }
  return { ok: true, payload };
}

/** Form values from a preset (a UI mod's `with`): only arguments of the command, as text or a switch. */
export function presetValues(c: CatalogCommand, preset: Record<string, unknown> | undefined): FormValues {
  const out: FormValues = {};
  for (const a of c.args) {
    const v = preset?.[a.name];
    if (a.kind === "flag") {
      if (typeof v === "boolean") out[a.name] = v;
    } else if (typeof v === "string" || typeof v === "number") out[a.name] = String(v).slice(0, MAX_FIELD);
  }
  return out;
}
