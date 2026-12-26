/**
 * File: claude-ui/src/lib/toolPlaces.ts
 * Purpose: Where the tools of a Develop chat's connectors run, in words, and the limit a person sets per chat (TRC-5,
 *          MCP-ROUTE-01/03): anywhere, on this computer, only in a sandbox on this computer, or only elsewhere.
 * Inputs: a connector's id and the isolation the shell found (`localMcp.list().isolation`).
 * Outputs: labels for the page, and which connectors a chat may use. The limit goes with every request to the shell.
 * Security:
 *  - The shell enforces the limit (claude-rust core/src/tool_place.rs), before it starts a program, contacts a service or
 *    asks. This file mirrors its rule so that the page can say why a connector is off (NIST AC-3).
 *  - "In a sandbox" is said only where files and network are limited (CWE-451, CWE-693).
 *  - An unknown isolation counts as no sandbox.
 * Dependencies: lib/localConnectors.ts (`isolationConfines`).
 */

import { isolationConfines } from "./localConnectors";

export type ToolPlace = "sandbox" | "computer" | "elsewhere";
/** What a person allows for one chat. The words are those of the shell's `place` parameter. */
export type PlaceLimit = "any" | "computer" | "sandbox" | "elsewhere";

export const PLACE_LIMITS: { value: PlaceLimit; label: string }[] = [
  { value: "any", label: "Anywhere" },
  { value: "computer", label: "On this computer only" },
  { value: "sandbox", label: "On this computer, in a sandbox only" },
  { value: "elsewhere", label: "Not on this computer" },
];

/** Where the connector `id` runs. Local connectors have a `stdio-` id. */
export function toolPlace(id: string, isolation: string): ToolPlace {
  if (!id.startsWith("stdio-")) return "elsewhere";
  return isolationConfines(isolation) ? "sandbox" : "computer";
}

/** True when a chat with this limit may use a connector that runs at `place`. */
export function placeAllowed(limit: PlaceLimit, place: ToolPlace): boolean {
  return limit === "any" || limit === place || (limit === "computer" && place === "sandbox");
}

/** The badge: where a tool runs, and how much to worry. A program without a sandbox is a warning. */
export function placeBadge(place: ToolPlace): { tone: "ok" | "warn" | "info"; text: string } {
  if (place === "sandbox") return { tone: "ok", text: "This computer, in a sandbox" };
  if (place === "computer") return { tone: "warn", text: "This computer, no sandbox" };
  return { tone: "info", text: "Another service" };
}

/** The chip under the message box: how many connectors are on, and where they run. */
export function placeSummary(places: readonly ToolPlace[]): string {
  const count = `${places.length} connector${places.length === 1 ? "" : "s"}`;
  const local = places.filter((p) => p !== "elsewhere").length;
  if (!places.length) return count;
  return `${count} · ${local === 0 ? "elsewhere" : local === places.length ? "this computer" : "this computer and elsewhere"}`;
}
