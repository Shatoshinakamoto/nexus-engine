/**
 * File: claude-ui/src/lib/ideChooser.ts
 * Purpose: The fixed texts of "Choose your IDE" (plan FQK-3, docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md section
 *          4.1) and the small rules that turn the app's answer into what a tile shows.
 * Inputs:  the status from `bridge.ide.get()` (claude-rust core/src/ide_choice.rs).
 * Outputs: texts for React; nothing here starts, saves or checks anything.
 * Security: an unknown state reads as "Unknown" and never as found (CWE-20). Who may choose, and what may start, is
 *           decided in the app and not here (NIST AC-3).
 */

import type { IdeId, IdeTile } from "../bridge/types";
import { KAIROS_FACTS } from "./ideKairos";

/** What a tile says about its IDE, whatever this computer has. */
export interface IdeFacts {
  name: string;
  badges: string[];
  platforms: string;
  /** Extra lines below the platform line. */
  notes: string[];
  /** A page to read; opened in the browser after the app has checked the address. */
  link: { label: string; url: string };
  /** The warning box, for an IDE that is not ours. */
  warnings: string[];
}

/** The sentence below the page title. */
export const IDE_PAGE_SENTENCE = "Your project data stays in NEXUS. This choice only decides which IDE NEXUS opens for you.";

export const IDE_FACTS: Record<IdeId, IdeFacts> = {
  "nexus-p2p-ide": {
    name: "NEXUS P2P IDE",
    badges: ["Default", "Apache-2.0", "Made by this project"],
    platforms: "Windows and Linux",
    notes: [],
    link: { label: "About this IDE", url: "https://github.com/Shatoshinakamoto/nexus-p2p-ide" },
    warnings: [],
  },
  // The one line that connects the optional second IDE; everything about it is in ideKairos.ts.
  kairos: KAIROS_FACTS,
};

/** The state badge of a tile. */
export function ideStateLabel(tile: IdeTile): { label: string; tone: "ok" | "warn" | "neutral" } {
  switch (tile.state) {
    case "found":
      return { label: "Found", tone: "ok" };
    case "notFound":
      return { label: "Not found", tone: "neutral" };
    case "unsafe":
      return { label: "Found, but not safe to open", tone: "warn" };
    case "commandFound":
      return { label: "Command files found", tone: "neutral" };
    default:
      return { label: "Unknown", tone: "neutral" };
  }
}

/**
 * Why the Open button of our own IDE is off, or null when it is on.
 * @param admin true when NEXUS runs with administrator rights.
 */
export function whyNotOpen(tile: IdeTile, admin: boolean): string | null {
  if (tile.canOpen) return null;
  if (!tile.chosen) return "Choose this IDE first.";
  if (admin) return "NEXUS runs with administrator rights. Start it without them to open an IDE.";
  if (tile.state === "notFound" && tile.picked) return "The program you chose is not there any more. Choose it again, or go back to the usual place.";
  if (tile.state === "notFound") return "If it is installed in another place, choose its program file.";
  return tile.reason ?? "It cannot be opened.";
}
