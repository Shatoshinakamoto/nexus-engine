/**
 * File: claude-ui/src/lib/ideKairos.ts
 * Purpose: The texts of the optional Kairos tile (plan FQK-4, section 4.1). Shown only in builds made for testing, and
 *          only after the person switched on "Show other IDEs". Remove this file and its line in ideChooser.ts to drop it.
 * Inputs:  none. Outputs: constants for React.
 * Security: tells the person what NEXUS does not control before they choose a separate program (CWE-451, NIST AT-2).
 * Credits: Kairos by haelyra, AGPL-3.0-only. These are facts about it in our own words; no Kairos code or text is used.
 *          See CREDITS.md.
 */

import type { IdeFacts } from "./ideChooser";

export const KAIROS_FACTS: IdeFacts = {
  name: "Kairos",
  badges: ["Optional", "AGPL-3.0-only", "Separate program by haelyra, not part of NEXUS", "Alpha"],
  platforms: "macOS 15 or later on Apple silicon: works on its author's Mac. Linux: untested by its author. Windows: no desktop app package yet.",
  notes: ["We read Kairos at commit 70c2dd9 (2026-12-21). We have not run it. Yours: cannot tell.", "NEXUS cannot open Kairos yet. On Windows it cannot be chosen yet either."],
  link: { label: "How to install", url: "https://github.com/haelyra/Kairos-IDE/blob/main/docs/install.md" },
  warnings: [
    "It is alpha software. Its author tests it on one Mac.",
    "It starts coding agents with all your rights on this computer and has no sandbox of its own.",
    "It installs background services that start when you sign in, and keeps its own data folder.",
    "NEXUS Offline Mode does not bind it. Its services may use the network.",
    "NEXUS does not install, update or control it.",
    "Its licence is AGPL-3.0-only. Its source is at github.com/haelyra/Kairos-IDE.",
    "NEXUS is not affiliated with or endorsed by its author.",
  ],
};
