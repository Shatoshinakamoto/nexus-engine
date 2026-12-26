/**
 * File: claude-ui/src/lib/goals.ts
 * Purpose: What a person may want to do, in their words, and the screen that does it (roadmap UIX-10). Home shows them as
 *          cards and search lists them, so nobody has to know the program's own names for things first.
 * Inputs: none. Outputs: a list; choosing one only opens a screen (or a new chat).
 * Security: every target is written here and `goTo` accepts listed tabs only (CWE-20).
 * Attribution: starting from the goal follows Microsoft Designer's and Canva's start pages; idea only, no code or assets.
 */

import type { IconName } from "../components/Icon";
import type { DisplayMode } from "./layoutPrefs";
import { goTo } from "./places";
import { navigate, openP2pPage } from "./store";
import { newConversation } from "./chat";

export interface Goal {
  id: string;
  title: string;
  text: string;
  icon: IconName;
  /** The experience level from which Home shows the card. Search always lists every goal. */
  from: DisplayMode;
  run: (defaultModel: string) => void;
}

export const GOALS: readonly Goal[] = [
  { id: "ask", title: "Ask a question or write something", text: "Chat with a model on this computer.", icon: "chat", from: "simple", run: (m) => void newConversation(m) },
  { id: "model", title: "Get a new model", text: "Search, see what fits this computer, and download it.", icon: "download", from: "simple", run: () => goTo("models", "discover") },
  { id: "create", title: "Make music, speech or a picture", text: "Describe it and save the result.", icon: "sparkles", from: "simple", run: () => goTo("studio", "create") },
  { id: "gallery", title: "See what you made", text: "Open, compare, change or save your pictures and clips.", icon: "layers", from: "power", run: () => goTo("studio", "gallery") },
  { id: "code", title: "Build or fix code", text: "Open a project folder and work on it with an agent.", icon: "terminal", from: "simple", run: () => goTo("develop", "projects") },
  { id: "teach", title: "Teach a model your documents", text: "Keep notes, files and websites it can answer from.", icon: "book", from: "simple", run: () => goTo("workshop", "catdb") },
  { id: "browse", title: "Have an agent use a website", text: "It asks before it fills in or sends anything.", icon: "globe", from: "simple", run: () => goTo("tools", "browser") },
  { id: "automate", title: "Automate a task", text: "Start from a ready-made workflow.", icon: "flow", from: "power", run: () => goTo("workflows", "templates") },
  { id: "schedule", title: "Have a task done regularly", text: "An agent does it once, or every hour, day or week.", icon: "refresh", from: "power", run: () => goTo("workflows", "scheduled") },
  { id: "agent", title: "Make your own agent", text: "Say once how it should work, then give it tasks or chat with it.", icon: "users", from: "power", run: () => goTo("workflows", "agents") },
  { id: "clients", title: "Use NEXUS from another app", text: "Copy the settings for your editor or coding agent.", icon: "link", from: "power", run: () => goTo("help", "connect") },
  { id: "network", title: "Join or share computers", text: "Run bigger models together over P2P-AI.", icon: "users", from: "power", run: () => openP2pPage("setup") },
  { id: "train", title: "Train a model on your examples", text: "Make a small add-on (LoRA) for a model you have.", icon: "cube", from: "power", run: () => goTo("workshop", "train") },
  { id: "convert", title: "Convert, merge or grow a model", text: "Turn model files into .nexus and .nxm.", icon: "layers", from: "advanced", run: () => goTo("workshop", "convert") },
  { id: "api", title: "Call NEXUS from your own code", text: "Try a request and copy it as curl.", icon: "terminal", from: "advanced", run: () => navigate("api") },
];

const LEVEL: Record<DisplayMode, number> = { simple: 0, power: 1, advanced: 2 };

/** The goals Home shows at an experience level, in order. */
export function goalsFor(mode: DisplayMode): Goal[] {
  return GOALS.filter((g) => LEVEL[g.from] <= LEVEL[mode]);
}
