/**
 * File: claude-ui/src/lib/develop.ts
 * Purpose: Pure helpers of the Develop tab (plan DEV-1..DEV-9): the ```nexus-develop reply protocol that lets any
 *          chat model drive the board by text (no tool-calling support needed), the system prompt that teaches it,
 *          the FocusQueue-style queue sections, the thread tree, context-size estimates for the "context shrank"
 *          notice, and code-search links for the Credits tab.
 * Inputs: model replies (untrusted), board records from the shell. Outputs: parsed actions, view data, text.
 * Security:
 *  - Model replies are untrusted (OWASP LLM01 prompt injection, CWE-20): only fenced `nexus-develop` blocks are
 *    read, each is parsed with JSON.parse (no eval), capped in size and count, and only actions the model actor
 *    may take are kept. The shell re-validates every action and applies the model actor's limits again.
 *  - Search links are built with encodeURIComponent (CWE-116); only github.com links can be opened by the app
 *    (shared/links.ts allow-list); others are shown as text to copy.
 * Dependencies: bridge/develop-types (types only).
 * Attribution: the queue layout ("today's focus", "rest of queue") follows FocusQueue
 *          (https://github.com/haelyra/FocusQueue); states and review-before-done follow Hermes Agent Kanban
 *          (https://hermes-agent.nousresearch.com/docs/user-guide/features/kanban). Ideas only; no code copied.
 */

import type { DevBoard, DevItem, DevNote, DevThread, DevelopAction, ItemState, ThreadKind } from "../bridge/develop-types";

/** Actions a model may ask for from a reply (the shell enforces the same list for the model actor). */
export const MODEL_ACTIONS: readonly DevelopAction[] = [
  "projectCreate",
  "projectUpdate",
  "threadCreate",
  "threadUpdate",
  "noteAdd",
  "noteUpdate",
  "itemAdd",
  "itemUpdate",
  "itemMove",
  "checkAdd",
  "checkUpdate",
  "creditAdd",
  "creditUpdate",
];

/** Most actions applied from one reply, and most characters in one block (CWE-400). */
export const MAX_REPLY_ACTIONS = 24;
export const MAX_BLOCK_CHARS = 64 * 1024;

export interface ParsedAction {
  action: DevelopAction;
  payload: Record<string, unknown>;
}

export interface ParseResult {
  actions: ParsedAction[];
  /** Short reasons for blocks or entries that were skipped. */
  skipped: string[];
}

const FENCE = /```nexus-develop[ \t]*\n([\s\S]*?)```/g;

/**
 * Reads the ```nexus-develop blocks of a model reply.
 * @param reply the assistant's full text.
 * @returns allowed actions in order, plus reasons for anything skipped.
 */
export function parseDevelopBlocks(reply: string): ParseResult {
  const actions: ParsedAction[] = [];
  const skipped: string[] = [];
  for (const m of reply.matchAll(FENCE)) {
    const body = m[1] ?? "";
    if (body.length > MAX_BLOCK_CHARS) {
      skipped.push("A block was too long.");
      continue;
    }
    let parsed: unknown;
    try {
      // SECURITY: JSON.parse only; never eval or Function (CWE-95).
      parsed = JSON.parse(body);
    } catch {
      skipped.push("A block was not valid JSON.");
      continue;
    }
    const list = Array.isArray(parsed) ? parsed : [parsed];
    for (const entry of list) {
      if (actions.length >= MAX_REPLY_ACTIONS) {
        skipped.push(`Only the first ${MAX_REPLY_ACTIONS} actions of a reply are applied.`);
        return { actions, skipped };
      }
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        skipped.push("An entry was not an object.");
        continue;
      }
      const e = entry as { action?: unknown; payload?: unknown };
      if (typeof e.action !== "string" || !(MODEL_ACTIONS as readonly string[]).includes(e.action)) {
        skipped.push(`Action ${JSON.stringify(String(e.action ?? "")).slice(0, 40)} is not allowed from chat.`);
        continue;
      }
      const payload = e.payload && typeof e.payload === "object" && !Array.isArray(e.payload) ? (e.payload as Record<string, unknown>) : {};
      actions.push({ action: e.action as DevelopAction, payload });
    }
  }
  return { actions, skipped };
}

/** A short, token-thrifty summary of one project for a model (mirrors core/src/develop.rs summary_for_model). */
export function boardSummary(board: DevBoard, projectId: string, maxChars = 6000): string {
  const out: string[] = [];
  const pr = board.projects.find((p) => p.id === projectId);
  if (pr) {
    out.push(`Project ${pr.name} (${pr.id})`);
    // The person's standing instructions and knowledge list (person-only fields; mirrors summary_for_model).
    if (pr.instructions) out.push(`[instructions from the person]\n${pr.instructions.slice(0, 2000)}`);
    if (pr.knowledge?.length) out.push(`[knowledge] ${pr.knowledge.join(", ")}`);
  }
  for (const state of ["now", "review", "blocked", "queued", "triage"] as ItemState[]) {
    const items = board.items.filter((i) => i.projectId === projectId && i.state === state);
    if (!items.length) continue;
    out.push(`[${state}]`);
    for (const i of items.slice(0, 40)) out.push(`- ${i.id} ${i.kind} p${i.priority}: ${i.title}`);
  }
  const checks = board.checks.filter((c) => c.projectId === projectId);
  if (checks.length) {
    out.push("[checks]");
    for (const c of checks.slice(0, 40)) out.push(`- ${c.id} ${c.name} ${c.passed ? "passed" : "not passed"}`);
  }
  return out.join("\n").slice(0, maxChars);
}

/** Focus of a Develop thread, which shapes the instructions the model gets. */
export type ThreadFocus = "chat" | "planning" | "brainstorm" | "research" | "credits";

const FOCUS_HINT: Record<ThreadFocus, string> = {
  chat: "Help with the project. When the person asks to add or change goals, todos, plans or the roadmap, do it with actions.",
  planning: "You plan. Turn requests into goals, roadmap entries, plan steps and todos with checklists, dependencies and validation checks.",
  brainstorm: "You brainstorm. Save each distinct idea as a brainstorm note; propose todos only when the person asks.",
  research: "You research. Save findings as research notes with their source links; never invent sources.",
  credits:
    "You review credits. Suggest a credit for each borrowed piece of code, idea, data, model or paper you are shown, with its link and licence when known. Never guess a licence; leave it empty instead.",
};

/**
 * The system prompt for a Develop thread: what the board holds and how to change it with ```nexus-develop blocks.
 * @param focus the thread's kind. @param summary boardSummary() of the project. @param projectId the project.
 */
export function developSystemPrompt(focus: ThreadFocus, summary: string, projectId: string): string {
  return [
    `You are working in the NEXUS Develop board for project ${projectId}. ${FOCUS_HINT[focus]}`,
    "To change the board, end your reply with one fenced block in this exact form (JSON, a list of actions):",
    "```nexus-develop",
    `[{"action":"itemAdd","payload":{"projectId":"${projectId}","kind":"goal","title":"...","priority":2,"checklist":["..."]}},`,
    ` {"action":"itemMove","payload":{"id":"it_...","state":"now"}},`,
    ` {"action":"noteAdd","payload":{"projectId":"${projectId}","kind":"research","title":"...","body":"...","sources":["https://..."]}},`,
    ` {"action":"noteAdd","payload":{"projectId":"${projectId}","kind":"artifact","format":"code","title":"main.rs","body":"..."}},`,
    ` {"action":"checkAdd","payload":{"projectId":"${projectId}","name":"unit tests","argv":["cargo","test"]}}]`,
    "```",
    "Kinds: plan, todo, goal, roadmap. States: triage, queued, now, blocked, review, done, cancelled.",
    "Save a document, plan draft or code you wrote as an artifact note (formats: markdown, code, text, json, mermaid, csv); it opens beside the chat.",
    "Rules: a goal is only done when its checks pass; if you mark it done without a passing check it goes to review.",
    "You cannot approve or run checks; the person does. Only use ids that appear below.",
    "Current board:",
    summary || "(empty)",
  ].join("\n");
}

export interface QueueSections {
  focus: DevItem[];
  rest: DevItem[];
  blocked: DevItem[];
  review: DevItem[];
  triage: DevItem[];
  done: DevItem[];
}

/** How many items "Today's focus" shows (FocusQueue shows five). */
export const FOCUS_SIZE = 5;

function byPriorityThenOrder(a: DevItem, b: DevItem): number {
  return b.priority - a.priority || a.order - b.order || a.createdAt - b.createdAt;
}

/**
 * Splits items into FocusQueue-style sections: items in progress first, then the highest-priority queued items,
 * up to FOCUS_SIZE in "Today's focus"; the other queued items in "Rest of queue".
 */
export function queueSections(items: DevItem[], kinds?: readonly string[]): QueueSections {
  const list = kinds ? items.filter((i) => kinds.includes(i.kind)) : items;
  const now = list.filter((i) => i.state === "now").sort(byPriorityThenOrder);
  const queued = list.filter((i) => i.state === "queued").sort(byPriorityThenOrder);
  const room = Math.max(0, FOCUS_SIZE - now.length);
  return {
    focus: [...now, ...queued.slice(0, room)],
    rest: queued.slice(room),
    blocked: list.filter((i) => i.state === "blocked").sort(byPriorityThenOrder),
    review: list.filter((i) => i.state === "review").sort(byPriorityThenOrder),
    triage: list.filter((i) => i.state === "triage").sort(byPriorityThenOrder),
    done: list.filter((i) => i.state === "done" || i.state === "cancelled").sort((a, b) => b.updatedAt - a.updatedAt),
  };
}

export interface ThreadNode {
  thread: DevThread;
  children: ThreadNode[];
}

/** Builds the thread tree (subagents and swarm workers under their parent); orphans become roots. */
export function threadTree(threads: DevThread[]): ThreadNode[] {
  const nodes = new Map(threads.map((t) => [t.id, { thread: t, children: [] as ThreadNode[] }]));
  const roots: ThreadNode[] = [];
  for (const n of nodes.values()) {
    const parent = n.thread.parentId ? nodes.get(n.thread.parentId) : undefined;
    if (parent && parent !== n) parent.children.push(n);
    else roots.push(n);
  }
  const sort = (list: ThreadNode[]) => {
    list.sort((a, b) => b.thread.updatedAt - a.thread.updatedAt);
    list.forEach((c) => sort(c.children));
  };
  sort(roots);
  return roots;
}

/** Rough token estimate: about four characters per token for English text and code. */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

/** The context window the app assumes when a model does not say (tokens). */
export const DEFAULT_CONTEXT = 8192;

/**
 * Where a thread's context stands: share used and whether the app will shorten it (the "context shrank" notice,
 * like Claude desktop's). The chat sends the newest messages that fit (lib/chat.ts fitHistory), so above ~90 %
 * the oldest turns are left out of the next request.
 */
export function contextState(tokens: number, limit: number): { share: number; level: "ok" | "near" | "shrinking" } {
  const lim = limit > 0 ? limit : DEFAULT_CONTEXT;
  const share = Math.min(1, tokens / lim);
  return { share, level: share >= 0.9 ? "shrinking" : share >= 0.7 ? "near" : "ok" };
}

/** Code-search links for one finding or name, on GitHub and alternatives. Only GitHub opens from the app. */
export function searchLinks(query: string): { site: string; url: string; opens: boolean }[] {
  const q = encodeURIComponent(query.trim().slice(0, 200));
  return [
    { site: "GitHub", url: `https://github.com/search?type=code&q=${q}`, opens: true },
    { site: "GitLab", url: `https://gitlab.com/search?search=${q}`, opens: false },
    { site: "Codeberg", url: `https://codeberg.org/explore/repos?q=${q}`, opens: false },
    { site: "Sourcegraph", url: `https://sourcegraph.com/search?q=${q}`, opens: false },
    { site: "Bitbucket", url: `https://bitbucket.org/repo/all?name=${q}`, opens: false },
    { site: "Software Heritage", url: `https://archive.softwareheritage.org/browse/search/?q=${q}`, opens: false },
  ];
}

/** Credits.md text for the confirmed credits of a project (for the person to paste or save into the repo). */
export function creditsMarkdown(board: DevBoard, projectId: string): string {
  const credits = board.credits.filter((c) => c.projectId === projectId && c.status === "confirmed");
  const lines = ["# Credits", "", "| Name | Kind | Licence | Used in | Link |", "|---|---|---|---|---|"];
  const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
  for (const c of credits) lines.push(`| ${cell(c.name)} | ${c.kind} | ${cell(c.licence || "unknown")} | ${cell(c.usedIn.join(", "))} | ${c.url ? `<${c.url}>` : ""} |`);
  return lines.join("\n") + "\n";
}

/** Labels of routing modes, for the Routing tab. */
export const ROUTING_MODE_LABEL: Record<string, string> = {
  auto: "Auto: pick backends and tiers from the request and node benchmarks",
  single: "Single: one backend, no escalation",
  ladder: "Tier ladder: start small, climb when the self-check fails",
  "ladder-repeat": "Repeating ladder: climb and step back down between passes",
  "till-solved": "Till solved: keep passes going until checks pass or passes run out",
  "fan-out": "Fan-out: ask several nodes at once and keep the best answer",
  "prompt-tier": "Prompt tiers: route by prompt difficulty up to the Tier 4 apex cluster",
};

export const BACKEND_LABEL: Record<string, string> = {
  ollama: "Ollama (brute-force models)",
  nexus: "NEXUS engine (no slicing)",
  "nexus-sliced": "NEXUS engine with dynamic slicing",
  "nexus-proxy": "NEXUS proxy in front of Ollama",
};

// ---------------------------------------------------------------------------------------------------------------
// Claude-desktop layout helpers (rail, sections, prompt cards, artifacts).
// ---------------------------------------------------------------------------------------------------------------

/** The Develop sections, picked with the mode switcher at the top (like Claude desktop's Chat / Cowork switch). */
export type DevSection = "chats" | "projects" | "artifacts" | "agents" | "ideas" | "plan" | "checks" | "credits" | "routing" | "settings";

/** Thread kinds each section lists in the rail; sections without an entry list every kind. */
export const SECTION_KINDS: Partial<Record<DevSection, readonly ThreadKind[]>> = {
  agents: ["subagent", "swarm"],
  ideas: ["brainstorm", "research"],
  plan: ["planning"],
  credits: ["credits"],
};

/** The kind a "New chat" from a section starts with. */
export function newThreadKind(section: DevSection): ThreadKind {
  if (section === "ideas") return "brainstorm";
  if (section === "plan") return "planning";
  if (section === "credits") return "credits";
  return "chat";
}

/**
 * The threads the rail shows for one project in one section: archived ones only when asked, subagents and swarm
 * workers kept with their parent (so the tree stays whole), filtered by a case-insensitive title search.
 * @param query plain text (no regular expression is built from it, so no ReDoS; CWE-1333).
 */
export function railThreads(board: DevBoard, projectId: string, section: DevSection, query: string, archived: boolean): DevThread[] {
  const kinds = SECTION_KINDS[section];
  const q = query.trim().toLowerCase();
  const mine = board.threads.filter((t) => t.projectId === projectId && (archived ? t.status === "archived" : t.status !== "archived"));
  const byId = new Map(mine.map((t) => [t.id, t]));
  const match = (t: DevThread) =>
    (!kinds || kinds.includes(t.kind) || (section === "agents" && mine.some((c) => c.parentId === t.id && kinds.includes(c.kind)))) && (!q || t.title.toLowerCase().includes(q));
  const keep = new Set<string>();
  for (const t of mine) {
    if (!match(t)) continue;
    keep.add(t.id);
    // Keep the path to the root so a matching subthread still shows under its parent.
    for (let cur = t, i = 0; i < 32 && cur.parentId && byId.has(cur.parentId); i++) {
      cur = byId.get(cur.parentId)!;
      keep.add(cur.id);
    }
  }
  return mine.filter((t) => keep.has(t.id));
}

/** The most recently changed threads across every project (Claude's "Recents"). */
export function recentThreads(board: DevBoard, limit = 8): DevThread[] {
  const live = new Set(board.projects.filter((p) => !p.archived).map((p) => p.id));
  return board.threads
    .filter((t) => t.status !== "archived" && live.has(t.projectId) && t.kind !== "subagent" && t.kind !== "swarm")
    .sort((a, b) => b.updatedAt - a.updatedAt)
    .slice(0, limit);
}

/** Artifacts of a project, newest first; with a thread id, only that thread's. */
export function projectArtifacts(board: DevBoard, projectId: string, threadId?: string | null): DevNote[] {
  return board.notes.filter((n) => n.projectId === projectId && n.kind === "artifact" && (threadId === undefined || n.threadId === threadId)).sort((a, b) => b.updatedAt - a.updatedAt);
}

/** Prompt cards shown on an empty chat or the project home (Claude desktop's starter cards), per section. */
export const PROMPT_CARDS: Record<"chat" | "planning" | "brainstorm" | "research" | "credits", { title: string; prompt: string }[]> = {
  chat: [
    { title: "What should I work on next?", prompt: "Look at the board and tell me the next most useful item to work on, then move it to now." },
    { title: "Summarise the project", prompt: "Summarise where this project stands from the board, and save the summary as an artifact (markdown)." },
    { title: "Add a goal with checks", prompt: "Add a goal for the next milestone with a checklist and a check that runs the unit tests." },
  ],
  planning: [
    { title: "Draft a roadmap", prompt: "Draft a roadmap for this project as roadmap items in order, each with a milestone name." },
    { title: "Break a goal into todos", prompt: "Take the goal in progress and break it into small todos with dependencies." },
    { title: "Plan validation checks", prompt: "Propose validation checks (commands) that prove each open goal is done." },
  ],
  brainstorm: [
    { title: "Ten ideas", prompt: "Brainstorm ten distinct ideas for this project and save each as a brainstorm note." },
    { title: "Make the best idea a todo", prompt: "Pick the strongest brainstorm note and turn it into a todo with a checklist." },
    { title: "Challenge an idea", prompt: "Argue against the newest brainstorm note and append the risks to it." },
  ],
  research: [
    { title: "Research with sources", prompt: "Research the open questions of this project and save findings as research notes with source links." },
    { title: "Compare options", prompt: "Compare the options named in the brainstorm notes in a table, as a markdown artifact." },
    { title: "Find prior art", prompt: "List existing projects that do something similar, with links and licences when known." },
  ],
  credits: [
    { title: "Review the scan", prompt: "Review the credit scan findings and suggest a credit for each borrowed piece, with link and licence." },
    { title: "Draft CREDITS.md", prompt: "Draft a CREDITS.md section from the confirmed credits as a markdown artifact." },
    { title: "Check a dependency", prompt: "Which dependencies of this project need an attribution notice? Suggest credits for them." },
  ],
};
