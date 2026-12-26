/**
 * File: claude-ui/src/lib/ownAgents.ts
 * Purpose: The person's own agents (roadmap UIX-18): the form, ready-made starting points, and the chat project that lets
 *          the person talk with an agent.
 * Inputs: form values; agents as the shell returns them.
 * Outputs: sentences, a chat project; no other I/O.
 * Security: an agent is words and defaults. It grants nothing: the shell checks every field again (core/src/own_agents.rs)
 *          and shows all instructions before a task runs (CWE-20, CWE-862, OWASP LLM06).
 * Dependencies: bridge types; lib/chatProjects.
 */

import type { OwnAgent } from "../bridge/types";
import { emptyProject, type ChatProject } from "./chatProjects";

export const MAX_AGENT_NAME = 60;
export const MAX_AGENT_WORDS = 8_000;

export const emptyAgent = (): OwnAgent => ({ slug: "", name: "", description: "", instructions: "", model: "", mode: "plan", maxSteps: 20, folder: "" });

/** Starting points, so nobody faces an empty form. Those that change files say so in the form before they are saved. */
export const AGENT_STARTERS: readonly Pick<OwnAgent, "name" | "description" | "instructions" | "mode" | "maxSteps">[] = [
  {
    name: "Folder guide",
    description: "Explains what is in a folder and where things are.",
    instructions: "List the folder first, then read the files that explain the rest, such as a README.\nAnswer in plain words and name the file behind every statement.\nSay so when something is not in the folder.",
    mode: "plan",
    maxSteps: 20,
  },
  {
    name: "Document checker",
    description: "Finds what is outdated, missing or contradictory in documents.",
    instructions: "Read the documents before you judge them.\nReport each problem with the file name, the sentence it is about, and a better version.\nPut the most serious problems first. Do not report matters of taste.",
    mode: "plan",
    maxSteps: 30,
  },
  {
    name: "Release notes writer",
    description: "Turns recent changes into notes that users understand.",
    instructions: "Find what changed in the changelog and in the newest files.\nWrite what a user notices, not how it was built. Group the notes as new, better and fixed.\nLeave out anything you could not confirm in a file.",
    mode: "plan",
    maxSteps: 20,
  },
  {
    name: "Tidy writer",
    description: "Corrects spelling and unclear sentences in text files.",
    instructions: "Work on text and Markdown files only.\nCorrect spelling, grammar and unclear sentences. Keep the meaning, the headings, the links and all code as they are.\nChange one file at a time and list every file you changed.",
    mode: "auto-edit",
    maxSteps: 40,
  },
  {
    name: "Code reviewer",
    description: "Looks for bugs and security problems in code.",
    instructions: "Read the code around a finding before you report it.\nReport real bugs and security problems only, each with the file, the line, what goes wrong and how to fix it.\nSay how sure you are. Do not comment on style.",
    mode: "plan",
    maxSteps: 40,
  },
];

/** What is wrong with the form, in one sentence, or null. */
export function agentProblem(a: OwnAgent, all: readonly OwnAgent[]): string | null {
  const name = a.name.trim();
  if (!name) return "Give the agent a name.";
  if (name.length > MAX_AGENT_NAME) return `The name has at most ${MAX_AGENT_NAME} characters.`;
  if (all.some((o) => o.slug !== a.slug && o.name.toLowerCase() === name.toLowerCase())) return "Another agent has this name.";
  if (!a.instructions.trim()) return "Say how the agent should work.";
  if (a.instructions.length > MAX_AGENT_WORDS) return `The instructions have at most ${MAX_AGENT_WORDS} characters.`;
  if (!Number.isInteger(a.maxSteps) || a.maxSteps < 1 || a.maxSteps > 60) return "Steps is a whole number from 1 to 60.";
  return null;
}

/**
 * The chat project of an agent. Its id comes from the agent, so talking to it again opens the same project with the
 * agent's present words; the texts and the store that the person added to the project stay.
 */
export function agentProject(a: OwnAgent, projects: readonly ChatProject[]): ChatProject {
  const id = `agent:${a.slug}`;
  const old = projects.find((p) => p.id === id);
  // A project of the person may have the agent's name already; names of projects are unique.
  const taken = (n: string) => projects.some((p) => p.id !== id && p.name.toLowerCase() === n.toLowerCase());
  let name = a.name.trim();
  for (let i = 1; taken(name); i++) name = `${a.name.trim().slice(0, 45)} (agent${i > 1 ? ` ${i}` : ""})`;
  return { ...(old ?? emptyProject()), id, name, instructions: a.instructions, model: a.model };
}
