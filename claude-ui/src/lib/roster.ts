/**
 * File: claude-ui/src/lib/roster.ts
 * Purpose: pure helpers of the Agents library (plan NTI-56): group the imported roster by division with safe display
 *          colours, filter it by a search text, and turn a chosen profile into the ONE thing "Use in Develop" does: start
 *          a plain chat whose first message carries the wrapped persona.
 * Inputs: `roster.get` envelopes (untrusted third-party text, already cleaned by the core). Outputs: view models.
 * Security:
 *   - Colours are allow-listed to `#RRGGBB` before they reach a style attribute (CWE-79 via CSS injection); anything
 *     else gets a neutral colour.
 *   - `useInDevelopPlan` returns only a chat kind, a title and a prompt. It has no field that could carry tools, a
 *     mode, approvals or a sandbox, and the kind is always "chat", so imported text never changes tool permissions
 *     (OWASP LLM01/LLM06, NIST AC-6). The persona goes in exactly as the core wrapped it.
 *   - Search is a plain lowercase substring match (no RegExp from input: no ReDoS, CWE-1333); input capped at 200 chars.
 * Dependencies: bridge/roster-types.ts.
 */

import type { RosterAgent, RosterDivision, RosterList, RosterProfile } from "../bridge/roster-types";

const HEX = /^#[0-9A-Fa-f]{6}$/;
export const NEUTRAL_COLOR = "#6B7280";

/** A display colour: the division's own when it is `#RRGGBB`, else neutral. */
export function safeColor(c: string | undefined): string {
  return c && HEX.test(c) ? c : NEUTRAL_COLOR;
}

export interface DivisionGroup {
  id: string;
  label: string;
  color: string;
  agents: RosterAgent[];
}

/** Agents grouped by division, divisions by label, agents by name; agents of unknown divisions go last. */
export function groupByDivision(list: Pick<RosterList, "divisions" | "agents">, filter = ""): DivisionGroup[] {
  const q = filter.trim().toLowerCase().slice(0, 200);
  const match = (a: RosterAgent) => !q || `${a.name} ${a.slug} ${a.description}`.toLowerCase().includes(q);
  const groups = new Map<string, DivisionGroup>();
  for (const a of list.agents) {
    if (!match(a)) continue;
    let g = groups.get(a.division);
    if (!g) {
      const d: RosterDivision | undefined = list.divisions[a.division];
      g = { id: a.division, label: d?.label || a.division, color: safeColor(d?.color), agents: [] };
      groups.set(a.division, g);
    }
    g.agents.push(a);
  }
  const out = [...groups.values()];
  for (const g of out) g.agents.sort((x, y) => x.name.localeCompare(y.name));
  out.sort((x, y) => Number(!(x.id in list.divisions)) - Number(!(y.id in list.divisions)) || x.label.localeCompare(y.label));
  return out;
}

/** What "Use in Develop" does: a plain chat, its title, and the first message. Nothing else. */
export interface UseInDevelopPlan {
  kind: "chat";
  title: string;
  prompt: string;
}

export function useInDevelopPlan(p: Pick<RosterProfile, "name" | "wrapped">, task = ""): UseInDevelopPlan {
  const t = task.trim().slice(0, 4000);
  return {
    kind: "chat",
    title: `${p.name}`.slice(0, 120),
    prompt: `${p.wrapped}${t ? `TASK: ${t}` : "Say in a few lines how you would help with this project, then wait for my task."}`,
  };
}
