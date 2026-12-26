/**
 * File: claude-ui/src/bridge/mockNeedsYou.ts
 * Purpose: the browser preview's needs-you list (SHP-19), made from the preview's coordinator and held turns with the
 *          rules of core/src/needs_you.rs: waiting, running, done; a snooze ends with a new question.
 * Security: person only, as in the shell (NIST AC-6). Demo data in memory; nothing leaves the page.
 */
import { mockCoordGet } from "./mockCoord";
import type { DevelopAction, DevelopActResult, HeldTurn } from "./develop-types";
import type { NeedsRow } from "./needs-you-types";

const fail = (error: string): DevelopActResult => ({ ok: false, error, code: "E_BAD_REQUEST" });
const snoozes = new Map<string, number>();
const subject = (r: NeedsRow) => r.threadId || r.key;

function rowsOf(held: HeldTurn[]): NeedsRow[] {
  const c = mockCoordGet().coord;
  const row = (state: NeedsRow["state"], kind: NeedsRow["kind"], id: string, title: string, detail: string, at: number, over: Partial<NeedsRow> = {}): NeedsRow => ({
    key: `${kind}:${id}`, machine: "", state, kind, projectId: "", threadId: "", title, detail, at, options: [], recommended: null, asks: false, snoozed: false, ...over,
  });
  const name = (th: string) => c.roles.find((r) => r.threadId === th)?.title || th;
  const out: NeedsRow[] = c.decisions
    .filter((d) => d.status === "open")
    .map((d) => row("waiting", "decision", d.id, d.question, `${d.reversible ? "" : "Cannot be undone. "}${d.reason}`, d.at, { projectId: d.projectId, threadId: d.threadId, options: d.options.map((o) => o.label), recommended: d.recommended, asks: true }));
  const seen = new Set<string>();
  for (const m of [...c.messages].reverse()) {
    if (m.from === "person") seen.add(m.to);
    else if (m.to === "person" && (m.kind === "question" || m.kind === "blocker") && !seen.has(m.from)) {
      seen.add(m.from);
      out.push(row("waiting", m.kind, m.id, name(m.from), m.text, m.at, { projectId: m.projectId, threadId: m.from, asks: true }));
    }
  }
  for (const r of c.rules.filter((x) => x.status === "suggested")) out.push(row("waiting", "rule", r.id, "A thread suggests a rule", r.text, r.saidAt, { projectId: r.projectId }));
  const asked = new Set(out.map((r) => r.threadId));
  for (const h of held) out.push(row("waiting", "held", h.session, h.title || h.session, h.what, h.changed * 1000, { asks: true, threadId: h.session.startsWith("th_") ? h.session : "" }));
  for (const r of c.roles.filter((x) => !asked.has(x.threadId))) {
    const state = r.status === "blocked" || r.status === "review" ? "waiting" : r.status === "done" ? "done" : "running";
    out.push(row(state, "thread", r.threadId, r.title || r.threadId, r.waitingOn ? `waits for ${r.waitingOn}` : (r.progress.find((p) => p.state === "doing")?.text ?? ""), r.updatedAt, { projectId: r.projectId, threadId: r.threadId }));
  }
  const order = { waiting: 0, running: 1, done: 2 };
  return out.sort((a, b) => order[a.state] - order[b.state] || b.at - a.at);
}

/** Answers one needs-you action, or undefined when `action` is another one. */
export function mockNeedsYou(action: DevelopAction, p: Record<string, unknown>, model: boolean, held: HeldTurn[]): DevelopActResult | undefined {
  if (!action.startsWith("needsYou")) return undefined;
  if (model) return fail("Only the person can do that.");
  const rows = rowsOf(held);
  if (action !== "needsYou") {
    const r = rows.find((x) => x.key === p.id);
    if (!r) return fail("That row is gone.");
    if (action === "needsYouSnooze") snoozes.set(subject(r), Date.now());
    else snoozes.delete(subject(r));
    return { ok: true, value: {} } as unknown as DevelopActResult;
  }
  for (const r of rows) {
    const since = snoozes.get(subject(r));
    r.snoozed = since !== undefined && !(r.asks && r.at > since);
  }
  const waiting = rows.filter((r) => r.state === "waiting" && !r.snoozed).length;
  const value = { rows: rows.filter((r) => p.all === true || !r.snoozed), waiting, snoozed: rows.filter((r) => r.snoozed).length, unread: [], notice: waiting ? `${waiting} things need you.` : "" };
  return { ok: true, value } as unknown as DevelopActResult;
}
