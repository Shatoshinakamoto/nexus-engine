/**
 * File: claude-ui/src/components/develop/AgentLibrary.tsx
 * Purpose: Develop › Agents & swarm › Agents library (plan NTI-56): the imported agent roster (agency-agents, 283 agents
 *          in 18 divisions at the pinned commit) grouped by division with the division colours, a search box, a preview
 *          of the chosen agent (description, source file and SHA-256, flags, the tools it asks for), and three ways to
 *          use it: in Develop (a new chat whose first message carries the wrapped persona), in the terminal (copy
 *          `nexus --agent SLUG`), or by copying the wrapped persona. Credit line for the upstream roster.
 * Inputs: `roster.get` (read-only, core/src/roster_bridge.rs). Outputs: a new Develop chat or clipboard text.
 * Security:
 *   - Imported text never changes tool permissions (OWASP LLM01/LLM06, NIST AC-6): "Use in Develop" only calls
 *     `startThread("chat", title, null, prompt, { insertOnly: true })` via lib/roster.ts `useInDevelopPlan` (the
 *     profile fills the message box and is sent only when the person presses Send, NTI-PC-7); there is no path from a profile
 *     to tools, modes, approvals, connectors or settings. "Tools it asks for" is shown as text with "not granted".
 *   - React text rendering only (CWE-79); division colours pass the `#RRGGBB` allow-list (lib/roster.ts safeColor).
 *   - Flagged profiles (override/tool-grant phrases found at import) carry a visible warning.
 * Attribution: agency-agents by msitarzewski and AgentLand contributors (MIT), credited in CREDITS.md.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { RosterList, RosterProfile } from "../../bridge/roster-types";
import { useBridge } from "../../lib/bridge-context";
import { groupByDivision, useInDevelopPlan } from "../../lib/roster";
import { toast } from "../../lib/store";
import { Badge, Button, Callout, Card, EmptyState, Input, Skeleton } from "../ui";
import type { DevPanelProps } from "../../views/Develop";

export default function AgentLibrary(props: DevPanelProps) {
  const bridge = useBridge();
  const [list, setList] = useState<RosterList | null>(null);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");
  const [chosen, setChosen] = useState<RosterProfile | null>(null);

  useEffect(() => {
    let live = true;
    void bridge.roster.get().then((r) => {
      if (!live) return;
      if (r.ok) setList(r);
      else setError(r.error);
    });
    return () => {
      live = false;
    };
  }, [bridge]);

  const groups = useMemo(() => (list ? groupByDivision(list, q) : []), [list, q]);

  const open = useCallback(
    async (slug: string) => {
      const r = await bridge.roster.get(slug);
      if (r.ok) setChosen(r.profile);
      else toast("danger", "Agents library", r.error);
    },
    [bridge],
  );

  const copy = useCallback(async (text: string, what: string) => {
    try {
      await navigator.clipboard.writeText(text);
      toast("ok", "Agents library", `${what} copied.`);
    } catch {
      toast("danger", "Agents library", "The clipboard is not available here.");
    }
  }, []);

  const useInDevelop = useCallback(async () => {
    if (!chosen) return;
    // SECURITY: a plain chat with the persona as text; nothing else is passed (lib/roster.ts useInDevelopPlan).
    const plan = useInDevelopPlan(chosen);
    // NTI-PC-7: the profile goes into the message box, not to the model: the person reads it, picks a model and
    // presses Send (before, it was sent at once and failed with "upstream /api/chat returned HTTP 404").
    await props.startThread(plan.kind, plan.title, null, plan.prompt, { insertOnly: true });
    toast("info", "Agents library", "The profile is in the message box. Pick a model, add your task, then press Send.");
  }, [chosen, props]);

  if (error) {
    return (
      <Card title="Agents library">
        <EmptyState icon="users" title="No agent roster yet">
          <p className="muted">{error}</p>
        </EmptyState>
      </Card>
    );
  }
  if (!list) return <Skeleton lines={4} />;
  return (
    <div className="dev-columns cols-2">
      <Card title="Agents library" subtitle={`${list.agents.length} agents · ${Object.keys(list.divisions).length} divisions · ${list.upstream}`}>
        <Input aria-label="Search agents" placeholder="Search agents" value={q} maxLength={200} onChange={(e) => setQ(e.target.value)} />
        <div className="stack" style={{ marginTop: 8, maxHeight: 520, overflow: "auto" }}>
          {groups.map((g) => (
            <section key={g.id} aria-label={g.label}>
              <h4 className="row" style={{ gap: 6 }}>
                <span aria-hidden style={{ display: "inline-block", width: 10, height: 10, borderRadius: 5, background: g.color }} />
                {g.label} <span className="muted small">{g.agents.length}</span>
              </h4>
              {g.agents.map((a) => (
                <div key={a.slug} className="row dev-item">
                  <button type="button" className="linklike" onClick={() => void open(a.slug)} aria-pressed={chosen?.slug === a.slug}>
                    {a.emoji} {a.name}
                  </button>
                  {a.flagged ? <Badge tone="warn">flagged</Badge> : null}
                  <span className="muted small">{a.description}</span>
                </div>
              ))}
            </section>
          ))}
          {groups.length === 0 ? <p className="muted">No agent matches.</p> : null}
        </div>
        <p className="muted small">Roster: agency-agents (MIT), pinned commit and per-file SHA-256; see CREDITS.md.</p>
      </Card>
      <Card title={chosen ? `${chosen.emoji} ${chosen.name}` : "Preview"} subtitle={chosen ? `${chosen.division} · ${chosen.source}` : undefined}>
        {!chosen ? (
          <p className="muted">Pick an agent to see its profile.</p>
        ) : (
          <div className="stack">
            <p>{chosen.description}</p>
            {chosen.flags.length > 0 ? (
              <Callout tone="warn" title="Flagged at import">
                This profile has phrases that try to {chosen.flags.join(", ")}. It is shown as reference text only and cannot change tools or approvals.
              </Callout>
            ) : null}
            {chosen.adviceNote ? <Callout tone="info">General information, not professional advice.</Callout> : null}
            <p className="muted small">
              Tools it asks for: {chosen.toolsRequested.length ? chosen.toolsRequested.join(", ") : "none"} (not granted; NEXUS settings decide).
            </p>
            <p className="muted small">SHA-256 {chosen.sha256.slice(0, 16)}…</p>
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <Button onClick={() => void useInDevelop()}>Use in Develop</Button>
              <Button variant="ghost" onClick={() => void copy(chosen.command, "Command")}>
                Copy `{chosen.command}`
              </Button>
              <Button variant="ghost" onClick={() => void copy(chosen.wrapped, "Wrapped persona")}>
                Copy persona
              </Button>
            </div>
            <pre className="muted small" style={{ whiteSpace: "pre-wrap", maxHeight: 320, overflow: "auto" }}>
              {chosen.persona}
            </pre>
          </div>
        )}
      </Card>
    </div>
  );
}
