/**
 * File: claude-ui/src/components/develop/OutsideAgents.tsx
 * Purpose: Develop › Agents & swarm › Outside agents (A2A): the desktop entries for the terminal `nexus a2a` command
 *          (owner decision "Full core opt in", 2026-12-21). The person reviews the A2A allow-list, adds an agent with its
 *          pinned card key, adopts a member of a NEXUS hub's signed directory (A2A-4a), sends a task, refreshes or
 *          cancels it, and approves or rejects the write it asks for.
 * Inputs: bridge `a2a.list`, `a2a.agent`, `a2a.directory`, `a2a.task` (core/src/a2a_bridge.rs). Outputs: those calls,
 *         each from the person's own click (the window acts as the person).
 * Security:
 *   - Opt-in: the core refuses every network call unless NEXUS_A2A_CLIENT=1 and Offline Mode is off; the card says so
 *     (NIST CM-7, SC-7).
 *   - Remote text (card names, member names and addresses, task text, tool arguments) is untrusted: React text only,
 *     labelled as such (CWE-79, OWASP LLM01).
 *   - Approve/Reject quote the approval id and arguments SHA-256 the person sees (CWE-345). Adopt sends only the hub,
 *     the member id and the new name: the core takes the address and key from the signed list (CWE-347).
 *   - Tokens are never typed here, only the name of a NEXUS_A2A_TOKEN_* variable (CWE-522).
 */

import { useCallback, useEffect, useState } from "react";
import type { A2AList, A2AMember, A2ATaskView } from "../../bridge/a2a-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { TurnOn } from "../TurnOn";
import { Badge, Button, Callout, Card, Input, Select, TextArea } from "../ui";

export default function OutsideAgents() {
  const bridge = useBridge();
  const [list, setList] = useState<A2AList | null>(null);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({ name: "", cardUrl: "", key: "", tokenEnv: "" });
  const [hub, setHub] = useState("");
  const [members, setMembers] = useState<A2AMember[] | null>(null);
  const [member, setMember] = useState("");
  const [adopt, setAdopt] = useState({ name: "", tokenEnv: "" });
  const [agent, setAgent] = useState("");
  const [text, setText] = useState("");
  const [task, setTask] = useState<A2ATaskView | null>(null);

  const load = useCallback(async () => {
    const r = await bridge.a2a.list();
    if (r.ok) {
      setList(r);
      setAgent((a) => a || r.agents[0]?.name || "");
    } else toast("danger", "Outside agents", r.error);
  }, [bridge]);
  useEffect(() => {
    void load();
  }, [load]);

  /** Runs one call with the busy flag; a failure becomes a toast. */
  const run = async <T,>(f: () => Promise<({ ok: true } & T) | { ok: false; error: string }>, then: (r: T) => void) => {
    setBusy(true);
    try {
      const r = await f();
      if (r.ok) then(r);
      else toast("danger", "Outside agents", r.error);
    } finally {
      setBusy(false);
    }
  };

  const agents = list?.agents ?? [];
  const on = list?.enabled === true;
  const names = agents.map((a) => ({ value: a.name, label: a.name }));

  return (
    <Card title="Outside agents (A2A)" subtitle="Hand a task to an allow-listed A2A 1.0 agent; its writes come back as questions for you.">
      <div className="stack">
        {list && !on ? (
          <Callout tone="info" title="Outside agents are off.">
            Turn outside agents on, and Offline Mode off, to add agents or send tasks. You can still review and remove agents here. <TurnOn />
          </Callout>
        ) : null}
        <p className="muted small">
          Each agent is pinned to its card key; a card that is not signed with that key is refused. Everything an outside agent sends is untrusted
          and shown as text only.
        </p>

        {agents.length === 0 ? <p className="muted small">No outside agents yet.</p> : null}
        {agents.map((a) => (
          <div key={a.name} className="row dev-item">
            <strong>{a.name}</strong>
            <span className="muted small" style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>
              {a.cardUrl} · key {a.keyStart}…{a.tokenEnv ? ` · token ${a.tokenEnv}` : ""}
            </span>
            <Button
              size="sm"
              variant="ghost"
              aria-label={`Remove agent ${a.name}`}
              disabled={busy}
              onClick={() => void run(() => bridge.a2a.agent({ action: "remove", name: a.name }), () => void load())}
            >
              Remove
            </Button>
          </div>
        ))}

        {agents.length > 0 ? (
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => bridge.a2a.task({ action: "send", agent, text }), (r: { task: A2ATaskView }) => setTask(r.task));
            }}
          >
            <div className="row">
              <Select aria-label="Agent" value={agent} onChange={(e) => setAgent(e.target.value)} options={names} />
              <Button type="submit" variant="primary" disabled={busy || !on || !agent || !text.trim()}>
                Send task
              </Button>
            </div>
            <TextArea aria-label="Task for the outside agent" rows={3} maxLength={65536} value={text} onChange={(e) => setText(e.target.value)} placeholder="What should the outside agent do?" />
          </form>
        ) : null}

        {task ? (
          <div className="stack" aria-label="Outside agent task">
            <div className="row">
              <Badge tone="neutral">{task.state}</Badge>
              <span className="small">
                Task {task.id} on {task.agent}
              </span>
            </div>
            <Callout tone="warn">From an outside agent: untrusted text, shown as text only.</Callout>
            <pre className="small" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: 240, overflow: "auto" }}>
              {task.text}
            </pre>
            {task.question ? (
              <div className="stack">
                <div className="small">
                  The agent asks to run <strong>{task.question.tool}</strong> ({task.question.access}) with:
                </div>
                <pre className="small" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
                  {task.question.arguments}
                </pre>
                <div className="muted small">
                  arguments SHA-256 {task.question.argumentsSha256} · expires {task.question.expiresAt}
                </div>
                <div className="row">
                  {(["approve", "reject"] as const).map((d) => (
                    <Button
                      key={d}
                      size="sm"
                      variant={d === "approve" ? "primary" : "ghost"}
                      disabled={busy || !on}
                      onClick={() => {
                        const q = task.question!;
                        void run(
                          () => bridge.a2a.task({ action: d, agent: task.agent, taskId: task.id, approvalId: q.approvalId, argumentsSha256: q.argumentsSha256 }),
                          (r: { task: A2ATaskView }) => setTask(r.task),
                        );
                      }}
                    >
                      {d === "approve" ? "Approve this write" : "Reject"}
                    </Button>
                  ))}
                </div>
              </div>
            ) : null}
            <div className="row">
              {(["get", "cancel"] as const).map((d) => (
                <Button
                  key={d}
                  size="sm"
                  variant="ghost"
                  disabled={busy || !on}
                  onClick={() => void run(() => bridge.a2a.task({ action: d, agent: task.agent, taskId: task.id }), (r: { task: A2ATaskView }) => setTask(r.task))}
                >
                  {d === "get" ? "Refresh" : "Cancel task"}
                </Button>
              ))}
            </div>
          </div>
        ) : null}

        {agents.length > 0 ? (
          <div className="stack">
            <strong className="small">Adopt from a NEXUS hub's directory</strong>
            <p className="muted small">
              A hub on your list can publish a signed list of its federation members. The list must be signed with the hub's pinned key, and a member is
              added only after its own card checks out with the key the list gives.
            </p>
            <div className="row">
              <Select
                aria-label="Hub"
                value={hub}
                onChange={(e) => {
                  setHub(e.target.value);
                  setMembers(null);
                  setMember("");
                }}
                options={[{ value: "", label: "Hub…" }, ...names]}
              />
              <Button
                size="sm"
                disabled={busy || !on || !hub}
                onClick={() =>
                  void run(
                    () => bridge.a2a.directory(hub),
                    (r: { members: A2AMember[] }) => {
                      setMembers(r.members);
                      setMember(r.members[0]?.id ?? "");
                    },
                  )
                }
              >
                Show members
              </Button>
            </div>
            {members && members.length === 0 ? <p className="muted small">The hub's directory is empty.</p> : null}
            {members && members.length > 0 ? (
              <form
                className="stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run(
                    () => bridge.a2a.agent({ action: "adopt", hub, memberId: member, name: adopt.name.trim(), tokenEnv: adopt.tokenEnv.trim() }),
                    () => {
                      setAdopt({ name: "", tokenEnv: "" });
                      toast("ok", "Outside agents", "Added: its card signature checked out.");
                      void load();
                    },
                  );
                }}
              >
                <span className="muted small">Member names and addresses come from the hub: untrusted text.</span>
                <Select
                  aria-label="Member"
                  value={member}
                  onChange={(e) => setMember(e.target.value)}
                  options={members.map((m) => ({ value: m.id, label: `${m.name || m.id} · ${m.id} · ${m.cardUrl} · key ${m.key.slice(0, 16)}…` }))}
                />
                <div className="row">
                  <Input aria-label="Name for the adopted agent" maxLength={32} value={adopt.name} onChange={(e) => setAdopt({ ...adopt, name: e.target.value })} placeholder="add as (a-z, 0-9, -)" />
                  <Input aria-label="Token variable for the adopted agent" maxLength={56} value={adopt.tokenEnv} onChange={(e) => setAdopt({ ...adopt, tokenEnv: e.target.value })} placeholder="NEXUS_A2A_TOKEN_… (optional)" />
                  <Button type="submit" size="sm" disabled={busy || !on || !member || !adopt.name.trim()}>
                    Check card and add
                  </Button>
                </div>
              </form>
            ) : null}
          </div>
        ) : null}

        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            void run(
              () => bridge.a2a.agent({ action: "add", name: form.name.trim(), cardUrl: form.cardUrl.trim(), key: form.key.trim(), tokenEnv: form.tokenEnv.trim() }),
              () => {
                setForm({ name: "", cardUrl: "", key: "", tokenEnv: "" });
                toast("ok", "Outside agents", "Added: its card signature checked out.");
                void load();
              },
            );
          }}
        >
          <strong className="small">Add an agent</strong>
          <div className="row">
            <Input aria-label="Agent name" maxLength={32} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="name (a-z, 0-9, -)" />
            <Input aria-label="Agent Card address" maxLength={2048} value={form.cardUrl} onChange={(e) => setForm({ ...form, cardUrl: e.target.value })} placeholder="https://…/.well-known/agent-card.json" />
          </div>
          <div className="row">
            <Input aria-label="Card key" maxLength={64} value={form.key} onChange={(e) => setForm({ ...form, key: e.target.value })} placeholder="card key: 64 hex digits from the agent's owner" />
            <Input aria-label="Token variable" maxLength={56} value={form.tokenEnv} onChange={(e) => setForm({ ...form, tokenEnv: e.target.value })} placeholder="NEXUS_A2A_TOKEN_… (optional)" />
            <Button type="submit" size="sm" disabled={busy || !on || !form.name.trim() || !form.cardUrl.trim() || !form.key.trim()}>
              Check card and add agent
            </Button>
          </div>
        </form>
      </div>
    </Card>
  );
}
