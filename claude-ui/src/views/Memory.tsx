/**
 * File: claude-ui/src/views/Memory.tsx
 * Purpose: Memory: the proxy's episodic memories (list, add, edit, delete), failure memory (list, clear), Airlock
 *          artifacts (list, query a slice, ingest text), the task graph of a session, and storage details with
 *          prune (plan §5.4 Memory, P31, P32).
 * Inputs: proxy `/nexus/memories*`, `/nexus/failures*`, `/nexus/artifacts`, `/nexus/airlock/{query,ingest}`,
 *         `/nexus/graph`, `/nexus/state/{details,prune}`.
 * Security:
 *  - Delete, clear and prune are sensitive actions: the shell asks in a native dialog and audits the decision.
 *  - Inputs are bounded before sending (memory text 8,000 chars, ingest 1 MiB, query 512 chars, session ids
 *    pattern-checked) (CWE-20, CWE-400); the proxy validates again.
 *  - Memory text, artifact slices and tool output are rendered as text only (CWE-79). The `embedding` vectors the
 *    proxy returns are never shown or kept.
 */

import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Dialog, EmptyState, Field, Input, KeyValues, Page, Select, Skeleton, Stat, Tabs, TextArea, fmtBytes, fmtNumber, fmtRelative, TableWrap } from "../components/ui";
import { ComboInput } from "../components/pickers";
import { TrainingData } from "../components/TrainingData";
import { useSessions } from "../lib/suggestions";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { fuzzyFilter } from "../lib/fuzzy";
import { toast, useAsync } from "../lib/store";
import { useTab } from "../lib/places";

const ENTRY_TYPES = ["fact", "observation", "summary", "decision", "artifact"] as const;
const SESSION_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const MAX_MEMORY_CHARS = 8000;
const MAX_INGEST_BYTES = 1024 * 1024;

interface MemoryEntry {
  id: string;
  session_id: string;
  entry_type: string;
  content: string;
  confidence: number | null;
  created_at: number;
  source_artifact_id: string | null;
}

interface FailureRecord {
  session_id: string;
  tool_name: string;
  args_hash: string;
  failure_count: number;
  last_error: string;
  failed_at_ms: number;
}

interface Artifact {
  id: string;
  tool_name: string;
  byte_size: number;
  created_at: number;
  ttl: number | null;
  structure_map: string;
}

interface GraphNode {
  id: string;
  kind: string;
  label: string;
  status: string;
}

const TYPE_TONE: Record<string, "accent" | "info" | "ok" | "warn" | "neutral"> = { fact: "accent", decision: "ok", observation: "info", summary: "neutral", artifact: "warn" };

/** Reads `{kind, line_count}` and similar from an artifact's structure map without trusting its shape. */
export function structureSummary(map: string): string {
  try {
    const v = JSON.parse(map) as Record<string, unknown>;
    const parts: string[] = [];
    if (typeof v.kind === "string") parts.push(v.kind);
    if (typeof v.line_count === "number") parts.push(`${fmtNumber(v.line_count)} lines`);
    if (Array.isArray(v.sections)) parts.push(`${v.sections.length} sections`);
    if (Array.isArray(v.keys)) parts.push(`${v.keys.length} keys`);
    return parts.join(" · ") || "structured";
  } catch {
    return "unknown structure";
  }
}

function Memories() {
  const bridge = useBridge();
  const sessions = useSessions();
  const [session, setSession] = useState("");
  const [q, setQ] = useState("");
  const [editing, setEditing] = useState<Partial<MemoryEntry> | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<MemoryEntry | null>(null);
  const validSession = session === "" || SESSION_PATTERN.test(session);
  const list = useAsync(
    () => asLoad(bridge.proxy.call<{ count: number; memories: MemoryEntry[] }>("memoriesList", { limit: 500, ...(session && validSession ? { session_id: session } : {}) })),
    [session, validSession],
  );
  const rows = fuzzyFilter(list.data?.memories ?? [], q, (m) => `${m.content} ${m.entry_type} ${m.session_id}`, 500);

  const saveEntry = async () => {
    if (!editing) return;
    const content = (editing.content ?? "").trim();
    const sid = (editing.session_id ?? "").trim() || "default-session";
    if (content.length === 0) return toast("danger", "Write something to remember");
    if (content.length > MAX_MEMORY_CHARS) return toast("danger", `Keep it under ${fmtNumber(MAX_MEMORY_CHARS)} characters`);
    if (!SESSION_PATTERN.test(sid)) return toast("danger", "Check the session id");
    const body = { ...(editing.id ? { id: editing.id } : {}), session_id: sid, entry_type: editing.entry_type ?? "fact", content };
    const r = await act(bridge.proxy.call("memoriesUpsert", body), editing.id ? "Memory updated" : "Memory added");
    if (r !== null) {
      setEditing(null);
      list.refresh();
    }
  };

  const remove = async (m: MemoryEntry) => {
    setConfirmDelete(null);
    const r = await act(bridge.proxy.call("memoriesDelete", { id: m.id, session_id: m.session_id }), "Memory deleted");
    if (r !== null) list.refresh();
  };

  return (
    <>
      <Card
        title="Memories"
        subtitle="What the engine remembers between turns. Recalled memories are added to prompts within the recall budget."
        actions={
          <>
            <ComboInput aria-label="Session filter" placeholder="All sessions" value={session} maxLength={128} onChange={(e) => setSession(e.target.value.trim())} style={{ width: 170 }} choices={[{ value: "", label: "All sessions" }, ...sessions]} />
            <Input aria-label="Search memories" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 170 }} />
            <Button size="sm" variant="primary" icon="plus" onClick={() => setEditing({ entry_type: "fact", session_id: session || "default-session", content: "" })}>
              Add
            </Button>
          </>
        }
      >
        {!validSession ? <Callout tone="warn">Session ids use letters, digits, dot, colon, underscore or hyphen.</Callout> : null}
        {list.loading && !list.data ? (
          <Skeleton lines={4} />
        ) : list.error && !list.data ? (
          <Callout tone="danger" title="Could not load memories.">
            {list.error}
          </Callout>
        ) : rows.length === 0 ? (
          <EmptyState icon="memory" title={q ? "No matches" : "No memories yet"}>
            {q ? "Try other words." : "Memories appear as you chat, or add one yourself."}
          </EmptyState>
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Memory</th>
                  <th>Session</th>
                  <th>Added</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.map((m) => (
                  <tr key={m.id}>
                    <td>
                      <Badge tone={TYPE_TONE[m.entry_type] ?? "neutral"}>{m.entry_type}</Badge>
                    </td>
                    <td style={{ whiteSpace: "normal" }}>
                      {m.content}
                      {m.confidence !== null && m.confidence !== undefined ? <div className="small muted">confidence {Math.round(m.confidence * 100)}%</div> : null}
                    </td>
                    <td className="mono small">{m.session_id}</td>
                    <td className="small muted">{fmtRelative(m.created_at)}</td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      <Button size="sm" variant="ghost" icon="edit" label="Edit" onClick={() => setEditing(m)} />
                      <Button size="sm" variant="ghost" icon="trash" label="Delete" onClick={() => setConfirmDelete(m)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      <Dialog
        open={editing !== null}
        title={editing?.id ? "Edit memory" : "Add a memory"}
        onClose={() => setEditing(null)}
        footer={
          <>
            <Button onClick={() => setEditing(null)}>Cancel</Button>
            <Button variant="primary" onClick={() => void saveEntry()}>
              Save
            </Button>
          </>
        }
      >
        {editing ? (
          <div className="stack">
            <div className="row">
              <Field label="Type">
                <Select aria-label="Memory type" value={editing.entry_type ?? "fact"} onChange={(e) => setEditing({ ...editing, entry_type: e.target.value })} options={ENTRY_TYPES.map((t) => ({ value: t, label: t }))} />
              </Field>
              <Field label="Session">
                <ComboInput aria-label="Memory session" value={editing.session_id ?? ""} maxLength={128} onChange={(e) => setEditing({ ...editing, session_id: e.target.value })} choices={sessions} />
              </Field>
            </div>
            <Field label="Memory" hint={`${fmtNumber((editing.content ?? "").length)} / ${fmtNumber(MAX_MEMORY_CHARS)} characters`}>
              <TextArea aria-label="Memory text" rows={6} value={editing.content ?? ""} maxLength={MAX_MEMORY_CHARS} onChange={(e) => setEditing({ ...editing, content: e.target.value })} />
            </Field>
          </div>
        ) : null}
      </Dialog>
      <Dialog
        open={confirmDelete !== null}
        title="Delete this memory?"
        onClose={() => setConfirmDelete(null)}
        footer={
          <>
            <Button onClick={() => setConfirmDelete(null)}>Keep</Button>
            <Button variant="danger" icon="trash" onClick={() => confirmDelete && void remove(confirmDelete)}>
              Delete
            </Button>
          </>
        }
      >
        <p className="small">The engine will no longer recall it. This cannot be undone. NEXUS Desktop asks once more in a system dialog.</p>
        {confirmDelete ? <blockquote className="md-quote">{confirmDelete.content}</blockquote> : null}
      </Dialog>
    </>
  );
}

function Failures() {
  const bridge = useBridge();
  const list = useAsync(() => asLoad(bridge.proxy.call<{ count: number; failures: FailureRecord[] }>("failuresList")), []);
  const clear = async () => {
    const r = await act(bridge.proxy.call("failuresClear", {}), "Failure memory cleared");
    if (r !== null) list.refresh();
  };
  const rows = list.data?.failures ?? [];
  return (
    <Card
      title="Failure memory"
      subtitle="Tool calls that failed, so the failure loop guard can stop the model repeating them with the same arguments."
      actions={
        <Button size="sm" variant="danger" icon="trash" disabled={rows.length === 0} onClick={() => void clear()}>
          Clear all
        </Button>
      }
    >
      {list.loading && !list.data ? (
        <Skeleton lines={3} />
      ) : list.error && !list.data ? (
        <Callout tone="danger" title="Could not load failures.">
          {list.error}
        </Callout>
      ) : rows.length === 0 ? (
        <EmptyState icon="check" title="No recorded failures">Nothing has failed repeatedly.</EmptyState>
      ) : (
        <TableWrap>
          <table className="table">
            <thead>
              <tr>
                <th>Tool</th>
                <th>Times</th>
                <th>Last error</th>
                <th>Session</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => (
                <tr key={`${f.session_id}:${f.tool_name}:${f.args_hash}`}>
                  <td className="mono small">{f.tool_name}</td>
                  <td className="num">{f.failure_count}</td>
                  <td style={{ whiteSpace: "normal" }} className="small">
                    {f.last_error}
                  </td>
                  <td className="mono small">{f.session_id}</td>
                  <td className="small muted">{fmtRelative(f.failed_at_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
    </Card>
  );
}

function Artifacts() {
  const bridge = useBridge();
  const list = useAsync(() => asLoad(bridge.proxy.call<{ count: number; artifacts: Artifact[] }>("artifactsList", { limit: 200 })), []);
  const [selected, setSelected] = useState<Artifact | null>(null);
  const [query, setQuery] = useState("lines:1-40");
  const [slice, setSlice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingest, setIngest] = useState({ tool: "desktop:paste", payload: "" });

  const runQuery = async () => {
    if (!selected) return;
    const qtext = query.trim().slice(0, 512);
    if (!/^(lines|jsonpath|section|regex):.+/.test(qtext)) return toast("danger", "Start the query with lines:, jsonpath:, section: or regex:");
    setBusy(true);
    const r = await bridge.proxy.call<{ slice?: string; result?: string; content?: string }>("airlockQuery", { artifact_id: selected.id, query: qtext });
    setBusy(false);
    if (r.ok) setSlice(String(r.data.slice ?? r.data.result ?? r.data.content ?? JSON.stringify(r.data, null, 2)));
    else toast("danger", "Query failed", r.error);
  };

  const doIngest = async () => {
    const bytes = new TextEncoder().encode(ingest.payload).length;
    if (bytes === 0) return toast("danger", "Paste some text first");
    if (bytes > MAX_INGEST_BYTES) return toast("danger", "Keep it under 1 MiB");
    if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(ingest.tool)) return toast("danger", "The label must look like server:tool");
    const r = await act(bridge.proxy.call<{ artifact_id: string; original_tokens?: number; compressed_tokens?: number }>("airlockIngest", { tool_name: ingest.tool, payload: ingest.payload }), "Stored in the Airlock");
    if (r) {
      setIngestOpen(false);
      setIngest({ ...ingest, payload: "" });
      list.refresh();
    }
  };

  const rows = list.data?.artifacts ?? [];
  return (
    <div className="grid cols-2" style={{ alignItems: "start" }}>
      <Card
        title="Airlock artifacts"
        subtitle="Large tool output kept out of the prompt. The model sees a short bookmark and can ask for a slice."
        actions={
          <Button size="sm" icon="upload" onClick={() => setIngestOpen(true)}>
            Store text
          </Button>
        }
      >
        {list.loading && !list.data ? (
          <Skeleton lines={3} />
        ) : list.error && !list.data ? (
          <Callout tone="danger" title="Could not load artifacts.">
            {list.error}
          </Callout>
        ) : rows.length === 0 ? (
          <EmptyState icon="layers" title="No artifacts">Tool output larger than the Airlock threshold lands here.</EmptyState>
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th>Artifact</th>
                  <th>Size</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr key={a.id} aria-selected={selected?.id === a.id} className={selected?.id === a.id ? "selected" : undefined}>
                    <td>
                      <button type="button" className="link-button mono small" onClick={() => { setSelected(a); setSlice(null); }}>
                        {a.id.slice(0, 16)}…
                      </button>
                      <div className="small muted">
                        {a.tool_name} · {structureSummary(a.structure_map)}
                      </div>
                    </td>
                    <td className="num">{fmtBytes(a.byte_size)}</td>
                    <td className="small muted">
                      {fmtRelative(a.created_at)}
                      {a.ttl ? <div>expires after {Math.round(a.ttl / 60)} min</div> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      <Card title="Look inside" subtitle={selected ? `${selected.tool_name} · ${selected.id.slice(0, 16)}…` : "Choose an artifact on the left."}>
        {selected ? (
          <div className="stack">
            <div className="row">
              <Input aria-label="Airlock query" className="mono" value={query} maxLength={512} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void runQuery()} style={{ flex: 1 }} />
              <Button variant="primary" icon="search" busy={busy} onClick={() => void runQuery()}>
                Query
              </Button>
            </div>
            <div className="row small muted">
              {["lines:1-40", "jsonpath:$.items[0]", "section:Usage", "regex:error"].map((ex) => (
                <button key={ex} type="button" className="chip mono" onClick={() => setQuery(ex)}>
                  {ex}
                </button>
              ))}
            </div>
            {slice !== null ? <CodeBlock code={slice.slice(0, 50_000)} label="Artifact slice" /> : null}
          </div>
        ) : (
          <EmptyState icon="search" title="Nothing selected">Queries read only the part you ask for, so even large outputs stay cheap.</EmptyState>
        )}
      </Card>
      <Dialog
        open={ingestOpen}
        title="Store text in the Airlock"
        onClose={() => setIngestOpen(false)}
        footer={
          <>
            <Button onClick={() => setIngestOpen(false)}>Cancel</Button>
            <Button variant="primary" onClick={() => void doIngest()}>
              Store
            </Button>
          </>
        }
      >
        <div className="stack">
          <Field label="Label" hint="Shown as the tool that produced it, for example desktop:paste.">
            <Input aria-label="Artifact label" className="mono" value={ingest.tool} maxLength={128} onChange={(e) => setIngest({ ...ingest, tool: e.target.value })} />
          </Field>
          <Field label="Text" hint={`${fmtBytes(new TextEncoder().encode(ingest.payload).length)} of 1 MB`}>
            <TextArea aria-label="Text to store" className="mono" rows={10} value={ingest.payload} onChange={(e) => setIngest({ ...ingest, payload: e.target.value })} />
          </Field>
        </div>
      </Dialog>
    </div>
  );
}

function TaskGraph() {
  const bridge = useBridge();
  const sessions = useSessions();
  const [session, setSession] = useState("default-session");
  const valid = SESSION_PATTERN.test(session);
  const graph = useAsync(() => (valid ? asLoad(bridge.proxy.call<{ nodes: GraphNode[]; edges: { from: string; to: string }[] }>("graphGet", { session_id: session })) : Promise.resolve({ ok: false as const, error: "Check the session id" })), [session]);
  const tree = useMemo(() => {
    const nodes = graph.data?.nodes ?? [];
    const edges = graph.data?.edges ?? [];
    const children = new Map<string, string[]>();
    const hasParent = new Set<string>();
    for (const e of edges) {
      children.set(e.from, [...(children.get(e.from) ?? []), e.to]);
      hasParent.add(e.to);
    }
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const out: { node: GraphNode; depth: number }[] = [];
    const seen = new Set<string>();
    const walk = (id: string, depth: number) => {
      // SECURITY: the visited set and depth cap stop cycles or very deep graphs from hanging the view (CWE-674).
      if (seen.has(id) || depth > 32 || out.length > 2000) return;
      seen.add(id);
      const n = byId.get(id);
      if (n) out.push({ node: n, depth });
      for (const c of children.get(id) ?? []) walk(c, depth + 1);
    };
    for (const n of nodes) if (!hasParent.has(n.id)) walk(n.id, 0);
    for (const n of nodes) if (!seen.has(n.id)) walk(n.id, 0);
    return out;
  }, [graph.data]);
  const tone = (s: string) => (s === "completed" ? "ok" : s === "active" ? "accent" : s === "blocked" || s === "failed" ? "danger" : "neutral");
  return (
    <Card title="Task graph" subtitle="Goals, subgoals and facts the engine tracks for a session. Read only." actions={<ComboInput aria-label="Session id" value={session} maxLength={128} onChange={(e) => setSession(e.target.value.trim())} style={{ width: 200 }} choices={sessions} />}>
      {graph.loading && !graph.data ? (
        <Skeleton lines={4} />
      ) : graph.error && !graph.data ? (
        <Callout tone={valid ? "danger" : "warn"} title="Could not load the graph.">
          {graph.error}
        </Callout>
      ) : tree.length === 0 ? (
        <EmptyState icon="flow" title="Empty graph">The graph fills in as the model plans and updates subgoals.</EmptyState>
      ) : (
        <ul className="tree" aria-label="Task graph">
          {tree.map(({ node, depth }) => (
            <li key={node.id} style={{ paddingLeft: depth * 22 }}>
              <Badge tone="neutral">{node.kind}</Badge>
              <span style={{ flex: 1 }}>{node.label}</span>
              <Badge tone={tone(node.status)}>{node.status}</Badge>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function Storage() {
  const bridge = useBridge();
  const details = useAsync(
    () =>
      asLoad(
        bridge.proxy.call<{
          database: { page_count: number; page_size: number; freelist_count: number; journal_mode: string; active_sessions_count: number; total_artifact_bytes: number };
          sessions: string[];
        }>("stateDetails"),
      ),
    [],
  );
  const summary = useAsync(() => asLoad(bridge.proxy.call<Record<string, number>>("stateSummary")), []);
  const prune = async () => {
    const r = await act(bridge.proxy.call<{ pruned_artifacts: number }>("statePrune", {}), "Expired artifacts removed");
    if (r) {
      toast("info", `${r.pruned_artifacts} expired artifact${r.pruned_artifacts === 1 ? "" : "s"} removed`);
      details.refresh();
      summary.refresh();
    }
  };
  const db = details.data?.database;
  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat label="Tool cards" icon="wrench" value={fmtNumber(summary.data?.tool_cards)} />
        <Stat label="Memories" icon="memory" value={fmtNumber(summary.data?.episodic_memories)} />
        <Stat label="Artifacts" icon="layers" value={fmtNumber(summary.data?.artifacts)} />
        <Stat label="Task nodes" icon="flow" value={fmtNumber(summary.data?.task_nodes)} foot={summary.data ? `${fmtNumber(summary.data.task_edges)} links` : undefined} />
      </div>
      <Card
        title="Engine database"
        subtitle="The proxy's SQLite file in the app data folder."
        actions={
          <Button size="sm" variant="danger" icon="trash" onClick={() => void prune()}>
            Remove expired artifacts
          </Button>
        }
      >
        {details.loading && !details.data ? (
          <Skeleton lines={3} />
        ) : details.error && !details.data ? (
          <Callout tone="danger" title="Could not read storage details.">
            {details.error}
          </Callout>
        ) : db ? (
          <KeyValues
            items={[
              ["Size", fmtBytes(db.page_count * db.page_size)],
              ["Free pages", `${fmtNumber(db.freelist_count)} (${fmtBytes(db.freelist_count * db.page_size)})`],
              ["Journal mode", db.journal_mode],
              ["Artifact bytes", fmtBytes(db.total_artifact_bytes)],
              ["Sessions", `${fmtNumber(db.active_sessions_count)}${details.data?.sessions?.length ? ` · ${details.data.sessions.slice(0, 6).join(", ")}` : ""}`],
            ]}
          />
        ) : null}
      </Card>
    </div>
  );
}

export function MemoryView() {
  const [tab, setTab] = useTab<"memories" | "failures" | "artifacts" | "graph" | "training" | "storage">("memory", "memories");
  return (
    <Page title="Memory" description="Everything the engine keeps between turns: memories, failures, large tool output and the task graph. Stored only on this computer.">
      <Tabs
        label="Memory sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "memories", label: "Memories" },
          { value: "failures", label: "Failures" },
          { value: "artifacts", label: "Airlock" },
          { value: "graph", label: "Task graph" },
          { value: "training", label: "Training data" },
          { value: "storage", label: "Storage" },
        ]}
      />
      {tab === "memories" ? <Memories /> : tab === "failures" ? <Failures /> : tab === "artifacts" ? <Artifacts /> : tab === "graph" ? <TaskGraph /> : tab === "training" ? <TrainingData /> : <Storage />}
    </Page>
  );
}
