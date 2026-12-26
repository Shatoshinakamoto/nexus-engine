/**
 * File: claude-ui/src/components/develop/DevelopMergeQueue.tsx
 * Purpose: SHP-24: Develop > Plan > "Merge queue". Threads offer commits (MCP tool `merge_queue` or
 *          `nexus-develop queue offer`). The card lists them per repository; Run tests the waiting ones together with
 *          an approved check, Land moves the local branch to the tested commits and shows the push command.
 * Inputs: the board, `changeTick` (refresh when something changed). Outputs: person actions mergeQueueList / Run /
 *          Land / Withdraw (claude-rust core/src/queue_bridge.rs).
 * Security: the shell asks in a native dialog before every Land, and before a Run without a sandbox or with network;
 *          this page cannot answer it. Nothing is pushed. Titles, file names and check output come from offered code
 *          and render as React text only (CWE-79). A model cannot use these actions (NIST AC-6).
 */
import { useCallback, useEffect, useState } from "react";

import type { MergeQueue, MergeQueues, QueueLanded, QueueOffer, QueueRun } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import type { DevPanelProps } from "../../views/Develop";
import { Badge, Button, Card, CodeBlock } from "../ui";

const TONE: Record<QueueOffer["state"], "neutral" | "ok" | "warn" | "danger"> = { waiting: "neutral", testing: "warn", ready: "ok", landed: "ok", returned: "danger", withdrawn: "neutral" };

/** What the buttons may do. Pure (tests/merge-queue-card.test.ts). */
export function queueState(q: MergeQueue): { open: QueueOffer[]; closed: QueueOffer[]; targets: string[]; testing: boolean } {
  const isOpen = (o: QueueOffer) => ["waiting", "testing", "ready"].includes(o.state);
  // The shell lists the newest first; the queue works oldest first.
  const open = q.offers.filter(isOpen).reverse();
  return {
    open,
    closed: q.offers.filter((o) => !isOpen(o)),
    // Ready offers count too: when their branch moved since the test, another run is the way on.
    targets: [...new Set(open.map((o) => o.target))],
    testing: open.some((o) => o.state === "testing"),
  };
}

/** Says what limits the offered code during a check (CWE-451: never promise a sandbox that is not there). */
export function guardText(sandbox: boolean, net: boolean): string {
  if (!sandbox) return "No sandbox on this computer: the check runs offered code as you, so it can read and change your files and use the network. NEXUS asks before every run.";
  return net ? "The check runs in a sandbox with network. NEXUS asks first." : "The check runs in a sandbox without network, on a private copy of the files.";
}

/** One offer with its reason, conflict files and the end of a failed check. */
export function Offer({ o, name, withdraw, busy }: { o: QueueOffer; name: string; withdraw?: () => void; busy: boolean }) {
  return (
    <div className="stack small" role="group" aria-label={o.title}>
      <div className="row">
        <Badge tone={TONE[o.state]}>{o.state}</Badge>
        <strong>{o.title}</strong>
        <span className="muted">
          {o.commit.slice(0, 10)} for {o.target}, from {name}
        </span>
        <span style={{ flex: 1 }} />
        {withdraw ? (
          <Button size="sm" variant="ghost" disabled={busy || o.state === "testing"} onClick={withdraw}>
            Withdraw
          </Button>
        ) : null}
      </div>
      {o.reason ? <div className="muted">{o.reason}</div> : null}
      {o.files.length ? <div>Conflicts: {o.files.join(", ")}</div> : null}
      {o.tail ? (
        <pre className="small" style={{ whiteSpace: "pre-wrap", maxHeight: 200, overflow: "auto" }}>
          {o.tail}
        </pre>
      ) : null}
    </div>
  );
}

export default function DevelopMergeQueue(props: DevPanelProps) {
  const bridge = useBridge();
  const [data, setData] = useState<MergeQueues | null>(null);
  const [error, setError] = useState("");
  const [check, setCheck] = useState("");
  const [net, setNet] = useState(false);
  const [showClosed, setShowClosed] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [result, setResult] = useState<{ key: string; run?: QueueRun; landed?: QueueLanded } | null>(null);
  const pj = props.projectId;

  // Directly, not through `props.act`: that refreshes the whole board after every read.
  const load = useCallback(async () => {
    const r = await bridge.develop.act("mergeQueueList", { projectId: pj });
    if (r.ok) setData(r.value as MergeQueues);
    setError(r.ok ? "" : r.error);
  }, [bridge, pj]);
  useEffect(() => {
    void load();
  }, [load, props.changeTick]);
  useEffect(() => setResult(null), [pj]);

  const checks = props.board.checks.filter((c) => c.projectId === pj && c.approved);
  const titles = new Map(props.board.threads.map((t) => [t.id, t.title]));
  const name = (id: string) => (id ? (titles.get(id) ?? id) : "you");

  const call = async <T,>(what: string, action: "mergeQueueRun" | "mergeQueueLand" | "mergeQueueWithdraw", payload: Record<string, unknown>): Promise<T | null> => {
    setBusy(what);
    const r = await bridge.develop.act(action, payload);
    setBusy(null);
    await load();
    if (r.ok) return r.value as T;
    if (!r.declined) toast("danger", "Merge queue", r.error);
    return null;
  };

  return (
    <Card title="Merge queue" subtitle="Threads offer commits here instead of pushing. NEXUS merges them in private, runs one approved check for the group and sends back only the offer that breaks it. You land the rest on your local branch; nothing is pushed.">
      <div className="stack">
        {error ? <p className="small danger-text">{error}</p> : null}
        {data && !data.queues.length ? (
          <p className="small muted">No offers yet. A connected thread offers with its merge_queue tool; in a terminal: nexus-develop queue offer --project {pj} --repo DIR --commit REV --title TEXT</p>
        ) : null}
        {data?.queues.map((q) => {
          const s = queueState(q);
          const chosen = [check, q.checkId].find((id) => checks.some((c) => c.id === id)) ?? checks[0]?.id ?? "";
          const mine = result?.key === q.key ? result : null;
          return (
            <section key={q.key} className="stack" aria-label={`Merge queue of ${q.root}`}>
              <div className="row small">
                <strong>{q.root}</strong>
                {q.lastRun ? <span className="muted">Last run: {q.lastRun}</span> : null}
              </div>
              {s.open.map((o) => (
                <Offer key={o.id} o={o} name={name(o.threadId)} busy={!!busy} withdraw={() => void call(o.id, "mergeQueueWithdraw", { id: o.id })} />
              ))}
              {s.open.length === 0 ? <p className="small muted">Nothing is waiting.</p> : null}
              <div className="row small">
                <label className="row">
                  Check
                  <select className="input" value={chosen} onChange={(e) => setCheck(e.target.value)} aria-label="Check for the merge queue">
                    {checks.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="row">
                  <input type="checkbox" checked={net} onChange={(e) => setNet(e.target.checked)} />
                  Allow network
                </label>
                {(s.targets.length ? s.targets : s.testing ? [] : [""]).map((t) => (
                  <Button key={t} size="sm" icon="play" busy={busy === `run ${q.key} ${t}`} disabled={!!busy || !chosen || !t || s.testing} onClick={async () => {
                    const run = await call<QueueRun>(`run ${q.key} ${t}`, "mergeQueueRun", { key: q.key, target: t, checkId: chosen, allowNet: net });
                    if (run) setResult({ key: q.key, run });
                  }}>
                    {s.targets.length > 1 ? `Run for ${t}` : "Run"}
                  </Button>
                ))}
                {q.futures.map((f) => (
                  <Button key={f.target} size="sm" variant="primary" busy={busy === `land ${q.key} ${f.target}`} disabled={!!busy || s.testing} onClick={async () => {
                    const landed = await call<QueueLanded>(`land ${q.key} ${f.target}`, "mergeQueueLand", { key: q.key, target: f.target });
                    if (landed) setResult({ key: q.key, landed });
                  }}>
                    Land {f.offers.length} on {f.target}
                  </Button>
                ))}
              </div>
              {checks.length ? null : <p className="small">Approve a check of this project first (Quality, Checks).</p>}
              <p className={data.sandbox ? "small muted" : "small danger-text"}>{guardText(data.sandbox, net)}</p>
              {mine?.run ? (
                <div className="stack small" role="status">
                  <span>{mine.run.note}</span>
                  {mine.run.tail ? <pre className="small" style={{ whiteSpace: "pre-wrap", maxHeight: 200, overflow: "auto" }}>{mine.run.tail}</pre> : null}
                </div>
              ) : null}
              {mine?.landed ? (
                <div className="stack small" role="status">
                  <span>
                    {mine.landed.offers.length} offer(s) landed on the local branch {mine.landed.target}. Nothing was pushed. To push it yourself:
                  </span>
                  <CodeBlock label="Push command" code={mine.landed.push} />
                </div>
              ) : null}
              {s.closed.length ? (
                <>
                  <Button size="sm" variant="ghost" onClick={() => setShowClosed((v) => !v)}>
                    {showClosed ? "Hide finished offers" : `Show finished offers (${s.closed.length})`}
                  </Button>
                  {showClosed ? s.closed.slice(0, 20).map((o) => <Offer key={o.id} o={o} name={name(o.threadId)} busy={!!busy} />) : null}
                </>
              ) : null}
            </section>
          );
        })}
      </div>
    </Card>
  );
}
