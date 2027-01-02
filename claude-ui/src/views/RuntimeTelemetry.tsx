/**
 * File: claude-ui/src/views/RuntimeTelemetry.tsx
 * Purpose: Runtime → Live telemetry tab (shared fourth mode "real-time desktop UI and CLI telemetry stream" quality,
 *          docs/features/telemetry-stream.md): shows the runtime's telemetry bus as it happens (topic, id, kind,
 *          value / total, done, updates coalesced by the 60 Hz limit), with a topic filter, quick filters for the
 *          topic families, pause, clear, the bus counters and a note when the runtime dropped events between polls.
 * Inputs: `telemetryRecent` (runtime bus) or `dbTelemetryRecent` (SQLite-NX database bus on nexus-proxy, fourth mode
 *         CAP-1286..1293) through the bridge, polled every POLL_MS with a cursor (only events after the last seq seen
 *         come back). The terminal twin is `nexus-runtime telemetry tail [--source db]`.
 * Security:
 *  - Read only: no setting changes, so no sensitive action. The route is a management route: the runtime
 *    refuses a foreign Origin or Host (CWE-346). The runtime this app starts has no management token.
 *  - The filter is checked in lib/telemetry.ts with the runtime's own name rule before a request is built, and
 *    again by the endpoint table and the runtime (CWE-20).
 *  - Events are shape-checked (lib/telemetry.ts) and rendered as React text only (CWE-79); the kept list is capped
 *    (MAX_EVENTS) and polling stops while the tab is hidden or paused (CWE-400).
 *  - Events carry topic names, short ids and numbers only: no prompts, keys or file contents (CWE-200).
 * Dependencies: React, the shared component kit, lib/telemetry.ts.
 */

import { useEffect, useRef, useState } from "react";
import { Badge, Button, Callout, Card, EmptyState, Field, Segmented, Stat, TableWrap, fmtNumber } from "../components/ui";
import { ComboInput } from "../components/pickers";
import { useBridge } from "../lib/bridge-context";
import { DB_TOPIC_GROUPS, MAX_EVENTS, TOPIC_GROUPS, merge, parsePage, parseTopicFilter, valueText, type TelemetryEvent, type TelemetryStats } from "../lib/telemetry";


/** Every topic the runtime and the proxy publish, with the group it belongs to. */
const TOPIC_CHOICES = [...TOPIC_GROUPS, ...DB_TOPIC_GROUPS].flatMap((g) => g.topics.split(",").map((value) => ({ value, detail: g.label })));
/** Poll interval (the bus itself limits each (topic, id) to 60 events a second). */
const POLL_MS = 500;
/** The runtime ring's size (`telemetry_bus::RING_CAP`); used to tell when events were overwritten between polls. */
const RING_CAP = 4096;

/** Which bus the tab reads: the runtime's shared bus or the SQLite-NX database bus on the proxy. */
type Source = "runtime" | "db";

/** Runtime → Live telemetry tab. */
export function Telemetry() {
  const bridge = useBridge();
  const [source, setSource] = useState<Source>("runtime");
  const [filterText, setFilterText] = useState("");
  const [filter, setFilter] = useState("");
  const [filterError, setFilterError] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [stats, setStats] = useState<TelemetryStats | null>(null);
  const [skipped, setSkipped] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const after = useRef(0);

  useEffect(() => {
    if (paused) return undefined;
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      // SECURITY: no polling while the window is hidden (CWE-400); the next visible tick resumes from the cursor.
      if (typeof document !== "undefined" && document.hidden) {
        timer = setTimeout(poll, POLL_MS);
        return;
      }
      const body = { topics: filter, after: after.current };
      // SECURITY: both actions are fixed, read-only table entries; the shell resolves them (CWE-20).
      const r = source === "db" ? await bridge.proxy.call<unknown>("dbTelemetryRecent", body) : await bridge.runtime.call<unknown>("telemetryRecent", body);
      if (!alive) return;
      if (r.ok) {
        const page = parsePage(r.data);
        setEvents((kept) => {
          const m = merge(kept, page, after.current, RING_CAP);
          if (m.skipped > 0) setSkipped((s) => s + m.skipped);
          return m.events;
        });
        after.current = Math.max(after.current, page.last_seq);
        setStats(page.stats);
        setError(null);
      } else setError(r.error);
      timer = setTimeout(poll, POLL_MS);
    };
    void poll();
    return () => {
      alive = false;
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [bridge, filter, paused, source]);

  const pickSource = (s: Source) => {
    if (s === source) return;
    // A new bus has its own sequence numbers: start from its newest events.
    after.current = 0;
    setSource(s);
    setFilter("");
    setFilterText("");
    setFilterError(null);
    setEvents([]);
    setStats(null);
    setSkipped(0);
    setError(null);
  };
  const groups = source === "db" ? DB_TOPIC_GROUPS : TOPIC_GROUPS;

  const apply = (text: string) => {
    const f = parseTopicFilter(text);
    if (!f.ok) {
      setFilterError(f.error);
      return;
    }
    setFilterError(null);
    setFilterText(f.value);
    setFilter(f.value);
    setEvents([]);
    setSkipped(0);
  };

  const shown = [...events].reverse();
  return (
    <div className="stack">
      <Callout tone="info" title="What this shows">
        Live numbers from the runtime while it works: mesh syncs, capsule checks, cognitive git forks, agent messages and
        more. Each update is a count or a yes/no with a short id, never the content itself. The runtime sends at most 60
        updates a second per item; skipped in-between updates are counted in "Merged". "Database" shows the SQLite-NX
        engine's queries, code twin syncs and sub-goals (when the proxy runs with it switched on). In a terminal, run{" "}
        <code>nexus-runtime telemetry tail</code> (add <code>--source db</code> for the database).
      </Callout>
      <Card
        title="Live telemetry"
        subtitle={filter === "" ? "All topics" : `Topics: ${filter}`}
        actions={
          <div style={{ display: "flex", gap: 8 }}>
            <Badge tone={error ? "danger" : paused ? "neutral" : "info"}>{error ? "Not reachable" : paused ? "Paused" : "Live"}</Badge>
            <Button size="sm" onClick={() => setPaused((p) => !p)}>
              {paused ? "Resume" : "Pause"}
            </Button>
            <Button
              size="sm"
              onClick={() => {
                setEvents([]);
                setSkipped(0);
              }}
            >
              Clear
            </Button>
          </div>
        }
      >
        <div className="stack">
          <Segmented<Source>
            label="Source"
            value={source}
            onChange={pickSource}
            options={[
              { value: "runtime", label: "Runtime" },
              { value: "db", label: "Database" },
            ]}
          />
          <Field label="Topics" htmlFor="tel-topics" hint="Comma-separated, for example mesh.sync,cognitive_git.fork. Empty shows every topic.">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                apply(filterText);
              }}
              style={{ display: "flex", gap: 8 }}
            >
              <ComboInput id="tel-topics" list="comma" value={filterText} maxLength={2200} onChange={(e) => setFilterText(e.target.value)} placeholder="All topics" choices={TOPIC_CHOICES} />
              <Button type="submit">Apply</Button>
            </form>
          </Field>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Button size="sm" onClick={() => apply("")}>
              All
            </Button>
            {groups.map((g) => (
              <Button key={g.label} size="sm" onClick={() => apply(g.topics)}>
                {g.label}
              </Button>
            ))}
          </div>
          {filterError && <Callout tone="warn">{filterError}</Callout>}
          {error && <Callout tone="warn" title={source === "db" ? "The database engine did not answer. Turn on SQLite-NX in Settings › Extra features." : "The runtime did not answer."}>{error}</Callout>}
          {skipped > 0 && (
            <Callout tone="warn">
              {filter === "" ? `${fmtNumber(skipped)} updates were missed between refreshes.` : `Up to ${fmtNumber(skipped)} updates may have been missed between refreshes.`}
            </Callout>
          )}
          {stats && (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 8 }}>
              <Stat label="Published" value={fmtNumber(stats.published)} />
              <Stat label="Sent" value={fmtNumber(stats.delivered)} />
              <Stat label="Merged (60 Hz limit)" value={fmtNumber(stats.coalesced)} />
              <Stat label="Refused (bad name or number)" value={fmtNumber(stats.dropped_invalid)} />
            </div>
          )}
          {shown.length === 0 ? (
            <EmptyState icon="activity" title="Nothing yet">
              Events appear here as soon as the runtime publishes them. Start a mesh sync, a sweep or a chat to see some.
            </EmptyState>
          ) : (
            <TableWrap label="Telemetry events, newest first">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Time</th>
                    <th scope="col">Topic</th>
                    <th scope="col">Item</th>
                    <th scope="col">Kind</th>
                    <th scope="col">Value</th>
                    <th scope="col">Done</th>
                    <th scope="col">Merged</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((e) => (
                    <tr key={e.seq}>
                      <td>{new Date(e.at_unix_ms).toLocaleTimeString()}</td>
                      <td>{e.topic}</td>
                      <td>{e.id}</td>
                      <td>{e.kind}</td>
                      <td>{valueText(e)}</td>
                      <td>{e.done ? "yes" : ""}</td>
                      <td>{e.coalesced > 0 ? fmtNumber(e.coalesced) : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )}
          <p className="muted">Keeps the newest {MAX_EVENTS} events.</p>
        </div>
      </Card>
    </div>
  );
}
