/**
 * File: claude-ui/src/components/develop/DevelopTraces.tsx
 * Purpose: SHP-16: Develop > Plan > "Agent sessions". Search the index of agent sessions, see which session changed a
 *          file, activity per day, and receipts to copy. The same index as `nexus traces`.
 * Inputs: the attached folders. Outputs: the `traces...` actions (claude-rust core/src/mind_bridge.rs).
 * Security: titles, lines and texts of sessions are untrusted and render as React text only (CWE-79). Another program's
 *          sessions are read only after the native dialog of the shell (NIST AC-3). Nothing loads before a click.
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useState } from "react";

import type { DevelopAction, TraceHit, TraceList, TraceText } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import type { DevPanelProps } from "../../views/Develop";
import { Badge, Button, Card, CodeBlock, fmtRelative, Input, Select } from "../ui";

const PROGRAMS = [
  { source: "claude-code", name: "Claude Code" },
  { source: "codex", name: "Codex" },
] as const;

/** One session of a result. */
export function TraceRow({ hit, busy, onRead, onForget }: { hit: TraceHit; busy: boolean; onRead: () => void; onForget: () => void }) {
  const title = hit.title || hit.key;
  return (
    <li className="stack small">
      <div className="row">
        <strong>{title}</strong>
        <Badge tone="neutral">{hit.source}</Badge>
        {hit.elsewhere ? <Badge tone="warn">{t("traces.elsewhere")}</Badge> : null}
        <span style={{ flex: 1 }} />
        <Button size="sm" variant="ghost" disabled={busy} onClick={onRead} aria-label={`${t("traces.read")}: ${title}`}>
          {t("traces.read")}
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={onForget} aria-label={`${t("traces.forget")}: ${title}`}>
          {t("traces.forget")}
        </Button>
      </div>
      <span className="muted">
        {hit.folder} · {hit.model} · {fmtRelative(hit.updated * 1000)}
      </span>
      {hit.line && hit.line !== hit.title ? <span>{hit.line}</span> : null}
    </li>
  );
}

export default function DevelopTraces({ workspaces }: DevPanelProps) {
  const bridge = useBridge();
  const [picked, setPicked] = useState("");
  const [query, setQuery] = useState("");
  const [path, setPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [sources, setSources] = useState<TraceList["sources"] | null>(null);
  const [hits, setHits] = useState<TraceHit[] | null>(null);
  const [open, setOpen] = useState<TraceText | null>(null);
  const [days, setDays] = useState<{ day: string; sessions: number; messages: number }[] | null>(null);
  const [receipts, setReceipts] = useState("");
  const [sure, setSure] = useState(false);
  const ws = workspaces.find((w) => w.id === picked)?.id ?? workspaces[0]?.id ?? "";

  const call = async <T,>(action: DevelopAction, payload: Record<string, unknown> = {}): Promise<T | null> => {
    setBusy(true);
    const r = await bridge.develop.act(action, payload);
    setBusy(false);
    if (r.ok) return r.value as T;
    toast("danger", t("traces.title"), r.error);
    return null;
  };
  const find = async () => {
    const v = await call<TraceList>("tracesList", { query });
    if (!v) return;
    setSources(v.sources);
    setHits(v.hits);
    setOpen(null);
  };
  const byFile = async () => {
    const v = await call<{ hits: TraceHit[] }>("tracesFile", { workspaceId: ws, path: path.trim() });
    if (v) setHits(v.hits);
    setOpen(null);
  };
  const index = async () => {
    const v = await call<{ added: number; left: number; removed: number }>("tracesIndex");
    if (v) toast("info", t("traces.title"), t("traces.indexed", { added: v.added, left: v.left, removed: v.removed }));
    await find();
  };
  const source = async (name: string, on: boolean) => {
    if (!(await call("tracesSource", { source: name, on }))) return;
    await (on ? index() : find());
  };
  const forget = async (payload: { id: string } | { all: true }) => {
    setSure(false);
    if (!(await call("tracesDelete", payload))) return;
    setDays(null);
    setReceipts("");
    await find();
  };

  return (
    <Card title={t("traces.title")} subtitle={t("traces.subtitle")}>
      <div className="stack">
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            void find();
          }}
        >
          <Input aria-label={t("traces.query")} placeholder={t("traces.query")} maxLength={200} value={query} onChange={(e) => setQuery(e.target.value)} />
          <Button size="sm" type="submit" disabled={busy}>
            {t("traces.find")}
          </Button>
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void index()}>
            {t("traces.index")}
          </Button>
        </form>
        {ws ? (
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              void byFile();
            }}
          >
            {workspaces.length > 1 ? (
              <Select aria-label={t("trees.folder")} value={ws} onChange={(e) => setPicked(e.target.value)} options={workspaces.map((w) => ({ value: w.id, label: w.path }))} />
            ) : null}
            <Input aria-label={t("traces.path")} placeholder={t("traces.path")} maxLength={1000} value={path} onChange={(e) => setPath(e.target.value)} />
            <Button size="sm" type="submit" disabled={busy || !path.trim()}>
              {t("traces.byFile")}
            </Button>
          </form>
        ) : null}
        {sources ? (
          <fieldset className="row small" style={{ border: 0, padding: 0, margin: 0 }}>
            <legend>{t("traces.also")}</legend>
            {PROGRAMS.map((p) => (
              <label key={p.source} className="row">
                <input type="checkbox" checked={sources[p.source]} disabled={busy} onChange={(e) => void source(p.source, e.target.checked)} />
                {p.name}
              </label>
            ))}
          </fieldset>
        ) : null}
        {hits && !hits.length ? <p className="small muted">{t("traces.none")}</p> : null}
        {hits?.length ? (
          <ul className="plain-list stack" aria-label={t("traces.title")}>
            {hits.map((h) => (
              <TraceRow key={h.key} hit={h} busy={busy} onRead={() => void call<TraceText>("tracesShow", { id: h.key }).then((v) => v && setOpen(v))} onForget={() => void forget({ id: h.key })} />
            ))}
          </ul>
        ) : null}
        {open ? (
          <div style={{ maxHeight: 320, overflow: "auto", position: "relative" }}>
            <CodeBlock label={open.title || open.key} code={[...open.files, "", open.text].join("\n")} />
            {open.cut ? <p className="small muted">{t("traces.cut")}</p> : null}
          </div>
        ) : null}
        <div className="row">
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void call<{ days: { day: string; sessions: number; messages: number }[] }>("tracesDays").then((v) => v && setDays(v.days))}>
            {t("traces.days")}
          </Button>
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void call<{ text: string }>("tracesExport").then((v) => v && setReceipts(v.text))}>
            {t("traces.export")}
          </Button>
          <Button size="sm" variant={sure ? "danger" : "ghost"} disabled={busy} onClick={() => (sure ? void forget({ all: true }) : setSure(true))}>
            {sure ? t("traces.deleteSure") : t("traces.deleteAll")}
          </Button>
        </div>
        {days ? (
          <ul className="plain-list small" aria-label={t("traces.days")}>
            {days.slice(0, 31).map((d) => (
              <li key={d.day}>{t("traces.day", { day: d.day, sessions: d.sessions, messages: d.messages })}</li>
            ))}
          </ul>
        ) : null}
        {receipts ? (
          <div className="stack">
            <p className="small muted">{t("traces.exportHint")}</p>
            <div style={{ maxHeight: 240, overflow: "auto", position: "relative" }}>
              <CodeBlock label={t("traces.export")} code={receipts} />
            </div>
          </div>
        ) : null}
      </div>
    </Card>
  );
}
