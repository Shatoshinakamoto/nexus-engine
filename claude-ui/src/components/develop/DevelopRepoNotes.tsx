/**
 * File: claude-ui/src/components/develop/DevelopRepoNotes.tsx
 * Purpose: SHP-5: Develop > Plan > "Repository notes". Short Markdown notes about an attached repository, shared by its
 *          worktrees: read, write, search, switch them on for agents, see what a message would take along, and accept or
 *          decline what agents propose. The same notes as `nexus memory`.
 * Inputs: the attached folders, `changeTick`. Outputs: the `notes...` actions (claude-rust core/src/mind_bridge.rs).
 * Security: a proposal is a model's text; it is shown in full before the person can accept it, and accepting names the
 *          proposal that was shown (OWASP LLM06, CWE-367). Notes, names and proposals render as React text only (CWE-79).
 *          Off for agents until the person switches it on.
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useCallback, useEffect, useState } from "react";

import type { DevelopAction, RepoNoteProposal, RepoNotes, RepoNotesBlock } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import type { DevPanelProps } from "../../views/Develop";
import { Button, Card, CodeBlock, Input, Select, TextArea } from "../ui";

/** One proposal with its whole text. */
export function ProposalRow({ p, busy, onAccept, onReject }: { p: RepoNoteProposal; busy: boolean; onAccept: () => void; onReject: () => void }) {
  return (
    <li className="stack small">
      <div className="row">
        <strong>{p.name}</strong>
        <span className="muted">{p.base ? t("repoNotes.replaces") : t("repoNotes.isNew")}</span>
        <span style={{ flex: 1 }} />
        <Button size="sm" disabled={busy} onClick={onAccept} aria-label={`${t("repoNotes.accept")}: ${p.name}`}>
          {t("repoNotes.accept")}
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={onReject} aria-label={`${t("repoNotes.reject")}: ${p.name}`}>
          {t("repoNotes.reject")}
        </Button>
      </div>
      <div style={{ maxHeight: 240, overflow: "auto", position: "relative" }}>
        <CodeBlock label={p.name} code={p.text} />
      </div>
    </li>
  );
}

export default function DevelopRepoNotes({ workspaces, changeTick }: DevPanelProps) {
  const bridge = useBridge();
  const [picked, setPicked] = useState("");
  const [data, setData] = useState<RepoNotes | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<{ name: string; text: string; version: string } | null>(null);
  const [sure, setSure] = useState(false);
  const [limits, setLimits] = useState({ index: "", recall: "" });
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<{ name: string; line: string }[] | null>(null);
  const [message, setMessage] = useState("");
  const [block, setBlock] = useState<RepoNotesBlock | null>(null);
  const ws = workspaces.find((w) => w.id === picked)?.id ?? workspaces[0]?.id ?? "";

  const load = useCallback(async () => {
    if (!ws) return;
    const r = await bridge.develop.act("notesList", { workspaceId: ws });
    const v = r.ok ? (r.value as RepoNotes) : null;
    setData(v);
    setError(r.ok ? "" : r.error);
    if (v) setLimits({ index: String(v.settings.indexChars), recall: String(v.settings.recallChars) });
  }, [bridge, ws]);
  useEffect(() => {
    setData(null);
    setOpen(null);
    setHits(null);
    setBlock(null);
  }, [ws]);
  useEffect(() => {
    void load();
  }, [load, changeTick]);

  const call = async <T,>(action: DevelopAction, payload: Record<string, unknown>): Promise<T | null> => {
    setBusy(true);
    const r = await bridge.develop.act(action, { workspaceId: ws, ...payload });
    setBusy(false);
    if (r.ok) return r.value as T;
    toast("danger", t("repoNotes.title"), r.error);
    return null;
  };
  /** Runs a change and reads the list again. */
  const change = async (action: DevelopAction, payload: Record<string, unknown>): Promise<boolean> => {
    const ok = (await call(action, payload)) !== null;
    await load();
    return ok;
  };
  const show = async (name: string) => {
    setSure(false);
    const n = await call<{ name: string; text: string; version: string }>("notesRead", { name });
    if (n) setOpen(n);
  };
  const use = (on: boolean) => change("notesSettings", { on, indexChars: Number(limits.index), recallChars: Number(limits.recall) });

  return (
    <Card title={t("repoNotes.title")} subtitle={t("repoNotes.subtitle")}>
      <div className="stack">
        {workspaces.length > 1 ? (
          <Select aria-label={t("trees.folder")} value={ws} onChange={(e) => setPicked(e.target.value)} options={workspaces.map((w) => ({ value: w.id, label: w.path }))} />
        ) : null}
        {ws ? null : <p className="small muted">{t("trees.attachFirst")}</p>}
        {error ? <p className="small danger-text">{error}</p> : null}
        {data ? (
          <>
            <label className="row small">
              <input type="checkbox" checked={data.settings.on} disabled={busy} onChange={(e) => void use(e.target.checked)} />
              {t("repoNotes.on")}
            </label>
            <p className="small muted">{t("repoNotes.onHint")}</p>
            <div className="row small">
              <label>
                {t("repoNotes.index")} <Input type="number" min={0} max={20_000} value={limits.index} onChange={(e) => setLimits({ ...limits, index: e.target.value })} />
              </label>
              <label>
                {t("repoNotes.recall")} <Input type="number" min={0} max={20_000} value={limits.recall} onChange={(e) => setLimits({ ...limits, recall: e.target.value })} />
              </label>
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void use(data.settings.on)}>
                {t("repoNotes.setLimits")}
              </Button>
            </div>
            {data.proposals.length ? (
              <div className="stack small">
                <span>{t("repoNotes.waiting")}</span>
                <ul className="plain-list stack">
                  {data.proposals.map((p) => (
                    <ProposalRow key={p.id} p={p} busy={busy} onAccept={() => void change("notesAccept", { id: p.id })} onReject={() => void change("notesReject", { id: p.id })} />
                  ))}
                </ul>
              </div>
            ) : null}
            {data.notes.length ? (
              <ul className="plain-list stack small" aria-label={t("repoNotes.title")}>
                {data.notes.map((n) => (
                  <li key={n.name} className="row">
                    <strong>{n.name}</strong>
                    <span className="muted">{n.title}</span>
                    <span style={{ flex: 1 }} />
                    <Button size="sm" variant="ghost" disabled={busy} onClick={() => void show(n.name)} aria-label={`${t("repoNotes.open")}: ${n.name}`}>
                      {t("repoNotes.open")}
                    </Button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="small muted">{t("repoNotes.none")}</p>
            )}
            {open ? (
              <div className="stack small">
                <Input aria-label={t("repoNotes.name")} placeholder={t("repoNotes.name")} maxLength={67} readOnly={!!open.version} value={open.name} onChange={(e) => setOpen({ ...open, name: e.target.value })} />
                <TextArea aria-label={t("repoNotes.text")} placeholder={t("repoNotes.text")} rows={10} value={open.text} onChange={(e) => setOpen({ ...open, text: e.target.value })} />
                <div className="row">
                  <Button
                    size="sm"
                    busy={busy}
                    onClick={async () => {
                      if (await change("notesSave", { name: open.name.trim(), text: open.text, base: open.version })) setOpen(null);
                    }}
                  >
                    {t("repoNotes.save")}
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setOpen(null)}>
                    {t("repoNotes.close")}
                  </Button>
                  {open.version ? (
                    <Button
                      size="sm"
                      variant={sure ? "danger" : "ghost"}
                      disabled={busy}
                      onClick={async () => {
                        if (!sure) setSure(true);
                        else if (await change("notesDelete", { name: open.name, base: open.version })) setOpen(null);
                      }}
                    >
                      {sure ? t("repoNotes.deleteSure") : t("repoNotes.delete")}
                    </Button>
                  ) : null}
                </div>
              </div>
            ) : (
              <Button
                size="sm"
                onClick={() => {
                  setSure(false);
                  setOpen({ name: data.notes.length ? "" : "MEMORY.md", text: "", version: "" });
                }}
              >
                {t("repoNotes.new")}
              </Button>
            )}
            <form
              className="row"
              onSubmit={async (e) => {
                e.preventDefault();
                const r = await call<{ hits: { name: string; line: string }[] }>("notesSearch", { query });
                if (r) setHits(r.hits);
              }}
            >
              <Input aria-label={t("repoNotes.search")} placeholder={t("repoNotes.search")} maxLength={400} value={query} onChange={(e) => setQuery(e.target.value)} />
              <Button size="sm" variant="ghost" type="submit" disabled={busy || !query.trim()}>
                {t("repoNotes.previewGo")}
              </Button>
            </form>
            {hits ? (
              <div className="small" role="status">
                {hits.length ? hits.map((h) => <div key={h.name}>{`${h.name}: ${h.line}`}</div>) : t("repoNotes.noHits")}
              </div>
            ) : null}
            <form
              className="row"
              onSubmit={async (e) => {
                e.preventDefault();
                setBlock(await call<RepoNotesBlock>("notesPreview", { message }));
              }}
            >
              <Input aria-label={t("repoNotes.preview")} placeholder={t("repoNotes.preview")} maxLength={2000} value={message} onChange={(e) => setMessage(e.target.value)} />
              <Button size="sm" variant="ghost" type="submit" disabled={busy}>
                {t("repoNotes.previewGo")}
              </Button>
            </form>
            {block ? (
              <div className="stack small" role="status">
                <span>{block.text ? t("repoNotes.previewCount", { index: block.indexChars, recall: block.recallChars }) : t("repoNotes.previewNone")}</span>
                {block.text ? (
                  <div style={{ maxHeight: 300, overflow: "auto", position: "relative" }}>
                    <CodeBlock label={t("repoNotes.previewLabel")} code={block.text} />
                  </div>
                ) : null}
              </div>
            ) : null}
            <span className="small muted">{t("repoNotes.folder", { folder: data.folder })}</span>
          </>
        ) : null}
      </div>
    </Card>
  );
}
