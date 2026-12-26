/**
 * File: claude-ui/src/components/develop/DevelopWorktrees.tsx
 * Purpose: SHP-3: Develop > Plan > "Agent worktrees". Gives an agent a checkout of its own on its own branch, shows what
 *          removing it would delete, and removes it. The same worktrees as `nexus worktree`.
 * Inputs: the attached folders and the board's threads. Outputs: person actions worktreeList / New / Report / Remove
 *          (claude-rust core/src/trees_bridge.rs), and `workspace.attach` for "Attach".
 * Security: Remove is offered only below a report; the shell compares the report's token, shows the report again in a
 *          native dialog and refuses when anything changed (CWE-367). File names, branches and commit titles are
 *          untrusted and render as React text only (CWE-79). A model cannot use these actions (NIST AC-6).
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useCallback, useEffect, useState } from "react";

import type { AgentWorktree, DevelopAction, WorktreeReport } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { attachedAs } from "../../lib/threadFolder";
import { t } from "../../strings/en";
import type { DevPanelProps } from "../../views/Develop";
import { Badge, Button, Card, CodeBlock, Input, Select } from "../ui";
import { someNames } from "./DevelopCheckpoints";

const stateText = (s: AgentWorktree["state"]): string => (s === "missing" ? t("worktrees.missing") : s === "damaged" ? t("worktrees.damaged") : t("worktrees.leftover"));

/** What would be lost, and the button that asks for it. */
export function ReportView({ r, busy, onRemove }: { r: WorktreeReport; busy: boolean; onRemove: (deleteBranch: boolean) => void }) {
  const [drop, setDrop] = useState(false);
  const lines = [
    r.uncommitted.count ? t("worktrees.uncommitted", { n: r.uncommitted.count, files: someNames(r.uncommitted) }) : "",
    r.ignored.count ? t("worktrees.ignored", { n: r.ignored.count, files: someNames(r.ignored) }) : "",
    r.detached.count ? t("worktrees.detached", { n: r.detached.count, files: someNames(r.detached) }) : "",
  ].filter(Boolean);
  return (
    <div className="stack small" role="status">
      {lines.length ? lines.map((l) => <span key={l} className="danger-text">{l}</span>) : <span>{t("worktrees.clean")}</span>}
      {r.onlyHere.count ? (
        <>
          <span>{t("worktrees.onlyHere", { n: r.onlyHere.count, branch: r.worktree.branch, files: someNames(r.onlyHere) })}</span>
          <CodeBlock label={t("worktrees.merge")} code={`git merge ${r.worktree.branch}`} />
        </>
      ) : null}
      <label className="row">
        <input type="checkbox" checked={drop} onChange={(e) => setDrop(e.target.checked)} />
        {t("worktrees.dropBranch", { branch: r.worktree.branch })}
      </label>
      <div className="row">
        <Button size="sm" variant="danger" busy={busy} onClick={() => onRemove(drop)}>
          {t("worktrees.remove")}
        </Button>
      </div>
    </div>
  );
}

export default function DevelopWorktrees({ board, projectId, workspaces, refreshWorkspaces, changeTick }: DevPanelProps) {
  const bridge = useBridge();
  const [picked, setPicked] = useState("");
  const [trees, setTrees] = useState<AgentWorktree[] | null>(null);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [thread, setThread] = useState("");
  const [report, setReport] = useState<WorktreeReport | null>(null);
  const [busy, setBusy] = useState(false);
  const ws = workspaces.find((w) => w.id === picked)?.id ?? workspaces[0]?.id ?? "";
  const threads = board.threads.filter((x) => x.projectId === projectId);
  const title = (id: string) => board.threads.find((x) => x.id === id)?.title ?? id;

  const load = useCallback(async () => {
    if (!ws) return;
    const r = await bridge.develop.act("worktreeList", { workspaceId: ws });
    setTrees(r.ok ? (r.value as { worktrees: AgentWorktree[] }).worktrees : null);
    setError(r.ok ? "" : r.error);
  }, [bridge, ws]);
  useEffect(() => {
    setReport(null);
    void load();
  }, [load, changeTick]);

  const call = async <T,>(action: DevelopAction, payload: Record<string, unknown>): Promise<T | null> => {
    setBusy(true);
    const r = await bridge.develop.act(action, { workspaceId: ws, ...payload });
    setBusy(false);
    if (r.ok) return r.value as T;
    if (!r.declined) toast("danger", t("worktrees.title"), r.error);
    return null;
  };
  const make = async () => {
    if (await call("worktreeNew", { name, threadId: thread })) {
      setName("");
      setThread("");
    }
    await load();
  };
  const look = async (id: string) => setReport(await call<WorktreeReport>("worktreeReport", { id }));
  const remove = async (r: WorktreeReport, deleteBranch: boolean) => {
    const done = await call("worktreeRemove", { id: r.worktree.id, token: r.token, deleteBranch });
    if (done) {
      setReport(null);
      toast("ok", t("worktrees.title"), t("worktrees.removed"));
      await refreshWorkspaces();
      await load();
    }
  };
  const attach = async (w: AgentWorktree) => {
    const r = await bridge.workspace.attach(w.folder);
    if (!r.ok && !r.declined) toast("danger", t("worktrees.title"), r.error);
    await refreshWorkspaces();
  };

  return (
    <Card title={t("worktrees.title")} subtitle={t("worktrees.subtitle")}>
      <div className="stack">
        {workspaces.length > 1 ? (
          <Select aria-label={t("trees.folder")} value={ws} onChange={(e) => setPicked(e.target.value)} options={workspaces.map((w) => ({ value: w.id, label: w.path }))} />
        ) : null}
        {ws ? null : <p className="small muted">{t("trees.attachFirst")}</p>}
        {error ? <p className="small danger-text">{error}</p> : null}
        {trees ? (
          <>
            <div className="row">
              <Input aria-label={t("worktrees.name")} placeholder={t("worktrees.name")} maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
              <Select aria-label={t("worktrees.owner")} value={thread} onChange={(e) => setThread(e.target.value)} options={[{ value: "", label: t("worktrees.noOwner") }, ...threads.map((x) => ({ value: x.id, label: x.title }))]} />
              <Button size="sm" busy={busy} disabled={!name.trim()} onClick={() => void make()}>
                {t("worktrees.new")}
              </Button>
            </div>
            {trees.length ? null : <p className="small muted">{t("worktrees.none")}</p>}
            <ul className="plain-list stack">
              {trees.map((w) => (
                <li key={w.id} className="stack small">
                  <div className="row">
                    {w.state === "ready" ? null : <Badge tone="warn">{stateText(w.state)}</Badge>}
                    <strong>{w.agent}</strong>
                    <span className="muted">
                      {w.branch}
                      {w.thread ? ` · ${t("worktrees.ownedBy", { thread: title(w.thread) })}` : ""}
                    </span>
                    <span style={{ flex: 1 }} />
                    {w.state === "ready" ? (
                      <Button size="sm" variant="ghost" disabled={busy || !!attachedAs(w.folder, workspaces)} onClick={() => void attach(w)} aria-label={`${t("worktrees.attach")}: ${w.agent}`}>
                        {attachedAs(w.folder, workspaces) ? t("worktrees.attached") : t("worktrees.attach")}
                      </Button>
                    ) : null}
                    <Button size="sm" disabled={busy || w.state === "damaged"} onClick={() => void look(w.id)} aria-label={`${t("worktrees.finish")}: ${w.agent}`}>
                      {t("worktrees.finish")}
                    </Button>
                  </div>
                  <code>{w.folder}</code>
                  {report?.worktree.id === w.id ? <ReportView r={report} busy={busy} onRemove={(d) => void remove(report, d)} /> : null}
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </div>
    </Card>
  );
}
