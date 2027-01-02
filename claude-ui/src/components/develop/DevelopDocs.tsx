/**
 * File: claude-ui/src/components/develop/DevelopDocs.tsx
 * Purpose: Develop › Docs & summaries (plan DOC-10/DOC-11, owner request 2026-12-07): the person's view of the native
 *          documenter (claude-rust core/src/docs_kit.rs) for one attached project folder. It shows the project
 *          summary (docs coverage, recent changes, test runs, security log), the roadmap with goals (G-nn) and task
 *          ids, where open tasks can be put on the Develop plan board, and the layout findings; and it runs the
 *          documenter (set up the layout, refresh the docs index, draft the changelog from git, verify project
 *          memory).
 *          "Pack for a model" (NTI-74) runs `nexus pack` on the folder through the app core (`workspace.pack`) and
 *          offers the text to copy or save (same bytes as the command line); Save opens the native "Save as"
 *          dialog through `workspace.pack` with `save` (NTI-PC-7).
 * Inputs: bridge `docs.get` / `docs.act`, `workspace.pack`, the Develop board (to see which roadmap ids are already on the plan),
 *         attached folders (`workspace.list`). Outputs: person actions only.
 * Security: every value renders as React text (no HTML, CWE-79); folder text was cleaned of control/bidi characters
 *           by the core (CWE-117). Only folders the person attached are read; writes need the project's opt-in and
 *           only add files or marked regions (NIST AC-3, AC-6, CM-3). Models never reach these actions.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { DocsAction, DocsRoadmapRow, DocsView } from "../../bridge/docs-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { Badge, Button, Callout, Card, CodeBlock, EmptyState, Skeleton, Switch } from "../ui";
import { ComboInput, FolderInput } from "../pickers";
import { GIT_BASES } from "../../lib/pickers";
import type { DevPanelProps } from "../../views/Develop";

const STATE_TONE = { done: "ok", partial: "warn", open: "info", deferred: "neutral", unmarked: "neutral" } as const;
const SEV_TONE = { error: "danger", warn: "warn", info: "neutral" } as const;
type StateFilter = "notDone" | "all";
/** Title of the chat that holds a model-written overview (DOC-12), so it is always labelled as model text. */
export const MODEL_SUMMARY_TITLE = "Docs · Project summary (model-written)";

export default function DevelopDocs(props: DevPanelProps) {
  const bridge = useBridge();
  const [wsId, setWsId] = useState<string>(props.workspaces[0]?.id ?? "");
  const [view, setView] = useState<DocsView | null>(null);
  const [error, setError] = useState("");
  const [base, setBase] = useState("HEAD~10");
  const [draft, setDraft] = useState("");
  const [filter, setFilter] = useState<StateFilter>("notDone");
  const [busy, setBusy] = useState(false);
  const [attachPath, setAttachPath] = useState("");
  const [packSig, setPackSig] = useState(false);
  const [packXml, setPackXml] = useState(false);
  const [pack, setPack] = useState<{ text: string; files: number; leftOut: number; tokens: number; redactions: number; bytes: number } | null>(null);
  const pj = props.projectId;

  useEffect(() => {
    if (!wsId && props.workspaces[0]) setWsId(props.workspaces[0].id);
  }, [props.workspaces, wsId]);

  const refresh = useCallback(async () => {
    if (!wsId) return;
    const r = await bridge.docs.get(wsId, pj);
    if (r.ok) {
      setView(r);
      setError("");
    } else setError(r.error);
  }, [bridge, wsId, pj]);
  useEffect(() => {
    void refresh();
  }, [refresh]);

  const act = useCallback(
    async (action: DocsAction, payload: Record<string, unknown>, done?: string) => {
      setBusy(true);
      const r = await bridge.docs.act(wsId, pj, action, payload);
      setBusy(false);
      if (!r.ok) {
        toast("danger", "Docs", r.error);
        return null;
      }
      if (done) toast("ok", "Docs", done);
      await refresh();
      return r.value;
    },
    [bridge, wsId, pj, refresh],
  );

  // Roadmap ids already on this project's plan board (title starts with "[ID] ").
  const onPlan = useMemo(() => {
    const s = new Set<string>();
    for (const it of props.board.items) {
      if (it.projectId !== pj) continue;
      const m = /^\[([A-Z][A-Z0-9-]*\d+[a-z]?)\] /.exec(it.title);
      if (m) s.add(m[1]!);
    }
    return s;
  }, [props.board.items, pj]);

  const addToPlan = async (row: DocsRoadmapRow) => {
    const title = `[${row.id}] ${row.text.replace(/^[^|]*\|\s*/, "")}`.slice(0, 200);
    const r = await props.act("itemAdd", { projectId: pj, kind: row.id.startsWith("G-") ? "goal" : "roadmap", title, detail: `From ${row.source}:${row.line} (status: ${row.state}).` });
    if (r.ok) {
      toast("ok", "Plan", `${row.id} is on the plan.`);
      await props.refresh();
    } else toast("danger", "Plan", r.error ?? "Could not add it.");
  };

  if (!props.workspaces.length) {
    return (
      <EmptyState
        icon="folder"
        title="Attach the project's folder"
        action={
          <div className="row">
            <FolderInput aria-label="Folder path" value={attachPath} maxLength={4096} onChange={setAttachPath} placeholder="Full path of the project folder" />
            <Button
              size="sm"
              variant="ghost"
              icon="folder"
              onClick={async () => {
                const r = await bridge.dialog.pickFolder();
                if (!r.cancelled && r.paths[0]) setAttachPath(r.paths[0]);
              }}
            >
              Browse…
            </Button>
            <Button
              size="sm"
              disabled={!attachPath.trim()}
              onClick={async () => {
                // SECURITY: the app asks in a native dialog before the folder is attached (workspace.attach).
                const r = await bridge.workspace.attach(attachPath.trim());
                if (r.ok) await props.refreshWorkspaces();
                else toast("danger", "Folder", r.error);
              }}
            >
              Attach
            </Button>
          </div>
        }
      >
        The documenter reads only folders you attach. NEXUS asks you before it attaches one.
      </EmptyState>
    );
  }

  const s = view?.settings;
  const sum = view?.summary;
  const rows = (view?.roadmap.ids ?? []).filter((r) => filter === "all" || (r.state !== "done" && r.state !== "deferred"));

  return (
    <div className="stack" aria-label="Docs and summaries">
      <div className="row">
        <label className="small muted" htmlFor="docs-folder">
          Folder
        </label>
        <select id="docs-folder" className="input" value={wsId} onChange={(e) => setWsId(e.target.value)} aria-label="Project folder">
          {props.workspaces.map((w) => (
            <option key={w.id} value={w.id}>
              {w.name}
            </option>
          ))}
        </select>
        <Button size="sm" variant="ghost" icon="refresh" onClick={() => void refresh()}>
          Refresh
        </Button>
      </div>

      {error ? <Callout tone="danger" title="Docs">{error}</Callout> : null}
      {!view && !error ? <Skeleton lines={6} /> : null}

      {view && s && sum ? (
        <>
          <Card title="Documenter" subtitle="Off by default. When on, NEXUS may add files to this folder when you press a button below; it never overwrites a page.">
            <div className="row small">
              <Switch label="Documenter on for this project" checked={s.enabled} onChange={(on) => void act("settingsSet", { ...s, enabled: on }, on ? "Documenter on." : "Documenter off.")} />
              <span>Documenter on for this project</span>
              <span style={{ flex: 1 }} />
              <span className="muted">
                docs folder <code>{s.docsDir}</code> · test history <code>{s.historyDir}</code> · summary window {s.summaryDays} days
              </span>
            </div>
          </Card>

          <Card title="Pack for a model" subtitle="The same file as `nexus pack` on the command line: files .gitignore keeps, secret files left out, secret-looking lines redacted. Nothing leaves this computer.">
            <div className="row small">
              <Switch label="Signatures only" checked={packSig} onChange={setPackSig} />
              <span>Signatures only (declarations and doc comments)</span>
              <Switch label="XML instead of Markdown" checked={packXml} onChange={setPackXml} />
              <span>XML</span>
              <span style={{ flex: 1 }} />
              <Button
                size="sm"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  const r = await bridge.workspace.pack(wsId, { signatures: packSig, format: packXml ? "xml" : "md" });
                  setBusy(false);
                  if (r.ok) setPack(r);
                  else toast("danger", "Pack", r.error);
                }}
              >
                Pack
              </Button>
              {pack ? (
                <>
                  <Button size="sm" variant="ghost" onClick={() => void navigator.clipboard?.writeText(pack.text).then(() => toast("ok", "Pack", "Copied."))}>
                    Copy
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={async () => {
                      // NTI-PC-7: the app core packs again (same bytes) and asks where to save in the native "Save
                      // as" dialog; the page never names a path and never writes files itself.
                      const r = await bridge.workspace.savePack(wsId, { signatures: packSig, format: packXml ? "xml" : "md" });
                      if (!r.ok) toast("danger", "Pack", r.error);
                      else if (!r.cancelled) toast("ok", "Pack", `Saved as ${r.saved}.`);
                    }}
                  >
                    Save…
                  </Button>
                </>
              ) : null}
            </div>
            {pack ? (
              <div className="small muted">
                {pack.files} files · {pack.leftOut} left out · {pack.redactions} redactions · about {pack.tokens.toLocaleString()} tokens · {(pack.bytes / 1024).toFixed(0)} KiB
              </div>
            ) : null}
          </Card>

          <Card title={`Summary: ${sum.title}`} subtitle={`${sum.about || "No description in README."} Built from the folder's own files; no model wrote it.`}>
            <div className="stack small">
              <div className="row" aria-label="Docs coverage">
                {(["features", "commands", "configuration", "files", "roadmap"] as const).map((k) => (
                  <Badge key={k} tone="neutral">
                    {String(sum.coverage[k] ?? 0)} {k}
                  </Badge>
                ))}
                <Badge tone="info">{String(sum.coverage.historyRuns ?? 0)} test runs</Badge>
                <Badge tone={sum.coverage.projectMemory ? "ok" : "neutral"}>{sum.coverage.projectMemory ? "project memory copy" : "no project memory copy"}</Badge>
              </div>
              <div aria-label="Recent changes">
                <strong>Changes since {sum.since}</strong>
                {sum.changelog.sections?.length ? (
                  <ul>
                    {sum.changelog.sections.map((c, i) => (
                      <li key={i}>
                        {c.title}{" "}
                        <span className="muted">
                          ({Object.entries(c.items)
                            .map(([k, n]) => `${n} ${k.toLowerCase()}`)
                            .join(", ")}
                          ){c.evidenceLinks ? " · with test evidence" : ""}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="muted">No dated changelog sections in the window.</p>
                )}
              </div>
              <div className="row" aria-label="Test runs">
                <strong>Test runs</strong>
                {Object.entries(view.runs.verdicts ?? {}).map(([k, n]) => (
                  <Badge key={k} tone={k === "pass" ? "ok" : k === "fail" ? "danger" : "warn"}>
                    {n} {k}
                  </Badge>
                ))}
                {!view.runs.present ? <span className="muted">no test history index</span> : null}
              </div>
              {view.runs.latestFailedOrPartial?.length ? (
                <ul aria-label="Latest failed or partial runs">
                  {view.runs.latestFailedOrPartial.slice(0, 5).map((r) => (
                    <li key={r.run}>
                      <Badge tone={r.verdict === "fail" ? "danger" : "warn"}>{r.verdict}</Badge> {r.date.slice(0, 10)} {r.summary}
                    </li>
                  ))}
                </ul>
              ) : null}
              {sum.security.present ? (
                <p>
                  <strong>Security log:</strong> {sum.security.entries} entries, {sum.security.acceptedRisks} accepted risks, {sum.security.drafts} drafts to finish.
                </p>
              ) : null}
              <CodeBlock label="Summary (Markdown)" code={view.summaryMarkdown} />
              {view.modelPrompt ? (
                <div className="row" aria-label="Model-written overview">
                  {/* DOC-12: opt-in. Starts a Develop chat with the fenced summary; the reply is model text, labelled by
                      the chat title, never written into the project. SECURITY: the prompt names the summary as data
                      (OWASP LLM01); nothing is sent until the person presses the button. */}
                  <Button
                    disabled={busy}
                    onClick={() => void props.startThread("chat", MODEL_SUMMARY_TITLE, null, view.modelPrompt)}
                  >
                    Ask a model for an overview
                  </Button>
                  <span className="muted">Opens a chat. The answer is model-written and may be wrong; the summary above is the checked one.</span>
                </div>
              ) : null}
            </div>
          </Card>

          <Card title={`Roadmap: ${view.roadmap.totals.entries ?? 0} entries, ${view.roadmap.donePercent}% done`} subtitle={view.roadmap.index ? `From the Sources table of ${view.roadmap.index}.` : "From every page in the roadmap folder."}>
            <div className="stack small">
              <div className="row" aria-label="Roadmap totals">
                {(["done", "partial", "open", "deferred", "unmarked"] as const).map((k) => (
                  <Badge key={k} tone={STATE_TONE[k]}>
                    {view.roadmap.totals[k] ?? 0} {k}
                  </Badge>
                ))}
              </div>
              {view.roadmap.goals.length ? (
                <div aria-label="Goals">
                  <strong>Goals</strong>
                  <ul>
                    {view.roadmap.goals.map((g) => (
                      <li key={`${g.source}:${g.line}`} className="row">
                        <Badge tone={STATE_TONE[g.state]}>{g.state}</Badge>
                        <span>{g.text}</span>
                        <span style={{ flex: 1 }} />
                        <Button size="sm" variant="ghost" disabled={onPlan.has(g.id)} onClick={() => void addToPlan(g)}>
                          {onPlan.has(g.id) ? "On the plan" : "Add to plan"}
                        </Button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              <div className="row">
                <strong>Tasks with ids</strong>
                <span style={{ flex: 1 }} />
                <Button size="sm" variant={filter === "notDone" ? "primary" : "ghost"} onClick={() => setFilter("notDone")}>
                  Not done
                </Button>
                <Button size="sm" variant={filter === "all" ? "primary" : "ghost"} onClick={() => setFilter("all")}>
                  All
                </Button>
              </div>
              {rows.length ? (
                <ul aria-label="Roadmap tasks">
                  {rows.slice(0, 150).map((r) => (
                    <li key={`${r.source}:${r.line}`} className="row">
                      <Badge tone={STATE_TONE[r.state]}>{r.state}</Badge>
                      <span title={`${r.source}:${r.line}`}>{r.text}</span>
                      <span style={{ flex: 1 }} />
                      <Button size="sm" variant="ghost" disabled={onPlan.has(r.id)} onClick={() => void addToPlan(r)}>
                        {onPlan.has(r.id) ? "On the plan" : "Add to plan"}
                      </Button>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="muted">No task rows with ids match.</p>
              )}
            </div>
          </Card>

          <Card title={`Layout check: ${view.findingCount} finding${view.findingCount === 1 ? "" : "s"}`} subtitle="What is missing or out of date in the docs layout.">
            {view.findings.length ? (
              <ul className="small" aria-label="Findings">
                {view.findings.slice(0, 100).map((f, i) => (
                  <li key={i} className="row">
                    <Badge tone={SEV_TONE[f.severity]}>{f.id}</Badge>
                    <code>
                      {f.path}
                      {f.line ? `:${f.line}` : ""}
                    </code>
                    <span>{f.message}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted small">Nothing to report.</p>
            )}
          </Card>

          <Card title="Run the documenter" subtitle={s.enabled ? "Each button adds files or sections; nothing is overwritten." : "Turn the documenter on above to use these buttons."}>
            <div className="stack small">
              <div className="row">
                <Button size="sm" disabled={!s.enabled || busy} onClick={() => void act("scaffold", { name: sum.title }, "Layout set up (existing files kept).")}>
                  Set up the docs layout
                </Button>
                <Button size="sm" disabled={!s.enabled || busy} onClick={() => void act("index", {}, "Docs index refreshed.")}>
                  Refresh the docs index
                </Button>
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={async () => {
                    const v = await act("memoryVerify", {});
                    // A missing folder is information, not a failure (DEV-11 PC pass note).
                    if (v) toast(v.ok ? "ok" : v.missing ? "info" : "danger", "Project memory", v.ok ? "Verified." : v.missing ? String((v.problems as string[] | undefined)?.[0] ?? "No project-memory folder yet.") : `Problems: ${(v.problems as string[] | undefined)?.slice(0, 3).join("; ") ?? "unknown"}`);
                  }}
                >
                  Verify project memory
                </Button>
              </div>
              <div className="row">
                <ComboInput aria-label="Changes since (git revision)" value={base} maxLength={100} onChange={(e) => setBase(e.target.value)} placeholder="v1.2.0, origin/main or HEAD~10" choices={GIT_BASES} />
                <Button
                  size="sm"
                  disabled={busy || !base.trim()}
                  onClick={async () => {
                    const v = await act("changesPreview", { base: base.trim() });
                    const d = v?.drafts as { changelogSection?: string; securityDraft?: string } | undefined;
                    setDraft(d ? `${d.changelogSection ?? ""}${d.securityDraft ? `\n${d.securityDraft}` : ""}` : "");
                  }}
                >
                  Draft changelog
                </Button>
                <Button size="sm" variant="primary" disabled={!s.enabled || busy || !draft} onClick={async () => (await act("changesWrite", { base: base.trim() }, "Drafts inserted at the top of the logs.")) && setDraft("")}>
                  Insert drafts
                </Button>
              </div>
              {draft ? <CodeBlock label="Draft (preview)" code={draft} /> : null}
            </div>
          </Card>
        </>
      ) : null}
    </div>
  );
}
