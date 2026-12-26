/**
 * File: claude-ui/src/components/develop/DevelopRuns.tsx
 * Purpose: SHP-9: Develop > Plan > "Runs of nexus": the saved terminal sessions of an attached folder. Go back to before
 *          one of the prompts, take that back, or fork the session into a new worktree. The same as `nexus sessions
 *          prompts | rewind | fork`.
 * Inputs: the attached folders. Outputs: person actions rewindRuns / Run / Undo / Draft / Fork (core/src/trees_bridge.rs).
 * Security: only sessions that worked in the attached folder (CWE-639); the dialogs' rules are in RewindFork.tsx. Prompts
 *          are untrusted and render as React text only (CWE-79). A fork starts nothing: the person runs the shown command.
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useCallback, useEffect, useState } from "react";

import type { DevelopAction, RunPrompt, SavedRun } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import type { DevPanelProps } from "../../views/Develop";
import { Button, Card, CodeBlock, fmtRelative } from "../ui";
import { ForkDialog, RewindDialog } from "./RewindFork";

/** One session and its prompts, newest first. */
export function RunRow({ r, busy, onBack, onUndo, onFork }: { r: SavedRun; busy: boolean; onBack: (p: RunPrompt) => void; onUndo: () => void; onFork: () => void }) {
  return (
    <li className="stack small">
      <div className="row">
        <strong>{r.task || t("runs.noTask")}</strong>
        <span className="muted">
          {r.id} · {fmtRelative(r.updated * 1000)}
        </span>
        <span style={{ flex: 1 }} />
        {r.undo ? (
          <Button size="sm" variant="ghost" disabled={busy} onClick={onUndo} aria-label={`${t("runs.undo")}: ${r.id}`}>
            {t("runs.undo")}
          </Button>
        ) : null}
        <Button size="sm" variant="ghost" disabled={busy} onClick={onFork} aria-label={`${t("runs.fork")}: ${r.id}`}>
          {t("runs.fork")}
        </Button>
      </div>
      {r.prompts.length ? (
        <details>
          <summary>{t("runs.prompts", { n: r.prompts.length })}</summary>
          <ul className="plain-list">
            {r.prompts.map((p) => (
              <li key={p.n} className="row">
                <span>
                  {p.n}. {p.text.slice(0, 120) || t("rewind.noPrompt")}
                </span>
                <span style={{ flex: 1 }} />
                <Button size="sm" disabled={busy} onClick={() => onBack(p)} aria-label={`${t("rewind.button")}: ${p.n}`}>
                  {t("rewind.button")}
                </Button>
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </li>
  );
}

export default function DevelopRuns({ workspaces, changeTick }: DevPanelProps) {
  const bridge = useBridge();
  const [runs, setRuns] = useState<SavedRun[]>([]);
  const [busy, setBusy] = useState(false);
  const [back, setBack] = useState<{ id: string; p: RunPrompt; gone: number } | null>(null);
  const [fork, setFork] = useState<{ id: string; draft: string } | null>(null);
  const [next, setNext] = useState("");
  const ws = workspaces[0]?.id ?? "";

  const load = useCallback(async () => {
    if (!ws) return setRuns([]);
    const r = await bridge.develop.act("rewindRuns", { workspaceId: ws });
    setRuns(r.ok ? (r.value as { runs: SavedRun[] }).runs : []);
  }, [bridge, ws]);
  useEffect(() => {
    void load();
  }, [load, changeTick]);

  const call = async <T,>(action: DevelopAction, payload: Record<string, unknown>): Promise<T | null> => {
    setBusy(true);
    const r = await bridge.develop.act(action, { workspaceId: ws, ...payload });
    setBusy(false);
    if (!r.ok && !r.declined) toast("danger", t("runs.title"), r.error);
    if (r.ok) await load();
    return r.ok ? (r.value as T) : null;
  };
  const goBack = async (id: string, before: number, words: string | null) => {
    if (await call("rewindRun", { id, before, ...(words === null ? {} : { words }) })) {
      setBack(null);
      setNext(`nexus --resume ${id} "PROMPT"`);
    }
  };
  const makeFork = async (id: string, name: string, excerpt: string) => {
    const f = await call<{ session: string }>("rewindFork", { id, name, excerpt });
    if (f) {
      setFork(null);
      setNext(`nexus --resume ${f.session} "PROMPT"`);
    }
  };

  // Nothing to show for people who do not use the terminal program.
  if (!runs.length) return null;
  return (
    <Card title={t("runs.title")} subtitle={t("runs.subtitle")}>
      <div className="stack">
        {next ? <CodeBlock label={t("runs.next")} code={next} /> : null}
        <ul className="plain-list stack">
          {runs.map((r) => (
            <RunRow
              key={r.id}
              r={r}
              busy={busy}
              onBack={(p) => setBack({ id: r.id, p, gone: r.prompts.filter((x) => x.n >= p.n).length })}
              onUndo={() => void call("rewindUndo", { id: r.id })}
              onFork={async () => {
                const d = await call<{ text: string }>("rewindDraft", { id: r.id });
                if (d) setFork({ id: r.id, draft: d.text });
              }}
            />
          ))}
        </ul>
        {back ? (
          <RewindDialog
            prompt={back.p.text}
            gone={t("rewind.gonePrompts", { n: back.gone })}
            checkpoint={back.p.checkpoint}
            busy={busy}
            onRewind={(w) => void goBack(back.id, back.p.n, w)}
            onClose={() => setBack(null)}
          />
        ) : null}
        {fork ? <ForkDialog key={fork.id} draft={fork.draft} busy={busy} onFork={(n, x) => void makeFork(fork.id, n, x)} onClose={() => setFork(null)} /> : null}
      </div>
    </Card>
  );
}
