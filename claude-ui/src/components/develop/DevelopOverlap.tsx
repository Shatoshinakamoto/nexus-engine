/**
 * File: claude-ui/src/components/develop/DevelopOverlap.tsx
 * Purpose: SHP-4: Develop > Plan > "Plans of agents". Shows who plans to change what in the repository of an attached
 *          folder, where two plans meet, and which staged files somebody else plans to change. The person can announce
 *          a path too. The same plans as `nexus-develop overlap`.
 * Inputs: the attached folders and the board's threads. Outputs: person actions overlapReport / Announce / Withdraw /
 *          Clear (claude-rust core/src/trees_bridge.rs).
 * Security: a hint only; nothing here allows or stops a change. Paths, symbols and folders are untrusted and render as
 *          React text (CWE-79). A model cannot use these actions (NIST AC-6).
 * Attribution: idea after Sheprd's pods (Apache-2.0, CREDITS.md); no code copied.
 */
import { useCallback, useEffect, useState } from "react";

import type { DevelopAction, OverlapHit, OverlapReport } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import type { DevPanelProps } from "../../views/Develop";
import { Button, Callout, Card, Input, Select } from "../ui";

/** The last folder of a path. Pure. */
const short = (p: string): string => p.split(/[\\/]/).filter(Boolean).pop() ?? p;
const pathText = (p: string): string => p || t("overlap.whole");

/** Each pair once; the store lists it from both sides. Pure. */
export const oncePerPair = (hits: OverlapHit[]): OverlapHit[] => hits.filter((h) => `${h.holder}\0${h.tree}` < `${h.other}\0${h.otherTree}`);

/** The lines of overlaps. `name` turns a holder into words. */
export function Hits({ hits, name }: { hits: OverlapHit[]; name: (holder: string) => string }) {
  return (
    <ul className="plain-list small">
      {hits.map((h, i) => (
        <li key={i}>
          {h.holder
            ? t("overlap.hit", { a: name(h.holder), path: pathText(h.path), b: name(h.other), other: pathText(h.otherPath), folder: short(h.otherTree) })
            : t("overlap.stagedHit", { path: h.path, b: name(h.other), other: pathText(h.otherPath), folder: short(h.otherTree) })}
          {h.symbol ? ` (${h.symbol})` : ""}
        </li>
      ))}
    </ul>
  );
}

export default function DevelopOverlap({ board, workspaces, changeTick }: DevPanelProps) {
  const bridge = useBridge();
  const [picked, setPicked] = useState("");
  const [data, setData] = useState<OverlapReport | null>(null);
  const [error, setError] = useState("");
  const [path, setPath] = useState("");
  const [symbol, setSymbol] = useState("");
  const [busy, setBusy] = useState(false);
  const ws = workspaces.find((w) => w.id === picked)?.id ?? workspaces[0]?.id ?? "";
  const name = (h: string) => (h === "person" ? t("overlap.you") : h === "nexus" ? t("overlap.run") : (board.threads.find((x) => x.id === h)?.title ?? h));

  const load = useCallback(async () => {
    if (!ws) return;
    const r = await bridge.develop.act("overlapReport", { workspaceId: ws });
    setData(r.ok ? (r.value as OverlapReport) : null);
    setError(r.ok ? "" : r.error);
  }, [bridge, ws]);
  useEffect(() => {
    void load();
  }, [load, changeTick]);

  const call = async (action: DevelopAction, payload: Record<string, unknown>): Promise<boolean> => {
    setBusy(true);
    const r = await bridge.develop.act(action, { workspaceId: ws, ...payload });
    setBusy(false);
    if (!r.ok) toast("danger", t("overlap.title"), r.error);
    await load();
    return r.ok;
  };
  const met = data ? oncePerPair(data.hits) : [];

  return (
    <Card title={t("overlap.title")} subtitle={t("overlap.subtitle")}>
      <div className="stack">
        {workspaces.length > 1 ? (
          <Select aria-label={t("trees.folder")} value={ws} onChange={(e) => setPicked(e.target.value)} options={workspaces.map((w) => ({ value: w.id, label: w.path }))} />
        ) : null}
        {ws ? null : <p className="small muted">{t("trees.attachFirst")}</p>}
        {error ? <p className="small danger-text">{error}</p> : null}
        {data ? (
          <>
            {data.staged.length ? (
              <Callout tone="warn" title={t("overlap.staged")}>
                <Hits hits={data.staged} name={name} />
              </Callout>
            ) : null}
            {met.length ? (
              <Callout tone="info" title={t("overlap.met")}>
                <Hits hits={met} name={name} />
              </Callout>
            ) : null}
            <div className="row">
              <Input aria-label={t("overlap.path")} placeholder={t("overlap.path")} value={path} onChange={(e) => setPath(e.target.value)} />
              <Input aria-label={t("overlap.symbol")} placeholder={t("overlap.symbol")} maxLength={120} value={symbol} onChange={(e) => setSymbol(e.target.value)} />
              <Button
                size="sm"
                disabled={busy || !path.trim()}
                onClick={async () => {
                  if (await call("overlapAnnounce", { path: path.trim(), symbol: symbol.trim() })) {
                    setPath("");
                    setSymbol("");
                  }
                }}
              >
                {t("overlap.announce")}
              </Button>
              <Button size="sm" variant="ghost" busy={busy} onClick={() => void load()}>
                {t("overlap.refresh")}
              </Button>
            </div>
            {data.announcers.length ? null : <p className="small muted">{t("overlap.none")}</p>}
            <ul className="plain-list stack">
              {data.announcers.map((a) => {
                const mine = a.holder === "person" && a.tree === data.tree;
                return (
                  <li key={a.key} className="small">
                    <div className="row">
                      <strong>{name(a.holder)}</strong>
                      <span className="muted">{short(a.tree)}</span>
                      <span style={{ flex: 1 }} />
                      <Button size="sm" variant="ghost" disabled={busy} onClick={() => void (mine ? call("overlapWithdraw", {}) : call("overlapClear", { key: a.key }))} aria-label={`${mine ? t("overlap.withdraw") : t("overlap.drop")}: ${name(a.holder)}`}>
                        {mine ? t("overlap.withdraw") : t("overlap.drop")}
                      </Button>
                    </div>
                    <div>{a.plans.map((p) => pathText(p.path) + (p.symbol ? ` (${p.symbol})` : "")).join(", ")}</div>
                  </li>
                );
              })}
            </ul>
          </>
        ) : null}
      </div>
    </Card>
  );
}
