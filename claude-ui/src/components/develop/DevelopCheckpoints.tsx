/**
 * File: claude-ui/src/components/develop/DevelopCheckpoints.tsx
 * Purpose: SHP-2: Develop > Plan > "Checkpoints". Saves the files of an attached git checkout by hand or around every
 *          agent turn, shows what changed since, and puts the files back. The same checkpoints as `nexus checkpoint`.
 * Inputs: the attached folders, `changeTick`. Outputs: person actions checkpointList / Take / Diff / Restore / Auto
 *          (claude-rust core/src/trees_bridge.rs).
 * Security: the shell asks in a native dialog before a restore and before it saves a file whose name looks like a
 *          secret; this page cannot answer it. Labels, file names and patches are untrusted and render as React text
 *          only (CWE-79). A model cannot use these actions (NIST AC-6).
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 */
import { useCallback, useEffect, useState } from "react";

import type { Checkpoint, CheckpointList, CheckpointRestored, DevelopAction } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import type { DevPanelProps } from "../../views/Develop";
import { Button, Card, CodeBlock, fmtRelative, Input, Select } from "../ui";

/** "a, b and 3 more". Pure. */
export const someNames = (n: { count: number; names: string[] }): string =>
  n.count > n.names.length ? t("trees.andMore", { names: n.names.join(", "), n: n.count - n.names.length }) : n.names.join(", ");

/** One checkpoint. */
export function CheckpointRow({ c, busy, onDiff, onRestore }: { c: Checkpoint; busy: boolean; onDiff: () => void; onRestore: () => void }) {
  const name = c.label || t("checkpoints.noLabel");
  return (
    <li className="stack small">
      <div className="row">
        <strong>{name}</strong>
        <span className="muted">
          {fmtRelative(c.createdMs)} · {c.head.slice(0, 10)}
          {c.by === "ide" ? ` · ${t("checkpoints.fromIde")}` : ""}
        </span>
        <span style={{ flex: 1 }} />
        <Button size="sm" variant="ghost" disabled={busy} onClick={onDiff} aria-label={`${t("checkpoints.diff")}: ${name}`}>
          {t("checkpoints.diff")}
        </Button>
        <Button size="sm" disabled={busy} onClick={onRestore} aria-label={`${t("checkpoints.restore")}: ${name}`}>
          {t("checkpoints.restore")}
        </Button>
      </div>
      {c.skipped.count ? <span className="muted">{t("checkpoints.skipped", { files: someNames(c.skipped) })}</span> : null}
    </li>
  );
}

export default function DevelopCheckpoints({ workspaces, changeTick }: DevPanelProps) {
  const bridge = useBridge();
  const [picked, setPicked] = useState("");
  const [data, setData] = useState<CheckpointList | null>(null);
  const [error, setError] = useState("");
  const [label, setLabel] = useState("");
  const [include, setInclude] = useState<string[]>([]);
  const [patch, setPatch] = useState<{ id: string; text: string; cut: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const ws = workspaces.find((w) => w.id === picked)?.id ?? workspaces[0]?.id ?? "";

  const load = useCallback(async () => {
    if (!ws) return;
    const r = await bridge.develop.act("checkpointList", { workspaceId: ws });
    setData(r.ok ? (r.value as CheckpointList) : null);
    setError(r.ok ? "" : r.error);
  }, [bridge, ws]);
  useEffect(() => {
    setData(null);
    setPatch(null);
    setInclude([]);
  }, [ws]);
  useEffect(() => {
    void load();
  }, [load, changeTick]);

  const call = async <T,>(action: DevelopAction, payload: Record<string, unknown>): Promise<T | null> => {
    setBusy(true);
    const r = await bridge.develop.act(action, { workspaceId: ws, ...payload });
    setBusy(false);
    if (r.ok) return r.value as T;
    if (!r.declined) toast("danger", t("checkpoints.title"), r.error);
    return null;
  };
  const take = async () => {
    if (await call("checkpointTake", { label, include })) {
      setLabel("");
      setInclude([]);
    }
    await load();
  };
  const restore = async (c: Checkpoint) => {
    const r = await call<CheckpointRestored>("checkpointRestore", { id: c.id });
    if (r) {
      toast("ok", t("checkpoints.title"), t("checkpoints.restored", { written: r.written, removed: r.removed }));
      if (r.left.count) toast("info", t("checkpoints.title"), t("checkpoints.left", { files: someNames(r.left) }));
    }
    await load();
  };

  return (
    <Card title={t("checkpoints.title")} subtitle={t("checkpoints.subtitle")}>
      <div className="stack">
        {workspaces.length > 1 ? (
          <Select aria-label={t("trees.folder")} value={ws} onChange={(e) => setPicked(e.target.value)} options={workspaces.map((w) => ({ value: w.id, label: w.path }))} />
        ) : null}
        {ws ? null : <p className="small muted">{t("trees.attachFirst")}</p>}
        {error ? <p className="small danger-text">{error}</p> : null}
        {data ? (
          <>
            <label className="row small">
              <input
                type="checkbox"
                checked={data.auto}
                disabled={busy}
                onChange={async (e) => {
                  await call("checkpointAuto", { on: e.target.checked });
                  await load();
                }}
              />
              {t("checkpoints.auto")}
            </label>
            <div className="row">
              <Input aria-label={t("checkpoints.label")} placeholder={t("checkpoints.label")} maxLength={200} value={label} onChange={(e) => setLabel(e.target.value)} />
              <Button size="sm" busy={busy} onClick={() => void take()}>
                {t("checkpoints.take")}
              </Button>
            </div>
            {data.secrets.length ? (
              <fieldset className="stack small">
                <legend>{t("checkpoints.secrets")}</legend>
                {data.secrets.map((s) => (
                  <label key={s} className="row">
                    <input type="checkbox" checked={include.includes(s)} onChange={(e) => setInclude((l) => (e.target.checked ? [...l, s] : l.filter((x) => x !== s)))} />
                    {s}
                  </label>
                ))}
              </fieldset>
            ) : null}
            {data.checkpoints.length ? (
              <ul className="plain-list stack" aria-label={t("checkpoints.list", { branch: data.branch })}>
                {data.checkpoints.map((c) => (
                  <CheckpointRow
                    key={c.id}
                    c={c}
                    busy={busy}
                    onDiff={async () => {
                      const d = await call<{ text: string; cut: boolean }>("checkpointDiff", { id: c.id });
                      if (d) setPatch({ id: c.id, ...d });
                    }}
                    onRestore={() => void restore(c)}
                  />
                ))}
              </ul>
            ) : (
              <p className="small muted">{t("checkpoints.none", { branch: data.branch })}</p>
            )}
            {patch ? (
              <div className="stack small" role="status">
                <span>{patch.text ? (patch.cut ? t("checkpoints.patchCut") : t("checkpoints.patch")) : t("checkpoints.same")}</span>
                {patch.text ? (
                  <div style={{ maxHeight: 400, overflow: "auto", position: "relative" }}>
                    <CodeBlock label={t("checkpoints.patchLabel")} code={patch.text} />
                  </div>
                ) : null}
              </div>
            ) : null}
          </>
        ) : null}
      </div>
    </Card>
  );
}
