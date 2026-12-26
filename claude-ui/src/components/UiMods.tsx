/**
 * File: claude-ui/src/components/UiMods.tsx
 * Purpose: SHP-21: what a UI mod looks like: its items in the status bar, the body of its side panels, and the card in
 *          Develop › Settings where the person switches mods on and off.
 * Inputs: the mods in the store (lib/uiMods.ts). Outputs: opens a catalog command; `develop.act uiModsSet`.
 * Security: every text renders as text in the app's own elements, no HTML, link or style of the mod (CWE-79). Each button
 *          names its mod and the real command in its tooltip, and the form shows the real title again (CWE-451). Switching
 *          on is asked in a native dialog by the shell and bound to the hash (NIST CM-5).
 */

import { useState } from "react";
import type { ModBlock, UiModRow, UiModsList } from "../bridge/ui-mods-types";
import { useBridge } from "../lib/bridge-context";
import { findCommand } from "../lib/commandCatalog";
import { openCommand, setState, useApp } from "../lib/store";
import { modStatus, readMods } from "../lib/uiMods";
import { t } from "../strings/en";
import TestRailPanel from "./develop/TestRailPanel";
import { Badge, Button, Callout, Card, Switch } from "./ui";

const tip = (command: string, from: string): string => t("mods.opens", { command: findCommand(command)?.title ?? command, mod: from });

/** The items of all mods that are on; exported for tests. */
export function ModStatusItems({ list, waiting, running }: { list: UiModsList | null; waiting: number; running: number }) {
  return (
    <>
      {modStatus(list).map((s) => {
        const text = s.show ? `${s.text}: ${s.show === "waiting" ? waiting : running}` : s.text;
        return s.command ? (
          <button key={s.key} type="button" className="linklike" title={tip(s.command, s.from)} onClick={() => openCommand(s.command!, s.with)}>
            {text}
          </button>
        ) : (
          <span key={s.key} title={t("mods.from", { mod: s.from })}>
            {text}
          </span>
        );
      })}
    </>
  );
}

/** The body of one side panel of a mod. */
export function ModBlocks({ blocks, from }: { blocks: ModBlock[]; from: string }) {
  return (
    <div className="stack">
      {blocks.map((b, i) => {
        if ("heading" in b) return <strong key={i}>{b.heading}</strong>;
        if ("text" in b)
          return (
            <p key={i} className="small" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {b.text}
            </p>
          );
        if ("list" in b)
          return (
            <ul key={i} className="small">
              {b.list.map((x, n) => (
                <li key={n}>{x}</li>
              ))}
            </ul>
          );
        if ("button" in b)
          return (
            <div key={i} title={tip(b.button.command, from)}>
              <Button size="sm" onClick={() => openCommand(b.button.command, b.button.with)}>
                {b.button.label}
              </Button>
            </div>
          );
        if ("rail" in b) return <TestRailPanel key={i} />;
        return null;
      })}
    </div>
  );
}

/** One mod in the card; exported for tests. */
export function ModRow({ m, busy, set }: { m: UiModRow; busy: boolean; set: (m: UiModRow, on: boolean) => void }) {
  return (
    <li className="stack">
      <div className="row">
        <Switch checked={m.on} disabled={busy || (!!m.error && !m.on)} onChange={(on) => set(m, on)} label={t("mods.switch", { name: m.title || m.name })} />
        <strong>{m.title || m.name}</strong>
        <span className="muted small mono">{m.name}.json</span>
        {m.changed ? <Badge tone="warn">{t("mods.changed")}</Badge> : null}
      </div>
      {m.error ? <Callout tone="danger">{m.error}</Callout> : null}
      <ul className="small plain-list">
        {m.words.map((w, i) => (
          <li key={i} style={{ whiteSpace: "pre-wrap" }}>
            {w}
          </li>
        ))}
      </ul>
    </li>
  );
}

export default function UiModsCard() {
  const bridge = useBridge();
  const list = useApp((s) => s.uiMods);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const call = async (action: "uiModsList" | "uiModsSet", payload: Record<string, unknown>) => {
    setBusy(true);
    const r = await bridge.develop.act(action, payload).catch(() => null);
    setBusy(false);
    if (r?.ok) {
      setState({ uiMods: readMods(r.value) });
      setError("");
    } else setError(r?.error ?? t("mods.failed"));
  };
  return (
    <Card
      title={t("mods.title")}
      subtitle={t("mods.subtitle")}
      actions={
        <Button size="sm" variant="ghost" icon="refresh" disabled={busy} onClick={() => void call("uiModsList", {})}>
          {t("mods.reload")}
        </Button>
      }
    >
      <div className="stack">
        {error ? <Callout tone="danger">{error}</Callout> : null}
        {list?.mods.length ? (
          <ul className="plain-list stack">
            {list.mods.map((m) => (
              <ModRow key={m.name} m={m} busy={busy} set={(x, on) => void call("uiModsSet", { name: x.name, on, sha256: x.sha256 })} />
            ))}
          </ul>
        ) : (
          <p className="muted small">{t("mods.empty")}</p>
        )}
        {list ? (
          <p className="muted small" style={{ overflowWrap: "anywhere" }}>
            {t("mods.folder", { folder: list.folder })}
          </p>
        ) : null}
        {list?.leftOut ? <p className="small">{t("mods.leftOut", { n: String(list.leftOut) })}</p> : null}
      </div>
    </Card>
  );
}
