/**
 * File: claude-ui/src/views/IdeChooser.tsx
 * Purpose: The IDE page of NEXUS Desktop (plan FQK-3, docs/features/ide-chooser.md): which IDE NEXUS opens, the Open
 *          button, sharing a project as a folder, and the older connection panel (DEV-9, HX-20).
 * Inputs:  `bridge.ide.*` (the app looks, asks the person in a system pop-up, saves and starts).
 * Outputs: React elements.
 * Security: the page can only name an IDE from a fixed list. It never sends a path, a link or an argument
 *           (CWE-73, CWE-88). Every value shows as text (CWE-79).
 */

import { useCallback, useEffect, useState } from "react";
import type { IdeReply, IdeStatus, IdeTile } from "../bridge/types";
import ShareProject from "../components/develop/ShareProject";
import { Badge, Button, Callout, Card, EmptyState, Page, Skeleton, Switch } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { IDE_FACTS, IDE_PAGE_SENTENCE, ideStateLabel, whyNotOpen } from "../lib/ideChooser";
import { toast } from "../lib/store";
import { IdeCompanion } from "./Develop";

export function IdeChooserView() {
  const bridge = useBridge();
  const [status, setStatus] = useState<IdeStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  // One action at a time: each of them can open a system pop-up.
  const [busy, setBusy] = useState(false);

  /** Runs one call, shows its answer, and keeps the page as it was when the person cancelled. */
  const run = useCallback(async (call: () => Promise<IdeReply>, done?: string) => {
    setBusy(true);
    const r = await call().catch(() => ({ ok: false as const, error: "NEXUS Desktop did not answer." }));
    setBusy(false);
    if (r.ok) {
      setStatus(r.status);
      setError(null);
      if (done) toast("ok", done);
    } else if (!("declined" in r && r.declined)) {
      setError(r.error);
    }
  }, []);
  const check = useCallback(() => run(() => bridge.ide.get()), [bridge, run]);

  useEffect(() => {
    void check();
  }, [check]);

  async function open(tile: IdeTile) {
    setBusy(true);
    const r = await bridge.ide.open(tile.id).catch(() => ({ ok: false as const, error: "NEXUS Desktop did not answer." }));
    setBusy(false);
    if (r.ok) {
      setError(null);
      toast("ok", r.ended ? "The program ended by itself. If the IDE was open already, look for its window." : "The IDE is starting.");
    } else if (!("declined" in r && r.declined)) {
      setError(r.error);
    }
  }

  return (
    <Page
      title="Choose your IDE"
      description={IDE_PAGE_SENTENCE}
      actions={
        <Button size="sm" icon="refresh" busy={busy} onClick={() => void check()}>
          Check again
        </Button>
      }
    >
      <div className="stack ide-page">
        {error ? <Callout tone="danger">{error}</Callout> : null}
        {!status ? (
          error ? (
            <EmptyState icon="terminal" title="NEXUS could not look for your IDE" />
          ) : (
            <Skeleton lines={4} />
          )
        ) : (
          <>
            {status.damaged ? (
              <Callout tone="warn">The file with your choice could not be read, so NEXUS uses its own IDE. Your next choice writes a new file.</Callout>
            ) : null}
            <div className="grid cols-2">
              {status.tiles.map((tile) => (
                <Tile key={tile.id} tile={tile} status={status} busy={busy} run={run} onOpen={() => void open(tile)} />
              ))}
            </div>
            {status.othersAllowed ? (
              <Card flat>
                <div className="row">
                  <Switch
                    checked={status.showOther}
                    disabled={busy}
                    label="Show other IDEs (experimental)"
                    onChange={(show) => void run(() => bridge.ide.setShowOther(show))}
                  />
                  <span>Show other IDEs (experimental)</span>
                </div>
              </Card>
            ) : null}
          </>
        )}
        <ShareProject />
        <h3>Connect an IDE to your workspaces</h3>
        <IdeCompanion />
      </div>
    </Page>
  );
}

/** One IDE: what it is, what this computer has, and its buttons. */
export function Tile({ tile, status, busy, run, onOpen }: { tile: IdeTile; status: IdeStatus; busy: boolean; run: (call: () => Promise<IdeReply>, done?: string) => Promise<void>; onOpen: () => void }) {
  const bridge = useBridge();
  const facts = IDE_FACTS[tile.id];
  const state = ideStateLabel(tile);
  const ours = tile.id === "nexus-p2p-ide";
  const reason = ours ? whyNotOpen(tile, status.admin) : null;
  return (
    <Card title={facts.name} subtitle={facts.badges.join(" · ")} actions={<Badge tone={state.tone}>{state.label}</Badge>}>
      <div className="stack">
        {tile.chosen ? (
          <div>
            <Badge tone="info" icon="check">
              Your IDE
            </Badge>
          </div>
        ) : null}
        <p>{facts.platforms}</p>
        {facts.notes.map((n) => (
          <p key={n} className="muted small">
            {n}
          </p>
        ))}
        {tile.path ? (
          <p className="small" style={{ overflowWrap: "anywhere" }}>
            {tile.picked ? "The place you chose: " : "The usual place: "}
            <code>{tile.path}</code>
          </p>
        ) : null}
        {facts.warnings.length > 0 ? (
          <Callout tone="warn" title="Before you use it:">
            <ul style={{ margin: 0, paddingInlineStart: 18 }}>
              {facts.warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          </Callout>
        ) : null}
        {reason ? <p className="muted small">{reason}</p> : null}
        <div className="row">
          {ours ? (
            <Button variant="primary" size="sm" icon="terminal" disabled={busy || !tile.canOpen} onClick={onOpen}>
              Open
            </Button>
          ) : null}
          {tile.canChoose ? (
            <Button size="sm" disabled={busy} onClick={() => void run(() => bridge.ide.select(tile.id), `${facts.name} is your IDE now.`)}>
              Use {facts.name} as my IDE
            </Button>
          ) : null}
          {ours ? (
            <Button size="sm" icon="folder" disabled={busy} onClick={() => void run(() => bridge.ide.pickPath("file"))}>
              Choose the program file
            </Button>
          ) : null}
          {ours && tile.picked ? (
            <Button size="sm" disabled={busy} onClick={() => void run(() => bridge.ide.pickPath("usual"))}>
              Use the usual place
            </Button>
          ) : null}
          <Button size="sm" icon="link" onClick={() => void bridge.app.openExternal(facts.link.url).then((r) => !r.ok && toast("danger", r.error ?? "The page could not be opened."))}>
            {facts.link.label}
          </Button>
        </div>
      </div>
    </Card>
  );
}
