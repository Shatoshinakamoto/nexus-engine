/**
 * File: claude-ui/src/components/CommunityItems.tsx
 * Purpose: The card "My community items" on the Swarm page (community sharing hub plan rows CSH-46 and CSH-48,
 *          docs/features/community-sharing-hub.md): every package installed from the community, what uses it, and the
 *          one button that puts it to use: an adapter with a model it was shown to fit, a quorum in Runtime › Quorums,
 *          a skill in the skills folder, a model in My Models. Every use can be stopped, every item removed. When the
 *          publisher has listed a newer version, it shows what that one changes (ShareUpdate, CSH-47).
 * Inputs: `shareInstalled`, `shareManifest` and (through ShareFit) `shareFit` answers through the bridge. Titles and
 *         names in them come from strangers (UNTRUSTED); lib/communityItems.ts checks and cleans them.
 * Outputs: the runtime calls `shareUse`, `shareRemove` (both SENSITIVE_RUNTIME_ACTIONS: the shell shows what will change
 *          and asks first, NIST SP 800-53 AC-3 / AU-2) and `shareStopUse`; `workspace.attach` for one skill folder.
 * Security:
 *  - Nothing is used by itself: every use starts with a click here and a yes in the shell's own dialog (CWE-862).
 *  - An item is named by its content address and its signed listing, never by its title (CWE-345). The runtime checks
 *    signature, files, withdrawal list and fit again before it uses anything (CWE-602).
 *  - A withdrawn item has no use button. "Contains scripts" and "Mature" are always shown; no file is ever run here.
 *  - All runtime text renders as React text (CWE-79). Refusals become plain sentences without internals (CWE-209).
 * Dependencies: React, the shared component kit, lib/communityItems.ts, lib/communityShare.ts (parseDetail), ShareFit,
 *         ShareProof (what was measured, CSH-28), ShareUpdate (newer versions, CSH-47), ShareVotes (CSH-50),
 *         ShareKeep (keeping an item available and the space for it, CSH-51 and CSH-52).
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { asLoad, useBridge } from "../lib/bridge-context";
import {
  bodyRefusal, canStop, doneText, isStrong, itemFacts, itemRefusal, keptText, olderInUse, parseInstalled, parseKept, stateBadge, stateText, WAY_TEXT, workingText,
  type CommunityItem, type ItemUse, type UseJob, type UseWay,
} from "../lib/communityItems";
import { parseDetail } from "../lib/communityShare";
import type { FitRow } from "../lib/shareFit";
import { formatBytes } from "../lib/sharePreview";
import { proofBadge } from "../lib/shareProof";
import { navigate, toast, useAsync } from "../lib/store";
import type { CallResult } from "../bridge/types";
import { ShareCollection } from "./ShareCollection";
import { ShareFit } from "./ShareFit";
import { ShareKeep, ShareNeeded, ShareSpace } from "./ShareKeep";
import { ShareRelated } from "./ShareRelated";
import { ShareReport } from "./ShareReport";
import { ShareProof } from "./ShareProof";
import { ShareUpdate } from "./ShareUpdate";
import { ShareVotes } from "./ShareVotes";
import { Badge, Button, Callout, Card, Spinner } from "./ui";

/** How often the list is read: while something is being done, and otherwise. */
const FAST_MS = 1500;
const SLOW_MS = 15_000;

/** The button that puts an item to use, by what it can be used as. */
const USE_LABEL: Record<Exclude<UseWay, "none">, string> = {
  adapter: "Use with a model",
  quorum: "Add to my quorums",
  skill: "Add to my skills",
  model: "Show in My Models",
};

/**
 * The card. Shows nothing on a runtime without these routes or while the runtime does not run (the Community card
 * above it says so then).
 *
 * @param installed the installed packages the Community card knows, as one text; a change reads the list again at once
 * @param onGet      puts the listing of an item into "Fetch a package" of the Community card
 */
export function CommunityItems({ installed, onGet }: { installed: string; onGet: (cid: string) => void }) {
  const bridge = useBridge();
  const [fast, setFast] = useState(false);
  /** Counts the reads, so that an answer from before a click is never taken for the result of that click. */
  const reads = useRef(0);
  const load = useAsync(async () => {
    const at = ++reads.current;
    const r = await asLoad(bridge.runtime.call<unknown>("shareInstalled"));
    return r.ok ? { ok: true as const, data: { at, body: r.data } } : r;
  }, [installed], fast ? FAST_MS : SLOW_MS);
  const got = useMemo(() => (load.data ? parseInstalled(load.data.body) : null), [load.data]);
  /** The request this page started and still waits for. */
  const [started, setStarted] = useState<{ job: UseJob; after: number } | null>(null);
  /** The button whose request (or native dialog) is open right now, as "action address". */
  const [busy, setBusy] = useState<string | null>(null);
  /** The adapter whose fit list is open. */
  const [choosing, setChoosing] = useState<string | null>(null);

  const last = got?.last ?? null;
  const working = last?.state === "running" ? last : (started?.job ?? null);
  const locked = busy !== null || working !== null;
  useEffect(() => setFast(working !== null), [working]);

  // Says once how the request that this page started ended.
  useEffect(() => {
    if (!started || !load.data || load.data.at <= started.after) return;
    if (last?.cid === started.job.cid && last.state === "running") return;
    setStarted(null);
    if (last?.cid !== started.job.cid) return;
    const t = doneText(last.result);
    if (last.state === "done") toast("ok", t.title, t.detail);
    else toast("danger", "That did not work", itemRefusal(last.error));
  }, [load.data, last, started]);

  if (!load.data) return null;

  /** What a sentence or a button calls an item. Two versions of one item have the same title, so then with the version. */
  const called = (i: CommunityItem) => (got?.items.some((o) => o.cid !== i.cid && o.title === i.title) ? `${i.title} ${i.version}` : i.title);

  /**
   * Sends one request; gives the answer when the runtime accepted it, else null. A "no" in the shell's dialog is not
   * an error.
   */
  const send = async (key: string, call: () => Promise<CallResult<unknown>>): Promise<{ kept: string[] } | null> => {
    setBusy(key);
    // Whatever happens to the call, the buttons come back.
    const r = await call().finally(() => setBusy(null));
    if (!r.ok && r.declined) return null;
    const refusal = r.ok ? bodyRefusal(r.data) : r.error;
    if (r.ok && refusal === null) return { kept: parseKept((r.data as { kept?: unknown } | null)?.kept) };
    toast("danger", "That did not work", itemRefusal(refusal));
    load.refresh();
    return null;
  };

  /** Uses an item. The request carries the signed listing, so the shell can show what the person says yes to. */
  const use = async (i: CommunityItem, row?: FitRow) => {
    const done = await send(`use ${i.cid}`, async () => {
      const m = await bridge.runtime.call<unknown>("shareManifest", { cid: i.cid });
      if (!m.ok) return m;
      const d = parseDetail(m.data);
      if (!d) return { ok: false, error: "bad_manifest", code: "E_UPSTREAM" };
      return bridge.runtime.call<unknown>("shareUse", row ? { manifest: d.manifest, model: row.file } : { manifest: d.manifest });
    });
    if (!done) return;
    setChoosing(null);
    setStarted({ job: { state: "running", cid: i.cid, kind: i.kind, model: row?.shown ?? null, error: null, result: null }, after: reads.current });
    load.refresh();
  };

  /** Stops one use of an item. An adapter stops for that model only. */
  const stop = async (i: CommunityItem, u: ItemUse) => {
    const done = await send(`stop ${i.cid} ${u.target}`, () => bridge.runtime.call("shareStopUse", i.way === "adapter" ? { cid: i.cid, model: u.target } : { cid: i.cid }));
    if (!done) return;
    toast("ok", "Stopped", i.way === "adapter" ? `${u.label} answers without ${called(i)} again.` : `${called(i)} is not in use any more. ${keptText(i.way, done.kept)}`.trimEnd());
    load.refresh();
  };

  const remove = async (i: CommunityItem) => {
    const done = await send(`remove ${i.cid}`, () => bridge.runtime.call("shareRemove", { cid: i.cid }));
    if (!done) return;
    toast("ok", "Removed", `${called(i)} is not on this computer any more. ${keptText(i.way, done.kept)}`.trimEnd());
    load.refresh();
  };

  /** Gives Develop chats read access to the folder of one skill, and to nothing else (CWE-272). */
  const attach = async (i: CommunityItem, folder: string) => {
    setBusy(`attach ${i.cid}`);
    // SECURITY: the shell shows the folder in a native dialog; nothing is attached without a yes (CWE-862).
    const r = await bridge.workspace.attach(folder).finally(() => setBusy(null));
    if (r.ok) toast("ok", `Attached ${r.workspace.name}`, "Type @ in a Develop chat to use the skill.");
    else if (!r.declined) toast("danger", "Not attached", r.error);
  };

  return (
    <Card title="My community items" subtitle="What you got from the community. Nothing is used until you choose it.">
      {load.stale ? <Callout tone="warn">This list may be out of date. {load.error}</Callout> : null}
      {!got ? <Callout tone="warn">The list of your items could not be read.</Callout> : null}
      {got && got.items.length === 0 ? (
        <p className="muted small">Nothing yet. Search above, choose "Get this", then "Fetch and install".</p>
      ) : null}
      {got && got.items.length > 0 ? (
        <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
          {got.items.map((i) => {
            const job = working?.cid === i.cid ? working : null;
            const inUse = i.uses.length > 0;
            // An adapter can serve several models; everything else is used once.
            const offer = i.way !== "none" && !i.withdrawn && (i.way === "adapter" || !inUse) ? i.way : null;
            // Using this one takes the place of the older version, so that is said beside the button.
            const older = offer && !inUse ? olderInUse(got.items, i) : undefined;
            return (
              // A folder path or a stranger's title can be one long word, so every text here may break anywhere.
              <li key={i.cid} style={{ padding: "12px 0", borderBottom: "1px solid var(--border)", overflowWrap: "anywhere" }}>
                <div className="row">
                  <strong>{i.title}</strong>
                  <span className="muted small">v{i.version}</span>
                  {i.withdrawn ? <Badge tone="danger">Withdrawn</Badge> : null}
                  {i.containsScripts ? <Badge tone="warn">Contains scripts</Badge> : null}
                  {i.mature ? <Badge tone="warn">Mature (18+)</Badge> : null}
                  {i.proofs ? <Badge tone="neutral">{proofBadge(i.proofs)}</Badge> : null}
                </div>
                <p className="muted small">{itemFacts(i, formatBytes(i.bytes))}</p>
                {i.withdrawn ? (
                  <p className="small">The hub's authority has withdrawn this item. You can only stop using it and remove it.</p>
                ) : null}
                {i.uses.map((u) => {
                  const b = stateBadge(i.way, u);
                  return (
                    <div key={u.target} style={{ margin: "8px 0" }}>
                      <div className="row">
                        <span>{u.label}</span>
                        <Badge tone={b.tone}>{b.text}</Badge>
                        {canStop(u) ? (
                          <Button size="sm" onClick={() => void stop(i, u)} busy={busy === `stop ${i.cid} ${u.target}`} disabled={locked} aria-label={`Stop using ${called(i)} (${u.label})`}>
                            Stop using
                          </Button>
                        ) : null}
                        {i.way === "skill" && !i.withdrawn ? (
                          <Button size="sm" onClick={() => void attach(i, u.target)} busy={busy === `attach ${i.cid}`} disabled={locked} aria-label={`Attach in Develop: ${called(i)}`}>
                            Attach in Develop
                          </Button>
                        ) : null}
                        {i.way === "model" ? (
                          <Button size="sm" onClick={() => navigate("models")} aria-label={`Open My Models: ${u.label}`}>
                            Open My Models
                          </Button>
                        ) : null}
                      </div>
                      <p className="muted small">{i.way === "skill" ? <code>{u.target}</code> : stateText(i.way, u)}</p>
                      {isStrong(u) ? <p className="small">This adapter changes the model strongly. If the answers get worse, stop using it.</p> : null}
                    </div>
                  );
                })}
                {i.update ? (
                  <ShareUpdate
                    item={i}
                    title={called(i)}
                    newer={got.items.find((n) => n.cid === i.update?.cid)}
                    locked={locked}
                    onGet={onGet}
                    onUse={(n) => (n.way === "adapter" ? setChoosing(n.cid) : void use(n))}
                  />
                ) : null}
                {older ? (
                  <p className="small">
                    {`This is a newer version of ${older.title} v${older.version}, which is in use. When you use this one${i.way === "adapter" ? " with the same model" : ""}, it takes its place.`}
                  </p>
                ) : null}
                {offer || i.way === "none" ? <p className="muted small">{WAY_TEXT[i.way]}</p> : null}
                {i.way === "none" && i.folder ? <p className="small"><code>{i.folder}</code></p> : null}
                {job ? (
                  <p className="row small" role="status">
                    <Spinner /> <strong>Working</strong> {workingText(job)}
                  </p>
                ) : null}
                {!working && last?.state === "failed" && last.cid === i.cid ? (
                  <Callout tone="danger" title="The last try did not work.">{itemRefusal(last.error)}</Callout>
                ) : null}
                {i.proofs ? <ShareProof cid={i.cid} title={called(i)} /> : null}
                {/* CSH-50: read again after a use, because a vote is only taken for an item that was used here. */}
                {i.withdrawn ? null : <ShareVotes key={i.uses.map((u) => u.target).join("\n")} cid={i.cid} title={called(i)} />}
                {i.withdrawn ? null : <ShareKeep cid={i.cid} title={called(i)} />}
                {i.kind === "collection" && !i.withdrawn ? <ShareCollection cid={i.cid} title={called(i)} onGet={onGet} /> : null}
                {!i.withdrawn && (i.kind === "lora" || i.kind === "model") ? <ShareRelated cid={i.cid} kind={i.kind} title={called(i)} mature={i.mature} onGet={onGet} /> : null}
                {i.withdrawn ? null : <ShareReport cid={i.cid} title={called(i)} />}
                {/* SECURITY: only models with a proven fit get a button in this list, and the runtime checks again. */}
                {offer === "adapter" && choosing === i.cid ? <ShareFit cid={i.cid} onUse={(row) => void use(i, row)} useOff={locked} /> : null}
                <div className="row" style={{ marginTop: 8 }}>
                  {offer === "adapter" ? (
                    <Button size="sm" onClick={() => setChoosing(choosing === i.cid ? null : i.cid)} aria-expanded={choosing === i.cid} disabled={locked} aria-label={`${choosing === i.cid ? "Hide the models" : USE_LABEL.adapter}: ${called(i)}`}>
                      {choosing === i.cid ? "Hide the models" : USE_LABEL.adapter}
                    </Button>
                  ) : offer ? (
                    <Button size="sm" onClick={() => void use(i)} busy={busy === `use ${i.cid}`} disabled={locked} aria-label={`${USE_LABEL[offer]}: ${called(i)}`}>
                      {USE_LABEL[offer]}
                    </Button>
                  ) : null}
                  <Button size="sm" variant="ghost" onClick={() => void remove(i)} busy={busy === `remove ${i.cid}`} disabled={locked} aria-label={`Remove from this computer: ${called(i)}`}>
                    Remove from this computer
                  </Button>
                </div>
              </li>
            );
          })}
        </ul>
      ) : null}
      {got ? <ShareNeeded /> : null}
      {got ? <ShareSpace /> : null}
      {got?.more ? <p className="muted small">You have more items than are listed here.</p> : null}
    </Card>
  );
}
