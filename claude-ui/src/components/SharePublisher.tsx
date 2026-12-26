/**
 * File: claude-ui/src/components/SharePublisher.tsx
 * Purpose: who signed a community item (community sharing hub plan rows CSH-54 and CSH-57,
 *          docs/features/community-sharing-hub.md). `SharePublisher` is the button "About the publisher" with what this
 *          computer knows about one key; `TrustedPublishers` is the card with the keys the person trusts and what is
 *          new from them.
 * Inputs: a publisher key from a parsed listing; the answers of `sharePublisher` and `sharePublishers` through the
 *         bridge (UNTRUSTED until lib/sharePublishers parses them).
 * Outputs: `sharePublisherSet` (trust, forget, seen). It changes one list on this computer. It is no
 *          SENSITIVE_RUNTIME_ACTION, because a trusted key only filters the search and gives notices: nothing is
 *          fetched, used or skipped because of it.
 * Security: the whole key is shown, because the key is the identity and names in listings can be copied (CWE-345); a
 *           withdrawn key and a version signed twice are said first (CWE-451); all text renders as React text (CWE-79);
 *           refusals become plain sentences (CWE-209).
 * Dependencies: React, the shared component kit, lib/sharePublishers.ts, lib/communityItems.ts (refusals).
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { asLoad, useBridge } from "../lib/bridge-context";
import { itemRefusal, KIND_TEXT } from "../lib/communityItems";
import {
  calledPublisher, factsText, freshBadge, labelProblem, MAX_LABEL, parsePublisherPage, parsePublishers, shortKey, type PublisherPage, type TrustedPublisher,
} from "../lib/sharePublishers";
import { toast, useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, Input } from "./ui";

/** Long keys and titles may break anywhere. */
const WRAP = { overflowWrap: "anywhere" } as const;
/** How often the card reads the list again, in milliseconds. */
const LIST_MS = 15_000;

/** What is known about one key. Exported for the tests, which read its markup. */
export function PublisherView({ p }: { p: PublisherPage }) {
  return (
    <div style={WRAP}>
      {p.withdrawn ? <Callout tone="danger" title="This publisher was withdrawn">The hub's authority has withdrawn this key. Its items cannot be fetched or used any more.</Callout> : null}
      {p.withdrawn === null ? <p className="small">NEXUS cannot tell whether this key was withdrawn, because the saved list of withdrawn items is damaged.</p> : null}
      <p className="small">
        Publisher key: <code>{p.key}</code>
      </p>
      <p className="small">{factsText(p)}</p>
      {p.signedTwice.length ? (
        <Callout tone="warn" title="Signed twice with different contents">
          {`This key signed more than one package under the same name and version: ${p.signedTwice.map((c) => `${c.name} ${c.version}${c.day ? ` (seen on ${c.day})` : ""}`).join(", ")}. This computer keeps the first one it saw.`}
        </Callout>
      ) : null}
      {p.listings.length ? (
        <ul className="small" style={{ margin: "4px 0 0", paddingLeft: 20 }}>
          {p.listings.map((l) => (
            <li key={l.cid}>
              {l.title} <span className="muted">{`v${l.version} · ${KIND_TEXT[l.kind]} · ${l.createdAt.slice(0, 10)}`}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {p.mature ? <p className="muted small">{`${p.mature} of the items ${p.mature === 1 ? "is" : "are"} marked as adult content (18+).`}</p> : null}
      <p className="muted small">
        The key is what identifies a publisher. Names and titles can be copied by anybody, so compare the key with one you got from the publisher another way.
      </p>
    </div>
  );
}

/**
 * The button "About the publisher" and, when it is open, the page of the key with the trust button.
 *
 * @param publisher the key that signed the item (64 hex characters)
 * @param title     the item's title, for the button's name in a screen reader
 * @param onChange  called after the list of trusted keys has changed
 */
export function SharePublisher({ publisher, title, onChange }: { publisher: string; title: string; onChange?: () => void }) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [page, setPage] = useState<PublisherPage | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  /** Counts the reads, so that a late answer never replaces a newer one. */
  const reads = useRef(0);

  const load = async () => {
    const n = ++reads.current;
    setProblem(null);
    const r = await bridge.runtime.call<unknown>("sharePublisher", { key: publisher });
    if (n !== reads.current) return;
    const p = r.ok ? parsePublisherPage(r.data, publisher) : null;
    setPage(p);
    setLabel(p?.name ?? "");
    if (!p) setProblem(r.ok ? "NEXUS could not read what it knows about this publisher." : itemRefusal(r.error));
  };
  const toggle = () => {
    if (!open) void load();
    setOpen(!open);
  };
  const change = async (action: "trust" | "forget") => {
    const wrong = action === "trust" ? labelProblem(label) : null;
    if (wrong) return toast("info", wrong);
    setBusy(true);
    const r = await bridge.runtime.call("sharePublisherSet", action === "trust" ? { key: publisher, action, name: label.trim() } : { key: publisher, action }).finally(() => setBusy(false));
    if (!r.ok) return toast("danger", "That did not work", itemRefusal(r.error));
    toast("ok", action === "trust" ? (page?.trusted ? "Label saved" : "You trust this publisher") : "Taken off your list", action === "trust" && !page?.trusted ? "New items of this key show under Publishers you trust." : undefined);
    await load();
    onChange?.();
  };

  return (
    <div>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle} aria-label={`${open ? "Hide the publisher" : "About the publisher"}: ${title}`}>
        {open ? "Hide the publisher" : "About the publisher"}
      </Button>
      {open ? (
        <div aria-live="polite">
          {page ? (
            <>
              <PublisherView p={page} />
              <Field label="Your label for this publisher" hint="Only you see it. It is never sent.">
                <Input aria-label={`Your label for the publisher of ${title}`} value={label} maxLength={MAX_LABEL} onChange={(e) => setLabel(e.target.value)} />
              </Field>
              <div className="row">
                <Button size="sm" onClick={() => void change("trust")} busy={busy}>
                  {page.trusted ? "Save label" : "Trust this publisher"}
                </Button>
                {page.trusted ? (
                  <Button size="sm" variant="ghost" onClick={() => void change("forget")} busy={busy}>
                    Stop trusting
                  </Button>
                ) : null}
              </div>
              <p className="muted small">Trusting a publisher tells you about new items. Nothing is downloaded or used by itself, and every check stays the same.</p>
            </>
          ) : problem ? (
            <Callout tone="warn">{problem}</Callout>
          ) : (
            <p className="muted small">Reading…</p>
          )}
        </div>
      ) : null}
    </div>
  );
}

/** One key of the card. */
function TrustedRow({ p, busy, onSeen, onGet, onChange }: { p: TrustedPublisher; busy: boolean; onSeen: () => void; onGet: (cid: string) => void; onChange: () => void }) {
  const fresh = freshBadge(p);
  const name = calledPublisher(p);
  return (
    <li style={{ padding: "12px 0", borderBottom: "1px solid var(--border)", ...WRAP }}>
      <div className="row">
        <strong>{name}</strong>
        {p.name ? <span className="muted small">{shortKey(p.key)}</span> : null}
        {p.withdrawn ? <Badge tone="danger">Withdrawn</Badge> : null}
        {fresh ? <Badge tone="info">{fresh}</Badge> : null}
      </div>
      <p className="muted small">{`${p.items} ${p.items === 1 ? "item" : "items"} listed on this computer`}</p>
      {p.fresh.map((n) => (
        <div key={n.cid} className="row small">
          <span>{`${n.title} v${n.version}`}</span>
          <Button size="sm" variant="ghost" onClick={() => onGet(n.cid)} aria-label={`Look at ${n.title} v${n.version} from ${name}`}>
            Look at it
          </Button>
        </div>
      ))}
      {p.freshTotal > p.fresh.length ? <p className="muted small">{`and ${p.freshTotal - p.fresh.length} more. Search with "Only publishers I trust" to see all.`}</p> : null}
      <div className="row">
        {fresh ? (
          <Button size="sm" onClick={onSeen} busy={busy} aria-label={`Mark as seen: ${name}`}>
            Mark as seen
          </Button>
        ) : null}
        <SharePublisher publisher={p.key} title={name} onChange={onChange} />
      </div>
    </li>
  );
}

/**
 * The card "Publishers you trust". Shows nothing on a runtime without the route.
 *
 * @param changes counts the changes made elsewhere on the page; another number reads the list again at once
 * @param onGet   puts the listing of an item into "Fetch a package" of the Community card
 */
export function TrustedPublishers({ changes, onGet }: { changes: number; onGet: (cid: string) => void }) {
  const bridge = useBridge();
  const load = useAsync(() => asLoad(bridge.runtime.call<unknown>("sharePublishers")), [changes], LIST_MS);
  const rows = useMemo(() => parsePublishers(load.data), [load.data]);
  const [busy, setBusy] = useState<string | null>(null);
  /** Off when the card is gone, so that a late answer changes nothing. */
  const here = useRef(true);
  useEffect(() => {
    here.current = true;
    return () => void (here.current = false);
  }, []);

  if (!load.data) return load.error && !/may not have that feature|not running/.test(load.error) ? <Callout tone="warn">{itemRefusal(load.error)}</Callout> : null;

  const seen = async (key: string) => {
    setBusy(key);
    const r = await bridge.runtime.call("sharePublisherSet", { key, action: "seen" });
    if (!here.current) return;
    setBusy(null);
    if (!r.ok) toast("danger", "That did not work", itemRefusal(r.error));
    load.refresh();
  };
  return (
    <Card title="Publishers you trust" subtitle="You are told here when one of them lists something new.">
      {!rows ? <Callout tone="warn">The list of publishers could not be read.</Callout> : null}
      {rows?.length === 0 ? <p className="muted small">Nobody yet. Open "About the publisher" under an item, then choose "Trust this publisher".</p> : null}
      {rows?.length ? (
        <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
          {rows.map((p) => (
            <TrustedRow key={p.key} p={p} busy={busy === p.key} onSeen={() => void seen(p.key)} onGet={onGet} onChange={load.refresh} />
          ))}
        </ul>
      ) : null}
    </Card>
  );
}
