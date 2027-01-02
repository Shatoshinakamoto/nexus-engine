/**
 * File: claude-ui/src/components/ShareRelated.tsx
 * Purpose: "works with", both ways (community sharing hub plan row CSH-49, docs/features/community-sharing-hub.md).
 *          `ShareRelated` stands under a listed model or adapter and shows the listed items that go with it;
 *          `AdaptersForModel` shows the listed adapters for one of the models on this computer.
 * Inputs: the item, or the person's choice of a model; the answers of `shareRelated` through the bridge (UNTRUSTED
 *         until lib/shareRelated parses them).
 * Outputs: `shareRelated` (reads the listings on this computer, no network). "Get this" only reports the choice; the
 *          caller shows the item's summary before anything is downloaded.
 * Security: a relation is told as what publishers state, and the fit is checked against the real file later (CWE-345).
 *           Adult items stay out unless the caller says otherwise. Text renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/shareRelated.ts, lib/sharePreview.ts.
 */

import { useState, type ReactNode } from "react";
import { useBridge } from "../lib/bridge-context";
import { formatBytes, gradeLabel, quantOf, type Listing } from "../lib/sharePreview";
import {
  adaptersText, parseAdapters, parseMyModels, parseRelated, relatedRefusal, relationText, type AdaptersFor, type MyModel, type RelatedRow,
} from "../lib/shareRelated";
import { Badge, Button, Callout, Field, Select } from "./ui";

const UNREADABLE = "The answer could not be read.";

/** One listing as a short row with "Get this". */
function Row({ l, badge, why, onGet }: { l: Listing; badge?: ReactNode; why: string; onGet: (cid: string) => void }) {
  return (
    // A stranger's title can be one long word, so it may break anywhere.
    <li style={{ padding: "8px 0", overflowWrap: "anywhere" }}>
      <div className="row">
        <span>{l.title}</span>
        <span className="muted small">{["v" + l.version, l.kind === "lora" ? "adapter" : "model", quantOf(l), formatBytes(l.bytes), l.licence].filter(Boolean).join(" · ")}</span>
        {badge}
        {l.mature ? <Badge tone="warn">Mature (18+)</Badge> : null}
        <Button size="sm" onClick={() => onGet(l.cid)} aria-label={`Get this: ${l.title}, version ${l.version}`}>
          Get this
        </Button>
      </div>
      <p className="muted small">{why}</p>
    </li>
  );
}

const LIST = { listStyle: "none", margin: 0, padding: 0 } as const;

/**
 * The button "Goes with" and, when it is open, the related listings.
 *
 * @param cid    manifest CID of a listed or installed item
 * @param kind   its kind
 * @param title  its title, for the name of the button in a screen reader
 * @param mature also show adult items (set when the item itself is one)
 * @param onGet  called with the listing the person wants
 */
export function ShareRelated({ cid, kind, title, mature, onGet }: { cid: string; kind: "lora" | "model"; title: string; mature?: boolean; onGet: (cid: string) => void }) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [rows, setRows] = useState<RelatedRow[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const load = async () => {
    setProblem(null);
    const r = await bridge.runtime.call<unknown>("shareRelated", mature ? { cid, mature: true } : { cid });
    const got = r.ok ? parseRelated(r.data, cid) : null;
    setRows(got);
    if (!got) setProblem(r.ok ? UNREADABLE : relatedRefusal(r.error));
  };
  const toggle = () => {
    if (!open) void load();
    setOpen(!open);
  };
  const name = kind === "lora" ? "Models for it" : "Adapters and other versions";

  return (
    <div>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={toggle} aria-label={`${open ? "Hide: " : ""}${name}: ${title}`}>
        {open ? `Hide: ${name.toLowerCase()}` : name}
      </Button>
      {open ? (
        <div aria-live="polite">
          {rows ? (
            rows.length ? (
              <ul style={LIST}>
                {rows.map((r) => (
                  <Row key={r.listing.cid} l={r.listing} why={relationText(kind, r)} onGet={onGet} />
                ))}
              </ul>
            ) : (
              <p className="muted small">Nothing that goes with it is listed on this computer. New listings come from your hub and from people.</p>
            )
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

/**
 * "Adapters for one of my models": choose a model, see the listed adapters that fit it.
 *
 * @param onGet called with the listing the person wants
 */
export function AdaptersForModel({ onGet }: { onGet: (cid: string) => void }) {
  const bridge = useBridge();
  const [open, setOpen] = useState(false);
  const [models, setModels] = useState<MyModel[] | null>(null);
  const [file, setFile] = useState("");
  const [found, setFound] = useState<AdaptersFor | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  /** Asks and reads one answer; says what went wrong. */
  const ask = async <T,>(body: Record<string, unknown> | undefined, read: (v: unknown) => T | null): Promise<T | null> => {
    setProblem(null);
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("shareRelated", body).finally(() => setBusy(false));
    const v = r.ok ? read(r.data) : null;
    if (v === null) setProblem(r.ok ? UNREADABLE : relatedRefusal(r.error));
    return v;
  };
  const toggle = async () => {
    setOpen(!open);
    if (open) return;
    setFound(null);
    const m = await ask(undefined, parseMyModels);
    setModels(m);
    setFile(m?.[0]?.file ?? "");
  };
  const look = async () => setFound(await ask({ model: file }, (v) => parseAdapters(v, file)));

  return (
    <div style={{ marginTop: 12 }}>
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => void toggle()}>
        {open ? "Hide adapters for my models" : "Adapters for one of my models"}
      </Button>
      {open ? (
        <div aria-live="polite">
          {models?.length ? (
            <>
              <Field label="My model">
                <Select
                  aria-label="Model to find adapters for"
                  value={file}
                  onChange={(e) => {
                    setFile(e.target.value);
                    setFound(null);
                  }}
                  options={models.map((m) => ({ value: m.file, label: m.shown }))}
                />
              </Field>
              <Button size="sm" onClick={() => void look()} busy={busy}>
                Find adapters
              </Button>
            </>
          ) : models ? (
            <p className="muted small">There is no model on this computer yet.</p>
          ) : problem ? null : (
            <p className="muted small">Reading your models…</p>
          )}
          {problem ? <Callout tone="warn">{problem}</Callout> : null}
          {found ? (
            <>
              <p className="small">{adaptersText(found)}</p>
              <ul style={LIST}>
                {found.rows.map((r) => {
                  const g = gradeLabel(r.grade);
                  return <Row key={r.listing.cid} l={r.listing} badge={g ? <Badge tone={g.tone}>{g.label}</Badge> : null} why={r.reason} onGet={onGet} />;
                })}
              </ul>
            </>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
