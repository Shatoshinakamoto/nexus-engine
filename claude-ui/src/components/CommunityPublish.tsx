/**
 * File: claude-ui/src/components/CommunityPublish.tsx
 * Purpose: the publish wizard of the community sharing hub on the Swarm page (plan row CSH-10,
 *          docs/features/community-sharing-hub.md): describe a folder, check it (what would be shared, what would be
 *          removed first), sign it as a package on this computer, then seed it.
 * Inputs: the form the person fills in; the runtime's review and pack answers (shape-checked in lib/communityPublish.ts).
 * Outputs: `sharePack` (review, then sign) and `shareSeed` runtime calls. Both are SENSITIVE_RUNTIME_ACTIONS: the shell
 *          shows the folder or package in a native confirmation first (NIST AC-3, AU-2).
 * Security:
 *  - Three separate steps, each asked for: checking and signing stay on this computer, only Seed offers the package.
 *  - Signing is possible only after a review of the same form; any edit drops the review. Cleaning is applied only when
 *    the person ticked it, and the runtime searches the files again when it signs (CWE-200, CWE-367).
 *  - Findings show file, line and kind, never the text (CWE-532); everything renders as React text (CWE-79).
 * Dependencies: React, the shared component kit, lib/communityPublish.ts, lib/sharePreview.ts (formatBytes, SHARE_KINDS).
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import {
  EMPTY_FORM,
  parsePacked,
  parseReview,
  publishBody,
  publishProblem,
  publishRefusal,
  type PublishForm,
  type PublishReview,
} from "../lib/communityPublish";
import { parseInstalled } from "../lib/communityItems";
import { linesOf } from "../lib/shareCollection";
import { formatBytes, SHARE_KINDS } from "../lib/sharePreview";
import { toast } from "../lib/store";
import { Button, Callout, Card, Field, Input, KeyValues, Select, Switch, TextArea } from "./ui";
import { LICENCES } from "../lib/pickers";
import { ComboInput, FolderInput } from "./pickers";

/** The Publish card. `seedReady` is true while community sharing runs, so the new package can be offered at once. */
export function CommunityPublish({ seedReady, onDone }: { seedReady: boolean; onDone?: () => void }) {
  const bridge = useBridge();
  const [form, setForm] = useState<PublishForm>(EMPTY_FORM);
  const [review, setReview] = useState<PublishReview | null>(null);
  const [accept, setAccept] = useState(false);
  const [made, setMade] = useState<{ package: string; manifestCid: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const problem = publishProblem(form);

  /** Changes a field; a changed form needs a new review. */
  const set = <K extends keyof PublishForm>(key: K, value: PublishForm[K]) => {
    setForm((f) => ({ ...f, [key]: value }));
    setReview(null);
    setAccept(false);
    setMade(null);
    setError(null);
  };

  /** CSH-53: the installed items as a start; the person takes out what does not belong. */
  const addMine = async () => {
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("shareInstalled");
    setBusy(false);
    const mine = r.ok ? linesOf(parseInstalled(r.data)?.items ?? []) : "";
    if (!mine) return setError(r.ok ? "There is no community item on this computer yet." : publishRefusal(r.error));
    set("items", mine);
  };

  const check = async () => {
    if (problem) return toast("info", problem);
    setBusy(true);
    setError(null);
    const r = await bridge.runtime.call<unknown>("sharePack", publishBody(form, { dryRun: true }));
    setBusy(false);
    if (!r.ok) {
      if (!r.declined) setError(publishRefusal(r.error));
      return;
    }
    const v = parseReview(r.data);
    setReview(v);
    setAccept(false);
    if (!v) setError("The runtime answered in an unexpected way. Nothing was made.");
  };

  const sign = async () => {
    if (!review || (review.removed > 0 && !accept)) return;
    setBusy(true);
    setError(null);
    const r = await bridge.runtime.call<unknown>("sharePack", publishBody(form, { dryRun: false, applyRedaction: accept }));
    setBusy(false);
    if (!r.ok) {
      if (!r.declined) setError(publishRefusal(r.error));
      return;
    }
    const p = parsePacked(r.data);
    if (!p) return setError("The runtime answered in an unexpected way. Look under Ready to seed.");
    setMade(p);
    setReview(null);
    onDone?.();
  };

  const seed = async () => {
    if (!made) return;
    setBusy(true);
    const r = await bridge.runtime.call("shareSeed", { package: made.package });
    setBusy(false);
    if (r.ok) toast("ok", `Seeding ${made.package}`, "Other NEXUS computers can now get it from this one.");
    else if (!r.declined) setError(publishRefusal(r.error));
    onDone?.();
  };

  const text = (key: "name" | "version" | "title" | "summary" | "tags", label: string, max: number, hint?: string) => (
    <Field label={label} hint={hint} htmlFor={`publish-${key}`}>
      <Input id={`publish-${key}`} value={form[key]} maxLength={max} onChange={(e) => set(key, e.target.value)} />
    </Field>
  );
  const flag = (key: "pointerOnly" | "mature" | "hybrid", label: string) => (
    <div className="row" style={{ gap: 8 }}>
      <Switch label={label} checked={form[key]} onChange={(v) => set(key, v)} />
      <span className="small">{label}</span>
    </div>
  );

  return (
    <Card title="Publish to the community" subtitle="Make a signed package from a folder. Nothing leaves this computer until you choose Seed.">
      <div className="stack">
        <Field label="Kind" htmlFor="publish-kind">
          <Select
            id="publish-kind"
            value={form.kind}
            onChange={(e) => set("kind", e.target.value)}
            options={[{ value: "", label: "Choose…" }, ...SHARE_KINDS.map((k) => ({ value: k, label: k }))]}
          />
        </Field>
        {form.kind === "collection" ? (
          <Field label="Items" hint="One item per line: its address, then a note if you like." htmlFor="publish-items">
            <TextArea id="publish-items" rows={4} maxLength={14000} value={form.items} onChange={(e) => set("items", e.target.value)} />
            <Button size="sm" variant="ghost" onClick={() => void addMine()} busy={busy}>
              Fill in my community items
            </Button>
          </Field>
        ) : (
          <Field label="Folder" hint="The folder that holds only what you want to share." htmlFor="publish-source">
            <FolderInput id="publish-source" value={form.source} maxLength={4096} onChange={(v) => set("source", v)} />
          </Field>
        )}
        {text("name", "Name", 64, "Lowercase letters, digits and '-', such as sql-helper.")}
        {text("version", "Version", 20)}
        {text("title", "Title", 120)}
        {text("summary", "Summary", 500, "What it does and who it is for. Shown in every search result.")}
        <Field label="Licence" hint="Pick one, or type another SPDX id." htmlFor="publish-licence">
          <ComboInput id="publish-licence" value={form.licence} maxLength={128} onChange={(e) => set("licence", e.target.value)} choices={LICENCES} />
        </Field>
        {text("tags", "Tags", 500, "Optional, separated by commas.")}
        {form.kind === "collection" ? null : flag("pointerOnly", "Share as a link only (without the files)")}
        {form.pointerOnly && form.kind !== "collection" ? (
          <Field label="Links to the original files" hint="One https address per line." htmlFor="publish-urls">
            <TextArea id="publish-urls" rows={2} maxLength={4000} value={form.sourceUrls} onChange={(e) => set("sourceUrls", e.target.value)} />
          </Field>
        ) : null}
        {flag("mature", "Mature content (18+)")}
        {flag("hybrid", "Add a post-quantum signature")}
        {error ? <Callout tone="danger">{error}</Callout> : null}
        {!review && !made ? (
          <div>
            <Button onClick={check} busy={busy} disabled={problem !== null}>
              {form.kind === "collection" ? "Check collection" : "Check folder"}
            </Button>{" "}
            {problem ? <span className="small muted">{problem}</span> : null}
          </div>
        ) : null}
        {review ? (
          <div className="stack" aria-label="Review">
            <KeyValues
              items={[
                ["Package", review.package],
                ["Files", `${review.files}, ${formatBytes(review.bytes)}`],
                ["Scripts", review.containsScripts ? "yes, labelled for everyone who looks at it" : "none"],
                // CSH-28: the review already checked each record's signature and that it is about a file of this folder.
                ["Signed test records", review.proofs ? `${review.proofs}, each about a file in this folder` : "none"],
              ]}
            />
            {review.removed > 0 ? (
              <Callout tone="warn" title={`${review.removed} secret(s) or personal detail(s) found`}>
                <p>They are removed from the package. Your own files stay as they are.</p>
                <ul>
                  {review.findings.map((f, i) => (
                    <li key={i}>
                      <code>{f.path}</code>, {f.what}
                    </li>
                  ))}
                </ul>
                {review.more ? <p>and {review.more} more</p> : null}
              </Callout>
            ) : (
              <Callout tone="ok">No known secrets or personal details were found. Look over the files yourself too: the search knows common patterns only.</Callout>
            )}
            {review.notScanned.length ? (
              <p className="small muted">Not searched because they are not text: {review.notScanned.join(", ")}</p>
            ) : null}
            {review.removed > 0 ? (
              <div className="row" style={{ gap: 8 }}>
                <Switch label="Publish the cleaned copy" checked={accept} onChange={setAccept} />
                <span className="small">Publish the cleaned copy</span>
              </div>
            ) : null}
            <div>
              <Button variant="primary" onClick={sign} busy={busy} disabled={review.removed > 0 && !accept}>
                Sign package
              </Button>
            </div>
          </div>
        ) : null}
        {made ? (
          <Callout tone="ok" title={`${made.package} is signed`}>
            <p>
              It is on this computer only. Its id is <code>{made.manifestCid}</code>.
            </p>
            {seedReady ? (
              <Button onClick={seed} busy={busy}>
                Seed to the community
              </Button>
            ) : (
              <p>Turn on the peer swarm and "Share community packages" above to offer it to others.</p>
            )}
          </Callout>
        ) : null}
      </div>
    </Card>
  );
}
