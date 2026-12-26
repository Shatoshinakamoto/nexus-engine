/**
 * File: claude-ui/src/components/OutsidePhoto.tsx
 * Purpose: "A photo from this computer" in Studio's Image card (roadmap UIX-14): pick the photo, then pick or record the
 *          consent that a change of it needs. A consent can be taken back, which locks away everything made with it.
 * Inputs: the photo and the chosen consent (held by PictureMaker.tsx); `mediaConsents` answers.
 * Outputs: `mediaConsentAdd` and `mediaConsentRevoke` runtime calls; the shell asks natively before both.
 * Security: the runtime refuses every outside picture without a valid consent (CWE-862, UNX-SR-22), and this screen never
 *           fills in or ticks anything for the person. All text is React text (CWE-79).
 * Dependencies: React, the component kit, lib/photos.ts.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { CHANGE_CHARS, PHOTO_TYPES, PURPOSES, consentBody, consentProblem, openPhoto, photoSrc, readConsents, refusal, today, type Consent, type NewConsent, type Photo } from "../lib/photos";
import { toast } from "../lib/store";
import { ComboInput } from "./pickers";
import { Button, Callout, Dialog, Field, Input, Select } from "./ui";

const EMPTY: NewConsent = { subject: "", purpose: "", date: "", written: false };

/**
 * @param photo The chosen photo, or null. @param consent The chosen consent's id, or "".
 * @param up True while the runtime answers.
 */
export function OutsidePhoto({ photo, consent, up, onPhoto, onConsent }: { photo: Photo | null; consent: string; up: boolean; onPhoto: (p: Photo | null) => void; onConsent: (id: string) => void }) {
  const bridge = useBridge();
  const file = useRef<HTMLInputElement>(null);
  const [list, setList] = useState<Consent[]>([]);
  const [problem, setProblem] = useState<string | null>(null);
  const [draft, setDraft] = useState<NewConsent | null>(null);
  const [busy, setBusy] = useState(false);
  const chosen = list.find((c) => c.id === consent);

  const load = useCallback(async () => {
    const r = await bridge.runtime.call("mediaConsents");
    if (r.ok) setList(readConsents(r.data));
  }, [bridge]);
  useEffect(() => {
    if (up) void load();
  }, [up, load]);

  const pick = async (f: File | undefined) => {
    if (!f) return;
    setProblem(null);
    try {
      onPhoto(await openPhoto(f, 768, CHANGE_CHARS));
    } catch (e) {
      onPhoto(null);
      setProblem(e instanceof Error ? e.message : "That picture could not be opened.");
    }
    if (file.current) file.current.value = "";
  };

  /** Sends one consent change; true when the runtime did it. */
  const send = async (action: "mediaConsentAdd" | "mediaConsentRevoke", body: Record<string, unknown>, title: string): Promise<boolean> => {
    setBusy(true);
    const r = await bridge.runtime.call(action, body);
    setBusy(false);
    const why = r.ok ? refusal(r.data) : r.error;
    if (why) toast("danger", title, why);
    await load();
    return !why;
  };
  const record = async () => {
    if (!draft || consentProblem(draft)) return;
    const body = consentBody(draft);
    if (!(await send("mediaConsentAdd", body, "The consent was not recorded"))) return;
    onConsent(body.id);
    setDraft(null);
  };
  const takeBack = async () => {
    if (!chosen || !(await send("mediaConsentRevoke", { id: chosen.id, date: today() }, "The consent was not taken back"))) return;
    onConsent("");
    toast("ok", "Consent taken back", "What was made with it is locked away. Copies you saved elsewhere stay.");
  };

  const missing = draft ? consentProblem(draft) : null;
  return (
    <div className="stack">
      <div className="row">
        <input ref={file} type="file" accept={PHOTO_TYPES} className="sr-only" tabIndex={-1} aria-label="Photo file" onChange={(e) => void pick(e.target.files?.[0])} />
        <Button icon="folder" onClick={() => file.current?.click()}>{photo ? "Choose another photo…" : "Choose a photo…"}</Button>
        {photo ? <span className="small muted truncate">{`${photo.name}, ${photo.width} × ${photo.height}`}</span> : null}
      </div>
      {problem ? <Callout tone="danger">{problem}</Callout> : null}
      {photo ? <img src={photoSrc(photo)} alt="The photo to start from" width={192} style={{ maxWidth: "100%", height: "auto", borderRadius: 8 }} /> : null}
      <Field label="Consent" htmlFor="studio-consent" hint="NEXUS cannot tell whether a picture shows a real person, so it always asks. If nobody can be recognised, record yourself as the owner of the picture.">
        <div className="row">
          <Select
            id="studio-consent"
            value={chosen ? consent : ""}
            onChange={(e) => onConsent(e.target.value)}
            style={{ flex: 1, minWidth: 200 }}
            options={[{ value: "", label: list.length ? "Choose who agreed…" : "None recorded yet" }, ...list.map((c) => ({ value: c.id, label: `${c.subject}: ${c.purpose} (${c.date})` }))]}
          />
          <Button icon="plus" disabled={!up} onClick={() => setDraft({ ...EMPTY, date: today() })}>Record a consent…</Button>
          {chosen ? <Button variant="ghost" busy={busy} onClick={() => void takeBack()}>Take it back…</Button> : null}
        </div>
      </Field>
      <Dialog
        open={draft !== null}
        title="Record a consent"
        onClose={() => setDraft(null)}
        footer={
          <>
            <Button onClick={() => setDraft(null)}>Cancel</Button>
            <Button variant="primary" busy={busy} disabled={!draft || missing !== null} onClick={() => void record()}>Record</Button>
          </>
        }
      >
        {draft ? (
          <div className="stack">
            <p className="small muted">The record stays in the runtime on this computer until the runtime stops. A finished picture names only the record's number.</p>
            <Field label="Who agreed" htmlFor="consent-who">
              <Input id="consent-who" value={draft.subject} maxLength={128} autoComplete="off" onChange={(e) => setDraft({ ...draft, subject: e.target.value })} />
            </Field>
            <Field label="To what" htmlFor="consent-what">
              <ComboInput id="consent-what" choices={PURPOSES} value={draft.purpose} maxLength={512} onChange={(e) => setDraft({ ...draft, purpose: e.target.value })} />
            </Field>
            <Field label="On which day" htmlFor="consent-date">
              <Input id="consent-date" type="date" max={today()} value={draft.date} onChange={(e) => setDraft({ ...draft, date: e.target.value })} />
            </Field>
            <label className="row nowrap">
              <input type="checkbox" checked={draft.written} onChange={(e) => setDraft({ ...draft, written: e.target.checked })} />
              <span>I have this consent in writing, or the picture is mine and shows nobody else.</span>
            </label>
            {missing ? <span className="small muted">{missing}</span> : null}
          </div>
        ) : null}
      </Dialog>
    </div>
  );
}
