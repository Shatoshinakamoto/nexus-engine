/**
 * File: claude-ui/src/components/PictureText.tsx
 * Purpose: "Text from a picture" in Studio (roadmap UIX-23): choose a photo or scan of a printed page and get its text, to
 *          correct and copy. The runtime reads it on this computer. Chat's "Answer from a document" uses `useScan` too.
 * Inputs: a picture the person picks. Outputs: `ocrRead` runtime calls; the text on screen and, when asked, the clipboard.
 * Security: the picture is checked, drawn again and limited (lib/photos.ts, CWE-400). The text that comes back was written by
 *           whoever made the page: it is shown as plain text only and never followed (CWE-79, OWASP LLM01).
 * Dependencies: React, the component kit, lib/photos.ts.
 */

import { useCallback, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { PHOTO_TYPES, SCAN_CHARS, openPhoto, photoSrc, readScan, scanProblem, type Photo, type ScanText } from "../lib/photos";
import { toast } from "../lib/store";
import { useRuntimeUp } from "./PictureMaker";
import { NeedsService } from "./NeedsService";
import { Button, Callout, Card, Field, TextArea } from "./ui";

/** Reads the text of a picture file; the answer is the text or a sentence that says what went wrong. */
export function useScan(): (f: File, onPhoto?: (p: Photo) => void) => Promise<ScanText | string> {
  const bridge = useBridge();
  return useCallback(
    async (f, onPhoto) => {
      let photo: Photo;
      try {
        photo = await openPhoto(f, 2400, SCAN_CHARS);
      } catch (e) {
        return e instanceof Error ? e.message : "That picture could not be opened.";
      }
      onPhoto?.(photo);
      const r = await bridge.runtime.call("ocrRead", { image: photo.base64 });
      return r.ok ? (readScan(r.data) ?? "The runtime gave no text.") : scanProblem(r.error);
    },
    [bridge],
  );
}

export function PictureText() {
  const up = useRuntimeUp();
  const scan = useScan();
  const file = useRef<HTMLInputElement>(null);
  const [photo, setPhoto] = useState<Photo | null>(null);
  const [found, setFound] = useState<ScanText | null>(null);
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const pick = async (f: File | undefined) => {
    if (!f) return;
    setBusy(true);
    setProblem(null);
    setPhoto(null);
    setFound(null);
    const r = await scan(f, setPhoto);
    setBusy(false);
    if (file.current) file.current.value = "";
    if (typeof r === "string") return setProblem(r);
    setFound(r);
    setText(r.text);
  };
  const copy = () => void navigator.clipboard?.writeText(text).then(() => toast("ok", "Copied"), () => toast("danger", "The clipboard is not available."));

  return (
    <Card title="Text from a picture" subtitle="Turn a photo or scan of a printed page into text you can copy">
      <NeedsService to="read pictures" />
      <div className="stack">
        <div className="row">
          <input ref={file} type="file" accept={PHOTO_TYPES} className="sr-only" tabIndex={-1} aria-label="Picture with text" onChange={(e) => void pick(e.target.files?.[0])} />
          <Button variant="primary" icon="folder" busy={busy} disabled={!up} onClick={() => file.current?.click()}>Choose a picture…</Button>
          {busy ? <span className="small muted">Reading line by line, a few seconds for each. The app waits two minutes, so cut a full page into parts.</span> : null}
        </div>
        {photo ? <img src={photoSrc(photo)} alt="The picture that is read" width={192} style={{ maxWidth: "100%", height: "auto", borderRadius: 8 }} /> : null}
        {problem ? <Callout tone="danger" title="No text was read.">{problem}</Callout> : null}
        {found && !found.text.trim() ? <Callout tone="info">No printed text was found in this picture.</Callout> : null}
        {found?.text.trim() ? (
          <>
            {found.cut ? <Callout tone="warn">The page has more lines than the runtime reads at once, so the end is missing. Cut the picture in two.</Callout> : null}
            <Field label="Text" htmlFor="studio-scan-text" hint={`${found.lines} lines, read by ${found.model}. Check it: handwriting and small print are often read wrongly.`}>
              <TextArea id="studio-scan-text" rows={8} value={text} onChange={(e) => setText(e.target.value)} />
            </Field>
            <div className="row"><Button icon="copy" onClick={copy}>Copy text</Button></div>
          </>
        ) : null}
      </div>
    </Card>
  );
}
