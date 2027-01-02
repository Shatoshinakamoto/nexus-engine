/**
 * File: claude-ui/src/components/FileMark.tsx
 * Purpose: "Was this made with AI?" in Studio › Gallery (roadmap UIX-38): choose a picture or sound from this computer and
 *          see whether it carries the AI-generated mark of NEXUS, and whether its signature is intact.
 * Inputs: a file the person picks. Outputs: one `verifyFile` runtime call; a sentence on screen. The file is not kept.
 * Security: size and kind are checked before reading (CWE-400). The words in a mark come from whoever made the file, so they
 *           are shortened and shown as plain text (CWE-79). The answer never says "not AI" for a file without a mark.
 * Dependencies: React, the component kit, lib/gallery.ts.
 */

import { useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { MARK_TYPES, fileOrigin, markFileProblem } from "../lib/gallery";
import { useRuntimeUp } from "./PictureMaker";
import { NeedsService } from "./NeedsService";
import { Button, Callout, Card } from "./ui";

/** Base64 of bytes, in parts so that a large file does not overflow the call stack. */
function base64Of(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function FileMark() {
  const bridge = useBridge();
  const up = useRuntimeUp();
  const file = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  const [found, setFound] = useState<ReturnType<typeof fileOrigin> | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const pick = async (f: File | undefined) => {
    if (!f) return;
    setBusy(true);
    setFound(null);
    setProblem(null);
    setName(f.name);
    try {
      const wrong = markFileProblem(new Uint8Array(await f.slice(0, 16).arrayBuffer()), f.size);
      if (wrong) return setProblem(wrong);
      const r = await bridge.runtime.call("verifyFile", { data: base64Of(new Uint8Array(await f.arrayBuffer())) });
      if (r.ok) setFound(fileOrigin(r.data));
      else setProblem(r.error);
    } catch {
      setProblem("That file could not be read.");
    } finally {
      setBusy(false);
      // The same file can be chosen again.
      if (file.current) file.current.value = "";
    }
  };

  return (
    <Card title="Was this made with AI?" subtitle="Look for the mark that NEXUS puts into its pictures and sounds">
      <NeedsService to="check a file" />
      <div className="stack">
        <div className="row">
          <input ref={file} type="file" accept={MARK_TYPES} className="sr-only" tabIndex={-1} aria-label="File to check" onChange={(e) => void pick(e.target.files?.[0])} />
          <Button icon="folder" busy={busy} disabled={!up} onClick={() => file.current?.click()}>Choose a file…</Button>
          <span className="small muted">PNG, GIF or WAV, up to 4 MB. It stays on this computer.</span>
        </div>
        <div aria-live="polite">
          {problem ? <Callout tone="danger" title={`${name} was not checked.`}>{problem}</Callout> : null}
          {found ? (
            <Callout tone={found.tone} title={name}>
              {found.text}
              {found.facts ? ` The mark says: ${found.facts}.` : ""}
            </Callout>
          ) : null}
        </div>
      </div>
    </Card>
  );
}
