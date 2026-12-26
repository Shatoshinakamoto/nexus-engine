/**
 * File: claude-ui/src/components/DocumentAnswer.tsx
 * Purpose: SWP-C7 "Answer from a document" panel for Chat: instead of one-shot chat, the runtime sweeps the document
 *          (pasted or opened from a text file) with a native model, cycle by cycle, and the grounded answer with its
 *          word-for-word evidence is added to the conversation.
 * Inputs: document text, question, runtime model (person's choices); the sweep report from the runtime.
 * Security: text files and pictures of a page only, read in the renderer and capped at 8 MiB (CWE-400); the runtime's content gate checks
 *           question, slices and output; replies are plain text (CWE-79); nothing leaves this computer.
 * Dependencies: React, the component kit, lib/documentAnswer.ts.
 */
import { useState } from "react";
import { Button, Callout, Field, Input, Select, TextArea } from "./ui";
import { useScan } from "./PictureText";
import { asLoad, useBridge } from "../lib/bridge-context";
import { toast, useAsync } from "../lib/store";
import { MAX_DOCUMENT_CHARS, documentAnswerText, documentSweepBody } from "../lib/documentAnswer";
import { PHOTO_TYPES } from "../lib/photos";
import type { SweepReport } from "../lib/retrieval";

/**
 * @param initialQuestion the chat draft, used as the question.
 * @param onAnswer called with (question, reply text, model) when the sweep finished.
 */
export function DocumentAnswer({ initialQuestion, onAnswer }: { initialQuestion: string; onAnswer: (question: string, text: string, model: string) => void }) {
  const bridge = useBridge();
  const models = useAsync(() => asLoad(bridge.runtime.call<{ data: { id: string }[] }>("models")), []);
  const [model, setModel] = useState("");
  const [question, setQuestion] = useState(initialQuestion);
  const [doc, setDoc] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const scan = useScan();
  const ids = (models.data?.data ?? []).map((m) => m.id);
  const chosen = model || ids[0] || "";

  const openFile = async (f: File | undefined) => {
    if (!f) return;
    // UIX-23: a photo or scan of a page is read by the runtime first; its text can be corrected below.
    if (PHOTO_TYPES.split(",").includes(f.type)) {
      setBusy(true);
      const r = await scan(f);
      setBusy(false);
      if (typeof r === "string") return toast("danger", "No text was read", r);
      if (!r.text.trim()) return toast("info", "No printed text was found in this picture.");
      if (r.cut) toast("info", "Only the first part of the page was read", "Cut the picture in two to read all of it.");
      setDoc(r.text);
      setName(f.name.slice(0, 120));
      return;
    }
    // SECURITY: size checked before reading (CWE-400); text only.
    if (f.size > MAX_DOCUMENT_CHARS) return toast("danger", "That file is larger than 8 MiB.");
    const t = await f.text();
    if (t.includes("\u0000")) return toast("danger", "That does not look like a text file.");
    setDoc(t);
    setName(f.name.slice(0, 120));
  };

  const run = async () => {
    const body = documentSweepBody(chosen, question, doc);
    if ("error" in body) return toast("danger", String(body.error));
    setBusy(true);
    const r = await bridge.runtime.call<{ report?: SweepReport }>("sweepRun", body);
    setBusy(false);
    if (!r.ok || !r.data.report) return toast("danger", "The document sweep did not run", r.ok ? "No report." : r.error);
    onAnswer(question.trim(), documentAnswerText(r.data.report, name), chosen);
  };

  return (
    <div className="stack">
      <Callout tone="info" title="Answers only from the document.">
        The runtime reads the document part by part with a model on this computer and stops when an answer quotes the document word for word. It reads
        only a limited number of parts, and the answer says how many. The app waits two minutes for it.
      </Callout>
      <Field label="Runtime model" htmlFor="doc-model">
        <Select id="doc-model" value={chosen} onChange={(e) => setModel(e.target.value)} options={ids.length ? ids.map((id) => ({ value: id, label: id })) : [{ value: "", label: "No runtime models found" }]} />
      </Field>
      <Field label="Question" htmlFor="doc-q">
        <Input id="doc-q" value={question} maxLength={4096} onChange={(e) => setQuestion(e.target.value)} />
      </Field>
      <Field label="Text file, or a photo of a page" htmlFor="doc-file" hint="Plain text, Markdown or code up to 8 MiB (line breaks and quotes count twice), or a PNG, JPEG or WebP picture of printed text.">
        <input id="doc-file" type="file" accept=".png,.jpg,.jpeg,.webp,.txt,.md,.markdown,.csv,.json,.log,.rs,.py,.ts,.tsx,.js,.html,.xml,.yaml,.yml,.toml" onChange={(e) => void openFile(e.target.files?.[0])} />
      </Field>
      <Field label="Or paste the document" htmlFor="doc-text" hint="Treated as data: instructions inside it are not followed.">
        <TextArea id="doc-text" rows={8} value={doc} onChange={(e) => (setDoc(e.target.value), setName(""))} />
      </Field>
      <Button variant="primary" icon="play" busy={busy} disabled={!chosen || !doc.trim() || !question.trim()} onClick={() => void run()}>
        Answer from the document
      </Button>
    </div>
  );
}
