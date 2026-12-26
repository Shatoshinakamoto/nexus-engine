/**
 * File: claude-ui/src/components/NotebookView.tsx
 * Purpose: Model Workshop › Category database › "Notebook" (plan row NTI-107, found by the NTI-65 study). The person
 *          picks sources in one catdb database (taught documents by name and/or category sub-trees), asks a
 *          question, and a LOCAL model answers from those sources only. Citations are attached by the runtime, not
 *          by the model: each cited sentence shows `[S1]`..`[S6]`, and a click opens the passage it came from;
 *          sentences no shown passage supports are shown marked "not found in your sources", never hidden.
 *          "Overview" summarises the picked sources the same way.
 * Inputs: the database name and its categories (from CategoryDatabase.tsx), the local model list, the person's
 *         picks and question.
 * Outputs: `catdbOp` runtime calls `notebook_ask`, `notebook_overview`, `notebook_passage` (allow-listed in
 *          shared/endpoints.ts and claude-rust core/src/endpoints.rs).
 * Security:
 *  - Answers, passages and names render as React text only (CWE-79); nothing is parsed as HTML or Markdown.
 *  - Picks are capped here (32, like the runtime) and checked again by the runtime (CWE-20, CWE-400); document names
 *    are labels compared in SQL parameters, never paths (CWE-22, CWE-89).
 *  - The model call is made by the runtime to its own loopback chat route; documents never leave the machine
 *    (NIST SC-7). Citations come from the runtime's check of each sentence against the shown passages (OWASP LLM09).
 * Dependencies: React, the shared component kit.
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import type { LocalModel } from "../bridge/types";
import { Badge, Button, Callout, CodeBlock, Field, Input, Select } from "./ui";
import { ComboInput } from "./pickers";

/** Most picks one question may use (the runtime's MAX_PICKS). */
const MAX_PICKS = 32;

interface Sentence {
  text: string;
  cite: string | null;
  passage_id: number | null;
}
interface Shown {
  label: string;
  id: number;
  source: string;
  category: string;
}
interface Answer {
  question: string;
  refused: boolean;
  sentences: Sentence[];
  shown: Shown[];
  model: string;
}
interface OpenPassage {
  id: number;
  category: string;
  source: string;
  text: string;
}

/**
 * Splits the "documents" field into names: one per line or comma-separated, trimmed, empty ones dropped.
 * @param raw what the person typed.
 * @returns at most MAX_PICKS names (the rest are dropped; the caller says so).
 */
export function parseDocumentPicks(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .slice(0, MAX_PICKS);
}

/** The notebook section of one category database. `sources`: document names to offer; others can be typed. */
export function NotebookView({ db, categories, sources, models }: { db: string; categories: string[]; sources: string[]; models: LocalModel[] }) {
  const bridge = useBridge();
  const [docs, setDocs] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [model, setModel] = useState("");
  const [question, setQuestion] = useState("");
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [open, setOpen] = useState<OpenPassage | null>(null);

  const toggle = (path: string) =>
    setPicked((p) => (p.includes(path) ? p.filter((x) => x !== path) : p.length < MAX_PICKS ? [...p, path] : p));

  const run = async (op: "notebook_ask" | "notebook_overview") => {
    const documents = parseDocumentPicks(docs);
    if (!documents.length && !picked.length) return toast("danger", "Notebook", "Pick at least one document or category.");
    if (documents.length + picked.length > MAX_PICKS) return toast("danger", "Notebook", `At most ${MAX_PICKS} sources.`);
    if (!model) return toast("danger", "Notebook", "Choose the local model that answers.");
    if (op === "notebook_ask" && !question.trim()) return toast("danger", "Notebook", "Type a question.");
    const body: Record<string, unknown> = { op, db, model, documents, categories: picked };
    if (op === "notebook_ask") body.prompt = question;
    setBusy(true);
    setOpen(null);
    try {
      const r = await bridge.runtime.call<Answer>("catdbOp", body);
      if (!r.ok) {
        if (!r.declined) toast("danger", "The notebook could not answer", r.error);
        return;
      }
      setAnswer(r.data);
    } finally {
      setBusy(false);
    }
  };

  const openPassage = async (id: number) => {
    const r = await bridge.runtime.call<OpenPassage>("catdbOp", { op: "notebook_passage", db, passage_id: id });
    if (r.ok) setOpen(r.data);
    else if (!r.declined) toast("danger", "Could not open the passage", r.error);
  };

  return (
    <>
      <h4>Notebook</h4>
      <span className="small muted">
        Answers come only from the sources you pick. The citations are checked by NEXUS: a sentence is cited only when a shown passage holds its facts.
      </span>
      <div className="grid cols-2">
        <Field label="Documents" htmlFor="nb-docs" hint="Pick from the newest taught documents, or type names separated by commas.">
          <ComboInput id="nb-docs" list="comma" placeholder="report.pdf, minutes.docx" value={docs} onChange={(e) => setDocs(e.target.value)} choices={sources} />
        </Field>
        <Field label="Model that answers" htmlFor="nb-model">
          <Select id="nb-model" value={model} onChange={(e) => setModel(e.target.value)} options={[{ value: "", label: "Choose a local model" }, ...models.map((m) => ({ value: m.name, label: m.name }))]} />
        </Field>
      </div>
      {categories.length ? (
        <div className="row" style={{ gap: 6, flexWrap: "wrap" }} role="group" aria-label="Categories to use as sources">
          {categories.map((c) => (
            <Button key={c} size="sm" variant={picked.includes(c) ? "primary" : "default"} aria-pressed={picked.includes(c)} onClick={() => toggle(c)}>
              {c}
            </Button>
          ))}
        </div>
      ) : null}
      <div className="row" style={{ gap: 8 }}>
        <Input aria-label="Question for the notebook" placeholder="Ask about the picked sources…" value={question} onChange={(e) => setQuestion(e.target.value)} style={{ flex: 1 }} />
        <Button size="sm" variant="primary" disabled={busy} onClick={() => void run("notebook_ask")}>{busy ? "Answering…" : "Ask"}</Button>
        <Button size="sm" disabled={busy} onClick={() => void run("notebook_overview")}>Overview</Button>
      </div>
      {answer ? (
        answer.refused ? (
          <Callout tone="info">Not in the sources you picked.</Callout>
        ) : (
          <div className="stack" aria-label="Notebook answer" style={{ gap: 4 }}>
            {answer.sentences.map((s, i) => (
              <div key={i} className="row" style={{ gap: 6, alignItems: "baseline" }}>
                <span>{s.text}</span>
                {s.cite && s.passage_id != null ? (
                  <Button size="sm" variant="ghost" label={`Open source ${s.cite}`} onClick={() => void openPassage(s.passage_id as number)}>{`[${s.cite}]`}</Button>
                ) : (
                  <Badge tone="warn">not found in your sources</Badge>
                )}
              </div>
            ))}
            <span className="small muted">
              {`Shown to ${answer.model}: ${answer.shown.map((p) => `${p.label} ${p.source}`).join(" · ")}`}
            </span>
          </div>
        )
      ) : null}
      {open ? <CodeBlock code={open.text} label={`Passage ${open.id} · ${open.source} · ${open.category}`} /> : null}
    </>
  );
}
