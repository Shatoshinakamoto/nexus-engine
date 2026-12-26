/**
 * File: claude-ui/src/components/CategoryDatabase.tsx
 * Purpose: Model Workshop › "Category database": the desktop side of the owner's experimental `.dbrt` / catdb design
 *          (thread "Add .dbrt database model format to desktop", 2026-12-07). A category database sorts what you teach
 *          into categories and sub-categories; each prompt is routed down that tree and only the related passages go to
 *          the model as context. Teaching and forgetting take milliseconds (no retraining), and pages read during
 *          research are cached and learned, so a link is not read again.
 *          The card turns the feature on or off, creates databases (optionally bound to a model so its chats get the
 *          context), teaches passages, tries a prompt (route + context), uses the research cache and forgets passages.
 *          It also holds the "Learned sites" section (LearnedSites.tsx): whole sites read slowly into a database.
 *          "Teach a file…" (NTI-75) sends a picked office file, PDF, e-book, HTML, JSON or Markdown file to the runtime,
 *          which converts it in its isolated helper and teaches one passage per section, each citing the file.
 *          The "Notebook" section (NotebookView.tsx, NTI-107) answers from picked sources with checked citations.
 * Inputs: `catdbConfig`, `catdbList`, `catdbOp` through the bridge; the person's typing and picked file; the local
 *         model list.
 * Outputs: `catdbConfigSet` and `catdbOp` runtime calls; `catdb.teachFile` bridge calls.
 * Security:
 *  - Off by default; `catdbConfigSet` is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit), so a compromised
 *    window cannot switch on context injection by itself (NIST AC-3, AU-2, CISA Secure by Design).
 *  - Names, categories, sizes and links are checked in lib/catdb.ts before a request is built and again by the
 *    runtime (CWE-20, CWE-22, CWE-400); the window and runtime never open a link (CWE-918).
 *  - Taught text and runtime answers render as React text only (CWE-79).
 *  - A picked file is never parsed in the window: its name (label only, CWE-22) and size (2.5 MiB, CWE-400) are
 *    checked here and natively, and conversion happens only in the runtime's imprisoned helper (UNX-SR-07).
 * Dependencies: React, the shared component kit, lib/catdb.ts.
 */

import { useEffect, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { bareModelName, dbNameProblem, normalizeCategory, rememberBody, TEACH_FILE_EXTENSIONS, teachBody, teachFileProblem } from "../lib/catdb";
import { toBase64 as bytesToBase64 } from "../lib/voice";
import type { LocalModel } from "../bridge/types";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, Switch, TextArea } from "./ui";
import { ComboInput, NumberInput } from "./pickers";
import { numberChoices } from "../lib/pickers";
import { LearnedSites } from "./LearnedSites";
import { NotebookView } from "./NotebookView";

interface DbStats {
  categories: number;
  passages: number;
  vocabulary: number;
  research_entries: number;
  bound_model: string | null;
  file_bytes: number;
}
interface DbRow {
  name: string;
  stats?: DbStats;
  error?: string;
}
interface Listing {
  enabled: boolean;
  auto_bound: boolean;
  databases: DbRow[];
}
interface Category {
  path: string;
  depth: number;
  docs: number;
}
interface Passage {
  id: number;
  category: string;
  source: string;
  preview: string;
}

/** The Category database step. */
export function CategoryDatabase({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const [list, setList] = useState<Listing | null>(null);
  const [db, setDb] = useState("");
  const [busy, setBusy] = useState(false);
  const [newName, setNewName] = useState("");
  const [newModel, setNewModel] = useState("");
  const [cats, setCats] = useState<Category[]>([]);
  const [passages, setPassages] = useState<Passage[]>([]);
  const [category, setCategory] = useState("");
  const [source, setSource] = useState("");
  const [text, setText] = useState("");
  const [prompt, setPrompt] = useState("");
  const [tryResult, setTryResult] = useState<unknown>(null);
  const [url, setUrl] = useState("");
  const [title, setTitle] = useState("");
  const [ttl, setTtl] = useState("30");
  const [lookup, setLookup] = useState<unknown>(null);
  const [fileBusy, setFileBusy] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const nexusModels = models.filter((m) => m.format === "dbrt" || m.format === "nexus-ternary" || m.format === "nxm");

  const op = async (body: Record<string, unknown>): Promise<Record<string, unknown> | null> => {
    const r = await bridge.runtime.call<Record<string, unknown>>("catdbOp", body);
    if (!r.ok) {
      if (!r.declined) toast("danger", "The category database refused that", r.error);
      return null;
    }
    return r.data;
  };

  // PC check 2026-12-13: the counters (categories, passages, links) come from catdbList, so every change re-reads the
  // list too, not only the categories and passages below; before, they stayed at 0 after a file was taught.
  const refresh = async (keep = db) => {
    const r = await bridge.runtime.call<Listing>("catdbList", {});
    if (!r.ok) {
      setList(null);
      return;
    }
    setList(r.data);
    const pick = keep && r.data.databases.some((d) => d.name === keep) ? keep : r.data.databases[0]?.name ?? "";
    setDb(pick);
    if (pick && r.data.enabled) await refreshDb(pick);
  };
  const refreshDb = async (name: string) => {
    const c = await bridge.runtime.call<Category[]>("catdbOp", { op: "categories", db: name });
    setCats(c.ok && Array.isArray(c.data) ? c.data : []);
    const p = await bridge.runtime.call<Passage[]>("catdbOp", { op: "passages", db: name, limit: 50 });
    setPassages(p.ok && Array.isArray(p.data) ? p.data : []);
  };
  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const setConfig = async (enabled: boolean, auto_bound: boolean) => {
    setBusy(true);
    const r = await bridge.runtime.call("catdbConfigSet", { enabled, auto_bound });
    setBusy(false);
    if (!r.ok && !r.declined) toast("danger", "Could not change the category database", r.error);
    await refresh();
  };
  const create = async () => {
    const problem = dbNameProblem(newName);
    if (problem) return toast("danger", "Database name", problem);
    const body: Record<string, unknown> = { op: "create", db: newName };
    if (newModel) body.model = bareModelName(newModel);
    if (await op(body)) {
      toast("ok", `Created ${newName}`);
      setNewName("");
      await refresh(newName);
    }
  };
  const teach = async () => {
    const t = teachBody(db, category, text, source);
    if ("problem" in t) return toast("danger", "Teach", t.problem);
    const r = await op(t.body);
    if (r) {
      toast("ok", r.new ? `Taught to ${String(r.category)}` : "Already taught; nothing changed");
      setText("");
      await refresh(db);
    }
  };
  /**
   * NTI-75 "Teach a file": reads the picked file (checked name and size first), sends it base64-encoded through the
   * catdb.teachFile bridge method; the runtime converts it in its isolated helper and cites the file per section.
   * SECURITY: nothing is parsed in the window; the name is a label only (CWE-22); 2.5 MiB cap (CWE-400).
   */
  const teachFile = async (file: File | undefined) => {
    if (!file) return;
    const cat = normalizeCategory(category);
    if (!cat) return toast("danger", "Teach a file", "Choose a category first, e.g. science/space.");
    const problem = teachFileProblem(file.name, file.size);
    if (problem) return toast("danger", "Teach a file", problem);
    setFileBusy(true);
    try {
      const document = bytesToBase64(new Uint8Array(await file.arrayBuffer()));
      const r = await bridge.catdb.teachFile({ db, category: cat, name: file.name, document });
      if (!r.ok) {
        if (!("declined" in r && r.declined)) toast("danger", "The file was not taught", r.error);
        return;
      }
      toast("ok", r.new ? `Taught ${file.name}: ${r.passages} passages in ${r.category}` : `${file.name} was already taught; nothing changed`);
      await refresh(db);
    } finally {
      setFileBusy(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  };
  const tryPrompt = async () => {
    if (!prompt.trim()) return;
    setTryResult(await op({ op: "context", db, prompt, k: 4, max_chars: 4000, beam: 2 }));
  };
  const lookupUrl = async () => setLookup(await op({ op: "research_lookup", db, url }));
  const remember = async () => {
    const r = rememberBody(db, url, title, category, text, Number(ttl));
    if ("problem" in r) return toast("danger", "Research cache", r.problem);
    if (await op(r.body)) {
      toast("ok", "Stored and learned; this link will not be read again");
      setText("");
      await refresh(db);
    }
  };
  const forget = async (id: number) => {
    if (await op({ op: "forget", db, passage_id: id })) await refresh(db);
  };

  if (!list) {
    return (
      <Card title="Category database" subtitle="Category-routed context, instant teach and forget, research cache">
        <span className="small muted">Start nexus-runtime (Home or Settings › Services) to use the category database.</span>
      </Card>
    );
  }
  const current = list.databases.find((d) => d.name === db);
  return (
    <Card title="Category database" subtitle="Sort what the model should know into categories; each prompt gets only the related passages">
      <div className="row" style={{ gap: 16, flexWrap: "wrap" }}>
        <Switch checked={list.enabled} disabled={busy} onChange={(on) => void setConfig(on, on && list.auto_bound)} label="Category database on" />
        <span>Category database {list.enabled ? "on" : "off"}</span>
        <Switch checked={list.enabled && list.auto_bound} disabled={busy || !list.enabled} onChange={(a) => void setConfig(true, a)} label="Use with bound models automatically" />
        <span className="small muted">Chats with a bound model get its context without asking</span>
      </div>
      {!list.enabled ? (
        <Callout tone="info">Off: nothing is stored and no chat gets extra context. Turning it on asks you first.</Callout>
      ) : (
        <>
          <div className="grid cols-2">
            <Field label="Database" htmlFor="cdb-db">
              <Select id="cdb-db" value={db} onChange={(e) => { setDb(e.target.value); void refreshDb(e.target.value); }} options={list.databases.length ? list.databases.map((d) => ({ value: d.name, label: d.name })) : [{ value: "", label: "No database yet" }]} />
            </Field>
            {current?.stats ? (
              <div className="row" style={{ gap: 6, alignItems: "end", flexWrap: "wrap" }}>
                <Badge tone="neutral">{`${current.stats.categories} categories`}</Badge>
                <Badge tone="neutral">{`${current.stats.passages} passages`}</Badge>
                <Badge tone="neutral">{`${current.stats.research_entries} links cached`}</Badge>
                <Badge tone={current.stats.bound_model ? "accent" : "neutral"}>{current.stats.bound_model ? `bound to ${current.stats.bound_model}` : "not bound"}</Badge>
              </div>
            ) : null}
          </div>
          <div className="grid cols-2">
            <Field label="New database" htmlFor="cdb-new" hint="1-48 lowercase letters, digits, _ or -">
              <Input id="cdb-new" placeholder="research-notes" value={newName} onChange={(e) => setNewName(e.target.value)} />
            </Field>
            <Field label="Give its context to model (optional)" htmlFor="cdb-model">
              <Select id="cdb-model" value={newModel} onChange={(e) => setNewModel(e.target.value)} options={[{ value: "", label: "No model" }, ...nexusModels.map((m) => ({ value: m.name, label: m.name }))]} />
            </Field>
          </div>
          <div className="row"><Button size="sm" icon="plus" onClick={() => void create()}>Create database</Button></div>
          {db ? (
            <>
              <h4>Teach</h4>
              <div className="grid cols-2">
                <Field label="Category" htmlFor="cdb-cat" hint="Up to 6 levels, e.g. science/space/launches">
                  <ComboInput id="cdb-cat" placeholder="science/space" value={category} onChange={(e) => setCategory(e.target.value)} choices={cats.map((c) => ({ value: c.path, detail: `${c.docs} passages` }))} />
                </Field>
                <Field label="Source (optional)" htmlFor="cdb-src"><Input id="cdb-src" placeholder="notes.md" value={source} onChange={(e) => setSource(e.target.value)} /></Field>
              </div>
              <Field label="Text" htmlFor="cdb-text"><TextArea id="cdb-text" rows={4} value={text} onChange={(e) => setText(e.target.value)} /></Field>
              <div className="row" style={{ gap: 8 }}>
                <Button variant="primary" icon="plus" onClick={() => void teach()}>Teach</Button>
                <Button icon="plus" disabled={fileBusy} onClick={() => fileInput.current?.click()}>{fileBusy ? "Teaching file…" : "Teach a file…"}</Button>
                <input
                  ref={fileInput}
                  type="file"
                  aria-label="File to teach"
                  style={{ display: "none" }}
                  accept={TEACH_FILE_EXTENSIONS.map((e) => `.${e}`).join(",")}
                  onChange={(e) => void teachFile(e.target.files?.[0])}
                />
                <span className="small muted">Takes effect at once; no retraining. Files (Word, PDF, slides, sheets, e-books, up to 2.5 MiB) become one passage per section, citing the file.</span>
              </div>
              <h4>Research cache</h4>
              <div className="grid cols-2">
                <Field label="Link" htmlFor="cdb-url"><Input id="cdb-url" placeholder="https://example.org/page" value={url} onChange={(e) => setUrl(e.target.value)} /></Field>
                <Field label="Title / days until stale (0 = never)" htmlFor="cdb-title">
                  <div className="row" style={{ gap: 6 }}>
                    <Input id="cdb-title" placeholder="Title" value={title} onChange={(e) => setTitle(e.target.value)} />
                    <NumberInput aria-label="Days until stale" style={{ width: 80 }} value={ttl} onChange={(e) => setTtl(e.target.value)} min={1} step={1} choices={numberChoices([1,7,30,90,365], "days")} />
                  </div>
                </Field>
              </div>
              <div className="row" style={{ gap: 8 }}>
                <Button size="sm" onClick={() => void lookupUrl()}>Look up link</Button>
                <Button size="sm" onClick={() => void remember()}>Store the text above for this link</Button>
                <span className="small muted">The link is never opened here; paste what was read. Uses the category above.</span>
              </div>
              {lookup ? <CodeBlock code={JSON.stringify(lookup, null, 2)} label="Research cache answer" /> : null}
              <h4>Try a prompt</h4>
              <div className="row" style={{ gap: 8 }}>
                <Input aria-label="Prompt to route" placeholder="Ask something…" value={prompt} onChange={(e) => setPrompt(e.target.value)} style={{ flex: 1 }} />
                <Button size="sm" icon="play" onClick={() => void tryPrompt()}>Route</Button>
              </div>
              {tryResult ? <CodeBlock code={JSON.stringify(tryResult, null, 2)} label="Routing and context" /> : null}
              <h4>Categories</h4>
              {cats.length ? (
                <ul className="small" style={{ margin: 0 }}>{cats.map((c) => <li key={c.path} style={{ marginLeft: (c.depth - 1) * 12 }}>{`${c.path} (${c.docs})`}</li>)}</ul>
              ) : <span className="small muted">Nothing taught yet.</span>}
              <h4>Passages</h4>
              {passages.length ? (
                <ul className="stack" style={{ listStyle: "none", padding: 0, margin: 0, gap: 4 }} aria-label="Taught passages">
                  {passages.map((p) => (
                    <li key={p.id} className="row" style={{ gap: 8, alignItems: "center" }}>
                      <Badge tone="neutral">{p.category}</Badge>
                      <span className="small" style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={p.source}>{p.preview}</span>
                      <Button size="sm" variant="ghost" icon="x" label={`Forget passage ${p.id}`} onClick={() => void forget(p.id)} />
                    </li>
                  ))}
                </ul>
              ) : <span className="small muted">No passages.</span>}
              <NotebookView db={db} categories={cats.map((c) => c.path)} sources={passages.map((x) => x.source)} models={models} />
            </>
          ) : null}
          <LearnedSites databases={list.databases.map((d) => d.name)} preferDb={db} onChanged={() => void refresh(db)} />
        </>
      )}
    </Card>
  );
}
