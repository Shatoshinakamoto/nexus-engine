/**
 * File: claude-ui/src/components/NxdbStores.tsx
 * Purpose: Model Workshop › "NXDB stores" (nexus-database plan row NXDB-39b): the desktop side of NXDB, the owner's
 *          own LLM database format (built with the `nxdb` CLI from the nexus-database repository). The runtime gives a
 *          chat the passages of a registered store that relate to its message, with numbered sources
 *          (docs/features/nxdb-chat-context.md). This card turns that on or off, chooses automatic use for bound
 *          models and the context budget, registers and removes store folders (optionally bound to a model), shows
 *          whether each folder is a store and whether the `nxdb` helper was found, and previews the exact context a
 *          chat would get for a question (after the same content-gate step as a chat).
 * Inputs: `nxdbList` and `nxdbContext` through the bridge; the person's typing; the local model list.
 * Outputs: `nxdbConfigSet` (a patch: only the keys sent change) and `nxdbContext` runtime calls.
 * Security:
 *  - Off by default; `nxdbConfigSet` is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit), so a compromised
 *    window cannot switch on context injection or register a folder by itself (NIST AC-3, AU-2, CISA Secure by
 *    Design).
 *  - Names, paths, models, budgets and questions are checked in lib/nxdb.ts before a request is built and again by
 *    the runtime (CWE-20, CWE-22, CWE-400); a preview names a registered store, never a path.
 *  - Removing a store only unregisters it: the folder is never changed or deleted (the runtime only ever reads a
 *    store, in a read-only helper jail on Linux).
 *  - Store text, sources and runtime answers render as React text only (CWE-79).
 * Dependencies: React, the shared component kit, lib/nxdb.ts.
 */

import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { addStoreBody, budgetProblem, explainNxdbError, nxdbErrorText, previewBody, removeStoreBody, type StoreEntry } from "../lib/nxdb";
import type { LocalModel } from "../bridge/types";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, Switch, TextArea } from "./ui";

interface StoreRow extends StoreEntry {
  ok: boolean;
  error?: string;
}
interface Listing {
  enabled: boolean;
  auto_bound: boolean;
  budget_tokens: number;
  helper_found: boolean;
  stores: StoreRow[];
}
interface Source {
  n: number;
  source: string;
  partition_root: string;
  cite?: string;
}
interface Preview {
  block: string;
  report: {
    store?: string;
    path?: string;
    tokens?: number;
    compose_ms?: number;
    sources?: Source[];
    left_out_by_gate?: number;
  } | null;
}

/** The NXDB stores step. */
export function NxdbStores({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const [list, setList] = useState<Listing | null>(null);
  const [listError, setListError] = useState("");
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  const [path, setPath] = useState("");
  const [model, setModel] = useState("");
  const [budget, setBudget] = useState("1024");
  const [store, setStore] = useState("");
  const [question, setQuestion] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);

  const refresh = async (keep = store) => {
    const r = await bridge.runtime.call<Listing>("nxdbList", {});
    if (!r.ok) {
      setList(null);
      setListError(r.error);
      return;
    }
    setListError("");
    setList(r.data);
    setBudget(String(r.data.budget_tokens));
    setStore(keep && r.data.stores.some((s) => s.name === keep) ? keep : r.data.stores[0]?.name ?? "");
  };
  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /** Sends a config patch (native confirmation first); `done` is shown when the runtime saved it. */
  const save = async (patch: Record<string, unknown>, done?: string): Promise<boolean> => {
    setBusy(true);
    const r = await bridge.runtime.call("nxdbConfigSet", patch);
    setBusy(false);
    if (!r.ok) {
      if (!r.declined) toast("danger", "NXDB settings were not changed", explainNxdbError(r.error));
      return false;
    }
    if (done) toast("ok", done);
    await refresh();
    return true;
  };
  const register = async () => {
    if (!list) return;
    const b = addStoreBody(list.stores, name, path, model);
    if ("problem" in b) return toast("danger", "Add a store", b.problem);
    if (await save(b.body, `Registered ${name.trim()}`)) {
      setName("");
      setPath("");
      setModel("");
    }
  };
  const unregister = async (n: string) => {
    if (list) await save(removeStoreBody(list.stores, n), `Removed ${n} from the list (the folder was not touched)`);
  };
  const saveBudget = async () => {
    const n = Number(budget);
    const problem = budgetProblem(n);
    if (problem) return toast("danger", "Context budget", problem);
    await save({ budget_tokens: n }, `Context budget set to ${n} tokens`);
  };
  const runPreview = async () => {
    const b = previewBody(store, question);
    if ("problem" in b) return toast("danger", "Preview", b.problem);
    setBusy(true);
    const r = await bridge.runtime.call<Preview>("nxdbContext", b.body);
    setBusy(false);
    if (!r.ok) {
      setPreview(null);
      if (!r.declined) toast("danger", "No preview", explainNxdbError(r.error));
      return;
    }
    setPreview(r.data);
  };

  if (!list) {
    const damaged = listError.includes("bad_config");
    return (
      <Card title="NXDB stores" subtitle="Your own NXDB databases as chat context, with numbered sources">
        {damaged ? (
          <>
            <Callout tone="danger">{nxdbErrorText("bad_config")}</Callout>
            <div className="row">
              <Button size="sm" disabled={busy} onClick={() => void save({ stores: [] }, "The store list was reset; register your stores again")}>Reset the store list</Button>
            </div>
          </>
        ) : (
          <span className="small muted">Start nexus-runtime (Home or Settings › Services) to use NXDB stores.</span>
        )}
      </Card>
    );
  }
  const modelOptions = [{ value: "", label: "No model" }, ...models.map((m) => ({ value: m.name, label: m.name }))];
  return (
    <Card title="NXDB stores" subtitle="Chats get the passages of a store that relate to each message, with numbered sources">
      <div className="row" style={{ gap: 16, flexWrap: "wrap" }}>
        <Switch checked={list.enabled} disabled={busy} onChange={(on) => void save({ enabled: on })} label="NXDB stores on" />
        <span>NXDB stores {list.enabled ? "on" : "off"}</span>
        <Switch checked={list.enabled && list.auto_bound} disabled={busy || !list.enabled} onChange={(a) => void save({ auto_bound: a })} label="Use with bound models automatically" />
        <span className="small muted">Chats with a bound model get its store's context without naming it</span>
      </div>
      {list.helper_found ? null : <Callout tone="warn">{nxdbErrorText("nxdb_unavailable")}</Callout>}
      {!list.enabled ? (
        <Callout tone="info">Off: no chat gets NXDB context. You can still register stores below. Turning it on asks you first.</Callout>
      ) : null}
      <h4>Registered stores</h4>
      {list.stores.length ? (
        <ul className="stack" style={{ listStyle: "none", padding: 0, margin: 0, gap: 4 }} aria-label="Registered NXDB stores">
          {list.stores.map((s) => (
            <li key={s.name} className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <Badge tone={s.ok ? "ok" : "danger"}>{s.ok ? "ready" : "not readable"}</Badge>
              <strong>{s.name}</strong>
              <code className="small" style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={s.path}>{s.path}</code>
              {s.model ? <Badge tone="accent">{`bound to ${s.model}`}</Badge> : null}
              {s.ok || !s.error ? null : <span className="small muted">{nxdbErrorText(s.error)}</span>}
              <Button size="sm" variant="ghost" icon="x" disabled={busy} label={`Remove ${s.name} from the list`} onClick={() => void unregister(s.name)} />
            </li>
          ))}
        </ul>
      ) : <span className="small muted">No store registered yet. Build one with `nxdb store build CORPUS.jsonl FOLDER`, then add its folder here.</span>}
      <h4>Add a store</h4>
      <div className="grid cols-2">
        <Field label="Name" htmlFor="nxdb-name" hint="1-48 lowercase letters, digits, _ or -; chats use this name">
          <Input id="nxdb-name" placeholder="wiki" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Store folder" htmlFor="nxdb-path" hint="Full path of the folder holding router.nxdbp; it is only read">
          <Input id="nxdb-path" placeholder="/home/you/stores/wiki" value={path} onChange={(e) => setPath(e.target.value)} />
        </Field>
        <Field label="Give its context to model (optional)" htmlFor="nxdb-model">
          <Select id="nxdb-model" value={model} onChange={(e) => setModel(e.target.value)} options={modelOptions} />
        </Field>
      </div>
      <div className="row"><Button size="sm" icon="plus" disabled={busy} onClick={() => void register()}>Add store</Button></div>
      <h4>Context budget</h4>
      <div className="row" style={{ gap: 8, alignItems: "end" }}>
        <Field label="Tokens per chat turn" htmlFor="nxdb-budget" hint="64-8,192; more context costs more prompt time">
          <Input id="nxdb-budget" style={{ width: 120 }} value={budget} onChange={(e) => setBudget(e.target.value)} />
        </Field>
        <Button size="sm" disabled={busy} onClick={() => void saveBudget()}>Save budget</Button>
      </div>
      {list.enabled && list.stores.length ? (
        <>
          <h4>Preview a question</h4>
          <div className="grid cols-2">
            <Field label="Store" htmlFor="nxdb-store">
              <Select id="nxdb-store" value={store} onChange={(e) => { setStore(e.target.value); setPreview(null); }} options={list.stores.map((s) => ({ value: s.name, label: s.name }))} />
            </Field>
          </div>
          <Field label="Question" htmlFor="nxdb-q"><TextArea id="nxdb-q" rows={2} placeholder="Who is Edwin Towler?" value={question} onChange={(e) => setQuestion(e.target.value)} /></Field>
          <div className="row" style={{ gap: 8 }}>
            <Button size="sm" icon="play" disabled={busy} onClick={() => void runPreview()}>Preview context</Button>
            <span className="small muted">Shows exactly what a chat naming this store would be given.</span>
          </div>
          {preview ? (
            preview.block ? (
              <>
                <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                  {preview.report?.sources ? <Badge tone="neutral">{`${preview.report.sources.length} sources`}</Badge> : null}
                  {typeof preview.report?.tokens === "number" ? <Badge tone="neutral">{`about ${preview.report.tokens} tokens`}</Badge> : null}
                  {typeof preview.report?.compose_ms === "number" ? <Badge tone="neutral">{`${preview.report.compose_ms.toFixed(1)} ms`}</Badge> : null}
                  {preview.report?.left_out_by_gate ? <Badge tone="warn">{`${preview.report.left_out_by_gate} passages left out by the content check`}</Badge> : null}
                </div>
                {preview.report?.sources?.length ? (
                  <ul className="small" style={{ margin: 0 }} aria-label="Preview sources">
                    {preview.report.sources.map((s) => <li key={s.n}>{`[${s.n}] ${s.cite ?? s.source}`}</li>)}
                  </ul>
                ) : null}
                <CodeBlock code={preview.block} label="Context block" />
              </>
            ) : <span className="small muted">Nothing in this store relates to that question.</span>
          ) : null}
        </>
      ) : null}
    </Card>
  );
}
