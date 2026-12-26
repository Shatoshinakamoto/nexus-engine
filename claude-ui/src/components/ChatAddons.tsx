/**
 * File: claude-ui/src/components/ChatAddons.tsx
 * Purpose: "Add-ons for chats" in Model Workshop › Train LoRA (roadmap UIX-23): the add-ons each model has in memory, a way to
 *          add one from a file, and to take one out. Chat then offers them beside the message box, for one chat at a time.
 * Inputs: `adapterLibrary` answers; the person's model and file. Outputs: `adapterLibraryAdd` (asks in the native dialog)
 *         and `adapterLibraryRemove` runtime calls.
 * Security: only a signed `.nxu` update enters, and the runtime checks its signature and its model first (CWE-345). The path is
 *           checked again by the runtime (CWE-22). Names are React text (CWE-79).
 * Dependencies: React, the component kit, lib/chatAddons.ts, lib/nxuTools.ts.
 */

import { useEffect, useState } from "react";
import type { LocalModel } from "../bridge/types";
import { asLoad, useBridge } from "../lib/bridge-context";
import { readAddons } from "../lib/chatAddons";
import { nxuPath } from "../lib/nxuTools";
import { toast, useAsync } from "../lib/store";
import { NeedsService } from "./NeedsService";
import { PathPicker } from "./PathPicker";
import { Button, Card, Field, Select, fmtBytes } from "./ui";

const fileName = (path: string) => (path.split(/[\\/]/).pop() ?? path).replace(/\.nexus$/i, "");

/** @param version Changes when another part of the page added one, so the list is read again. */
export function ChatAddons({ models, version = 0 }: { models: readonly LocalModel[]; version?: number }) {
  const bridge = useBridge();
  const list = useAsync(() => asLoad(bridge.runtime.call("adapterLibrary")), []);
  const nexus = models.filter((m) => /\.nexus$/i.test(m.path));
  const [model, setModel] = useState("");
  const [file, setFile] = useState("");
  const [busy, setBusy] = useState("");
  const { refresh } = list;
  useEffect(() => {
    if (version > 0) refresh();
  }, [version, refresh]);

  const chosen = model || nexus[0]?.path || "";
  const shown = readAddons(list.data).filter((m) => m.addons.length > 0);

  const add = async () => {
    setBusy("add");
    const r = await bridge.runtime.call("adapterLibraryAdd", { model: fileName(chosen), path: file.trim() });
    setBusy("");
    if (!r.ok) return r.declined ? undefined : toast("danger", "The add-on was not added", r.error);
    setFile("");
    toast("ok", "Add-on added", `Choose it in a chat with ${fileName(chosen)}.`);
    refresh();
  };
  const remove = async (name: string, id: string) => {
    setBusy(id);
    const r = await bridge.runtime.call("adapterLibraryRemove", { model: name, update_id: id });
    setBusy("");
    if (!r.ok) toast("danger", "The add-on was not removed", r.error);
    refresh();
  };

  return (
    <Card title="Add-ons for chats" subtitle="A chat can use one of these without changing the model for other chats">
      <div className="stack">
        <NeedsService to="use add-ons" />
        {shown.length === 0 ? <span className="small muted">No add-on is in memory. Train one above, or add a file.</span> : null}
        {shown.map((m) => (
          <ul key={m.model} className="unstyled stack" style={{ gap: 4 }} aria-label={`Add-ons of ${m.model}`}>
            {m.addons.map((a) => (
              <li key={a.id} className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                <strong style={{ overflowWrap: "anywhere" }}>{a.name}</strong>
                <span className="small muted">
                  {m.model} · {fmtBytes(a.bytes)}
                </span>
                <span style={{ flex: 1 }} />
                <Button size="sm" busy={busy === a.id} aria-label={`Remove ${a.name}`} onClick={() => void remove(m.model, a.id)}>Remove</Button>
              </li>
            ))}
          </ul>
        ))}
        <div className="grid cols-2">
          <Field label="For which model" hint="An add-on works only with the model it was made for.">
            <Select aria-label="Add-on model" value={chosen} onChange={(e) => setModel(e.target.value)} options={nexus.length ? nexus.map((m) => ({ value: m.path, label: m.name })) : [{ value: "", label: "No .nexus model found" }]} />
          </Field>
          <Field label="Add-on file (.nxu)" hint="A signed update, for example the result of a training. It stays in memory as long as the model does.">
            <PathPicker ariaLabel="Add-on file" placeholder="/home/you/updates/my-tone.nxu" value={file} onChange={setFile} />
          </Field>
        </div>
        <div>
          <Button icon="plus" busy={busy === "add"} disabled={!chosen || !nxuPath(file)} onClick={() => void add()}>Add for chats</Button>
        </div>
      </div>
    </Card>
  );
}
