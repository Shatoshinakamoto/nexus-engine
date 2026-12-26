/**
 * File: claude-ui/src/components/CombinedModel.tsx
 * Purpose: Model Workshop > Bundle .nxm > "Change a combined model" (UIX-38). Opens an existing bundle and lists its
 *          parts; a part can be added, taken out or pointed at a moved file, the last change undone, and the space of
 *          removed parts freed.
 * Inputs: file names of the model scan. Outputs: `compositeVerify` and the five `composite*` changes.
 * Security: every change is a sensitive action that the shell asks about first (NIST AC-6). The runtime keeps all
 *           names inside its models folder (CWE-22) and compares checksums before it accepts a moved file (NIST SI-7).
 */

import { useState } from "react";
import type { LocalModel } from "../bridge/types";
import { useBridge } from "../lib/bridge-context";
import { addBody, keepReason, parseCombined, PART_ROLES, roleName, type Combined, type Part } from "../lib/combined";
import { MODEL_LICENCES } from "../lib/pickers";
import { toast } from "../lib/store";
import { formatBytesCompact } from "./ModelPicker";
import { ComboInput } from "./pickers";
import { Badge, Button, Callout, Card, Dialog, Field, Select, Switch, TableWrap } from "./ui";
import { useRuntimeUp } from "./PictureMaker";

type Change = "compositeAdd" | "compositeRemove" | "compositeRelink" | "compositeUndo" | "compositeCompact";

export function CombinedModel({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const up = useRuntimeUp();
  const [name, setName] = useState("");
  const [opened, setOpened] = useState<{ name: string; c: Combined } | null>(null);
  const [busy, setBusy] = useState("");
  const [problem, setProblem] = useState("");
  const [file, setFile] = useState("");
  const [role, setRole] = useState("adapter");
  const [licence, setLicence] = useState("");
  const [inside, setInside] = useState(false);
  const [moved, setMoved] = useState<Part | null>(null);
  const [movedTo, setMovedTo] = useState("");

  const bundles = models.filter((m) => m.name.toLowerCase().endsWith(".nxm")).map((m) => ({ value: m.name, label: m.name }));
  const files = models.filter((m) => m.name !== opened?.name).map((m) => ({ value: m.name, label: m.name, detail: formatBytesCompact(m.sizeBytes) }));

  /** Opens the bundle; `all` also reads every part and compares its checksum. */
  const open = async (container: string, all: boolean) => {
    setProblem("");
    setBusy(all ? "check" : "open");
    const r = await bridge.runtime.call<unknown>("compositeVerify", { container_name: container, verify_all_blobs: all });
    setBusy("");
    if (!r.ok) {
      if (!all) setOpened(null);
      return setProblem(all ? `The check did not pass: ${r.error}` : `This file could not be opened as a combined model: ${r.error}`);
    }
    const c = parseCombined(r.data);
    if (!c) return setProblem("The runtime's answer did not describe a combined model.");
    setOpened({ name: container, c });
    if (!all) return;
    if ((r.data as { report?: { valid?: unknown } }).report?.valid === true) toast("ok", "All parts are unchanged");
    else setProblem("At least one part inside the file is damaged.");
  };

  const change = async (action: Change, body: Record<string, unknown>, key: string, done: string): Promise<boolean> => {
    if (!opened) return false;
    setProblem("");
    setBusy(key);
    const r = await bridge.runtime.call<unknown>(action, { container_name: opened.name, ...body });
    setBusy("");
    if (!r.ok) {
      setProblem(r.error);
      return false;
    }
    const c = parseCombined(r.data);
    if (c) setOpened({ name: opened.name, c });
    else await open(opened.name, false);
    toast("ok", done);
    return true;
  };

  const add = async () => {
    if (!opened) return;
    const body = addBody(opened.name, opened.c, { file, role, licence, inside });
    if (typeof body === "string") return setProblem(body);
    if (await change("compositeAdd", body, "add", `${file.trim()} is now a part`)) setFile("");
  };

  return (
    <Card title="Change a combined model" subtitle="Add a part to a .nxm bundle, take one out, or undo the last change">
      <div className="stack">
        <div className="row" style={{ alignItems: "end" }}>
          <Field label="Combined model" htmlFor="cm-name" hint="A .nxm bundle in the runtime's models folder.">
            <ComboInput id="cm-name" value={name} choices={bundles} placeholder="Choose or write a file name" onChange={(e) => setName(e.target.value)} />
          </Field>
          <Button icon="folder" busy={busy === "open"} disabled={!up || !name.trim() || busy !== ""} onClick={() => void open(name.trim(), false)}>Open</Button>
        </div>
        {!up ? <span className="small muted">Start the runtime to open a combined model.</span> : null}
        <div aria-live="polite">{problem ? <Callout tone="danger">{problem}</Callout> : null}</div>
        {opened ? (
          <>
            {opened.c.signed ? <Callout tone="warn" title="This file is signed">Adding, taking out or undoing a part removes the signature. Pointing a part at a moved file keeps it.</Callout> : null}
            <TableWrap label={`Parts of ${opened.name}`}>
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Part</th>
                    <th scope="col">Used as</th>
                    <th scope="col">Size</th>
                    <th scope="col">Licence</th>
                    <th scope="col">Kept</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {opened.c.parts.map((p) => {
                    const keep = keepReason(opened.c, p);
                    return (
                      <tr key={p.id}>
                        <td>{p.name}</td>
                        <td>{roleName(p.role)}</td>
                        <td>{formatBytesCompact(p.bytes) || "–"}</td>
                        <td>{p.licence && p.licence !== "NOASSERTION" ? p.licence : "Not known"}</td>
                        <td><Badge>{p.linked ? "Next to it" : "Inside"}</Badge></td>
                        <td>
                          <div className="row">
                            <Button size="sm" busy={busy === p.id} disabled={busy !== "" || keep !== null} title={keep ?? undefined} aria-label={`Take out ${p.name}`} onClick={() => void change("compositeRemove", { component_id: p.id }, p.id, `${p.name} is taken out`)}>Take out</Button>
                            {p.linked ? <Button size="sm" disabled={busy !== ""} aria-label={`File moved… ${p.name}`} onClick={() => { setMoved(p); setMovedTo(""); }}>File moved…</Button> : null}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </TableWrap>
            <div className="row">
              <Button size="sm" busy={busy === "undo"} disabled={busy !== "" || !opened.c.canUndo} onClick={() => void change("compositeUndo", {}, "undo", "The last change is undone")}>Undo last change</Button>
              <Button size="sm" busy={busy === "check"} disabled={busy !== ""} onClick={() => void open(opened.name, true)}>Check every part</Button>
              <Button size="sm" busy={busy === "compact"} disabled={busy !== "" || !opened.c.canUndo} onClick={() => void change("compositeCompact", {}, "compact", "The space is freed")}>Free the space of removed parts</Button>
              {opened.c.lastChange ? <span className="small muted">Last change: {opened.c.lastChange}</span> : null}
            </div>
            <fieldset>
              <legend className="field-label">Add a part</legend>
              <div className="grid cols-2">
                <Field label="File" htmlFor="cm-file" hint="From the runtime's models folder.">
                  <ComboInput id="cm-file" value={file} choices={files} placeholder="Choose or write a file name" onChange={(e) => setFile(e.target.value)} />
                </Field>
                <Field label="Used as" htmlFor="cm-role">
                  <Select id="cm-role" value={role} onChange={(e) => setRole(e.target.value)} options={[...PART_ROLES]} />
                </Field>
                <Field label="Licence" htmlFor="cm-licence" hint="Leave empty when you do not know it.">
                  <ComboInput id="cm-licence" value={licence} choices={MODEL_LICENCES} placeholder="Not known" onChange={(e) => setLicence(e.target.value)} />
                </Field>
                <div className="row">
                  <Switch checked={inside} onChange={setInside} label="Copy the file into the combined model" />
                  <span>{inside ? "Copied into the combined model: one file to move, needs the space twice" : "Stays its own file: needs no extra space, must stay in the folder"}</span>
                </div>
              </div>
              <div className="row" style={{ marginTop: 8 }}>
                <Button variant="primary" busy={busy === "add"} disabled={busy !== "" || !file.trim()} onClick={() => void add()}>Add part</Button>
              </div>
            </fieldset>
          </>
        ) : null}
      </div>
      <Dialog
        open={moved !== null}
        title={`Where is ${moved?.name ?? "the file"} now?`}
        onClose={() => setMoved(null)}
        footer={
          <>
            <Button onClick={() => setMoved(null)}>Cancel</Button>
            <Button
              variant="primary"
              busy={busy === "move"}
              disabled={!movedTo.trim()}
              onClick={() => void (async () => {
                if (!moved) return;
                await change("compositeRelink", { blob_sha256: moved.sha256, new_rel_path: movedTo.trim() }, "move", "The part uses the file again");
                setMoved(null);
              })()}
            >
              Use this file
            </Button>
          </>
        }
      >
        <Field label="File" htmlFor="cm-moved" hint="The runtime only accepts a file with exactly the same content.">
          <ComboInput id="cm-moved" value={movedTo} choices={files} placeholder="Choose or write a file name" onChange={(e) => setMovedTo(e.target.value)} />
        </Field>
      </Dialog>
    </Card>
  );
}
