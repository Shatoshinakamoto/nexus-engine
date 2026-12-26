/**
 * File: claude-ui/src/components/CommandForm.tsx
 * Purpose: SHP-22: the form that the command palette opens for a board or coordinator command: one field for each
 *          argument of the command table (lib/commandCatalog.ts), then the same `develop.act` / `coord.act` call that the
 *          buttons use. A UI mod can open it with some fields filled in (SHP-21); the person still presses Run.
 * Inputs: `store.commandForm`, the board (for the list of projects). Outputs: one action as the person; a toast.
 * Security: only commands with a form in the table (CWE-749); values are checked in the shell (CWE-20); all text renders
 *          as text (CWE-79).
 */

import { useEffect, useMemo, useState } from "react";
import type { CoordAction } from "../bridge/coord-types";
import type { DevelopAction, DevProject } from "../bridge/develop-types";
import { useBridge } from "../lib/bridge-context";
import { buildPayload, findCommand, palettePlace, presetValues, type CatalogCommand, type CommandArg, type FormValues } from "../lib/commandCatalog";
import { setState, toast, useApp } from "../lib/store";
import { t } from "../strings/en";
import { Button, Callout, Dialog, Field, Input, Select, Switch, TextArea } from "./ui";

/** "docsFolder" as "Docs folder". */
export const argLabel = (name: string): string => {
  const s = name.replace(/([A-Z])/g, " $1").toLowerCase().trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
};

const hint = (a: CommandArg): string | undefined =>
  a.kind === "list" ? t("command.hint.list") : a.kind === "ids" ? t("command.hint.ids") : a.kind === "json" ? t("command.hint.json") : undefined;

/** One field; exported for tests. */
export function ArgField({ arg, value, projects, onChange }: { arg: CommandArg; value: string | boolean | undefined; projects: DevProject[]; onChange: (v: string | boolean) => void }) {
  const id = `cmd-${arg.name}`;
  const label = arg.required ? `${argLabel(arg.name)} *` : argLabel(arg.name);
  if (arg.kind === "flag") {
    return (
      <div className="row">
        <Switch checked={value === true} onChange={onChange} label={label} />
        <span className="small">{label}</span>
      </div>
    );
  }
  const text = typeof value === "string" ? value : "";
  const props = { id, value: text, required: arg.required, "aria-required": arg.required, onChange: (e: { target: { value: string } }) => onChange(e.target.value) };
  const empty = { value: "", label: t("command.choose") };
  return (
    <Field label={label} htmlFor={id} hint={hint(arg)}>
      {arg.kind === "choice" ? (
        <Select {...props} options={[empty, ...(arg.choices ?? []).map((c) => ({ value: c, label: c }))]} />
      ) : arg.kind === "project" && projects.length ? (
        <Select {...props} options={[empty, ...projects.map((p) => ({ value: p.id, label: p.name }))]} />
      ) : arg.kind === "long" || arg.kind === "list" || arg.kind === "json" ? (
        <TextArea {...props} rows={3} />
      ) : (
        <Input {...props} type={arg.kind === "int" ? "number" : "text"} />
      )}
    </Field>
  );
}

function Form({ command, preset, close }: { command: CatalogCommand; preset?: Record<string, unknown>; close: () => void }) {
  const bridge = useBridge();
  const [projects, setProjects] = useState<DevProject[]>([]);
  const [values, setValues] = useState<FormValues>(() => presetValues(command, preset));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!command.args.some((a) => a.kind === "project")) return;
    void bridge.develop.get().then((r) => {
      if (!r.ok) return;
      const live = r.board.projects.filter((p) => !p.archived);
      setProjects(live);
      // With one project there is nothing to choose.
      if (live.length === 1) setValues((v) => ({ ...Object.fromEntries(command.args.filter((a) => a.kind === "project" && a.required).map((a) => [a.name, live[0]!.id])), ...v }));
    }, () => undefined);
  }, [bridge, command]);

  const run = async () => {
    const p = buildPayload(command, values);
    if (!p.ok) return setError(t("command.wrongField", { field: argLabel(p.field) }));
    setBusy(true);
    const r = await (command.area === "coord"
      ? bridge.coord.act(command.id as CoordAction, p.payload)
      : bridge.develop.act(command.id as DevelopAction, p.payload)
    ).catch(() => null);
    setBusy(false);
    if (!r?.ok) return setError(r?.error ?? t("command.failed"));
    toast("ok", command.title, t("command.done"));
    // The Develop tab reads the board again (views/Develop.tsx).
    setState((s) => ({ developRev: s.developRev + 1 }));
    close();
  };

  return (
    <Dialog
      open
      title={command.title}
      onClose={close}
      footer={
        <>
          <Button onClick={close}>{t("command.cancel")}</Button>
          <Button variant="primary" busy={busy} onClick={() => void run()}>
            {t("command.run")}
          </Button>
        </>
      }
    >
      <div className="stack">
        {command.args.length === 0 ? <p className="small">{t("command.noArgs")}</p> : null}
        {command.args.map((a) => (
          <ArgField key={a.name} arg={a} value={values[a.name]} projects={projects} onChange={(v) => setValues((x) => ({ ...x, [a.name]: v }))} />
        ))}
        {error ? <Callout tone="danger">{error}</Callout> : null}
        {"at" in command.cli ? <p className="muted small">{t("command.terminal", { words: command.cli.at })}</p> : null}
      </div>
    </Dialog>
  );
}

export default function CommandForm() {
  const open = useApp((s) => s.commandForm);
  const command = useMemo(() => {
    const c = findCommand(open?.id);
    return c && palettePlace(c) === "form" ? c : undefined;
  }, [open]);
  if (!open || !command) return null;
  return <Form key={`${command.id}`} command={command} preset={open.preset} close={() => setState({ commandForm: null })} />;
}
