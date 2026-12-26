/**
 * File: claude-ui/src/components/SchemaForm.tsx
 * Purpose: The form for a tool's arguments (roadmap UIX-08): one labelled box per argument with pickers where the answer
 *          is known (fixed choices, folders, models, sessions), and an "Edit as JSON" switch for people who prefer it.
 *          Both edit the same JSON text, which stays the single stored value.
 * Inputs: the tool's JSON Schema (untrusted) and the arguments as JSON text.
 * Outputs: `onChange(json, problem)`: the new text, and the first problem or `null`.
 * Security: all rules are in lib/schemaForm.ts (limits, no pattern matching, no prototype writes). A box for a file or
 *           folder only fills in text; the tool's server and the gateway decide what it may open (CWE-22).
 */

import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import type { Choice } from "../lib/pickers";
import { argsFrom, formFields, parseArgs, textFrom, type FormField, type FormText } from "../lib/schemaForm";
import { useModelNames, usePlaces, useSessions } from "../lib/suggestions";
import { ComboInput, NumberInput } from "./pickers";
import { Button, Field, Input, Select, TextArea } from "./ui";

/** Argument names that ask for a place on disk, so a Browse button helps. */
const FILE_NAME = /(?:^|_)(?:file|filename|filepath|path)$/i;
const FOLDER_NAME = /(?:^|_)(?:dir|directory|folder|cwd|root|repo_path|workspace)$/i;
/** Text arguments that are usually longer than one line. */
const LONG_NAME = /(?:^|_)(?:content|contents|text|body|prompt|message|code|query|sql|description)$/i;

export function SchemaForm({ schema, value, onChange, label }: { schema: unknown; value: string; onChange: (json: string, problem: string | null) => void; label: string }) {
  const fields = useMemo(() => formFields(schema), [schema]);
  const parsed = useMemo(() => parseArgs(value), [value]);
  const [asJson, setAsJson] = useState(false);
  const [form, setForm] = useState<FormText>({});
  const [touched, setTouched] = useState(false);
  // The text this form wrote last. Any other text came from outside (a template, another tool), so the boxes follow it.
  const written = useRef<string | null>(null);
  const id = useId();
  const models = useModelNames();
  const sessions = useSessions();
  const places = usePlaces();

  useEffect(() => {
    if (!fields || typeof parsed === "string" || written.current === value) return;
    setForm(textFrom(fields, parsed));
    setTouched(false);
  }, [fields, parsed, value]);

  const broken = typeof parsed === "string";
  if (!fields || asJson || broken) {
    return (
      <div className="stack" style={{ gap: 6 }}>
        <Field label={`${label} (JSON)`} htmlFor={`${id}-json`} hint={fields ? undefined : "This tool does not describe its arguments, so they are entered as JSON."}>
          <TextArea id={`${id}-json`} className="mono" rows={6} spellCheck={false} value={value} onChange={(e) => {
            const next = parseArgs(e.target.value);
            onChange(e.target.value, typeof next === "string" ? next : null);
          }} />
        </Field>
        {broken ? <div className="small danger-text" role="status">{parsed}</div> : null}
        {fields && !broken ? (
          <Button size="sm" variant="ghost" className="self-start" onClick={() => setAsJson(false)}>
            Back to the form
          </Button>
        ) : null}
      </div>
    );
  }
  if (fields.length === 0) return <div className="small muted">This tool needs no arguments.</div>;

  const { problems } = argsFrom(fields, form, parsed);
  const set = (path: string, text: string) => {
    const next = { ...form, [path]: text };
    const built = argsFrom(fields, next, parsed);
    const json = JSON.stringify(built.args, null, 2);
    setForm(next);
    setTouched(true);
    written.current = json;
    onChange(json, Object.values(built.problems)[0] ?? null);
  };
  const known = (f: FormField): readonly Choice[] =>
    /(?:^|_)model(?:_name|_id)?$/i.test(f.name) ? models : /(?:^|_)session(?:_id)?$/i.test(f.name) ? sessions : FOLDER_NAME.test(f.name) ? places : [];

  return (
    <div className="stack" role="group" aria-label={label}>
      <Fields fields={fields} form={form} set={set} known={known} problems={touched ? problems : {}} id={id} />
      <Button size="sm" variant="ghost" className="self-start" onClick={() => setAsJson(true)}>
        Edit as JSON
      </Button>
    </div>
  );
}

interface FieldsProps {
  fields: readonly FormField[];
  form: FormText;
  set: (path: string, text: string) => void;
  known: (f: FormField) => readonly Choice[];
  problems: Record<string, string>;
  id: string;
}

function Fields({ fields, ...rest }: FieldsProps) {
  const need = fields.filter((f) => f.required);
  const extra = fields.filter((f) => !f.required);
  const draw = (f: FormField) => <OneField key={f.path} f={f} {...rest} />;
  // Progressive disclosure: with several optional arguments, only the required ones and the filled ones show at first.
  const folded = need.length > 0 && extra.length > 2;
  return (
    <>
      {need.map(draw)}
      {folded ? (
        <details open={extra.some((f) => (rest.form[f.path] ?? "") !== "") || undefined}>
          <summary className="small">{`More options (${extra.length})`}</summary>
          <div className="stack" style={{ marginTop: 8 }}>{extra.map(draw)}</div>
        </details>
      ) : (
        extra.map(draw)
      )}
    </>
  );
}

function OneField({ f, ...p }: { f: FormField } & Omit<FieldsProps, "fields">) {
  const bridge = useBridge();
  const id = `${p.id}-${f.path.replace(/[^\w-]/g, ".")}`;
  const text = p.form[f.path] ?? "";
  const set = (v: string) => p.set(f.path, v);
  const problem = Object.hasOwn(p.problems, f.path) ? p.problems[f.path] : undefined;
  const common = { id, "aria-required": f.required || undefined, "aria-invalid": problem ? true : undefined, placeholder: f.fallback !== undefined ? `Default: ${f.fallback}` : undefined };
  if (f.kind === "group") {
    return (
      <fieldset className="form-group">
        <legend>{f.label}{f.required ? " *" : ""}</legend>
        {f.description ? <div className="field-hint">{f.description}</div> : null}
        <div className="stack"><Fields {...p} fields={f.fields ?? []} /></div>
      </fieldset>
    );
  }
  const browse = async (folder: boolean) => {
    const r = await (folder ? bridge.dialog.pickFolder() : bridge.dialog.pickFile()).catch(() => null);
    if (r && !r.cancelled && r.paths[0]) set(r.paths[0]);
  };
  let box;
  if (f.kind === "choice") {
    box = <Select {...common} value={text} onChange={(e) => set(e.target.value)} options={[{ value: "", label: f.fallback !== undefined ? `Default (${f.fallback})` : f.required ? "Choose…" : "Not set" }, ...(f.choices ?? []).map((c) => ({ value: c.value, label: c.value }))]} />;
  } else if (f.kind === "boolean") {
    box = <Select {...common} value={text} onChange={(e) => set(e.target.value)} options={[{ value: "", label: f.fallback !== undefined ? `Default (${f.fallback === "true" ? "yes" : "no"})` : "Not set" }, { value: "true", label: "Yes" }, { value: "false", label: "No" }]} />;
  } else if (f.kind === "number" || f.kind === "integer") {
    box = <NumberInput {...common} type="number" min={f.min} max={f.max} step={f.kind === "integer" ? 1 : 0.1} value={text} onChange={(e) => set(e.target.value)} />;
  } else if (f.kind === "json") {
    box = <TextArea {...common} className="mono" rows={3} spellCheck={false} value={text} onChange={(e) => set(e.target.value)} />;
  } else if (f.kind === "list" && f.choices) {
    box = <ComboInput {...common} list="comma" choices={f.choices} value={text.replace(/\n/g, ", ")} onChange={(e) => set(e.target.value)} />;
  } else if (f.kind === "list") {
    box = <TextArea {...common} rows={2} value={text} onChange={(e) => set(e.target.value)} />;
  } else if (LONG_NAME.test(f.name)) {
    box = <TextArea {...common} rows={2} maxLength={f.maxLength} value={text} onChange={(e) => set(e.target.value)} />;
  } else {
    const folder = FOLDER_NAME.test(f.name);
    const choices = p.known(f);
    const line = choices.length > 0
      ? <ComboInput {...common} choices={choices} maxLength={f.maxLength} value={text} onChange={(e) => set(e.target.value)} />
      : <Input {...common} maxLength={f.maxLength} value={text} onChange={(e) => set(e.target.value)} />;
    box = folder || FILE_NAME.test(f.name) ? (
      <div className="row nowrap">
        {line}
        <Button size="sm" icon="folder" aria-label={`Browse for ${f.label}`} onClick={() => void browse(folder)}>Browse…</Button>
      </div>
    ) : line;
  }
  return (
    <Field label={`${f.label}${f.required ? " *" : ""}`} htmlFor={id} hint={[f.description, f.kind === "list" && !f.choices ? "One per line." : ""].filter(Boolean).join(" ") || undefined}>
      {box}
      {problem ? <div className="small danger-text" role="status">{problem}</div> : null}
    </Field>
  );
}
