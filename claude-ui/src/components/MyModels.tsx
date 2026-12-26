/**
 * File: claude-ui/src/components/MyModels.tsx
 * Purpose: Models › My Models (plan NTI-34), after LM Studio's public My Models screen: a filter box and sort, one row
 *          per model with size, format and family chips, a Load or Eject button, saved-settings chips, and a gear that
 *          opens the per-model default load settings (unload after N minutes idle, context length for the memory
 *          estimate, chat temperature / top-p / system prompt). "Estimate" shows the runtime's memory estimate at the
 *          chosen context length before loading. Settings are saved per model and used by every load from the app
 *          and by Chat when the model is picked.
 *          "Import files…" (plan NTI-128, like LM Studio's `lms import`) opens the native file dialog and copies,
 *          hard-links or moves GGUF / safetensors files into `<models>/imported/<publisher>/<model>/` after a native
 *          confirmation; the runtime then lists them as `imported--<publisher>--<model>`.
 * Inputs: proxy `tags` (installed models), bridge.runtimeModels (load / eject / loaded / estimate / importFiles),
 *         bridge.modelPrefs.
 * Outputs: load / eject requests to the local runtime; saved settings.
 * Security: model names come from the runtime's own list and are re-checked by the shell (CWE-20); settings are
 *           validated here (lib/hubModels) and again in the shell (model_prefs.rs); everything renders as text.
 * Dependencies: components/ui, lib/hubModels, lib/layoutPrefs, lib/loadedModels.
 */

import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Callout, Card, Dialog, EmptyState, Field, Input, Select, fmtBytes } from "./ui";
import { ComboInput, NumberInput } from "./pickers";
import { CONTEXT_SIZES, PUBLISHERS, TEMPERATURES, TOP_PS, numberChoices } from "../lib/pickers";
import { asLoad, useBridge } from "../lib/bridge-context";
import { openLoadedModels, toast, useAsync } from "../lib/store";
import { findLoaded, stateText, useLoadedModels, type LoadedRow } from "../lib/loadedModels";
import { fitEstimateText, formFromSettings, settingsChips, settingsFromForm, type SettingsForm } from "../lib/hubModels";
import { showsAdvanced, useLayoutPrefs } from "../lib/layoutPrefs";
import type { ImportMode, ImportResult, ModelLoadSettings } from "../bridge/hub-types";

/** The publisher / model name pattern the shell accepts (crate::hub RepoId); checked again there (CWE-20). */
const IMPORT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;

/** NTI-128 import dialog: mode and optional names; the files themselves are chosen in the native dialog. */
function ImportDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const bridge = useBridge();
  const [mode, setMode] = useState<ImportMode>("copy");
  const [publisher, setPublisher] = useState("");
  const [model, setModel] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ImportResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const bad = (v: string) => v.trim() !== "" && (!IMPORT_NAME.test(v.trim()) || v.includes(".."));
  const run = async () => {
    setBusy(true);
    setErr(null);
    const r = await bridge.runtimeModels.importFiles(mode, publisher.trim() || undefined, model.trim() || undefined);
    setBusy(false);
    if (!r.ok) return setErr(r.error);
    setResult(r);
    if (r.imported.length) onDone();
  };
  return (
    <Dialog open title="Import model files" onClose={onClose}>
      <div className="stack" data-testid="import-models">
        <p className="small muted">Choose .gguf or .safetensors files in the next window. Pickle files (.bin, .pt, .ckpt) are never imported because they can run code when loaded.</p>
        <Field label="How">
          <Select aria-label="Import mode" value={mode} onChange={(e) => setMode(e.target.value as ImportMode)} options={[
            { value: "copy", label: "Copy (keep the original)" },
            { value: "link", label: "Hard link (same drive, no extra space)" },
            { value: "move", label: "Move (same drive)" },
          ]} />
        </Field>
        <Field label="Publisher (optional, default local)">
          <ComboInput aria-label="Publisher" choices={PUBLISHERS} value={publisher} placeholder="local" onChange={(e) => setPublisher(e.target.value)} />
        </Field>
        <Field label="Model name (optional, default the file name)">
          <Input aria-label="Model name" value={model} onChange={(e) => setModel(e.target.value)} />
        </Field>
        {bad(publisher) || bad(model) ? <Callout tone="warn">Names may use letters, digits, '.', '_' and '-' only.</Callout> : null}
        {err ? <Callout tone="danger" title="Import failed.">{err}</Callout> : null}
        {result?.cancelled ? <div className="small muted">No files were chosen.</div> : null}
        {result && !result.cancelled ? (
          <div className="small" data-testid="import-result">
            {result.imported.map((f) => <div key={f.dest}>Imported {f.name} as {f.repo} ({fmtBytes(f.size)}){f.sha256 ? `, SHA-256 ${f.sha256.slice(0, 12)}…` : ""}</div>)}
            {result.skipped.map((f) => <div key={f.name} className="muted">Skipped {f.name}: {f.reason}</div>)}
          </div>
        ) : null}
        <div className="row" style={{ gap: 8, justifyContent: "flex-end" }}>
          <Button size="sm" onClick={onClose}>Close</Button>
          <Button size="sm" variant="primary" busy={busy} disabled={bad(publisher) || bad(model)} onClick={() => void run()}>Choose files…</Button>
        </div>
      </div>
    </Dialog>
  );
}

interface Tag {
  name: string;
  size?: number;
  modified_at?: string;
  details?: { family?: string; parameter_size?: string; quantization_level?: string; format?: string; nexus_direct_label?: string };
}

function SettingsDialog({ model, initial, onClose, onSaved }: { model: string; initial: ModelLoadSettings | undefined; onClose: () => void; onSaved: (s: ModelLoadSettings) => void }) {
  const bridge = useBridge();
  const prefs = useLayoutPrefs();
  const adv = showsAdvanced(prefs.displayMode);
  const [f, setF] = useState<SettingsForm>(formFromSettings(initial));
  const [err, setErr] = useState<string | null>(null);
  const [estimate, setEstimate] = useState<string | null>(null);
  const set = (k: keyof SettingsForm) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const save = async (clear = false) => {
    const checked = clear ? { ok: true as const, settings: {} } : settingsFromForm(f);
    if (!checked.ok) return setErr(checked.error);
    const r = await bridge.modelPrefs.set(model, checked.settings);
    if (!r.ok) return setErr(r.error);
    onSaved(r.settings);
    toast("info", clear ? "Settings cleared" : "Settings saved", model);
    onClose();
  };
  const estimateNow = async () => {
    const checked = settingsFromForm(f);
    const ctx = checked.ok ? checked.settings.contextLength : undefined;
    const r = await bridge.runtimeModels.estimate(model, ctx);
    if (!r.ok) return setEstimate(r.error);
    // PC finding 2026-12-13: read the runtime's real field names (lib/hubModels fitEstimateText).
    setEstimate(fitEstimateText(r.data, fmtBytes, ctx) ?? "The runtime gave no estimate for this model.");
  };
  return (
    <Dialog
      open
      title={`Load settings: ${model}`}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={() => void save(true)}>Clear</Button>
          <Button variant="primary" onClick={() => void save()}>Save</Button>
        </>
      }
    >
      <div className="stack">
        <Field label="Unload after (minutes idle)" hint="0 or empty keeps it loaded until you eject it or memory runs low. Applied when the app loads the model.">
          <NumberInput value={f.ttlMinutes} onChange={set("ttlMinutes")} aria-label="Unload after minutes" min={0} step={5} choices={numberChoices([5,30,60,240], "minutes", "App default")} />
        </Field>
        {adv ? (
          <>
            <Field label="Context length (tokens)" hint="Used for the memory estimate before loading; 256 to 1,048,576.">
              <NumberInput value={f.contextLength} onChange={set("contextLength")} aria-label="Context length" min={256} step={1024} choices={[{ value: "", label: "Model default" }, ...CONTEXT_SIZES]} />
            </Field>
            <div className="row" style={{ gap: 8 }}>
              <Field label="Temperature" hint="0 to 2; used by Chat">
                <NumberInput value={f.temperature} onChange={set("temperature")} aria-label="Temperature" min={0} max={2} step={0.1} choices={[{ value: "", label: "Model default" }, ...TEMPERATURES]} />
              </Field>
              <Field label="Top-p" hint="0 to 1; used by Chat">
                <NumberInput value={f.topP} onChange={set("topP")} aria-label="Top-p" min={0} max={1} step={0.05} choices={[{ value: "", label: "Model default" }, ...TOP_PS]} />
              </Field>
            </div>
          </>
        ) : null}
        <Field label="System prompt" hint="Used by Chat when this model is picked (at most 4,000 characters).">
          <textarea className="input" rows={4} value={f.systemPrompt} onChange={set("systemPrompt")} aria-label="System prompt" />
        </Field>
        {adv ? (
          <div className="row" style={{ gap: 8 }}>
            <Button size="sm" onClick={() => void estimateNow()}>Estimate memory</Button>
            {estimate ? <span className="small muted">{estimate}</span> : null}
          </div>
        ) : null}
        {err ? <Callout tone="danger">{err}</Callout> : null}
      </div>
    </Dialog>
  );
}

export function MyModels() {
  const bridge = useBridge();
  const tags = useAsync(() => asLoad(bridge.proxy.call<{ models?: Tag[] }>("tags")), []);
  // The shared list, so this page and Models > Loaded always agree.
  const { list: loadedList, error: loadedError, refresh: refreshLoaded, eject } = useLoadedModels(bridge);
  const loaded = loadedList?.rows ?? [];
  const [prefsMap, setPrefsMap] = useState<Record<string, ModelLoadSettings>>({});
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState("name");
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  useEffect(() => {
    void bridge.modelPrefs.get().then((r) => r.ok && setPrefsMap(r.models));
  }, [bridge]);
  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const list = (tags.data?.models ?? []).filter((m) => !q || m.name.toLowerCase().includes(q) || (m.details?.family ?? "").toLowerCase().includes(q));
    return [...list].sort((a, b) => (sort === "size" ? (b.size ?? 0) - (a.size ?? 0) : sort === "latest" ? Date.parse(b.modified_at ?? "") - Date.parse(a.modified_at ?? "") : a.name.localeCompare(b.name)));
  }, [tags.data, filter, sort]);
  /** Loads `name`, or ejects `row` from the service that holds it. */
  const act = async (name: string, row?: LoadedRow) => {
    setBusy(name);
    if (row) {
      const failed = await eject(row);
      if (failed) toast("danger", "Eject failed", failed);
    } else {
      const r = await bridge.runtimeModels.load(name);
      if (!r.ok) toast("danger", "Load failed", r.error);
      await refreshLoaded();
    }
    setBusy(null);
  };
  return (
    <Card
      title="My Models"
      subtitle={`${rows.length} models · ${loadedError ? "loaded models unknown" : `${loaded.length} loaded`}`}
      actions={
        <div className="row" style={{ gap: 6 }}>
          {loaded.length ? <Button size="sm" onClick={openLoadedModels}>Show loaded</Button> : null}
          <Button size="sm" onClick={() => setImporting(true)}>Import files…</Button>
          <Button size="sm" icon="refresh" label="Refresh" onClick={() => (tags.refresh(), void refreshLoaded())} />
        </div>
      }
    >
      <div className="row" style={{ gap: 8, marginBottom: 12 }}>
        <Input aria-label="Filter models" placeholder="Filter models…" value={filter} onChange={(e) => setFilter(e.target.value)} style={{ flex: 1 }} />
        <Select aria-label="Sort models" value={sort} onChange={(e) => setSort(e.target.value)} options={[{ value: "name", label: "Name" }, { value: "latest", label: "Latest" }, { value: "size", label: "Largest" }]} />
      </div>
      {tags.error && !tags.data ? <Callout tone="danger" title="Could not list models.">{tags.error}</Callout> : null}
      {rows.length === 0 && !tags.loading ? <EmptyState icon="cube" title="No models yet">Use Discover to download one, or Import files… to add one you already have.</EmptyState> : null}
      <div className="stack" data-testid="my-models">
        {rows.map((m) => {
          const row = findLoaded(loaded, m.name, m.details?.nexus_direct_label);
          const chips = settingsChips(prefsMap[m.name]);
          return (
            <div key={m.name} className="row" style={{ gap: 8, padding: "8px 0", borderBottom: "1px solid var(--border)", flexWrap: "wrap" }}>
              <div style={{ flex: 1, minWidth: 220 }}>
                <strong>{m.name}</strong>{" "}
                <Badge>{fmtBytes(m.size)}</Badge> {m.details?.format ? <Badge>{m.details.format.toUpperCase()}</Badge> : null} {m.details?.family ? <Badge>{m.details.family}</Badge> : null} {m.details?.quantization_level ? <Badge>{m.details.quantization_level}</Badge> : null}
                {chips.length ? <div className="small muted">{chips.join(" · ")}</div> : null}
                {row ? <div className="small muted">Loaded{row.source === "ollama" ? " in Ollama" : ""} · {stateText(row, Date.now())}</div> : null}
              </div>
              {row ? (
                <Button size="sm" busy={busy === m.name} onClick={() => void act(m.name, row)}>Eject</Button>
              ) : (
                <Button size="sm" variant="primary" busy={busy === m.name} onClick={() => void act(m.name)}>Load</Button>
              )}
              <Button size="sm" variant="ghost" icon="settings" label={`Load settings for ${m.name}`} onClick={() => setEditing(m.name)} />
            </div>
          );
        })}
      </div>
      {importing ? <ImportDialog onClose={() => setImporting(false)} onDone={() => tags.refresh()} /> : null}
      {editing ? (
        <SettingsDialog
          model={editing}
          initial={prefsMap[editing]}
          onClose={() => setEditing(null)}
          onSaved={(s) => setPrefsMap((cur) => {
            const next = { ...cur };
            if (Object.keys(s).length) next[editing] = s;
            else delete next[editing];
            return next;
          })}
        />
      ) : null}
    </Card>
  );
}
