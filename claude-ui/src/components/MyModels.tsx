/**
 * File: claude-ui/src/components/MyModels.tsx
 * Purpose: Models › My Models (plan NTI-34), after LM Studio's public My Models screen: a filter box and sort, one row
 *          per model with size, format and family chips, a Load or Eject button, saved-settings chips, and a gear that
 *          opens the per-model default load settings (unload after N minutes idle, context length for the memory
 *          estimate, chat temperature / top-p / system prompt). "Estimate" shows the runtime's memory estimate at the
 *          chosen context length before loading. Settings are saved per model and used by every load from the app
 *          and by Chat when the model is picked.
 * Inputs: proxy `tags` (installed models), bridge.runtimeModels (load / eject / loaded / estimate), bridge.modelPrefs.
 * Outputs: load / eject requests to the local runtime; saved settings.
 * Security: model names come from the runtime's own list and are re-checked by the shell (CWE-20); settings are
 *           validated here (lib/hubModels) and again in the shell (model_prefs.rs); everything renders as text.
 * Dependencies: components/ui, lib/hubModels, lib/layoutPrefs.
 */

import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Callout, Card, Dialog, EmptyState, Field, Input, Select, fmtBytes } from "./ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import { toast, useAsync } from "../lib/store";
import { formFromSettings, settingsChips, settingsFromForm, type SettingsForm } from "../lib/hubModels";
import { showsAdvanced, useLayoutPrefs } from "../lib/layoutPrefs";
import type { ModelLoadSettings } from "../bridge/hub-types";

interface Tag {
  name: string;
  size?: number;
  modified_at?: string;
  details?: { family?: string; parameter_size?: string; quantization_level?: string; format?: string };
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
    const fit = (r.data as { fit?: { estimated_total_bytes?: number; context_len_used?: number; badge?: string; headline?: string } }).fit;
    setEstimate(fit ? `${fit.badge ?? ""} ${fit.headline ?? ""} About ${fmtBytes(Number(fit.estimated_total_bytes ?? 0))} at ${fit.context_len_used ?? ctx ?? "default"} tokens.`.trim() : "The runtime gave no estimate for this model.");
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
        <Field label="Unload after (minutes idle)" hint="0 or empty keeps it loaded until you eject it. Applied when the app loads the model.">
          <Input inputMode="numeric" value={f.ttlMinutes} onChange={set("ttlMinutes")} aria-label="Unload after minutes" />
        </Field>
        {adv ? (
          <>
            <Field label="Context length (tokens)" hint="Used for the memory estimate before loading; 256 to 1,048,576.">
              <Input inputMode="numeric" value={f.contextLength} onChange={set("contextLength")} aria-label="Context length" />
            </Field>
            <div className="row" style={{ gap: 8 }}>
              <Field label="Temperature" hint="0 to 2; used by Chat">
                <Input inputMode="decimal" value={f.temperature} onChange={set("temperature")} aria-label="Temperature" />
              </Field>
              <Field label="Top-p" hint="0 to 1; used by Chat">
                <Input inputMode="decimal" value={f.topP} onChange={set("topP")} aria-label="Top-p" />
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
  const [loaded, setLoaded] = useState<{ name: string; expires_at: string }[]>([]);
  const [prefsMap, setPrefsMap] = useState<Record<string, ModelLoadSettings>>({});
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState("name");
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const refreshLoaded = () => void bridge.runtimeModels.loaded().then((r) => setLoaded(r.ok ? r.data.models ?? [] : []), () => setLoaded([]));
  useEffect(() => {
    refreshLoaded();
    void bridge.modelPrefs.get().then((r) => r.ok && setPrefsMap(r.models));
    const t = setInterval(refreshLoaded, 10_000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bridge]);
  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const list = (tags.data?.models ?? []).filter((m) => !q || m.name.toLowerCase().includes(q) || (m.details?.family ?? "").toLowerCase().includes(q));
    return [...list].sort((a, b) => (sort === "size" ? (b.size ?? 0) - (a.size ?? 0) : sort === "latest" ? Date.parse(b.modified_at ?? "") - Date.parse(a.modified_at ?? "") : a.name.localeCompare(b.name)));
  }, [tags.data, filter, sort]);
  const act = async (name: string, kind: "load" | "eject") => {
    setBusy(name);
    const r = kind === "load" ? await bridge.runtimeModels.load(name) : await bridge.runtimeModels.eject(name);
    setBusy(null);
    if (!r.ok) toast("danger", kind === "load" ? "Load failed" : "Eject failed", r.error);
    refreshLoaded();
  };
  return (
    <Card
      title="My Models"
      subtitle={`${rows.length} models · ${loaded.length} loaded in the runtime`}
      actions={<Button size="sm" icon="refresh" label="Refresh" onClick={() => (tags.refresh(), refreshLoaded())} />}
    >
      <div className="row" style={{ gap: 8, marginBottom: 12 }}>
        <Input aria-label="Filter models" placeholder="Filter models…" value={filter} onChange={(e) => setFilter(e.target.value)} style={{ flex: 1 }} />
        <Select aria-label="Sort models" value={sort} onChange={(e) => setSort(e.target.value)} options={[{ value: "name", label: "Name" }, { value: "latest", label: "Latest" }, { value: "size", label: "Largest" }]} />
      </div>
      {tags.error && !tags.data ? <Callout tone="danger" title="Could not list models.">{tags.error}</Callout> : null}
      {rows.length === 0 && !tags.loading ? <EmptyState icon="cube" title="No models yet">Use Discover to download one.</EmptyState> : null}
      <div className="stack" data-testid="my-models">
        {rows.map((m) => {
          const isLoaded = loaded.find((l) => l.name === m.name);
          const chips = settingsChips(prefsMap[m.name]);
          return (
            <div key={m.name} className="row" style={{ gap: 8, padding: "8px 0", borderBottom: "1px solid var(--border)", flexWrap: "wrap" }}>
              <div style={{ flex: 1, minWidth: 220 }}>
                <strong>{m.name}</strong>{" "}
                <Badge>{fmtBytes(m.size)}</Badge> {m.details?.format ? <Badge>{m.details.format.toUpperCase()}</Badge> : null} {m.details?.family ? <Badge>{m.details.family}</Badge> : null} {m.details?.quantization_level ? <Badge>{m.details.quantization_level}</Badge> : null}
                {chips.length ? <div className="small muted">{chips.join(" · ")}</div> : null}
                {isLoaded?.expires_at ? <div className="small muted">Unloads if idle until {new Date(isLoaded.expires_at).toLocaleTimeString()}</div> : null}
              </div>
              {isLoaded ? (
                <Button size="sm" busy={busy === m.name} onClick={() => void act(m.name, "eject")}>Eject</Button>
              ) : (
                <Button size="sm" variant="primary" busy={busy === m.name} onClick={() => void act(m.name, "load")}>Load</Button>
              )}
              <Button size="sm" variant="ghost" icon="settings" label={`Load settings for ${m.name}`} onClick={() => setEditing(m.name)} />
            </div>
          );
        })}
      </div>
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
