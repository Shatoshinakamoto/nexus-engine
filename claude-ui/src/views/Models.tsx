/**
 * File: claude-ui/src/views/Models.tsx
 * Purpose: Models (`DR-01..DR-08`, `DR-28`): installed Ollama models, read-only local model scan with
 *          task-grouped filter (`DR-08`), Universal TagRecord inspector (`DR-01` kind, `DR-02` capability chips,
 *          `DR-03` provenance / "You said" badge, `DR-04` S1..S3 safety class, `DR-05` store layout, `DR-06`
 *          "Will it fit?" calculator, `DR-07` plain-English refusal guidance), Offline Mode toggle (`DR-28`),
 *          `DR-03` "Help classify": an Unknown badge when the TagRecord has no task tags and a user note
 *          written through the approval-gated `modelLabelSet` bridge method (`UNX-SR-09`),
 *          Hugging Face search + Ollama pull queue, `.nexus`/`.nxm` verifier, and the Workshop. NTI-31..34
 *          (2026-12-12): "My Models" (load / eject / per-model settings) and "Discover" (Hub search, variants with fit
 *          badges, download queue, curated shelf) tabs, in components/MyModels.tsx and components/ModelDiscover.tsx.
 * Strings: user-visible text for the new features comes from src/strings/en.ts via `t()` (`P36`).
 * Security: `offlineSet` and `modelLabelSet` are `SENSITIVE_RUNTIME_ACTIONS` (native shell confirmation + audit);
 *           user labels carry `"You said"` and are never marked `"Verified"` (`UNX-SR-09`).
 */

import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, EmptyState, Field, Input, Meter, Page, Segmented, Select, Skeleton, Switch, Tabs, fmtBytes, fmtCompact, fmtNumber, fmtRelative, TableWrap } from "../components/ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import { offlineChanged, toast, useApp, useAsync } from "../lib/store";
import { ModelWorkshop } from "./ModelWorkshop";
import { ModelDiscover } from "../components/ModelDiscover";
import { MyModels } from "../components/MyModels";
import { fieldsFor, genRequestBody, parseGenSchema, validateGenValues } from "../lib/generationForm";
import { OLLAMA_PULL_REF } from "../shared/catalog";
import { t } from "../strings/en";
import {
  adaptExplained,
  type TagWhy,
  adaptFit,
  fitBadgeTone,
  formatCapabilityChip,
  formatKindBadge,
  formatSafetyBadge,
  formatSourceTrustBadge,
  matchesTaskGroup,
  type TaskGroupFilter,
} from "../lib/unxModels";
import type { CatalogItem, ModelFormat, ScanResult } from "../bridge/types";

interface Tag {
  name: string;
  size?: number;
  modified_at?: string;
  details?: { family?: string; parameter_size?: string; quantization_level?: string; format?: string };
}

interface ExplainedModelPayload {
  record?: {
    primary_kind?: string;
    format?: { primary?: string; trust?: string; safety_class?: string };
    capabilities?: { id: string; status?: string; confidence?: string; why?: TagWhy[] }[];
    features?: { id: string; status?: string; confidence?: string; why?: TagWhy[] }[];
    safety?: { class?: string; flags?: string[] };
    /** Things the TagRecord could not derive (`record.unknowns`, e.g. "tasks"). */
    unknowns?: string[];
  };
  store?: { kind?: string; badge?: string; member_count?: number };
  fit?: {
    level?: string;
    badge?: string;
    headline?: string;
    estimated_total_bytes?: number;
    context_len_used?: number;
    warnings?: string[];
  };
  refusal?: { code?: string; headline?: string; detail?: string; remediation?: string } | null;
  local_support?: { status?: string; badge?: string; detail?: string };
  ollama_capabilities?: string[];
  user_label?: { display_name?: string; notes?: string; trust?: string } | null;
}

const FORMAT_LABEL: Record<ModelFormat, string> = {
  gguf: "GGUF",
  safetensors: "SafeTensors",
  "nexus-ternary": ".nexus ternary",
  nxm: ".nxm v2 / v2.1",
  dbrt: ".dbrt database runtime",
  nxdb: "NXDB model folder",
  onnx: "ONNX",
  pytorch: "PyTorch",
  numpy: "NumPy",
  raw: "Other",
};

function OfflineModeBar() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const offline = useAsync(
    () => (runtimeUp ? asLoad(bridge.runtime.call<{ offline_mode: boolean; allow_lan_p2p: boolean }>("offlineGet")) : Promise.resolve({ ok: true as const, data: { offline_mode: true, allow_lan_p2p: false } })),
    [runtimeUp],
  );
  const isOffline = offline.data?.offline_mode ?? true;

  const toggleOffline = async (next: boolean) => {
    const r = await bridge.runtime.call<{ offline_mode: boolean }>("offlineSet", {
      offline_mode: next,
      allow_lan_p2p: false,
    });
    if (r.ok) {
      offline.refresh();
      offlineChanged();
      toast("info", next ? "Offline Mode enabled" : "Offline Mode relaxed");
    } else {
      toast("danger", "Could not change Offline Mode", r.error);
    }
  };

  return (
    <div className="row" style={{ gap: 10 }}>
      <Badge tone={isOffline ? "ok" : "warn"}>{isOffline ? "Offline Mode: ON" : "Offline Mode: OFF"}</Badge>
      {runtimeUp ? (
        <Switch label="Runtime Offline Mode" checked={isOffline} onChange={(v) => void toggleOffline(v)} />
      ) : null}
    </div>
  );
}

function Installed() {
  const bridge = useBridge();
  const tags = useAsync(() => asLoad(bridge.proxy.call<{ models?: Tag[] }>("tags")), []);
  const ps = useAsync(() => asLoad(bridge.proxy.call<{ models?: { name: string; size?: number; size_vram?: number; expires_at?: string }[] }>("ps")), [], 10_000);
  const [taskGroup, setTaskGroup] = useState<TaskGroupFilter>("all");

  if (tags.loading && !tags.data) return <Skeleton lines={4} />;
  if (tags.error && !tags.data) return <Callout tone="danger" title="Could not list models.">{tags.error}</Callout>;
  const models = (tags.data?.models ?? []).filter((m) => matchesTaskGroup(m.name, m.details?.family ?? "", taskGroup));
  const loaded = ps.data?.models ?? [];
  return (
    <div className="stack">
      {loaded.length > 0 ? (
        <Card title="Loaded in memory" subtitle="Reported by Ollama through the proxy">
          <div className="grid cols-3">
            {loaded.map((m) => (
              <div key={m.name} className="card flat" style={{ padding: 14 }}>
                <div className="row">
                  <strong>{m.name}</strong>
                  <span style={{ flex: 1 }} />
                  <Badge tone="ok">Loaded</Badge>
                </div>
                <div className="small muted" style={{ margin: "6px 0" }}>
                  {fmtBytes(m.size)} total · {fmtBytes(m.size_vram)} on GPU
                </div>
                <Meter value={m.size_vram ?? 0} max={m.size ?? 1} label={`${m.name} share on GPU`} />
              </div>
            ))}
          </div>
        </Card>
      ) : null}
      <Card
        title="Installed"
        subtitle={`${models.length} matching models in Ollama`}
        actions={<Button size="sm" icon="refresh" label="Refresh" onClick={tags.refresh} />}
      >
        <div style={{ marginBottom: 12 }}>
          <Segmented
            label="Filter models by task"
            value={taskGroup}
            onChange={setTaskGroup}
            options={[
              { value: "all", label: "All tasks" },
              { value: "chat", label: "Chat & Tools" },
              { value: "vision", label: "Vision" },
              { value: "media", label: "Image & Video" },
              { value: "speech", label: "Speech" },
              { value: "embeddings", label: "Embeddings" },
            ]}
          />
        </div>
        {models.length === 0 ? (
          <EmptyState icon="cube" title="No models in this task group">Switch back to “All tasks” or use “Get models” to download one.</EmptyState>
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Family</th>
                  <th>Parameters</th>
                  <th>Quantisation</th>
                  <th>Size</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {models.map((m) => (
                  <tr key={m.name}>
                    <td>
                      <strong>{m.name}</strong> {loaded.some((l) => l.name === m.name) ? <Badge tone="ok">Loaded</Badge> : null}
                    </td>
                    <td>{m.details?.family ?? "—"}</td>
                    <td className="num">{m.details?.parameter_size ?? "—"}</td>
                    <td>{m.details?.quantization_level ?? "—"}</td>
                    <td className="num">{fmtBytes(m.size)}</td>
                    <td className="muted">{m.modified_at ? fmtRelative(Date.parse(m.modified_at)) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
    </div>
  );
}

function UniversalInspectorCard({ targetName }: { targetName: string }) {
  const bridge = useBridge();
  const explain = useAsync(() => asLoad(bridge.runtime.call<ExplainedModelPayload>("modelExplain", { path: targetName })), [targetName]);
  const [fitDetail, setFitDetail] = useState<Record<string, unknown> | null>(null);
  const [fitBusy, setFitBusy] = useState(false);
  const [customNote, setCustomNote] = useState("");
  const [savingLabel, setSavingLabel] = useState(false);
  // DR-03: "Help classify" reveals the explainer above the local-note field.
  const [helpClassifyOpen, setHelpClassifyOpen] = useState(false);

  const checkLiveFit = async () => {
    setFitBusy(true);
    const r = await bridge.runtime.call<Record<string, unknown>>("modelFit", { path: targetName });
    setFitBusy(false);
    if (r.ok) setFitDetail({ ...r.data, fit: adaptFit((r.data as { fit?: unknown }).fit) });
    else toast("danger", "Could not run hardware fit check", r.error);
  };

  if (explain.loading && !explain.data) return <Skeleton lines={4} />;
  if (explain.error) return <Callout tone="warn" title={`Could not inspect ${targetName}`}>{explain.error}</Callout>;
  // MA-17: map the runtime's real explain answer to the card's fields.
  const ex = adaptExplained(explain.data);
  if (!ex) return null;

  const rec = ex.record ?? {};
  const trustBadge = formatSourceTrustBadge(rec.format?.trust, Boolean(ex.user_label));
  const safetyBadge = formatSafetyBadge(rec.safety?.class ?? rec.format?.safety_class);
  const caps = rec.capabilities ?? [];
  // DR-03: an unknown model is listed as unknown, and the person is offered "Help classify".
  const tasksUnknown = (rec.unknowns ?? []).includes("tasks");
  // AG-04: a detected Medusa-style companion head (registry feature `draft-head`) is shown
  // beside the always-available model-free prompt-lookup drafter (`AG-01` in nexus-runtime).
  const hasDraftHead = (rec.features ?? []).some((f) => f.id === "draft-head");

  const saveUserNote = async () => {
    setSavingLabel(true);
    const r = await bridge.runtime.call("modelLabelSet", {
      // MA-09: the note is keyed by the model's path in the models folder, the same key the explain route reads it
      // back with (it was saved under a fixed all-zero digest, so every note collided and none was shown again).
      path: targetName,
      display_name: targetName,
      notes: customNote.trim(),
      capabilities: [],
    });
    setSavingLabel(false);
    if (r.ok) {
      toast("ok", "Saved local 'You said' note");
      explain.refresh();
    } else {
      toast("danger", "Could not save note", r.error);
    }
  };

  return (
    <Card title={`Model Card · ${targetName}`} subtitle="Read-only Universal TagRecord, safety class & hardware fit">
      <div className="stack">
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone="accent">{formatKindBadge(rec.primary_kind)}</Badge>
          <Badge tone={trustBadge.tone}>{trustBadge.label}</Badge>
          <Badge tone={safetyBadge.tone}>{safetyBadge.label}</Badge>
          {rec.license ? <Badge tone="neutral">{`Licence: ${rec.license}`}</Badge> : null}
          {tasksUnknown ? <Badge tone="warn">{t("models.helpClassify.unknownBadge")}</Badge> : null}
          {hasDraftHead ? <Badge tone="accent">{t("models.assisted.draftHeadBadge")}</Badge> : null}
          {ex.store?.badge ? <Badge tone="neutral">{ex.store.badge}</Badge> : null}
          {ex.local_support?.badge ? (
            <Badge tone={ex.local_support.status === "supported_now" ? "ok" : "warn"}>{ex.local_support.badge}</Badge>
          ) : null}
        </div>

        {tasksUnknown ? (
          <Callout tone="info" title={t("models.helpClassify.unknownBadge")}>
            <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
              <span className="small">This file has no derived task tags, so it is listed as unknown.</span>
              <Button size="sm" variant="primary" onClick={() => setHelpClassifyOpen(true)}>
                {t("models.helpClassify.action")}
              </Button>
            </div>
            {helpClassifyOpen ? <div className="small" style={{ marginTop: 6 }}>{t("models.helpClassify.explainer")}</div> : null}
          </Callout>
        ) : null}

        {hasDraftHead ? (
          <Callout tone="info" title={t("models.assisted.title")}>
            <div className="small">{t("models.assisted.draftHeadExplainer")}</div>
            <div className="small" style={{ marginTop: 4 }}>{t("models.assisted.ready")}</div>
          </Callout>
        ) : null}

        {ex.refusal ? (
          <Callout tone="danger" title={ex.refusal.headline ?? "Blocked by safety policy"}>
            <div>{ex.refusal.detail}</div>
            {ex.refusal.remediation ? <div className="small" style={{ marginTop: 4 }}><strong>Next step:</strong> {ex.refusal.remediation}</div> : null}
          </Callout>
        ) : null}

        {ex.fit ? (
          <div className="card flat" style={{ padding: 12 }}>
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <strong>Will it fit?</strong>
              <Badge tone={fitBadgeTone(ex.fit.level)}>{ex.fit.badge ?? ex.fit.level ?? "Unknown"}</Badge>
              <span className="small muted" style={{ flex: 1 }}>{ex.fit.headline}</span>
              <Button size="sm" variant="ghost" busy={fitBusy} onClick={() => void checkLiveFit()}>
                Live fit check
              </Button>
            </div>
            {fitDetail?.fit ? (
              <div className="small muted" style={{ marginTop: 6 }}>
                {Number((fitDetail.fit as { estimated_total_bytes?: number }).estimated_total_bytes ?? 0) > 0
                  ? `Context len: ${fmtNumber(Number((fitDetail.fit as { context_len_used?: number }).context_len_used ?? 0))} · Estimated total: ${fmtBytes(Number((fitDetail.fit as { estimated_total_bytes?: number }).estimated_total_bytes ?? 0))}`
                  : "The runtime gave no estimate for this file."}
              </div>
            ) : null}
          </div>
        ) : null}

        {caps.length > 0 ? (
          <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
            <span className="small muted">Capabilities:</span>
            {caps.map((c) => (
              <Badge key={c.id} tone={c.status === "supported" ? "ok" : "neutral"}>
                {formatCapabilityChip(c.id)}
              </Badge>
            ))}
          </div>
        ) : null}

        {/* UNX-FMT-10: the header of a file that NEXUS does not run. SECURITY: React text only (CWE-79); the adapter cut and
            capped it (CWE-400). */}
        {ex.header ? (
          <div className="card flat" style={{ padding: 12 }} data-testid="file-header">
            <strong>{t("models.header.title")}</strong>
            <div className="small">{ex.header.headline}</div>
            <ul className="small muted" style={{ margin: "6px 0 0 16px" }}>
              {ex.header.facts.map((f) => (
                <li key={f.label}>{`${f.label}: ${f.value}`}</li>
              ))}
            </ul>
          </div>
        ) : null}

        {/* UNX-TAX-11: a part (an image decoder, a vocoder) says what else is needed before it does something. */}
        {(ex.part_needs ?? []).length > 0 ? (
          <Callout tone="info" title={t("models.partNeeds.title")}>
            <div className="small">{t("models.partNeeds.body")}</div>
            <ul className="small" style={{ margin: "4px 0 0 16px" }}>
              {(ex.part_needs ?? []).map((n) => (
                <li key={n.use}>
                  <strong>{formatCapabilityChip(n.use)}</strong>
                  {` · ${t("models.partNeeds.needs")} ${n.missing}`}
                </li>
              ))}
            </ul>
          </Callout>
        ) : null}

        {/* UNX-DET-09 (desktop half): "Why this tag" shows the rule, the header key or tensor and what was seen, from
            the Tag Record's own evidence. SECURITY: rendered as React text only, never HTML (CWE-79); the adapter
            already cut each line to 256 characters and 16 lines per tag (CWE-400). */}
        {[...caps, ...(rec.features ?? [])].some((c) => (c.why ?? []).length > 0) ? (
          <details className="card flat" style={{ padding: 12 }} data-testid="why-this-tag">
            <summary><strong>{t("models.why.title")}</strong></summary>
            <ul className="small" style={{ margin: "6px 0 0 16px" }}>
              {[...caps, ...(rec.features ?? [])]
                .filter((c) => (c.why ?? []).length > 0)
                .map((c) => (
                  <li key={c.id}>
                    <strong>{c.id}</strong>
                    {c.confidence ? <span className="muted">{` · ${t("models.why.confidence")} ${c.confidence}`}</span> : null}
                    <ul style={{ margin: "2px 0 0 16px" }}>
                      {(c.why ?? []).map((w, i) => (
                        <li key={`${c.id}-${i}`}>
                          {w.rule ? <code>{w.rule}</code> : null}
                          {w.key ? <span className="muted">{` ${w.key}`}</span> : null}
                          <span>{` ${t("models.why.saw")} ${w.saw}`}</span>
                        </li>
                      ))}
                    </ul>
                  </li>
                ))}
            </ul>
          </details>
        ) : null}

        <div className="row" style={{ gap: 8 }}>
          <Field label={helpClassifyOpen ? t("models.helpClassify.noteLabel") : "Local note ('You said' badge — never marked Verified)"} htmlFor="unx-user-note">
            <Input
              id="unx-user-note"
              placeholder="e.g. Fine-tuned customer support model"
              value={customNote}
              onChange={(e) => setCustomNote(e.target.value)}
            />
          </Field>
          <Button size="sm" busy={savingLabel} disabled={!customNote.trim()} onClick={() => void saveUserNote()}>
            {t("models.helpClassify.save")}
          </Button>
        </div>
      </div>
    </Card>
  );
}

function OnDisk() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const scan = useAsync<ScanResult>(async () => ({ ok: true, data: await bridge.models.scan() }), []);
  const [format, setFormat] = useState<"all" | ModelFormat>("all");
  const [taskGroup, setTaskGroup] = useState<TaskGroupFilter>("all");
  const [inspectedName, setInspectedName] = useState<string | null>(null);

  if (scan.loading && !scan.data) return <Skeleton lines={5} />;
  if (scan.error) return <Callout tone="danger">{scan.error}</Callout>;
  const data = scan.data!;
  const counts = data.models.reduce<Record<string, number>>((acc, m) => ({ ...acc, [m.format]: (acc[m.format] ?? 0) + 1 }), {});
  const shown = data.models.filter(
    (m) => (format === "all" || m.format === format) && matchesTaskGroup(m.name, m.format, taskGroup),
  );
  return (
    <div className="stack">
      <Card
        title="Model files on this computer"
        subtitle={`Read-only scan of ${data.roots.filter((r) => r.exists).length} folders · change them in Settings › Models`}
        actions={<Button size="sm" icon="refresh" label="Scan again" onClick={scan.refresh} />}
      >
        <div className="stack" style={{ marginBottom: 12 }}>
          <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
            <Button size="sm" aria-pressed={format === "all"} variant={format === "all" ? "primary" : "default"} onClick={() => setFormat("all")}>
              All {data.models.length}
            </Button>
            {Object.entries(counts).map(([f, n]) => (
              <Button key={f} size="sm" aria-pressed={format === f} variant={format === f ? "primary" : "default"} onClick={() => setFormat(f as ModelFormat)}>
                {FORMAT_LABEL[f as ModelFormat] ?? f} {n}
              </Button>
            ))}
          </div>
          <Segmented
            label="Task group"
            value={taskGroup}
            onChange={setTaskGroup}
            options={[
              { value: "all", label: "All tasks" },
              { value: "chat", label: "Chat & Tools" },
              { value: "vision", label: "Vision" },
              { value: "media", label: "Image & Video" },
              { value: "speech", label: "Speech" },
              { value: "embeddings", label: "Embeddings" },
            ]}
          />
        </div>
        {data.truncated ? <Callout tone="warn">The scan stopped at its file limit; narrow the folders in Settings to see everything.</Callout> : null}
        {shown.length === 0 ? (
          <EmptyState icon="folder" title="No model files found">Folders checked: {data.roots.map((r) => r.path).join(", ")}</EmptyState>
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th>File</th>
                  <th>Format</th>
                  <th>Safety</th>
                  <th>Size</th>
                  <th>Folder</th>
                  <th>Modified</th>
                  {runtimeUp ? <th>Inspect</th> : null}
                </tr>
              </thead>
              <tbody>
                {shown.map((m) => {
                  const safety = formatSafetyBadge(m.format === "pytorch" ? "S3" : m.format === "onnx" ? "S2" : "S1");
                  return (
                    <tr key={m.path}>
                      <td className="truncate" title={m.path}>
                        {m.name}
                      </td>
                      <td>
                        <Badge tone={m.format === "nxm" || m.format === "nexus-ternary" || m.format === "dbrt" || m.format === "nxdb" ? "accent" : "neutral"}>{FORMAT_LABEL[m.format]}</Badge>
                      </td>
                      <td>
                        <Badge tone={safety.tone}>{safety.label}</Badge>
                      </td>
                      <td className="num">{fmtBytes(m.sizeBytes)}</td>
                      <td className="muted truncate">{m.root}</td>
                      <td className="muted">{fmtRelative(m.modifiedAt)}</td>
                      {runtimeUp ? (
                        <td>
                          <Button size="sm" onClick={() => setInspectedName(m.name)}>
                            Fit & Card
                          </Button>
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      {runtimeUp && inspectedName ? <UniversalInspectorCard targetName={inspectedName} /> : null}
    </div>
  );
}

function GetModels() {
  const bridge = useBridge();
  const pullMap = useApp((s) => s.pulls);
  const pulls = useMemo(() => Object.values(pullMap), [pullMap]);
  const allowSearch = useApp((s) => s.config?.privacy.allowCatalogSearch ?? true);
  const [ref, setRef] = useState("");
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<CatalogItem[] | null>(null);
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const valid = OLLAMA_PULL_REF.test(ref.trim());

  const pull = async () => {
    const r = await bridge.models.pull(ref.trim());
    if (r.ok) {
      toast("info", "Download started", ref.trim());
      setRef("");
    } else if (r.declined) toast("info", "Cancelled");
    else toast("danger", "Download failed", r.error);
  };

  const search = async () => {
    setSearching(true);
    setError(null);
    const r = await bridge.catalog.search("huggingface", query);
    setSearching(false);
    if (r.ok) setResults(r.items);
    else setError(r.error ?? "Search failed");
  };

  return (
    <div className="grid cols-2">
      <Card title="Download with Ollama" subtitle="Pulls through the Ollama on this computer; you confirm before it starts">
        <div className="stack">
          <div className="row">
            <Input
              aria-label="Model name"
              placeholder="llama3.2, qwen2.5-coder:7b, mistral…"
              value={ref}
              onChange={(e) => setRef(e.target.value)}
              aria-invalid={ref.length > 0 && !valid}
              onKeyDown={(e) => e.key === "Enter" && valid && void pull()}
              style={{ flex: 1 }}
            />
            <Button variant="primary" icon="download" disabled={!valid} onClick={() => void pull()}>
              Download
            </Button>
          </div>
          <div className="small muted">
            Browse names on{" "}
            <a
              href="https://ollama.com/search"
              onClick={(e) => {
                e.preventDefault();
                void bridge.app.openExternal("https://ollama.com/search");
              }}
            >
              ollama.com/search
            </a>
            . Ollama has no public search API, so the list opens in your browser.
          </div>
          {pulls.length === 0 ? null : (
            <div className="stack">
              {pulls.map((p) => (
                <div key={p.pullId} className="card flat" style={{ padding: 12 }}>
                  <div className="row">
                    <strong>{p.model}</strong>
                    <span style={{ flex: 1 }} />
                    <Badge tone={p.error ? "danger" : p.done ? "ok" : "info"}>{p.error ? "Failed" : p.done ? "Ready" : p.status}</Badge>
                  </div>
                  {p.total ? (
                    <div style={{ marginTop: 8 }}>
                      <Meter value={p.completed ?? 0} max={p.total} label={`${p.model} download progress`} />
                      <div className="small muted num" style={{ marginTop: 4 }}>
                        {fmtBytes(p.completed)} of {fmtBytes(p.total)}
                      </div>
                    </div>
                  ) : null}
                  {p.error ? <div className="small" style={{ color: "var(--danger)" }}>{p.error}</div> : null}
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>
      <Card title="Search Hugging Face" subtitle="Public model index; results open in your browser">
        {!allowSearch ? (
          <Callout tone="info">Catalog search is off in Settings › Privacy.</Callout>
        ) : (
          <div className="stack">
            <div className="row">
              <Input aria-label="Search Hugging Face" placeholder="e.g. qwen coder gguf" value={query} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void search()} style={{ flex: 1 }} />
              <Button icon="search" busy={searching} onClick={() => void search()}>
                Search
              </Button>
            </div>
            {error ? <Callout tone="danger">{error}</Callout> : null}
            {results && results.length === 0 ? <div className="muted small">No results.</div> : null}
            {results?.map((r) => (
              <div key={r.id} className="row" style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="truncate" style={{ fontWeight: 560 }}>
                    {r.title}
                  </div>
                  <div className="small muted truncate">{r.description}</div>
                </div>
                <span className="small muted num">{fmtCompact(r.downloads)} ↓</span>
                <Button size="sm" variant="ghost" icon="external" label="Open on Hugging Face" onClick={() => void bridge.app.openExternal(r.url)} />
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

function Verify() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const models = useAsync(() => asLoad(bridge.runtime.call<{ data?: { id: string }[] }>("models")), [runtimeUp]);
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  if (!runtimeUp)
    return (
      <Card>
        <EmptyState icon="cpu" title="The NEXUS runtime is not running" action={<Button variant="primary" icon="play" onClick={() => void bridge.services.start("runtime")}>Start runtime</Button>}>
          The format verifier checks .nexus and .nxm files in the runtime's models folder.
        </EmptyState>
      </Card>
    );
  return (
    <div className="grid cols-2">
      <Card title="Verify a NEXUS model file" subtitle={<>Re-reads the file, checks Page 0 / Merkle roots & derives capabilities</>}>
        {models.loading ? <Skeleton /> : models.error ? <Callout tone="danger">{models.error}</Callout> : (models.data?.data ?? []).length === 0 ? <EmptyState icon="cube" title="No runtime models">Put .nexus or .nxm files in the runtime's models folder.</EmptyState> : (
          <div className="stack">
            {(models.data?.data ?? []).map((m) => (
              <div key={m.id} className="row">
                <span style={{ flex: 1 }}>{m.id}</span>
                <Button
                  size="sm"
                  busy={busy === m.id}
                  onClick={async () => {
                    setBusy(m.id);
                    const r = await bridge.runtime.call<Record<string, unknown>>("formatVerify", { model: m.id });
                    setBusy(null);
                    if (r.ok) setResult(r.data);
                    else toast("danger", "Verification failed", r.error);
                  }}
                >
                  Verify
                </Button>
              </div>
            ))}
          </div>
        )}
      </Card>
      <Card title="Result">{result ? <pre className="code">{JSON.stringify(result, null, 2)}</pre> : <div className="muted">Pick a model to verify.</div>}</Card>
    </div>
  );
}

function BackendsAndStores() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const backends = useAsync(() => (runtimeUp ? asLoad(bridge.runtime.call<{ backends?: { id: string; display_name: string; spdx_license: string; connection_mode: string; status: string; unlocks?: string[] }[] }>("backendsGet")) : Promise.resolve({ ok: true as const, data: { backends: [] } })), [runtimeUp]);
  const stores = useAsync(() => (runtimeUp ? asLoad(bridge.runtime.call<{ models_dir?: string; scanned_files?: number; ollama_store_entries?: unknown[]; shard_and_sidecar_groups?: unknown[] }>("modelStores")) : Promise.resolve({ ok: true as const, data: null })), [runtimeUp]);
  const taxonomy = useAsync(() => (runtimeUp ? asLoad(bridge.runtime.call<TaxonomyBody>("taxonomyGet")) : Promise.resolve({ ok: true as const, data: null })), [runtimeUp]);

  if (!runtimeUp) {
    return (
      <Card>
        <EmptyState icon="cpu" title="NEXUS Runtime is not running" action={<Button variant="primary" icon="play" onClick={() => void bridge.services.start("runtime")}>Start runtime</Button>}>
          Start the runtime to inspect execution backends, the model stores it found, and the formats and capabilities it knows.
        </EmptyState>
      </Card>
    );
  }
  const bList = backends.data?.backends ?? [];
  return (
    <div className="stack">
      <Card title="Execution Backends & Isolation" subtitle="Declared local inference workers, licences, and unlocked capabilities">
        {bList.length === 0 ? (
          <Skeleton lines={3} />
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th>Backend</th>
                  <th>Mode</th>
                  <th>Licence</th>
                  <th>Unlocks</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {bList.map((b) => (
                  <tr key={b.id}>
                    <td>
                      <strong>{b.display_name}</strong>
                      <div className="mono small muted">{b.id}</div>
                    </td>
                    <td>{b.connection_mode}</td>
                    <td>{b.spdx_license}</td>
                    <td className="small">{(b.unlocks ?? []).join(", ") || "—"}</td>
                    <td>
                      <Badge tone={b.status === "ready" ? "ok" : b.status === "declared-not-installed" ? "neutral" : "info"}>{b.status}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      <div className="grid cols-2">
        <Card title="Discovered Model Stores" subtitle="Read-only store discovery reported by the runtime">
          {stores.data ? (
            <div className="stack small">
              <div>Root folder: <code className="code-inline">{stores.data.models_dir ?? "—"}</code></div>
              <div>Scanned files: <strong>{fmtNumber(stores.data.scanned_files ?? 0)}</strong></div>
              <div>Ollama store entries: <strong>{fmtNumber(stores.data.ollama_store_entries?.length ?? 0)}</strong></div>
              <div>Shard / sidecar groups: <strong>{fmtNumber(stores.data.shard_and_sidecar_groups?.length ?? 0)}</strong></div>
            </div>
          ) : (
            <Skeleton lines={2} />
          )}
        </Card>
        <Card title="Known formats and capabilities" subtitle="Formats and capabilities registered by nexus-runtime">
          {taxonomy.data ? (
            <div className="stack small">
              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                <span className="muted">Formats:</span>
                {taxonomyLabels(taxonomy.data).formats.map((f) => <Badge key={f}>{f}</Badge>)}
              </div>
              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                <span className="muted">Capabilities:</span>
                {taxonomyLabels(taxonomy.data).capabilities.map((c) => <Badge key={c} tone="accent">{c}</Badge>)}
              </div>
            </div>
          ) : (
            <Skeleton lines={2} />
          )}
        </Card>
      </div>
      <GenerationSettingsForm runtimeUp={runtimeUp} />
    </div>
  );
}

/** The runtime's `GET /v1/nexus/taxonomy` body: formats are objects, capabilities are rule ids (`capability_rules`). */
export interface TaxonomyBody {
  formats?: Array<string | { id?: string; name?: string }>;
  capability_rules?: Array<string | { id?: string; task?: string }>;
  capabilities?: string[];
}

/**
 * Plain text labels for the taxonomy card. Accepts the real shape and the older string lists, and drops anything
 * else, so a body of an unexpected shape can never be handed to React as an object (React error #31).
 * Security: the values are only ever rendered as text (CWE-79 stays closed by React escaping).
 */
export function taxonomyLabels(t: TaxonomyBody | null | undefined): { formats: string[]; capabilities: string[] } {
  const label = (v: unknown): string | null => {
    if (typeof v === "string") return v;
    if (v && typeof v === "object") {
      const o = v as { id?: unknown; name?: unknown };
      if (typeof o.id === "string") return o.id;
      if (typeof o.name === "string") return o.name;
    }
    return null;
  };
  const list = (v: unknown): string[] => (Array.isArray(v) ? [...new Set(v.map(label).filter((x): x is string => x !== null))] : []);
  return { formats: list(t?.formats), capabilities: list(t?.capability_rules ?? t?.capabilities) };
}

export function ModelsView() {
  const [tab, setTab] = useState<"mine" | "discover" | "installed" | "disk" | "get" | "verify" | "workshop" | "backends">("mine");
  const allowSearch = useApp((s) => s.config?.privacy.allowCatalogSearch ?? true);
  return (
    <Page title="Models" description="What is installed, whether it fits on your hardware, and how to bundle or verify models." actions={<OfflineModeBar />}>
      <Tabs
        label="Model sections"
        value={tab}
        onChange={setTab}
        tabs={[
          // NTI-34 / NTI-31..33: LM Studio-style My Models and Discover.
          { value: "mine", label: "My Models" },
          { value: "discover", label: "Discover" },
          { value: "installed", label: "Installed" },
          { value: "disk", label: "On this computer" },
          { value: "get", label: "Get models" },
          { value: "verify", label: "Verify NEXUS files" },
          { value: "workshop", label: "Model Workshop" },
          { value: "backends", label: "Backends & Stores" },
        ]}
      />
      {tab === "mine" ? <MyModels /> : tab === "discover" ? <ModelDiscover allowSearch={allowSearch} /> : tab === "installed" ? <Installed /> : tab === "disk" ? <OnDisk /> : tab === "get" ? <GetModels /> : tab === "verify" ? <Verify /> : tab === "backends" ? <BackendsAndStores /> : <ModelWorkshop />}
    </Page>
  );
}

/**
 * Generation settings built from the runtime's neutral parameter schema (UNX-API-13 desktop half, handed over by
 * UNX-DSK-03). The fields, their ranges, the scheduler names and which backend maps each setting all come from
 * `GET /nexus/generation/schema`, so the form never drifts from what the runtime accepts.
 * Security: the schema is parsed and bounded by `parseGenSchema`; typed values are checked against it before the
 * request preview is built (`validateGenValues`, CWE-20); nothing here sends a generation request - the preview is
 * the JSON the person can copy into a request, and the runtime re-validates every field server-side.
 */
function GenerationSettingsForm({ runtimeUp }: { runtimeUp: boolean }) {
  const bridge = useBridge();
  const schemaLoad = useAsync(
    () => (runtimeUp ? asLoad(bridge.runtime.call<unknown>("generationSchemaGet")) : Promise.resolve({ ok: true as const, data: null })),
    [runtimeUp],
  );
  const schema = useMemo(() => parseGenSchema(schemaLoad.data), [schemaLoad.data]);
  const [task, setTask] = useState("text-generation");
  const [backend, setBackend] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  if (!runtimeUp) return null;
  if (schemaLoad.loading && !schemaLoad.data) return <Skeleton lines={2} />;
  if (!schema) return <Callout tone="warn" title={t("models.genForm.title")}>{t("models.genForm.unavailable")}</Callout>;
  const tasks = Object.keys(schema.tasks);
  const activeTask = tasks.includes(task) ? task : tasks[0] ?? "";
  const fields = fieldsFor(schema, activeTask, backend || undefined);
  const errors = validateGenValues(fields, values);
  const body = Object.keys(errors).length ? null : genRequestBody(fields, values);
  const chosen = schema.backends.find((b) => b.id === backend);
  return (
    <Card title={t("models.genForm.title")} subtitle={t("models.genForm.subtitle")}>
      <div className="stack small" data-testid="generation-settings-form">
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Field label={t("models.genForm.task")} htmlFor="gen-task">
            <Select id="gen-task" value={activeTask} onChange={(e) => { setTask(e.target.value); setValues({}); }} options={tasks.map((x) => ({ value: x, label: x }))} />
          </Field>
          <Field label={t("models.genForm.backend")} htmlFor="gen-backend">
            <Select
              id="gen-backend"
              value={backend}
              onChange={(e) => setBackend(e.target.value)}
              options={[{ value: "", label: t("models.genForm.anyBackend") }, ...schema.backends.map((b) => ({ value: b.id, label: b.id }))]}
            />
          </Field>
        </div>
        {chosen?.notes ? <div className="muted">{chosen.notes}</div> : null}
        {fields.map((f) => (
          <Field key={f.id} label={f.id} htmlFor={`gen-${f.id}`} hint={[f.meaning, f.min !== undefined || f.max !== undefined ? `${f.min ?? ""} to ${f.max ?? ""}` : ""].filter(Boolean).join(" · ")}>
            {f.type === "name" ? (
              <Select
                id={`gen-${f.id}`}
                value={values[f.id] ?? ""}
                disabled={!f.supported}
                onChange={(e) => setValues({ ...values, [f.id]: e.target.value })}
                options={[{ value: "", label: t("models.genForm.default") }, ...(f.options ?? []).map((o) => ({ value: o, label: o }))]}
              />
            ) : (
              <Input
                id={`gen-${f.id}`}
                value={values[f.id] ?? ""}
                disabled={!f.supported}
                placeholder={f.supported ? t("models.genForm.default") : t("models.genForm.notMapped")}
                onChange={(e) => setValues({ ...values, [f.id]: e.target.value })}
              />
            )}
            {errors[f.id] ? <div className="small" style={{ color: "var(--danger)" }}>{errors[f.id]}</div> : null}
          </Field>
        ))}
        {body ? (
          <div>
            <div className="muted">{t("models.genForm.preview")}</div>
            <pre className="code-inline" style={{ whiteSpace: "pre-wrap" }}>{JSON.stringify(body, null, 2)}</pre>
          </div>
        ) : null}
      </div>
    </Card>
  );
}
