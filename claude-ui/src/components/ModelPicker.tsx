/**
 * File: claude-ui/src/components/ModelPicker.tsx
 * Purpose: Shared searchable local model picker + spec badges for FourthMode, Develop, and Chat (NED-06, NED-07, CCR-3).
 *          Lists discovered local models (Ollama, LM Studio, GGUF, safetensors, NXDB) with size & format specs,
 *          and keeps manual model-name / path entry available as an explicit toggle.
 */
import { useEffect, useMemo, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { Badge, Button, Input, Select } from "./ui";

export interface LocalModelSpec {
  id: string;
  label: string;
  source: string;
  sizeBytes: number;
  isDirect: boolean;
}

export function formatBytesCompact(bytes: number): string {
  if (!bytes || bytes <= 0) return "";
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${Math.round(bytes / 1024 ** 2)} MB`;
  return `${Math.round(bytes / 1024)} KB`;
}

export function formatModelOptionLabel(spec: LocalModelSpec): string {
  const parts = [spec.id];
  const sz = formatBytesCompact(spec.sizeBytes);
  const meta = [spec.source, sz].filter(Boolean).join(", ");
  if (meta) parts.push(`(${meta})`);
  return parts.join(" ");
}

export function useLocalModelSpecs(deps: readonly unknown[] = []): {
  specs: LocalModelSpec[];
  loading: boolean;
} {
  const bridge = useBridge();
  const [specs, setSpecs] = useState<LocalModelSpec[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    void Promise.all([
      bridge.runtime.call<{
        ok?: boolean;
        models?: { name?: string; label?: string; source?: string; size_bytes?: number }[];
      }>("directLoadModels"),
      bridge.runtime.call<unknown>("models"),
    ]).then(([dlRes, modelsRes]) => {
      if (cancelled) return;
      const byId = new Map<string, LocalModelSpec>();
      if (dlRes.ok && Array.isArray(dlRes.data?.models)) {
        for (const m of dlRes.data.models) {
          const id = String(m.name ?? "").trim();
          if (!id) continue;
          byId.set(id, {
            id,
            label: String(m.label ?? id),
            source: String(m.source ?? "direct"),
            sizeBytes: Number(m.size_bytes ?? 0),
            isDirect: true,
          });
        }
      }
      if (modelsRes.ok && modelsRes.data) {
        const d = modelsRes.data as
          | { models?: { name?: string; id?: string; size?: number; details?: { format?: string } }[]; data?: { id?: string; owned_by?: string }[] }
          | { name?: string; id?: string }[];
        const arr = Array.isArray(d) ? d : (d.models ?? d.data ?? []);
        for (const m of arr as { name?: string; id?: string; size?: number; owned_by?: string; details?: { format?: string } }[]) {
          const id = String(m.name ?? m.id ?? "").trim();
          if (!id || byId.has(id)) continue;
          byId.set(id, {
            id,
            label: id,
            source: String(m.details?.format ?? m.owned_by ?? "runtime"),
            sizeBytes: Number(m.size ?? 0),
            isDirect: false,
          });
        }
      }
      setSpecs([...byId.values()]);
      setLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, [bridge, ...deps]);

  return { specs, loading };
}

export function ModelSpecBadges({ modelId, specs }: { modelId: string; specs: LocalModelSpec[] }) {
  const match = useMemo(() => specs.find((s) => s.id === modelId || s.label === modelId), [specs, modelId]);
  if (!match) return null;
  const sz = formatBytesCompact(match.sizeBytes);
  return (
    <span className="row" style={{ gap: 4, flexWrap: "wrap" }} aria-label="Model specifications">
      {match.source ? <Badge>{match.source}</Badge> : null}
      {sz ? <Badge tone="info">{sz}</Badge> : null}
      {match.isDirect ? <Badge tone="ok">direct</Badge> : null}
    </span>
  );
}

export function ModelPicker({
  id,
  ariaLabel,
  value,
  onChange,
  specs,
  allowManual = true,
  allowEmpty = false,
  emptyLabel = "Default model",
  placeholder = "Model name (e.g. granite4:3b) or allow-listed file path",
}: {
  id?: string;
  ariaLabel?: string;
  value: string;
  onChange: (modelId: string) => void;
  specs: LocalModelSpec[];
  allowManual?: boolean;
  allowEmpty?: boolean;
  emptyLabel?: string;
  placeholder?: string;
}) {
  const [filter, setFilter] = useState("");
  const [manual, setManual] = useState(false);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return specs;
    return specs.filter(
      (s) =>
        s.id.toLowerCase().includes(q) ||
        s.label.toLowerCase().includes(q) ||
        s.source.toLowerCase().includes(q)
    );
  }, [specs, filter]);

  const options = useMemo(() => {
    const opts = filtered.map((s) => ({ value: s.id, label: formatModelOptionLabel(s) }));
    if (allowEmpty) {
      opts.unshift({ value: "", label: emptyLabel });
    }
    if (value && !opts.some((o) => o.value === value)) {
      opts.unshift({ value, label: value });
    }
    return opts;
  }, [filtered, value, allowEmpty, emptyLabel]);

  return (
    <div className="stack" style={{ gap: 6 }}>
      {!manual ? (
        <>
          {specs.length > 5 ? (
            <Input
              aria-label="Filter local models"
              placeholder="Search local models (name, format, source)..."
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          ) : null}
          <Select
            id={id}
            aria-label={ariaLabel}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            options={options.length ? options : [{ value: "", label: "No local models discovered" }]}
          />
          {specs.length === 0 ? (
            <div className="small muted">
              Models are read from Ollama, LM Studio, the NEXUS library, and allow-listed folders in Settings → Direct Load.
            </div>
          ) : null}
        </>
      ) : (
        <Input
          id={id}
          aria-label={ariaLabel}
          placeholder={placeholder}
          value={value}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
      <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <ModelSpecBadges modelId={value} specs={specs} />
        {allowManual ? (
          <Button size="sm" variant="ghost" onClick={() => setManual((v) => !v)}>
            {manual ? "Pick from discovered models" : "Enter name or path manually"}
          </Button>
        ) : null}
      </div>
    </div>
  );
}
