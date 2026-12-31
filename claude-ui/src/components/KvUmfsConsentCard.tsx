/**
 * File: claude-ui/src/components/KvUmfsConsentCard.tsx
 * Purpose: Picker-first (`CCR-2`/`CCR-3`) Desktop controls for:
 *   - `OLLAMA_KV_CACHE_DISK_TTL` and `OLLAMA_KV_CACHE_DISK_SIZE` (HorizonKV disk tier).
 *   - `Dory 2.0` homogeneous `loop_k` pool isolation selector (`auto` / `1..4`).
 *   - `NEXUS-UMFS-v1` integrity guard toggle & `p-e-w/heretic` (AGPL-3.0) opt-in
 *     arm's-length CLI-only consent banner (default unchecked; zero auto-download).
 * Security: renders React text nodes only (`CWE-79`); zero background work (`CCR-1`, `CCR-5`).
 */
import { useState } from "react";
import { Badge, Callout, Card, Field, Select } from "./ui";

const DISK_TTL_OPTIONS = [
  { value: "off", label: "Off (RAM/VRAM only)" },
  { value: "15m", label: "15 minutes" },
  { value: "1h", label: "1 hour" },
  { value: "6h", label: "6 hours" },
  { value: "24h", label: "24 hours" },
];

const DISK_SIZE_OPTIONS = [
  { value: "0", label: "0 GiB (Disabled)" },
  { value: "4g", label: "4 GiB" },
  { value: "11g", label: "11 GiB (HorizonKV 1M-ctx ref)" },
  { value: "32g", label: "32 GiB" },
  { value: "64g", label: "64 GiB" },
];

const LOOP_K_OPTIONS = [
  { value: "auto", label: "Auto (isolate pools by request k)" },
  { value: "1", label: "loop-k-1 (fast decode)" },
  { value: "2", label: "loop-k-2 (balanced)" },
  { value: "3", label: "loop-k-3 (deeper reasoning)" },
  { value: "4", label: "loop-k-4 (max depth)" },
];

export function KvUmfsConsentCard() {
  const [diskTtl, setDiskTtl] = useState("off");
  const [diskSize, setDiskSize] = useState("0");
  const [loopK, setLoopK] = useState("auto");
  const [requireUmfs, setRequireUmfs] = useState(true);
  const [hereticOptIn, setHereticOptIn] = useState(false);

  return (
    <Card title="KV Disk Tier, Loop k-Pools & UMFS / Heretic Policy">
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12 }}>
        <Field label="OLLAMA_KV_CACHE_DISK_TTL">
          <Select value={diskTtl} onChange={(e) => setDiskTtl(e.target.value)}>
            {DISK_TTL_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>{o.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="OLLAMA_KV_CACHE_DISK_SIZE">
          <Select value={diskSize} onChange={(e) => setDiskSize(e.target.value)}>
            {DISK_SIZE_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>{o.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Dory 2.0 Loop k-Pool Isolation">
          <Select value={loopK} onChange={(e) => setLoopK(e.target.value)}>
            {LOOP_K_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>{o.label}</option>
            ))}
          </Select>
        </Field>
      </div>

      <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 8 }}>
        <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <input
            type="checkbox"
            checked={requireUmfs}
            onChange={(e) => setRequireUmfs(e.target.checked)}
          />
          <span>Enforce NEXUS-UMFS-v1 sidecar checks (tensors-only, non-zero tail, norm &amp; super-weight hashes)</span>
          <Badge tone={requireUmfs ? "ok" : "warn"}>{requireUmfs ? "Active" : "Bypassed"}</Badge>
        </label>

        <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <input
            type="checkbox"
            checked={hereticOptIn}
            onChange={(e) => setHereticOptIn(e.target.checked)}
          />
          <span>I opt in to external Heretic CLI (AGPL-3.0-or-later, arm&apos;s-length only — never linked or auto-downloaded)</span>
          <Badge tone={hereticOptIn ? "warn" : "neutral"}>{hereticOptIn ? "Opted In" : "Off by default"}</Badge>
        </label>
      </div>

      <Callout tone={hereticOptIn ? "warn" : "info"} style={{ marginTop: 12 }}>
        {hereticOptIn
          ? "Heretic is AGPL-3.0-or-later. Supply a locally installed sandboxed binary path when running conversions; native Rust abliteration remains available."
          : `Staged config preview: TTL=${diskTtl}, SIZE=${diskSize}, POOL=${loopK === "auto" ? "isolated-by-k" : `loop-k-${loopK}`}. No CLI flags required (CCR-2).`}
      </Callout>
    </Card>
  );
}
