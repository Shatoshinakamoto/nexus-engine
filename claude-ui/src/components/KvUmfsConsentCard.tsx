/**
 * File: claude-ui/src/components/KvUmfsConsentCard.tsx
 * Purpose: Place for the KV disk tier, loop-count pool, NEXUS-UMFS-v1 check and external Heretic controls. Nothing in
 *          the app reads or saves any of them yet, so every control is off, disabled and says "Not built yet" (VID-1).
 * Inputs / outputs: none. The card takes no value and sends none.
 * Security: a control or badge must not claim a check or a consent that no code applies (CWE-655, OWASP LLM09).
 *           React text nodes only (CWE-79).
 */
import { Badge, Callout, Card, Field, Select } from "./ui";

/** The only choice of a select that no code reads. */
const NOT_BUILT = [{ value: "", label: "Not built yet" }];

const SELECTS = ["OLLAMA_KV_CACHE_DISK_TTL", "OLLAMA_KV_CACHE_DISK_SIZE", "Dory 2.0 loop k-pool isolation"];
const CHECKS = ["NEXUS-UMFS-v1 file checks", "External Heretic command (AGPL-3.0-or-later)"];

/** The card. Security: every input is disabled, so no state exists that could look applied. */
export function KvUmfsConsentCard() {
  return (
    <Card title="KV disk tier, loop k-pools, UMFS checks and Heretic">
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12 }}>
        {SELECTS.map((label) => (
          <Field key={label} label={label}>
            <Select disabled value="" options={NOT_BUILT} />
          </Field>
        ))}
      </div>

      <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 8 }}>
        {CHECKS.map((label) => (
          <label key={label} style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <input type="checkbox" disabled checked={false} readOnly />
            <span>{label}</span>
            <Badge tone="neutral">Not built yet</Badge>
          </label>
        ))}
      </div>

      <div style={{ marginTop: 12 }}>
        <Callout tone="info">Nothing on this card is read, saved or applied. No file is checked because of it.</Callout>
      </div>
    </Card>
  );
}
