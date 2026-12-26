/**
 * File: claude-ui/src/components/ProviderCapacityCard.tsx
 * Purpose: Preview of a provider capacity offer (`nexus-provider-capacity/v1`, built by
 *          `claude-ui/src/lib/providerCapacity.ts`): how much storage and computing a person would offer, and at
 *          which addresses.
 * Inputs: the fields of this card. Outputs: the offer as JSON text on the page, nothing else.
 * State: preview only. The offer is not saved, sent or published, no service reads its limits, and no address is
 *          contacted. The card must say so (CWE-451): a person must not start the node next to it in the belief that
 *          these limits hold.
 * Security:
 *  - Never handles private keys, wallets, or payments.
 *  - Refuses private/loopback/metadata hosts, userinfo, query, fragment, and plain http:// URLs (CWE-918).
 */
import { useMemo, useState } from "react";
import {
  buildProviderCapacityOffer,
  type ProviderCapacityDraft,
} from "../lib/providerCapacity";
import { Badge, Callout, Card, CodeBlock, Field, Input, Select, Switch } from "./ui";

const QUOTA_PRESETS: { value: string; label: string; patch: Partial<ProviderCapacityDraft> }[] = [
  { value: "light", label: "Light (10 GiB · 2 cores · 1 job)", patch: { storageGiB: 10, workspaceGiB: 5, cpuCores: 2, gpuCount: 0, gpuVramGiB: 0, egressMbps: 25, maxJobs: 1, maxSandboxes: 1 } },
  { value: "standard", label: "Standard workstation (50 GiB · 4 cores · 2 jobs)", patch: { storageGiB: 50, workspaceGiB: 20, cpuCores: 4, gpuCount: 1, gpuVramGiB: 8, egressMbps: 100, maxJobs: 2, maxSandboxes: 2 } },
  { value: "compute", label: "Compute host (200 GiB · 8 cores · 4 jobs)", patch: { storageGiB: 200, workspaceGiB: 80, cpuCores: 8, gpuCount: 1, gpuVramGiB: 24, egressMbps: 250, maxJobs: 4, maxSandboxes: 4 } },
];

const TTL_OPTIONS = [
  { value: "30", label: "30 minutes" },
  { value: "60", label: "1 hour" },
  { value: "360", label: "6 hours" },
  { value: "1440", label: "24 hours" },
];

export function ProviderCapacityCard() {
  const [preset, setPreset] = useState("light");
  const [draft, setDraft] = useState<ProviderCapacityDraft>({
    providerId: "provider-local-1",
    storageGiB: 10,
    workspaceGiB: 5,
    cpuCores: 2,
    gpuCount: 0,
    gpuVramGiB: 0,
    egressMbps: 25,
    maxJobs: 1,
    maxSandboxes: 1,
    ttlMinutes: 60,
    directUrl: "",
    rendezvousUrl: "",
    relayUrl: "",
    paidQuotesEnabled: false,
    computeMicroPerMin: 0,
    storageMicroPerGiBDay: 0,
    egressMicroPerGiB: 0,
  });

  const built = useMemo(() => buildProviderCapacityOffer(draft), [draft]);
  const noAddress = !draft.directUrl.trim() && !draft.rendezvousUrl.trim() && !draft.relayUrl.trim();

  const applyPreset = (id: string) => {
    setPreset(id);
    const p = QUOTA_PRESETS.find((x) => x.value === id);
    if (p) setDraft((cur) => ({ ...cur, ...p.patch }));
  };

  return (
    <Card
      title="Offer your computer: preview"
      subtitle="Shows what an offer of storage and computing would look like"
      actions={
        built.ok ? (
          <Badge tone="neutral">{`First address given: ${built.reach.path} (not tested)`}</Badge>
        ) : noAddress ? (
          <Badge tone="neutral">Preview</Badge>
        ) : (
          <Badge tone="warn">Something is missing or wrong</Badge>
        )
      }
    >
      <div className="stack">
        <Callout tone="warn" title="Preview only">
          This offer is not saved, sent or published, and NEXUS does not enforce these limits yet. They do not apply to a node that you start on this
          page. Nothing pauses jobs of other people while you work; the field <code>low_priority_background</code> is only part of the offer text.
        </Callout>

        <div className="grid cols-2">
          <Field label="Size of the offer" htmlFor="pc-preset">
            <Select
              id="pc-preset"
              value={preset}
              onChange={(e) => applyPreset(e.target.value)}
              options={QUOTA_PRESETS.map((p) => ({ value: p.value, label: p.label }))}
            />
          </Field>
          <Field label="Offer valid for" htmlFor="pc-ttl">
            <Select
              id="pc-ttl"
              value={String(draft.ttlMinutes)}
              onChange={(e) => setDraft((cur) => ({ ...cur, ttlMinutes: Number(e.target.value) }))}
              options={TTL_OPTIONS}
            />
          </Field>
        </div>

        <Field label="Provider ID" htmlFor="pc-id">
          <Input
            id="pc-id"
            value={draft.providerId}
            onChange={(e) => setDraft((cur) => ({ ...cur, providerId: e.target.value }))}
          />
        </Field>

        <div className="grid cols-2">
          <Field label="Rendezvous URL (https://)" htmlFor="pc-rdv">
            <Input
              id="pc-rdv"
              value={draft.rendezvousUrl}
              placeholder="https://rdv.example.org"
              onChange={(e) => setDraft((cur) => ({ ...cur, rendezvousUrl: e.target.value }))}
            />
          </Field>
          <Field label="Relay fallback URL (https:// or wss://)" htmlFor="pc-relay">
            <Input
              id="pc-relay"
              value={draft.relayUrl}
              placeholder="wss://relay.example.org/v1/relay"
              onChange={(e) => setDraft((cur) => ({ ...cur, relayUrl: e.target.value }))}
            />
          </Field>
        </div>

        <div className="row" style={{ gap: 12, alignItems: "center", flexWrap: "wrap" }}>
          <Switch
            checked={draft.paidQuotesEnabled}
            onChange={(v) => setDraft((cur) => ({ ...cur, paidQuotesEnabled: v }))}
            label="Show a price in nexus-credit (no payment is made)"
          />
          <span className="small">
            {draft.paidQuotesEnabled
              ? "The offer text shows a price. Nothing is charged or paid."
              : "Free: the offer text has no price."}
          </span>
        </div>

        {built.ok ? (
          <CodeBlock
            code={JSON.stringify(built.offer, null, 2)}
            label={`Preview of ${built.offer.schema}. No address was contacted.`}
          />
        ) : noAddress ? (
          <span className="small muted">Type an address above to see the text of the offer.</span>
        ) : (
          <Callout tone="warn" title="This offer is not complete">
            {built.error}
          </Callout>
        )}
      </div>
    </Card>
  );
}
