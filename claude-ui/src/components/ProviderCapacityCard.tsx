/**
 * File: claude-ui/src/components/ProviderCapacityCard.tsx
 * Purpose: A10.3 parity — picker-first (`CCR-3`) provider quota & reachability composer backed by
 *          `claude-ui/src/lib/providerCapacity.ts` (`nexus-provider-capacity/v1`). Lets users share
 *          bounded compute/storage with low-priority background mode locked on (`CCR-1`/`CCR-5`),
 *          choose an optional shared folder via native `dialog.pickFolder` (`UIX-03`), keep service
 *          free by default (opt-in quote-only `nexus-credit` metadata), and verify deterministic
 *          direct -> rendezvous -> relay fallback.
 * Security:
 *  - Never handles private keys, wallets, or payments.
 *  - Rejects private/loopback/metadata hosts, userinfo, query, fragment, and plain http:// URLs.
 */
import { useMemo, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import {
  buildProviderCapacityOffer,
  type ProviderCapacityDraft,
} from "../lib/providerCapacity";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, Switch } from "./ui";

const QUOTA_PRESETS: { value: string; label: string; patch: Partial<ProviderCapacityDraft> }[] = [
  { value: "light", label: "Light background (10 GiB · 2 cores · 1 job)", patch: { storageGiB: 10, workspaceGiB: 5, cpuCores: 2, gpuCount: 0, gpuVramGiB: 0, egressMbps: 25, maxJobs: 1, maxSandboxes: 1 } },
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
  const bridge = useBridge();
  const [preset, setPreset] = useState("light");
  const [shareFolder, setShareFolder] = useState("");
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
    rendezvousUrl: "https://rdv.example.org",
    relayUrl: "wss://relay.example.org/v1/relay",
    paidQuotesEnabled: false,
    computeMicroPerMin: 0,
    storageMicroPerGiBDay: 0,
    egressMicroPerGiB: 0,
  });

  const built = useMemo(() => buildProviderCapacityOffer(draft), [draft]);

  const applyPreset = (id: string) => {
    setPreset(id);
    const p = QUOTA_PRESETS.find((x) => x.value === id);
    if (p) setDraft((cur) => ({ ...cur, ...p.patch }));
  };

  const pickFolder = async () => {
    const r = await bridge.dialog.pickFolder();
    if (r.ok && !r.cancelled && r.paths.length > 0) setShareFolder(r.paths[0]);
  };

  return (
    <Card
      title="Provider capacity & reachability offer (A10.3)"
      subtitle="Configure bounded storage, compute, and relay fallback using nexus-provider-capacity/v1"
      actions={
        built.ok ? (
          <Badge tone={built.reach.path === "direct" ? "ok" : "info"}>
            {`reach: ${built.reach.path}`}
          </Badge>
        ) : (
          <Badge tone="warn">invalid offer</Badge>
        )
      }
    >
      <div className="stack">
        <Callout tone="info" title="Foreground protection & free default">
          <code>low_priority_background</code> is locked <strong>on</strong> so background jobs never interrupt the
          active window (CCR-1 / CCR-5). Offers default to free sharing with quote-only optional{" "}
          <code>nexus-credit</code> metadata and no wallets or keys stored here.
        </Callout>

        <div className="grid cols-2">
          <Field label="Quota preset (CCR-3)" htmlFor="pc-preset">
            <Select
              id="pc-preset"
              value={preset}
              onChange={(e) => applyPreset(e.target.value)}
              options={QUOTA_PRESETS.map((p) => ({ value: p.value, label: p.label }))}
            />
          </Field>
          <Field label="Offer TTL" htmlFor="pc-ttl">
            <Select
              id="pc-ttl"
              value={String(draft.ttlMinutes)}
              onChange={(e) => setDraft((cur) => ({ ...cur, ttlMinutes: Number(e.target.value) }))}
              options={TTL_OPTIONS}
            />
          </Field>
        </div>

        <div className="grid cols-2">
          <Field label="Provider ID" htmlFor="pc-id">
            <Input
              id="pc-id"
              value={draft.providerId}
              onChange={(e) => setDraft((cur) => ({ ...cur, providerId: e.target.value }))}
            />
          </Field>
          <Field label="Shared storage folder (optional)" htmlFor="pc-folder">
            <div className="row" style={{ gap: 6 }}>
              <Input
                id="pc-folder"
                value={shareFolder}
                placeholder="No folder selected"
                onChange={(e) => setShareFolder(e.target.value)}
              />
              <Button size="sm" onClick={() => void pickFolder()}>
                Pick folder
              </Button>
            </div>
          </Field>
        </div>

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
            label="Include quote-only nexus-credit pricing (opt-in)"
          />
          <span className="small">
            {draft.paidQuotesEnabled
              ? "Quote metadata attached (no settlement or custody)"
              : "Free sharing (pricing field omitted)"}
          </span>
        </div>

        {built.ok ? (
          <CodeBlock
            code={JSON.stringify(built.offer, null, 2)}
            label={`Validated ${built.offer.schema} (${built.reach.path} -> ${built.reach.endpoint})`}
          />
        ) : (
          <Callout tone="warn" title="Offer validation failed">
            {built.error}
          </Callout>
        )}
      </div>
    </Card>
  );
}
