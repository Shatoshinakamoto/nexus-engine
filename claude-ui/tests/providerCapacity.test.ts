import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  buildProviderCapacityOffer,
  chooseReachPath,
  isPublicEndpointUrl,
  PROVIDER_CAPACITY_SCHEMA,
  PROVIDER_CREDIT_ASSET,
} from "../src/lib/providerCapacity.ts";

test("NEXUS Desktop provider capacity builder matches cross-repo v1 contract", () => {
  const res = buildProviderCapacityOffer(
    {
      providerId: "desktop-01",
      storageGiB: 40,
      workspaceGiB: 10,
      cpuCores: 2,
      gpuCount: 1,
      gpuVramGiB: 8,
      egressMbps: 100,
      maxJobs: 2,
      maxSandboxes: 1,
      ttlMinutes: 30,
      directUrl: "",
      rendezvousUrl: "",
      relayUrl: "wss://relay.example.org",
      paidQuotesEnabled: true,
      computeMicroPerMin: 100,
      storageMicroPerGiBDay: 50,
      egressMicroPerGiB: 25,
    },
    1_800_000_000,
  );
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.offer.schema, PROVIDER_CAPACITY_SCHEMA);
  assert.equal(res.offer.low_priority_background, true);
  assert.equal(res.offer.pricing?.asset, PROVIDER_CREDIT_ASSET);
  assert.equal(res.reach.path, "relay");
  assert.equal(isPublicEndpointUrl("https://169.254.169.254/meta", true), false);
  assert.equal(chooseReachPath({ direct_urls: [], rendezvous_urls: [], relay_urls: [] }).path, "unavailable");
});

test("the provider capacity card says that it is a preview and claims no protection", () => {
  const card = readFileSync(new URL("../src/components/ProviderCapacityCard.tsx", import.meta.url), "utf8");
  assert.match(card, /This offer is not saved, sent or published, and NEXUS does not enforce these limits yet/);
  assert.match(card, /not tested/);
  // No address is filled in for the person, and nothing promises an undisturbed window.
  assert.match(card, /rendezvousUrl: "",/);
  assert.match(card, /relayUrl: "",/);
  assert.doesNotMatch(card, /never interrupt|Validated \$|pickFolder/);
});
