/**
 * File: claude-ui/src/components/CommunityShare.tsx
 * Purpose: The desktop Community card (community sharing hub plan row CSH-10, docs/features/community-sharing-hub.md):
 *          shows whether community sharing runs, how much of the seeding store is used, which packed packages are
 *          ready to seed and which were installed; seeds a package with one click; fetches a package from the
 *          community by its signed manifest, after a summary of what it is (kind, licence, files, size, labels).
 * Inputs: `shareStatus`, `shareSearch` and `shareManifest` (local listing index and README preview) through the bridge; the person's chosen folder name and pasted manifest text (UNTRUSTED).
 *         Search filters (CSH-45: licence, size, score floor, sort, post-quantum only, older versions, "only what
 *         fits my models", CSH-28: only items with signed test records) are checked by lib/shareFit.ts before the
 *         call; adapter listings get the fit list of ShareFit.tsx (CSH-44), listings with signed test records the
 *         view of ShareProof.tsx (CSH-28), and every listing says who signed it (SharePublisher.tsx, CSH-54/57).
 * Outputs: `shareSeed`, `shareFetch` and `shareList` runtime calls (both SENSITIVE_RUNTIME_ACTIONS: the shell asks with a native
 *          confirmation first, NIST AC-3 / AU-2); `shareIpfsFetch` and `shareIpfsPin` when public IPFS is on. The publish
 *          wizard is CommunityPublish.tsx, the hub settings are CommunityHub.tsx; `shareHubFetch` and `shareHubPublish`
 *          (also confirmed by the shell) when a hub is set. What was installed, and using it, is CommunityItems.tsx.
 * Security:
 *  - Seeding offers a package to the network and a fetch downloads one, so both are confirmed by the shell.
 *  - The summary is a preview only; the runtime verifies the signature and every block (CWE-345) and installs into
 *    a folder named by the manifest's CID. Mature and "contains scripts" labels are always shown before a fetch.
 *  - All runtime and manifest text renders as React text (CWE-79); inputs are checked with the runtime's own rules
 *    before a call (CWE-20, CWE-22).
 * Dependencies: React, the shared component kit, lib/communityShare.ts, lib/sharePreview.ts (formatBytes).
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { useBridge, asLoad } from "../lib/bridge-context";
import { manifestSummary, parseDetail, parseSearch, parseShareStatus, seedProblem, MAX_MANIFEST_CHARS } from "../lib/communityShare";
import { hubReady, hubRefusal, parseHubStatus } from "../lib/communityHub";
import { parseIpfs, publishRefusal } from "../lib/communityPublish";
import { formatBytes, PACK_SKILLS, SHARE_KINDS, type Listing } from "../lib/sharePreview";
import { activeFilterCount, NO_FILTERS, searchArgs, SIZE_CAPS, SORTS, type SearchFilters, type SortChoice } from "../lib/shareFit";
import { CommunityHub } from "./CommunityHub";
import { CommunityItems } from "./CommunityItems";
import { CommunityPublish } from "./CommunityPublish";
import { ShareFit } from "./ShareFit";
import { ShareHardware } from "./ShareHardware";
import { SharePreview } from "./SharePreview";
import { ShareProof } from "./ShareProof";
import { SharePublisher, TrustedPublishers } from "./SharePublisher";
import { ShareCollection } from "./ShareCollection";
import { AdaptersForModel, ShareRelated } from "./ShareRelated";
import { ShareReport } from "./ShareReport";
import { toast, useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Select, Switch, TextArea } from "./ui";
import { ComboInput, NumberInput } from "./pickers";
import { LICENCES, numberChoices } from "../lib/pickers";

export function CommunityShare() {
  const bridge = useBridge();
  const status = useAsync(() => asLoad(bridge.runtime.call<unknown>("shareStatus")), [], 15000);
  const s = useMemo(() => parseShareStatus(status.data), [status.data]);
  // CSH-20/21: null on a runtime without the IPFS routes, so the buttons stay away.
  const ipfsLoad = useAsync(() => asLoad(bridge.runtime.call<unknown>("shareIpfsStatus")), [], 15000);
  const ipfs = useMemo(() => parseIpfs(ipfsLoad.data), [ipfsLoad.data]);
  const ipfsReady = ipfs !== null && ipfs.on && !ipfs.offline;
  // CSH-10 / CSH-18: the hub this computer reads, if any; polled faster while a hub request runs.
  const hubLoad = useAsync(() => asLoad(bridge.runtime.call<unknown>("shareHubStatus")), [], 5000);
  const hub = useMemo(() => parseHubStatus(hubLoad.data), [hubLoad.data]);
  // What a hub download has just installed shows on this page at once, not with the next read of the status.
  const downloaded = hub !== null && !hub.busy && hub.last?.job === "fetch" && hub.last.state === "done";
  const { refresh: readStatus } = status;
  useEffect(() => {
    if (downloaded) readStatus();
  }, [downloaded, readStatus]);
  const [hubFiles, setHubFiles] = useState(false);
  const [pkg, setPkg] = useState("");
  const [manifest, setManifest] = useState("");
  const [busy, setBusy] = useState(false);
  const summary = useMemo(() => (manifest.trim() ? manifestSummary(manifest) : null), [manifest]);
  // CSH-10 browse and search over the local listing index (seeded, installed and added listings).
  const [words, setWords] = useState("");
  const [kind, setKind] = useState("");
  // CSH-45: the other filters of the listing index, behind "More filters" so the card stays short.
  const [filters, setFilters] = useState<SearchFilters>(NO_FILTERS);
  const [moreFilters, setMoreFilters] = useState(false);
  const setFilter = <K extends keyof SearchFilters>(k: K, v: SearchFilters[K]) => setFilters((f) => ({ ...f, [k]: v }));
  const [results, setResults] = useState<Listing[] | null>(null);
  /** CSH-54: counts the changes of the trusted publishers, so that their card reads its list again. */
  const [trustChanges, setTrustChanges] = useState(0);
  const [readmes, setReadmes] = useState<Record<string, ReturnType<typeof parseDetail>>>({});

  const search = async () => {
    // SECURITY: the form is checked here so the person reads a sentence, and again by the runtime (CWE-20).
    const built = searchArgs({ ...filters, words, kind });
    if (!built.ok) return toast("info", built.problem);
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("shareSearch", built.args);
    setBusy(false);
    if (r.ok) setResults(parseSearch(r.data));
    else toast("danger", "Search failed", r.error);
  };

  /** Loads one listing's signed manifest and README preview (once). */
  const detail = async (cid: string) => {
    if (readmes[cid]) return readmes[cid];
    const r = await bridge.runtime.call<unknown>("shareManifest", { cid });
    const d = r.ok ? parseDetail(r.data) : null;
    if (!d) toast("danger", "The listing could not be read", r.ok ? undefined : r.error);
    setReadmes((m) => ({ ...m, [cid]: d }));
    return d;
  };

  /** Puts a listing's signed manifest in the fetch box, so its summary and labels show before fetching. */
  const pick = async (cid: string) => {
    const d = await detail(cid);
    if (d) setManifest(d.manifest);
  };

  /** The place of "Fetch a package", to lead a person there from a card further down the page. */
  const fetchField = useRef<HTMLDivElement>(null);

  /** The same as "Get this" for a row further down: a newer version (CSH-47), a related item (CSH-49). */
  const getNewer = async (cid: string) => {
    await pick(cid);
    // Focus moves with the view, so a keyboard or a screen reader goes on at the same place.
    fetchField.current?.querySelector("textarea")?.focus();
    fetchField.current?.scrollIntoView?.({ block: "center" });
  };

  const addListing = async () => {
    if (!summary || !summary.ok) return toast("info", "Paste a signed nexus-share manifest first.");
    setBusy(true);
    const r = await bridge.runtime.call("shareList", { manifest });
    setBusy(false);
    if (r.ok) toast("ok", "Listed", "It now shows in search on this computer.");
    else if (!r.declined) toast("danger", "Not listed", r.error);
  };

  const seed = async () => {
    const p = seedProblem(pkg);
    if (p) return toast("info", p);
    setBusy(true);
    const r = await bridge.runtime.call<{ root_cid?: string; blocks?: number }>("shareSeed", { package: pkg });
    setBusy(false);
    if (r.ok) toast("ok", `Seeding ${pkg}`, `${r.data?.blocks ?? 0} blocks are now offered to the community.`);
    else if (!r.declined) toast("danger", "Not seeded", r.error);
    status.refresh();
  };

  const fetchIt = async () => {
    if (!summary || !summary.ok) return toast("info", "Paste a signed nexus-share manifest first.");
    setBusy(true);
    const r = await bridge.runtime.call("shareFetch", { manifest });
    setBusy(false);
    if (r.ok) toast("ok", "Fetching from the community", "The result shows below when it is done.");
    else if (!r.declined) toast("danger", "Fetch not started", r.error);
    status.refresh();
  };

  /** Fetches from public IPFS gateways; the runtime verifies the same signature and blocks. */
  const fetchIpfs = async () => {
    if (!summary || !summary.ok) return toast("info", "Paste a signed nexus-share manifest first.");
    setBusy(true);
    const r = await bridge.runtime.call("shareIpfsFetch", { manifest });
    setBusy(false);
    if (r.ok) toast("ok", "Fetching from public IPFS", "The result shows above when it is done.");
    else if (!r.declined) toast("danger", "Fetch not started", r.error);
    ipfsLoad.refresh();
  };

  /** Downloads the hub's own copy; the runtime verifies the same signature and blocks. */
  const fetchHub = async () => {
    if (!summary || !summary.ok) return toast("info", "Paste a signed nexus-share manifest first.");
    setBusy(true);
    const r = await bridge.runtime.call("shareHubFetch", { manifest });
    setBusy(false);
    if (r.ok) toast("ok", "Downloading from the hub", "The result shows under Community hub when it is done.");
    else if (!r.declined) toast("danger", "Download not started", hubRefusal(r.error));
    hubLoad.refresh();
  };

  const listOnHub = async () => {
    const p = seedProblem(pkg);
    if (p) return toast("info", p);
    setBusy(true);
    const r = await bridge.runtime.call("shareHubPublish", { package: pkg, files: hubFiles });
    setBusy(false);
    if (r.ok) toast("ok", `Sending ${pkg} to the hub`, "The result shows under Community hub when it is done.");
    else if (!r.declined) toast("danger", "Not sent", hubRefusal(r.error));
    hubLoad.refresh();
  };

  const pin = async () => {
    const p = seedProblem(pkg);
    if (p) return toast("info", p);
    setBusy(true);
    const r = await bridge.runtime.call("shareIpfsPin", { package: pkg });
    setBusy(false);
    if (r.ok) toast("ok", `${pkg} is on public IPFS`);
    else if (!r.declined) toast("danger", "Not pinned", publishRefusal(r.error));
  };

  return (
    <>
    <Card title="Community" subtitle="Share LoRA adapters, quorums, skills and other packages with other NEXUS computers">
      {status.loading && !s ? <p>Loading…</p> : null}
      {s && !s.running ? (
        <Callout tone="info" title="Sharing between computers is off">
          Turn on the peer swarm and "Share community packages" above to seed packages and fetch them from other NEXUS
          computers. It stays off until you choose it. Search, a hub and public IPFS work without it.
        </Callout>
      ) : null}
      {s ? (
        <>
          <KeyValues
            items={[
              ["Seeding store", s.running ? `${formatBytes(s.storeBytes)} of ${formatBytes(s.storeCap)}` : "off"],
              ["Ready to seed", s.packages.length ? s.packages.join(", ") : "none (use Publish below)"],
              ["Installed", s.installed.length ? `${s.installed.length} package(s)` : "none"],
              [
                "Last fetch",
                s.last ? (
                  <span>
                    <Badge tone={s.last.state === "done" ? "ok" : s.last.state === "failed" ? "danger" : "neutral"}>{s.last.state}</Badge>{" "}
                    {s.last.error ?? s.last.manifestCid ?? ""}
                  </span>
                ) : (
                  "none yet"
                ),
              ],
              [
                "Public IPFS",
                !ipfs ? "not available" : !ipfs.on ? "off" : ipfs.offline ? "on, but Offline Mode blocks it" : `on${ipfs.last ? ` (last fetch ${ipfs.last})` : ""}`,
              ],
            ]}
          />
          <Field label="Search" hint="Packages this computer seeds, installed, was given or got from a hub.">
            <Input aria-label="Search words" value={words} maxLength={200} onChange={(e) => setWords(e.target.value)} />
          </Field>
          <Select
            aria-label="Kind"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
            options={[{ value: "", label: "All kinds" }, ...SHARE_KINDS.map((k) => ({ value: k, label: k }))]}
          />
          <Button onClick={search} busy={busy}>
            Search
          </Button>{" "}
          <Button variant="ghost" aria-expanded={moreFilters} onClick={() => setMoreFilters(!moreFilters)}>
            {moreFilters ? "Fewer filters" : activeFilterCount(filters) > 0 ? `More filters (${activeFilterCount(filters)} set)` : "More filters"}
          </Button>
          {moreFilters ? (
            // The top margin keeps the first switch (20 px high) clear of the buttons above it: WCAG 2.2 SC 2.5.8 asks
            // for 24 px of room around a small target, and axe-core checks it in the browser test.
            <div style={{ marginTop: 12 }}>
              <span className="row" style={{ gap: 8, display: "inline-flex", margin: "6px 0" }}>
                <Switch label="Only adapters that fit my models" checked={filters.fitsMine} onChange={(v) => setFilter("fitsMine", v)} />
                <span className="small">Only adapters that fit my models</span>
              </span>
              <Field label="Sort">
                <Select
                  aria-label="Sort"
                  value={filters.sort}
                  onChange={(e) => setFilter("sort", e.target.value as SortChoice)}
                  options={SORTS.map((o) => ({ value: o.value, label: o.label }))}
                />
              </Field>
              <Field label="Largest size">
                <Select
                  aria-label="Largest size"
                  value={String(filters.maxBytes)}
                  onChange={(e) => setFilter("maxBytes", Number(e.target.value))}
                  options={SIZE_CAPS.map((o) => ({ value: String(o.value), label: o.label }))}
                />
              </Field>
              <Field label="What a pack can do" hint="Embodied and NXDB packs whose publisher named the skill. NEXUS checks it against the pack.">
                <Select
                  aria-label="What a pack can do"
                  value={filters.skill}
                  onChange={(e) => setFilter("skill", e.target.value)}
                  options={[{ value: "", label: "Anything" }, ...PACK_SKILLS.map((s) => ({ value: s.tag, label: s.label }))]}
                />
              </Field>
              <Field label="Licence" hint="An SPDX name such as MIT or Apache-2.0. Empty means any.">
                <ComboInput aria-label="Licence" value={filters.licence} maxLength={64} onChange={(e) => setFilter("licence", e.target.value)} choices={[{ value: "", label: "Any licence" }, ...LICENCES]} />
              </Field>
              <Field label="Smallest score" hint="NEXUS Universal Score, 1 to 1000. Only listings with a loaded benchmark score match.">
                <NumberInput aria-label="Smallest score" value={filters.minScore} maxLength={4} onChange={(e) => setFilter("minScore", e.target.value)} min={0} max={100} step={5} choices={numberChoices([50,70,80,90], "", "Any score")} />
              </Field>
              <span className="row" style={{ gap: 8, display: "inline-flex", margin: "6px 12px 6px 0" }}>
                <Switch label="Post-quantum signed only" checked={filters.pqOnly} onChange={(v) => setFilter("pqOnly", v)} />
                <span className="small">Post-quantum signed only</span>
              </span>{" "}
              <span className="row" style={{ gap: 8, display: "inline-flex", margin: "6px 12px 6px 0" }}>
                <Switch label="Only items with signed test records" checked={filters.withProof} onChange={(v) => setFilter("withProof", v)} />
                <span className="small">Only items with signed test records</span>
              </span>{" "}
              <span className="row" style={{ gap: 8, display: "inline-flex", margin: "6px 12px 6px 0" }}>
                <Switch label="Only publishers I trust" checked={filters.trustedOnly} onChange={(v) => setFilter("trustedOnly", v)} />
                <span className="small">Only publishers I trust</span>
              </span>{" "}
              <span className="row" style={{ gap: 8, display: "inline-flex", margin: "6px 0" }}>
                <Switch label="Also show older versions" checked={filters.olderVersions} onChange={(v) => setFilter("olderVersions", v)} />
                <span className="small">Also show older versions</span>
              </span>
            </div>
          ) : null}
          <AdaptersForModel onGet={(cid) => void getNewer(cid)} />
          {results && results.length === 0 ? (
            <p className="muted small">
              {filters.fitsMine ? "No listed adapter names a base that is among the models on this computer." : "Nothing listed matches."}
            </p>
          ) : null}
          {results?.map((l) => (
            <div key={l.cid}>
              <SharePreview
                listing={l}
                readme={readmes[l.cid] === undefined ? undefined : (readmes[l.cid]?.readme ?? null)}
                onShowReadme={() => void detail(l.cid)}
              />
              {/* CSH-44: which of the person's models an adapter is for. */}
              {l.kind === "lora" ? <ShareFit cid={l.cid} /> : null}
              {/* CSH-28: what was measured, by whose key, and who measured it again. */}
              {l.proofs ? <ShareProof cid={l.cid} title={l.title} /> : null}
              {/* CSH-31: what others measured for it, computers like this one first. */}
              {l.kind === "model" || l.kind === "lora" ? <ShareHardware cid={l.cid} title={l.title} /> : null}
              <SharePublisher publisher={l.publisher} title={l.title} onChange={() => setTrustChanges((n) => n + 1)} />
              {/* CSH-55: tell the hub's moderators about a harmful item. */}
              <ShareReport cid={l.cid} title={l.title} />
              {/* CSH-49: listed models for an adapter; listed adapters and other files for a model. */}
              {l.kind === "lora" || l.kind === "model" ? <ShareRelated cid={l.cid} kind={l.kind} title={l.title} mature={l.mature} onGet={(cid) => void getNewer(cid)} /> : null}
              {l.kind === "collection" ? <ShareCollection cid={l.cid} title={l.title} onGet={(cid) => void getNewer(cid)} /> : null}
              <Button size="sm" onClick={() => void pick(l.cid)}>
                Get this
              </Button>
            </div>
          ))}
          <Field label="Seed a package" hint="Packages you signed below, or packed with `nexus share pack` into the packages folder.">
            <Select
              aria-label="Package to seed"
              value={pkg}
              onChange={(e) => setPkg(e.target.value)}
              options={[{ value: "", label: "Choose…" }, ...s.packages.map((p) => ({ value: p, label: p }))]}
            />
          </Field>
          <Button onClick={seed} busy={busy} disabled={!pkg || !s.running}>
            Seed
          </Button>{" "}
          {hubReady(hub) ? (
            <>
              <Button variant="ghost" onClick={listOnHub} busy={busy} disabled={!pkg}>
                List on the hub
              </Button>{" "}
              <span className="row" style={{ gap: 8, display: "inline-flex" }}>
                <Switch label="Also upload the files to the hub" checked={hubFiles} onChange={setHubFiles} />
                <span className="small">Also upload the files (the hub must allow your key)</span>
              </span>{" "}
            </>
          ) : null}
          {ipfsReady && ipfs.canPin ? (
            <Button variant="ghost" onClick={pin} busy={busy} disabled={!pkg}>
              Publish on IPFS
            </Button>
          ) : null}
          <div ref={fetchField}>
            <Field label="Fetch a package" hint="Paste the signed manifest.json exactly as published.">
              <TextArea
                aria-label="Signed manifest"
                rows={5}
                maxLength={MAX_MANIFEST_CHARS}
                value={manifest}
                onChange={(e) => setManifest(e.target.value)}
              />
            </Field>
          </div>
          {summary && !summary.ok ? <Callout tone="warn">{summary.error}</Callout> : null}
          {summary && summary.ok ? (
            <>
              <KeyValues
                items={[
                  ["Package", `${summary.summary.title || summary.summary.name} ${summary.summary.version} (${summary.summary.kind})`],
                  ["Summary", summary.summary.summary],
                  ["Licence", summary.summary.licence],
                  ["Files", `${summary.summary.files}, ${formatBytes(summary.summary.bytes)}`],
                  [
                    "Signature",
                    summary.summary.signed
                      ? `${summary.summary.hybrid ? "Ed25519 + ML-DSA" : "Ed25519"}, key ${summary.summary.signer?.slice(0, 16)}…`
                      : "not signed (the runtime will refuse it)",
                  ],
                ]}
              />
              <div>
                {summary.summary.containsScripts ? <Badge tone="warn">Contains scripts</Badge> : null}{" "}
                {summary.summary.mature ? <Badge tone="warn">Mature (18+)</Badge> : null}{" "}
                {summary.summary.pointerOnly ? <Badge tone="neutral">Pointer only</Badge> : null}
              </div>
              <Button onClick={fetchIt} busy={busy} disabled={!s.running}>
                Fetch and install
              </Button>{" "}
              {hubReady(hub) ? (
                <Button variant="ghost" onClick={fetchHub} busy={busy}>
                  Get from the hub
                </Button>
              ) : null}{" "}
              {ipfsReady ? (
                <Button variant="ghost" onClick={fetchIpfs} busy={busy}>
                  Fetch from IPFS
                </Button>
              ) : null}{" "}
              <Button variant="ghost" onClick={addListing} busy={busy}>
                Add to my listings
              </Button>
            </>
          ) : null}
        </>
      ) : null}
      {status.error && !s ? <Callout tone="danger">{status.error}</Callout> : null}
    </Card>
    {/* CSH-46/48: read again as soon as the status above shows another installed package. */}
    <CommunityItems installed={s?.installed.join(" ") ?? ""} onGet={(cid) => void getNewer(cid)} />
    <TrustedPublishers changes={trustChanges} onGet={(cid) => void getNewer(cid)} />
    <CommunityHub status={hub} refresh={hubLoad.refresh} />
    <CommunityPublish seedReady={s?.running === true} onDone={status.refresh} />
    </>
  );
}
