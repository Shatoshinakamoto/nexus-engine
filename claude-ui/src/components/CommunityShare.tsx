/**
 * File: claude-ui/src/components/CommunityShare.tsx
 * Purpose: The desktop Community card (community sharing hub plan row CSH-10, docs/features/community-sharing-hub.md):
 *          shows whether community sharing runs, how much of the seeding store is used, which packed packages are
 *          ready to seed and which were installed; seeds a package with one click; fetches a package from the
 *          community by its signed manifest, after a summary of what it is (kind, licence, files, size, labels).
 * Inputs: `shareStatus`, `shareSearch` and `shareManifest` (local listing index and README preview) through the bridge; the person's chosen folder name and pasted manifest text (UNTRUSTED).
 * Outputs: `shareSeed`, `shareFetch` and `shareList` runtime calls (both SENSITIVE_RUNTIME_ACTIONS: the shell asks with a native
 *          confirmation first, NIST AC-3 / AU-2); `shareIpfsFetch` and `shareIpfsPin` when public IPFS is on. The publish
 *          wizard is CommunityPublish.tsx, the hub settings are CommunityHub.tsx; `shareHubFetch` and `shareHubPublish`
 *          (also confirmed by the shell) when a hub is set.
 * Security:
 *  - Seeding offers a package to the network and a fetch downloads one, so both are confirmed by the shell.
 *  - The summary is a preview only; the runtime verifies the signature and every block (CWE-345) and installs into
 *    a folder named by the manifest's CID. Mature and "contains scripts" labels are always shown before a fetch.
 *  - All runtime and manifest text renders as React text (CWE-79); inputs are checked with the runtime's own rules
 *    before a call (CWE-20, CWE-22).
 * Dependencies: React, the shared component kit, lib/communityShare.ts, lib/sharePreview.ts (formatBytes).
 */

import { useMemo, useState } from "react";
import { useBridge, asLoad } from "../lib/bridge-context";
import { manifestSummary, parseDetail, parseSearch, parseShareStatus, seedProblem, MAX_MANIFEST_CHARS } from "../lib/communityShare";
import { hubReady, hubRefusal, parseHubStatus } from "../lib/communityHub";
import { parseIpfs, publishRefusal } from "../lib/communityPublish";
import { formatBytes, SHARE_KINDS, type Listing } from "../lib/sharePreview";
import { CommunityHub } from "./CommunityHub";
import { CommunityPublish } from "./CommunityPublish";
import { SharePreview } from "./SharePreview";
import { toast, useAsync } from "../lib/store";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Select, Switch, TextArea } from "./ui";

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
  const [hubFiles, setHubFiles] = useState(false);
  const [pkg, setPkg] = useState("");
  const [manifest, setManifest] = useState("");
  const [busy, setBusy] = useState(false);
  const summary = useMemo(() => (manifest.trim() ? manifestSummary(manifest) : null), [manifest]);
  // CSH-10 browse and search over the local listing index (seeded, installed and added listings).
  const [words, setWords] = useState("");
  const [kind, setKind] = useState("");
  const [results, setResults] = useState<Listing[] | null>(null);
  const [readmes, setReadmes] = useState<Record<string, ReturnType<typeof parseDetail>>>({});

  const search = async () => {
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("shareSearch", { q: words.slice(0, 200), kind: kind || undefined });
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
          </Button>
          {results && results.length === 0 ? <p className="muted small">Nothing listed matches.</p> : null}
          {results?.map((l) => (
            <div key={l.cid}>
              <SharePreview
                listing={l}
                readme={readmes[l.cid] === undefined ? undefined : (readmes[l.cid]?.readme ?? null)}
                onShowReadme={() => void detail(l.cid)}
              />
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
          <Field label="Fetch a package" hint="Paste the signed manifest.json exactly as published.">
            <TextArea
              aria-label="Signed manifest"
              rows={5}
              maxLength={MAX_MANIFEST_CHARS}
              value={manifest}
              onChange={(e) => setManifest(e.target.value)}
            />
          </Field>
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
    <CommunityHub status={hub} refresh={hubLoad.refresh} />
    <CommunityPublish seedReady={s?.running === true} onDone={status.refresh} />
    </>
  );
}
