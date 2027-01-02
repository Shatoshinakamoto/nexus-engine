/**
 * File: claude-ui/src/components/OpenKnowledgePanel.tsx
 * Purpose: Section A-8 / KNOW-04 — Open-Knowledge Catalog search, preview, hand-picked confirmation
 *          (or explicit opt-in Auto-Queue), and one-button destination planner (`Download only` |
 *          `Index into Knowledge DB (catdb / NXDB)` | `Prepare Training JSONL`).
 * Security:
 *  - Renders all titles, URLs, notes, and JSONL manifests as plain React text (CWE-79).
 *  - Fails closed on `verify-per-file`, `unknown`, and `NoDerivs` licences for training (`NXDB-79`).
 *  - Polite crawling rules (`robots.txt`, rate limits, no paywall/DRM/CAPTCHA bypass) enforced by runtime `nexus-sitelearn`.
 */
import { useEffect, useMemo, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import {
  BUNDLED_OPEN_KNOWLEDGE_CATALOG,
  KNOWLEDGE_CATEGORIES,
  buildKnowledgeIngestPlan,
  checkKnowledgeLicense,
  defaultLicensePolicy,
  exportKnowledgeManifestJsonl,
  searchKnowledgeSources,
  type IngestDestination,
  type KnowledgeSource,
  type OpenKnowledgeCatalog,
} from "../lib/openKnowledge";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Segmented, Select, Switch } from "./ui";
import { NumberInput } from "./pickers";

const DEST_LABELS: Record<IngestDestination, string> = {
  download_only: "Download only",
  index_knowledge_db: "Index into Knowledge DB (catdb / NXDB)",
  prepare_training_jsonl: "Prepare Training JSONL (+ licence manifest)",
};

export function OpenKnowledgePanel() {
  const bridge = useBridge();
  const [catalog, setCatalog] = useState<OpenKnowledgeCatalog>(BUNDLED_OPEN_KNOWLEDGE_CATALOG);
  const [catalogOrigin, setCatalogOrigin] = useState<"bundled" | "live">("bundled");
  const [liveStatus, setLiveStatus] = useState<string | null>(null);
  const [sqlInput, setSqlInput] = useState("SELECT gene_id FROM genes LIMIT 10");
  const [sqlCheckMsg, setSqlCheckMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [destination, setDestination] = useState<IngestDestination>("index_knowledge_db");
  const [allowNc, setAllowNc] = useState(false);
  const [requireVerified, setRequireVerified] = useState(true);
  const [autoQueue, setAutoQueue] = useState(false);
  const [autoCap, setAutoCap] = useState("25");
  const [selected, setSelected] = useState<string[]>(["ebookfoundation-free-programming-books", "openstax-calculus-bundle"]);
  const [previewId, setPreviewId] = useState<string | null>("ebookfoundation-free-programming-books");
  const [confirmedJsonl, setConfirmedJsonl] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void bridge.runtime.call<{ ok?: boolean; schema?: string; updated?: string; sources?: KnowledgeSource[] }>("openKnowledgeSources", {}).then((r) => {
      if (!active || !r.ok) return;
      const d = r.data;
      if (d?.ok && d.schema === "nexus-open-knowledge-catalog/v1" && Array.isArray(d.sources) && d.sources.length > 0) {
        setCatalog({ schema: d.schema, updated: d.updated ?? BUNDLED_OPEN_KNOWLEDGE_CATALOG.updated, sources: d.sources });
        setCatalogOrigin("live");
      }
    });
    return () => {
      active = false;
    };
  }, [bridge]);

  const policy = useMemo(
    () => ({
      ...defaultLicensePolicy(),
      allowNonCommercial: allowNc,
      requireVerifiedLicense: requireVerified,
    }),
    [allowNc, requireVerified],
  );

  const matches = useMemo(
    () => searchKnowledgeSources(catalog, query, category),
    [catalog, query, category],
  );

  const plan = useMemo(
    () =>
      buildKnowledgeIngestPlan(
        catalog,
        selected,
        destination,
        policy,
        autoQueue,
        Number(autoCap) || 25,
      ),
    [catalog, selected, destination, policy, autoQueue, autoCap],
  );

  const previewSource: KnowledgeSource | null = useMemo(
    () => catalog.sources.find((s) => s.id === previewId) ?? matches[0] ?? null,
    [catalog, previewId, matches],
  );

  const toggleId = (id: string) => {
    setConfirmedJsonl(null);
    setSelected((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]));
  };

  const selectAllEligibleVisible = () => {
    setConfirmedJsonl(null);
    const eligible = matches.filter((m) => checkKnowledgeLicense(m, policy, destination) === null).map((m) => m.id);
    setSelected((cur) => Array.from(new Set([...cur, ...eligible])));
  };

  const generateManifest = () => {
    setConfirmedJsonl(exportKnowledgeManifestJsonl(catalog, plan));
  };

  const verifyWithRuntime = async () => {
    setLiveStatus("Checking live runtime...");
    const r = await bridge.runtime.call<{ ok?: boolean; match_count?: number; error?: string }>("openKnowledgeSearch", {
      query,
      category: category || undefined,
      destination,
      allow_non_commercial: allowNc,
      require_verified_license: requireVerified || destination === "prepare_training_jsonl",
      selected_ids: selected,
    });
    if (r.ok && r.data?.ok) {
      setLiveStatus(`Live runtime verified ${r.data.match_count ?? 0} match(es).`);
    } else {
      setLiveStatus(`Offline fallback (${r.ok ? r.data?.error ?? "no response" : r.error}).`);
    }
  };

  const checkReadOnlySql = async () => {
    const r = await bridge.runtime.call<{ ok?: boolean; read_only?: boolean; normalized?: string; error?: string }>("openKnowledgeSqlCheck", {
      query: sqlInput,
    });
    if (r.ok && r.data?.ok && r.data.read_only) {
      setSqlCheckMsg({ ok: true, text: `Read-only SQL accepted: ${r.data.normalized ?? sqlInput}` });
    } else if (r.ok) {
      setSqlCheckMsg({ ok: false, text: r.data?.error ?? "Query refused as non-read-only." });
    } else {
      setSqlCheckMsg({ ok: false, text: r.error });
    }
  };

  return (
    <Card
      title="Open-knowledge catalog & one-button dataset planner"
      subtitle="Search verified public textbooks, ebooks, and open LLM corpora across programming, math, sciences, humanities, and datasets"
    >
      <div className="stack">
        <Callout tone="info" title="Licence & polite-crawling gate">
          Every source carries an SPDX licence badge. Unverified collections (<code>verify-per-file</code>) and{" "}
          <code>NoDerivs</code> works are automatically blocked from training and hub sharing. Fetching honours{" "}
          <code>robots.txt</code>, host rate limits, and byte caps through <code>nexus-sitelearn</code>.
        </Callout>

        <div className="grid cols-2">
          <Field label="Keyword search" htmlFor="ok-search" hint="Search titles, subjects, languages, formats, or licences">
            <Input
              id="ok-search"
              placeholder="e.g. assembly, calculus, physics, gutenberg, cc0, dolma…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </Field>
          <Field label="Category" htmlFor="ok-category" hint={`${catalog.sources.length} verified sources (${catalogOrigin === "live" ? "live runtime" : "bundled offline"})`}>
            <Select id="ok-category" value={category} onChange={(e) => setCategory(e.target.value)} options={KNOWLEDGE_CATEGORIES} />
          </Field>
        </div>

        <Field label="One-button destination" hint="Choose whether accepted sources are downloaded, indexed into catdb / NXDB, or prepared as training JSONL">
          <Segmented<IngestDestination>
            label="Ingest destination"
            value={destination}
            onChange={(d) => {
              setDestination(d);
              setConfirmedJsonl(null);
            }}
            options={[
              { value: "download_only", label: "Download only" },
              { value: "index_knowledge_db", label: "Index Knowledge DB" },
              { value: "prepare_training_jsonl", label: "Prepare Training JSONL" },
            ]}
          />
        </Field>

        <div className="row" style={{ gap: 16, flexWrap: "wrap", alignItems: "center" }}>
          <Switch
            checked={allowNc}
            onChange={(v) => {
              setAllowNc(v);
              setConfirmedJsonl(null);
            }}
            label="Allow non-commercial (CC-BY-NC)"
          />
          <span className="small">Allow CC-BY-NC sources (personal / academic non-commercial use only)</span>
          <Switch
            checked={requireVerified || destination === "prepare_training_jsonl"}
            disabled={destination === "prepare_training_jsonl"}
            onChange={(v) => {
              setRequireVerified(v);
              setConfirmedJsonl(null);
            }}
            label="Require verified licence"
          />
          <span className="small">Require verified licence (always locked on for training)</span>
        </div>

        <div className="row" style={{ gap: 16, flexWrap: "wrap", alignItems: "center" }}>
          <Switch
            checked={autoQueue}
            onChange={(v) => {
              setAutoQueue(v);
              setConfirmedJsonl(null);
            }}
            label="Auto-queue mode (opt-in)"
          />
          <span className="small">
            {autoQueue ? "Auto-Queue on: runs paced background queue up to daily source cap" : "Search & Confirm (default): review and confirm hand-picked sources"}
          </span>
          {autoQueue ? (
            <NumberInput
              aria-label="Auto-queue source cap"
              style={{ width: 90 }}
              value={autoCap}
              onChange={(e) => setAutoCap(e.target.value)}
              min={1} step={1}
            />
          ) : null}
        </div>

        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Button size="sm" onClick={selectAllEligibleVisible}>
            Select all eligible shown ({matches.filter((m) => checkKnowledgeLicense(m, policy, destination) === null).length})
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setSelected([]);
              setConfirmedJsonl(null);
            }}
          >
            Clear selection
          </Button>
          <Badge tone="info">{`${matches.length} matching · ${plan.acceptedIds.length} ready · ${plan.refused.length} blocked`}</Badge>
        </div>

        <div className="stack" style={{ gap: 6, maxHeight: 320, overflowY: "auto" }} role="list" aria-label="Open-knowledge sources">
          {matches.map((s) => {
            const blockReason = checkKnowledgeLicense(s, policy, destination);
            const checked = selected.includes(s.id);
            return (
              <div
                key={s.id}
                role="listitem"
                className="row"
                style={{
                  gap: 10,
                  padding: "8px 10px",
                  borderRadius: 6,
                  border: "1px solid var(--border, rgba(128,128,128,0.25))",
                  alignItems: "center",
                  flexWrap: "wrap",
                }}
              >
                <input
                  type="checkbox"
                  aria-label={`Select ${s.title}`}
                  checked={checked}
                  onChange={() => toggleId(s.id)}
                />
                <div style={{ flex: 1, minWidth: 220 }}>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>{s.title}</div>
                  <div className="small muted">{`${s.category} · ${s.format}`}</div>
                </div>
                <Badge tone={s.license_verified && s.commercial_ok ? "ok" : s.license_verified ? "warn" : "danger"}>
                  {s.license}
                </Badge>
                {blockReason ? <Badge tone="warn">{blockReason}</Badge> : <Badge tone="info">eligible</Badge>}
                <Button size="sm" variant="ghost" onClick={() => setPreviewId(s.id)}>
                  Preview
                </Button>
              </div>
            );
          })}
        </div>

        {previewSource ? (
          <Card title={`Preview: ${previewSource.title}`} subtitle={previewSource.url}>
            <div className="stack" style={{ gap: 6 }}>
              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                <Badge>{previewSource.category}</Badge>
                <Badge tone="info">{previewSource.format}</Badge>
                <Badge tone={previewSource.license_verified ? "ok" : "warn"}>{previewSource.license}</Badge>
                <Badge tone={previewSource.commercial_ok ? "ok" : "neutral"}>
                  {previewSource.commercial_ok ? "Commercial OK" : "Non-commercial / verify"}
                </Badge>
              </div>
              <p className="small">{previewSource.notes}</p>
              <div className="small muted">Keywords: {previewSource.keywords.join(", ")}</div>
            </div>
          </Card>
        ) : null}

        {plan.refused.length > 0 ? (
          <Callout tone="warn" title="Blocked by licence or queue policy">
            {plan.refused.map((r) => `${r.id} (${r.reason})`).join(" · ")}
          </Callout>
        ) : null}

        <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <Button variant="primary" icon="play" disabled={plan.acceptedIds.length === 0} onClick={generateManifest}>
            {autoQueue
              ? `Queue ${plan.acceptedIds.length} source(s) → ${DEST_LABELS[destination]}`
              : `Confirm ${plan.acceptedIds.length} source(s) → ${DEST_LABELS[destination]}`}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => void verifyWithRuntime()}>
            Verify with live runtime
          </Button>
          {liveStatus ? <Badge tone="info">{liveStatus}</Badge> : null}
        </div>

        <Card title="Read-only public SQL mirror check" subtitle="Validate SELECT/WITH queries against /v1/nexus/open-knowledge/sql-check before querying public mirrors">
          <div className="stack" style={{ gap: 8 }}>
            <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <Input
                aria-label="Read-only SQL query"
                style={{ flex: 1, minWidth: 260 }}
                value={sqlInput}
                onChange={(e) => setSqlInput(e.target.value)}
              />
              <Button size="sm" onClick={() => void checkReadOnlySql()}>
                Check SQL
              </Button>
            </div>
            {sqlCheckMsg ? (
              <Callout tone={sqlCheckMsg.ok ? "ok" : "warn"} title={sqlCheckMsg.ok ? "Query safe" : "Query refused"}>
                {sqlCheckMsg.text}
              </Callout>
            ) : null}
          </div>
        </Card>

        {confirmedJsonl !== null ? (
          <CodeBlock
            code={confirmedJsonl}
            label={`Verified ${DEST_LABELS[destination]} manifest (${plan.acceptedIds.length} JSONL row(s))`}
          />
        ) : null}
      </div>
    </Card>
  );
}
