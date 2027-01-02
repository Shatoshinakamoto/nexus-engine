/**
 * File: claude-ui/src/components/ModelDiscover.tsx
 * Purpose: Models › Discover (plan NTI-31, NTI-32, NTI-33), laid out like LM Studio's public Discover screen: a
 *          search box (keywords, `owner/repo` or a pasted Hugging Face address), format filter and sort; result
 *          cards with likes, downloads and last update; a detail pane with "Choose a download option" (variant list
 *          with fit badge and recommended mark), the Hub stats and the model card as plain text; the download queue
 *          with pause / resume / cancel / retry; and, before any search, the curated shelf with "Recommended for this
 *          PC" and memory-sized packs, which needs no network.
 * Inputs: bridge.hub.* (claude-rust/core/src/hub_bridge.rs). Outputs: download requests (the shell asks natively).
 * Security: model cards and every Hub string are rendered as React text, never HTML (CWE-79); "Model card" links go
 *           through app.openExternal (allow-listed hosts); the window sends only a variant id or shelf id, never a
 *           file list (CWE-20). Pickle variants show "not loadable" and no download button (CWE-502).
 *          NTI-116 (2026-12-13): publisher picks (incl. lmstudio-community) and a capability filter; an empty search
 *          with a publisher lists that publisher's models. NTI-117: "Open model.yaml" reads a file the person picks
 *          (64 KiB cap, read in the window, parsed by the shell) and lists its Hugging Face sources to open here.
 *          NTI-118/119: source chips (Hugging Face, ModelScope); the window sends only a source id from a fixed list
 *          and the shell checks hosts and SHA-256 per source (claude-rust/core/src/model_sources.rs).
 *          NTI-127: more formats and modalities, licence filters from the NEXUS licence registry (accepted list or
 *          commercial use), no-login, parameter range, "fits this PC" (Q4 estimate), newest sort, saved searches
 *          with "new since last time" marks. Saved searches and ticked licences live in window storage (no
 *          secrets) and are shape-checked when read back (CWE-20).
 * Dependencies: components/ui, lib/hubModels, lib/layoutPrefs (experience level hides hashes below Developer).
 */

import { useEffect, useState } from "react";
import { Badge, Button, Callout, Card, EmptyState, Input, Meter, Select, fmtCompact, fmtRelative } from "./ui";
import { ComboInput, NumberInput } from "./pickers";
import { numberChoices } from "../lib/pickers";
import { useBridge } from "../lib/bridge-context";
import { navigate, setState, toast } from "../lib/store";
import { CAPABILITY_OPTIONS, DISCOVER_SOURCES, exactFitText, FIT_FILTER_OPTIONS, FORMAT_OPTIONS, isNewSince, loadAcceptedLicences, loadSavedSearches, mergeSourceResults, paramsText, parseBillions, SORT_OPTIONS, storeAcceptedLicences, storeSavedSearches, type SavedSearch, FIT_CONTEXTS, fitTone, gb, jobActions, jobText, MAX_MODEL_YAML_BYTES, modelYamlFacts, ngcSearchUrl, priceText, sourceLabel } from "../lib/hubModels";
import { showsDeveloper, useLayoutPrefs } from "../lib/layoutPrefs";
import type { CloudConnectionPreset, HubFit, HubHeaderFacts, HubJob, HubRepoInfo, HubSearchItem, HubLicence, HubSearchOpts, HubSource, HubVariant, ModelYamlSummary, ShelfEntry } from "../bridge/hub-types";

/**
 * The catalogs that "All sources" asks. Five sources are left out and have only their own button: Ollama takes a model
 * name and has no search, Civitai lists image models, the LocalAI gallery is a list that is shipped with NEXUS, cloud
 * models are used through a Connection, and Kaggle rows only link out. The texts on the page take the names from this
 * list, so they say what the search does.
 */
const ALL_SEARCH = DISCOVER_SOURCES.filter((s) => s.value !== "ollama" && s.value !== "civitai" && s.value !== "localai" && s.value !== "cloud" && s.value !== "kaggle");
/** Their names as a sentence part: "A, B and C". */
const ALL_SEARCH_NAMES = ALL_SEARCH.map((s) => s.label).join(", ").replace(/, ([^,]*)$/, " and $1");

type ShelfData = { entries: ShelfEntry[]; packs: { memoryGiB: number; title: string; entries: string[] }[]; recommended: string[] };

function Downloads({ jobs, refresh }: { jobs: HubJob[]; refresh: () => void }) {
  const bridge = useBridge();
  if (jobs.length === 0) return null;
  const act = async (id: string, action: "pause" | "resume" | "retry" | "cancel" | "remove") => {
    const r = await bridge.hub.control(id, action);
    if (!r.ok) toast("danger", "Download", r.error);
    refresh();
  };
  return (
    <Card title="Downloads" subtitle="One at a time; interrupted files continue where they stopped">
      <div className="stack" data-testid="hub-downloads">
        {jobs.map((j) => (
          <div key={j.id} className="card flat" style={{ padding: 12 }}>
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <strong className="truncate">{j.repo}</strong>
              <Badge>{j.label}</Badge>
              {j.source && j.source !== "huggingface" ? <Badge tone="info">{sourceLabel(j.source)}</Badge> : null}
              <Badge tone={j.state === "done" ? "ok" : j.state === "failed" ? "danger" : j.state === "running" ? "info" : "neutral"}>{j.state}</Badge>
              {j.mismatch ? <Badge tone="danger">hash mismatch</Badge> : null}
              <span style={{ flex: 1 }} />
              {jobActions(j).map((a) => (
                <Button key={a} size="sm" variant={a === "cancel" ? "ghost" : "default"} onClick={() => void act(j.id, a)}>
                  {a[0].toUpperCase() + a.slice(1)}
                </Button>
              ))}
            </div>
            {j.state !== "done" && j.state !== "cancelled" ? (
              <div style={{ marginTop: 8 }}>
                <Meter value={j.doneBytes} max={Math.max(1, j.totalBytes)} label={`${j.repo} ${j.label} download progress`} />
              </div>
            ) : null}
            <div className="small muted" style={{ marginTop: 4 }}>
              {jobText(j)}
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}

/** NTI-97: the result of "Check exact fit" for one variant. */
type Exact = { busy: true } | { busy: false; fit: HubFit | null; facts: HubHeaderFacts } | { busy: false; error: string };

function VariantRow({ v, onDownload, dev, exact, onExact }: { v: HubVariant; onDownload: (v: HubVariant) => void; dev: boolean; exact?: Exact; onExact: (v: HubVariant) => void }) {
  const done = exact && !exact.busy && "facts" in exact ? exact : null;
  // The header-based badge replaces the file-size one once it is known.
  const shown = done?.fit ?? v.fit;
  return (
    <div className="card flat" style={{ padding: 10 }} data-testid="hub-variant">
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <Badge>{v.label}</Badge>
        <span className="truncate" style={{ flex: 1, minWidth: 120 }}>
          {v.name}
          {v.files.length > 1 ? ` (+${v.files.length - 1} files)` : ""}
        </span>
        {v.recommended ? <Badge tone="ok" icon="check">Recommended</Badge> : null}
        {shown ? <Badge tone={fitTone(shown)}>{shown.badge}{shown.basis === "gguf-header" ? ` (${shown.ctx.toLocaleString()} ctx)` : ""}</Badge> : null}
        <span className="small muted num">{gb(v.sizeBytes)}</span>
        {v.kind === "gguf" && v.loadable && !done ? (
          <Button size="sm" variant="ghost" busy={exact?.busy === true} disabled={exact?.busy === true} onClick={() => onExact(v)} title="Reads only the file's header from the Hub (a few MB) and counts the context memory like nexus-fit">
            Check exact fit
          </Button>
        ) : null}
        {v.loadable ? (
          <Button size="sm" variant={v.recommended ? "primary" : "default"} icon="download" onClick={() => onDownload(v)}>
            Download
          </Button>
        ) : (
          <Badge tone="danger">Not loadable</Badge>
        )}
      </div>
      {v.note ? <div className="small muted" style={{ marginTop: 4 }}>{v.note}</div> : null}
      {done ? <div className="small muted" style={{ marginTop: 4 }}>{exactFitText(done.facts)}</div> : null}
      {exact && !exact.busy && "error" in exact ? <div className="small muted" style={{ marginTop: 4 }}>Exact fit not available: {exact.error}</div> : null}
      {v.projectors?.length ? <div className="small muted" style={{ marginTop: 4 }}>Includes the vision projector ({v.projectors.map((p) => p.path).join(", ")}).</div> : null}
      {dev ? (
        <div className="small muted" style={{ marginTop: 4, wordBreak: "break-all" }}>
          {v.files.map((f) => `${f.path} sha256:${f.sha256 ?? "none (small git file)"}`).join(" · ")}
        </div>
      ) : null}
    </div>
  );
}

function Shelf({ data, onDownload }: { data: ShelfData; onDownload: (id: string) => void }) {
  const byId = new Map(data.entries.map((e) => [e.id, e]));
  const row = (e: ShelfEntry) => (
    <div key={e.id} className="row" style={{ gap: 8, padding: "6px 0", borderBottom: "1px solid var(--border)", flexWrap: "wrap" }}>
      <div style={{ flex: 1, minWidth: 200 }}>
        <strong>{e.repo.split("/")[1]}</strong> <Badge>{e.label}</Badge> <Badge>{e.task}</Badge>
        <div className="small muted">{e.why} · {e.license}</div>
      </div>
      {e.fit ? <Badge tone={fitTone(e.fit)}>{e.fit.badge}</Badge> : null}
      <span className="small muted num">{gb(e.sizeBytes)}</span>
      <Button size="sm" icon="download" onClick={() => onDownload(e.id)}>
        Download
      </Button>
    </div>
  );
  return (
    <div className="stack" data-testid="hub-shelf">
      {data.recommended.length ? (
        <Card title="Recommended for this PC" subtitle="The best chat, code and embedding model that fits the memory free right now">
          {data.recommended.map((id) => byId.get(id)).filter((e): e is ShelfEntry => !!e).map(row)}
        </Card>
      ) : null}
      <Card title="Memory packs" subtitle="What to download for 8, 16, 32 or 64 GB of RAM">
        <div className="grid cols-2">
          {data.packs.map((p) => (
            <div key={p.memoryGiB} className="card flat" style={{ padding: 10 }}>
              <strong>{p.title}</strong>
              <ul className="small" style={{ margin: "6px 0 0", paddingLeft: 18 }}>
                {p.entries.map((id) => (
                  <li key={id}>{byId.get(id)?.repo.split("/")[1] ?? id} ({byId.get(id)?.task})</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </Card>
      <Card title="NEXUS shelf" subtitle="Reviewed models pinned to a commit and SHA-256; shown without a network connection">
        {data.entries.map(row)}
      </Card>
    </div>
  );
}

export function ModelDiscover({ allowSearch }: { allowSearch: boolean }) {
  const bridge = useBridge();
  const prefs = useLayoutPrefs();
  const dev = showsDeveloper(prefs.displayMode);
  const [query, setQuery] = useState("");
  const [format, setFormat] = useState("gguf");
  const [sort, setSort] = useState("downloads");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [items, setItems] = useState<HubSearchItem[] | null>(null);
  // NTI-118: the catalog searched, and the source of the repository open in the detail pane.
  const [source, setSource] = useState<HubSource | "all">("huggingface");
  const [open, setOpen] = useState<{ source?: HubSource; repo: string; revision: string; file: string | null } | null>(null);
  const [detail, setDetail] = useState<{ repo: HubRepoInfo; variants: HubVariant[]; note?: string } | null>(null);
  const [card, setCard] = useState<string | null>(null);
  const [jobs, setJobs] = useState<HubJob[]>([]);
  const [shelf, setShelf] = useState<ShelfData | null>(null);
  // NTI-116: publisher and capability filters; NTI-117: the last model.yaml read.
  const [author, setAuthor] = useState("");
  const [capability, setCapability] = useState<NonNullable<HubSearchOpts["capability"]>>("");
  const [publishers, setPublishers] = useState<{ name: string; about: string }[]>([]);
  const [yaml, setYaml] = useState<ModelYamlSummary | null>(null);
  // NTI-127: filters beyond LM Studio's, saved searches, and how many rows the filters hid.
  const [licenceList, setLicenceList] = useState<HubLicence[]>([]);
  const [accepted, setAccepted] = useState<string[]>(() => loadAcceptedLicences());
  const [licenceMode, setLicenceMode] = useState<"" | "commercial" | "accepted">("");
  const [ungated, setUngated] = useState(false);
  const [pMin, setPMin] = useState("");
  const [pMax, setPMax] = useState("");
  const [fits, setFits] = useState<"" | "fits" | "tight">("");
  const [saved, setSaved] = useState<SavedSearch[]>(() => loadSavedSearches());
  const [seenAt, setSeenAt] = useState(0);
  const [hidden, setHidden] = useState(0);
  // NTI-122: rows the source answered but the content check hid (Civitai: mature content while the Settings › Privacy switch is off, and the always-on child-safety lock).
  const [locked, setLocked] = useState(0);
  // NTI-125: Cloud tab filters and the Connection its rows are used through (from the last Cloud search).
  const [openWeight, setOpenWeight] = useState(false);
  const [free, setFree] = useState(false);
  const [cloudConn, setCloudConn] = useState<CloudConnectionPreset | null>(null);
  const openYaml = async (file: File | undefined) => {
    if (!file) return;
    // SECURITY: size checked before reading (CWE-400); the shell re-checks and parses safely (model_yaml.rs).
    if (file.size > MAX_MODEL_YAML_BYTES) return setError("model.yaml can be at most 64 KiB.");
    const r = await bridge.hub.modelYaml(await file.text());
    if (!r.ok) return setError(r.error);
    setError(null);
    setYaml(r);
  };
  // NTI-97: context length for exact fits, and the results per variant id (cleared when either changes).
  const [ctx, setCtx] = useState(4096);
  const [exact, setExact] = useState<Record<string, Exact>>({});
  useEffect(() => setExact({}), [ctx, open]);
  const checkExact = (v: HubVariant) => {
    if (!detail) return;
    setExact((m) => ({ ...m, [v.id]: { busy: true } }));
    void bridge.hub.fit(detail.repo.id, open?.revision ?? "main", v.id, ctx, open?.source).then(
      (r) => setExact((m) => ({ ...m, [v.id]: r.ok ? { busy: false, fit: r.fit, facts: r.facts } : { busy: false, error: r.error } })),
      () => setExact((m) => ({ ...m, [v.id]: { busy: false, error: "The check did not finish." } })),
    );
  };

  const refreshJobs = () => void bridge.hub.downloads().then((r) => r.ok && setJobs(r.jobs), () => undefined);
  useEffect(() => {
    refreshJobs();
    void bridge.hub.shelf().then((r) => r.ok && setShelf(r), () => undefined);
    void bridge.hub.publishers().then((r) => r.ok && setPublishers(r.publishers), () => undefined);
    void bridge.hub.licences().then((r) => r.ok && setLicenceList(r.licences), () => undefined);
    // Progress: poll while anything is queued or running.
    const t = setInterval(refreshJobs, 1_000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bridge]);

  useEffect(() => {
    if (!open) return;
    setDetail(null);
    setCard(null);
    void bridge.hub.repo(open.repo, open.revision, open.source).then((r) => {
      if (r.ok) setDetail({ repo: r.repo, variants: r.variants, note: r.note });
      else setError(r.error);
    });
  }, [open, bridge]);

  /** The current filter choices as search options; null (with an error shown) when a size is not a number. */
  const currentOpts = (): HubSearchOpts | null => {
    const paramsMin = parseBillions(pMin);
    const paramsMax = parseBillions(pMax);
    if (paramsMin === null || paramsMax === null) {
      setError("Sizes are numbers of billions of parameters, from 0 to 10,000.");
      return null;
    }
    if (licenceMode === "accepted" && accepted.length === 0) {
      setError("Tick at least one accepted licence, or pick another licence choice.");
      return null;
    }
    return {
      author: author.trim(),
      capability,
      licences: licenceMode === "accepted" ? accepted : undefined,
      commercial: licenceMode === "commercial",
      ungated,
      openWeight: source === "cloud" ? openWeight : undefined,
      free: source === "cloud" ? free : undefined,
      paramsMin,
      paramsMax,
      fits,
    };
  };

  /** Runs one search; `src` "all" searches the catalogs of [`ALL_SEARCH`] at once (NTI-118). */
  const runSearch = async (q: string, src: HubSource | "all", fmt: string, srt: string, opts: HubSearchOpts) => {
    setBusy(true);
    setError(null);
    if (src === "all") {
      // NTI-118: these catalogs at once; one failing source does not hide the others.
      const all = await Promise.all(ALL_SEARCH.map((s) => bridge.hub.search(q, fmt, srt, { ...opts, source: s.value }).catch(() => null)));
      setBusy(false);
      const okOnes = all.filter((x): x is Extract<typeof x, { ok: true }> => !!x && x.ok);
      if (!okOnes.length) {
        const fail = all.find((x): x is Extract<typeof x, { ok: false }> => !!x && !x.ok);
        return setError(fail?.error ?? "No source answered.");
      }
      const opened = okOnes.find((x) => x.open);
      if (opened?.open) {
        setItems(null);
        return setOpen(opened.open);
      }
      setHidden(okOnes.reduce((n, x) => n + (x.hidden ?? 0), 0));
      setLocked(0);
      return setItems(mergeSourceResults(okOnes.map((x) => x.items), srt));
    }
    const r = await bridge.hub.search(q, fmt, srt, { ...opts, source: src });
    setBusy(false);
    if (!r.ok) return setError(r.error);
    if (r.open) {
      setItems(null);
      setOpen(r.open);
    } else {
      setHidden(r.hidden ?? 0);
      setLocked(r.lockedHidden ?? 0);
      setCloudConn(r.connection ?? null);
      setItems(r.items);
    }
  };

  const search = async () => {
    const opts = currentOpts();
    if (!opts) return;
    setSeenAt(0);
    await runSearch(query, source, format, sort, opts);
  };

  /** NTI-127: saves the current search (words, source, format, sort and filters) under a short name. */
  const saveSearch = () => {
    const opts = currentOpts();
    if (!opts) return;
    const name = `${srcInfo.label}: ${query.trim() || author.trim() || "all models"}`.slice(0, 60);
    const entry: SavedSearch = { name, query, source, format, sort, opts: opts as Record<string, unknown>, seenAt: Date.now() };
    setSaved(storeSavedSearches([entry, ...saved.filter((x) => x.name !== name)]));
    toast("info", "Search saved", "Run it again from the Saved row; models updated since then are marked new.");
  };

  /** NTI-127: runs a saved search, marks rows updated since it was last run, then records this run. */
  const runSaved = async (e: SavedSearch) => {
    const src = (e.source === "all" || DISCOVER_SOURCES.some((x) => x.value === e.source) ? e.source : "huggingface") as HubSource | "all";
    setQuery(e.query);
    setSource(src);
    setFormat(e.format);
    setSort(e.sort);
    setSeenAt(e.seenAt);
    await runSearch(e.query, src, e.format, e.sort, e.opts as HubSearchOpts);
    setSaved(storeSavedSearches(saved.map((x) => (x.name === e.name ? { ...x, seenAt: Date.now() } : x))));
  };

  const toggleAccepted = (id: string) => {
    const next = accepted.includes(id) ? accepted.filter((x) => x !== id) : [...accepted, id];
    setAccepted(next);
    storeAcceptedLicences(next);
  };

  const download = async (req: { repo: string; revision: string; variant: string; source?: HubSource } | { shelf: string }) => {
    const r = await bridge.hub.download(req);
    if (r.ok) toast("info", "Download queued", "Each file is checked against its source's SHA-256 before it is kept.");
    else if (r.declined) toast("info", "Cancelled");
    else toast("danger", "Download refused", r.error);
    refreshJobs();
  };

  if (!allowSearch) {
    return (
      <div className="stack">
        <Callout tone="info">Model search is off in Settings › Privacy (Search model catalogs). The shelf below works without it; downloads need it on.</Callout>
        {shelf ? <Shelf data={shelf} onDownload={(id) => void download({ shelf: id })} /> : null}
      </div>
    );
  }

  const srcInfo = source === "all"
    ? { label: "all sources", hint: `Search ${ALL_SEARCH_NAMES} at once, or paste an address of one of them. The other sources have their own button.`, placeholder: "qwen coder, owner/model, or a model page address" }
    : (DISCOVER_SOURCES.find((s) => s.value === source) ?? DISCOVER_SOURCES[0]);
  const variants = detail?.variants ?? [];
  const highlighted = open?.file ? variants.filter((v) => v.files.some((f) => f.path === open.file)) : [];
  return (
    <div className="stack">
      <Card title="Discover" subtitle={srcInfo.hint}>
        <div className="row small" role="group" aria-label="Model source" style={{ gap: 6, marginBottom: 8, flexWrap: "wrap" }}>
          <span className="muted">Source:</span>
          <Button size="sm" variant={source === "all" ? "primary" : "ghost"} aria-pressed={source === "all"} title={`Search ${ALL_SEARCH_NAMES} at once`} onClick={() => { setSource("all"); setItems(null); }}>
            All sources
          </Button>
          {DISCOVER_SOURCES.map((s) => (
            <Button key={s.value} size="sm" variant={source === s.value ? "primary" : "ghost"} aria-pressed={source === s.value} onClick={() => { setSource(s.value); setItems(null); }}>
              {s.label}
            </Button>
          ))}
        </div>
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Input aria-label="Search models" placeholder={srcInfo.placeholder} value={query} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void search()} style={{ flex: 1, minWidth: 240 }} />
          <Select aria-label="Format" value={format} onChange={(e) => setFormat(e.target.value)} options={FORMAT_OPTIONS} />
          <ComboInput aria-label="Publisher" placeholder="Any publisher" value={author} onChange={(e) => setAuthor(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void search()} style={{ width: 170 }} choices={[{ value: "", label: "Any publisher" }, ...publishers.map((p) => ({ value: p.name, detail: p.about }))]} />
          <Select aria-label="Capability" value={capability} onChange={(e) => setCapability(e.target.value as typeof capability)} options={CAPABILITY_OPTIONS} />
          <Select aria-label="Sort" value={sort} onChange={(e) => setSort(e.target.value)} options={SORT_OPTIONS} />
          <Button icon="search" busy={busy} onClick={() => void search()}>
            Search
          </Button>
          {/* NTI-130: NGC is link-out only (no listing, no downloads); the words go only into NVIDIA's own search page.
              SECURITY: fixed https host on the open-external allow-list; the query is URL-encoded (CWE-601, CWE-74). */}
          <Button variant="ghost" icon="external" title="Open NVIDIA's NGC catalog search in your browser (NEXUS does not list or download NGC models)" onClick={() => void bridge.app.openExternal(ngcSearchUrl(query))}>
            Search on NGC
          </Button>
          <label className="btn" title="Read a model.yaml file (open standard) and open its Hugging Face sources here">
            Open model.yaml
            <input type="file" accept=".yaml,.yml" hidden aria-label="Open model.yaml" onChange={(e) => { void openYaml(e.target.files?.[0]); e.target.value = ""; }} />
          </label>
        </div>
        <div className="row small" role="group" aria-label="More filters" style={{ gap: 8, marginTop: 8, flexWrap: "wrap", alignItems: "center" }}>
          <Select aria-label="Licence" value={licenceMode} onChange={(e) => setLicenceMode(e.target.value as typeof licenceMode)} options={[{ value: "", label: "Any licence" }, { value: "commercial", label: "Commercial use allowed" }, { value: "accepted", label: `My accepted licences (${accepted.length})` }]} />
          <label className="row" style={{ gap: 4 }}>
            <input type="checkbox" checked={ungated} onChange={(e) => setUngated(e.target.checked)} aria-label="No login needed" /> No login needed
          </label>
          <NumberInput aria-label="Smallest size in billions of parameters" placeholder="min B" value={pMin} onChange={(e) => setPMin(e.target.value)} style={{ width: 80 }} min={0} step={1} choices={numberChoices([1,3,7,14,30], "B", "Any")} />
          <NumberInput aria-label="Largest size in billions of parameters" placeholder="max B" value={pMax} onChange={(e) => setPMax(e.target.value)} style={{ width: 80 }} min={0} step={1} choices={numberChoices([1,3,7,14,30,70], "B", "Any")} />
          <Select aria-label="Fits this PC" value={fits} onChange={(e) => setFits(e.target.value as typeof fits)} options={FIT_FILTER_OPTIONS} />
          {source === "cloud" ? (
            <>
              <label className="row" style={{ gap: 4 }}>
                <input type="checkbox" checked={openWeight} onChange={(e) => setOpenWeight(e.target.checked)} aria-label="Open weights only" /> Open weights only
              </label>
              <label className="row" style={{ gap: 4 }}>
                <input type="checkbox" checked={free} onChange={(e) => setFree(e.target.checked)} aria-label="Free only" /> Free only
              </label>
            </>
          ) : null}
          <Button size="sm" variant="ghost" icon="plus" onClick={saveSearch}>Save search</Button>
        </div>
        {licenceMode === "accepted" ? (
          <details style={{ marginTop: 8 }} open={accepted.length === 0}>
            <summary className="small">Accepted licences ({accepted.length} ticked; from the NEXUS licence registry)</summary>
            <div className="row small" style={{ gap: 10, flexWrap: "wrap", marginTop: 6 }}>
              {licenceList.map((l) => (
                <label key={l.id} className="row" style={{ gap: 4 }} title={l.flags.join(", ")}>
                  <input type="checkbox" checked={accepted.includes(l.id)} onChange={() => toggleAccepted(l.id)} /> {l.spdx || l.id}
                  {l.commercial ? null : <span className="muted">{l.notice ? "(conditions, see below)" : "(no commercial)"}</span>}
                </label>
              ))}
            </div>
            {/* LTX-E26: a revenue or user limit is spelled out the moment its licence is ticked. */}
            {licenceList.filter((l) => l.notice && accepted.includes(l.id)).map((l) => (
              <div key={l.id} style={{ marginTop: 8 }}><Callout tone="warn"><b>{l.spdx || l.id}:</b> {l.notice}</Callout></div>
            ))}
          </details>
        ) : null}
        {saved.length ? (
          <div className="row small" style={{ gap: 6, marginTop: 8, flexWrap: "wrap" }}>
            <span className="muted">Saved:</span>
            {saved.map((e) => (
              <span key={e.name} className="row" style={{ gap: 0 }}>
                <Button size="sm" variant="ghost" onClick={() => void runSaved(e)}>{e.name}</Button>
                <Button size="sm" variant="ghost" aria-label={`Remove saved search ${e.name}`} onClick={() => setSaved(storeSavedSearches(saved.filter((x) => x.name !== e.name)))}>×</Button>
              </span>
            ))}
          </div>
        ) : null}
        {publishers.length ? (
          <div className="row small" style={{ gap: 6, marginTop: 8, flexWrap: "wrap" }}>
            <span className="muted">Publishers:</span>
            {publishers.map((p) => (
              <Button key={p.name} size="sm" variant={author === p.name ? "primary" : "ghost"} title={p.about} onClick={() => setAuthor(author === p.name ? "" : p.name)}>
                {p.name}
              </Button>
            ))}
          </div>
        ) : null}
        {error ? <div style={{ marginTop: 8 }}><Callout tone="danger">{error}</Callout></div> : null}
      </Card>

      {yaml ? (
        <Card title={`model.yaml: ${yaml.model}`} subtitle="Read from the file you opened. Pick a source to see its download options." actions={<Button size="sm" variant="ghost" onClick={() => setYaml(null)}>Close</Button>}>
          {yaml.description ? <p className="small">{yaml.description}</p> : null}
          <div className="small muted">{modelYamlFacts(yaml)}</div>
          {yaml.indirectBase ? <Callout tone="info">This file builds on {yaml.indirectBase}, which is defined in LM Studio's Hub. NEXUS does not read the Hub; open that model's own model.yaml or search for it here.</Callout> : null}
          <div className="stack" style={{ marginTop: 8 }}>
            {yaml.sources.map((s) => (
              <div key={s.repo} className="row" style={{ gap: 8 }}>
                <code className="truncate" style={{ flex: 1 }}>{s.repo}</code>
                <Button size="sm" onClick={() => { setItems(null); setOpen({ source: "huggingface", repo: s.repo, revision: "main", file: null }); }}>Open</Button>
              </div>
            ))}
            {yaml.sources.length === 0 ? <div className="small muted">No Hugging Face sources in this file.</div> : null}
          </div>
          {Object.keys(yaml.settings).length ? <div className="small" style={{ marginTop: 8 }}>Suggested settings: {Object.entries(yaml.settings).map(([k, v]) => `${k} ${v}`).join(", ")} (set them in My Models › Settings).</div> : null}
          {yaml.ignored.length ? <div className="small muted" style={{ marginTop: 4 }}>Not used: {yaml.ignored.join("; ")}</div> : null}
        </Card>
      ) : null}

      <Downloads jobs={jobs} refresh={refreshJobs} />

      {items || open ? (
        <div className="discover-grid">
          <div className="discover-list" data-testid="hub-results">
            {items && items.length === 0 ? <EmptyState icon="search" title="No models found">Try other words or another format.</EmptyState> : null}
            {items ? <div className="small muted">Showing {items.length} models from {srcInfo.label}{hidden ? ` · ${hidden} hidden by your filters` : ""}{locked ? ` · ${locked} hidden by the content filter (Settings › Privacy › Show mature models)` : ""}</div> : null}
            {items?.map((m) => m.source === "cloud" ? (
              // NTI-125: a Cloud row is not opened here; it is used through a Connection, and open weights link to
              // their Hugging Face download.
              <div key={`cloud:${m.id}`} className="discover-row">
                <div className="truncate" style={{ fontWeight: 600 }}>{m.name || m.id} <code className="small muted">{m.id}</code></div>
                <div className="small muted">
                  {m.contextLength ? `${fmtCompact(m.contextLength)} context` : "context unknown"}
                  {` · in ${priceText(m.pricePromptPerM)} / out ${priceText(m.priceCompletionPerM)} per 1M tokens`}
                </div>
                <div className="row small" style={{ gap: 4, flexWrap: "wrap" }}>
                  {m.inputs?.includes("image") ? <Badge tone="info">vision</Badge> : null}
                  {m.tools ? <Badge tone="info">tools</Badge> : null}
                  {m.reasoning ? <Badge tone="info">reasoning</Badge> : null}
                  {m.openWeight ? <Badge tone="ok">open weights</Badge> : null}
                  {cloudConn ? (
                    <Button size="sm" onClick={() => { setState({ pendingConnection: { ...cloudConn, model: m.id } }); navigate("connections"); }}>
                      Use through a Connection
                    </Button>
                  ) : null}
                  {m.hfRepo ? (
                    <Button size="sm" variant="ghost" onClick={() => { setSource("huggingface"); setItems(null); setOpen({ source: "huggingface", repo: m.hfRepo as string, revision: "main", file: null }); }}>
                      Run it locally
                    </Button>
                  ) : null}
                </div>
              </div>
            ) : m.source === "kaggle" ? (
              // NTI-123: a Kaggle row is search and link-out only. Kaggle publishes no SHA-256 for its files, so NEXUS
              // cannot check a download (project rule: non-Hugging Face downloads need a published hash).
              <div key={`kaggle:${m.id}`} className="discover-row" data-testid="kaggle-row">
                <div className="truncate" style={{ fontWeight: 600 }}>{m.name && m.name !== m.id ? `${m.name} · ` : ""}<code className="small muted">{m.id}</code></div>
                {m.description ? <div className="small muted truncate">{m.description}</div> : null}
                <div className="small muted">
                  ♥ {fmtCompact(m.likes)} · {m.licences && m.licences.length ? m.licences.join(", ") : "licence not stated"}
                  {m.gguf && m.gguf.length ? ` · GGUF ${m.gguf.map((g) => (g.bytes ? `${g.variation} ${gb(g.bytes)}` : g.variation)).join(", ")}` : ""}
                </div>
                <div className="row small" style={{ gap: 4, flexWrap: "wrap" }}>
                  {(m.frameworks ?? []).map((f) => <Badge key={f} tone="info">{f}</Badge>)}
                  <Button size="sm" variant="ghost" icon="external" onClick={() => void bridge.app.openExternal(m.url)}>Open on Kaggle</Button>
                </div>
              </div>
            ) : (
              <button key={`${m.source ?? ""}:${m.id}:${m.name ?? ""}`} type="button" className="discover-row" aria-pressed={open?.repo === m.id && (open?.source ?? "huggingface") === (m.source ?? "huggingface") && (!m.file || open?.file === m.file)} onClick={() => setOpen({ source: m.source ?? "huggingface", repo: m.id, revision: m.revision ?? (m.source === "modelscope" ? "master" : "main"), file: m.file ?? null })}>
                <div className="truncate" style={{ fontWeight: 600 }}>{m.name && m.name !== m.id ? `${m.name} · ` : ""}{m.id}{source === "all" ? <> <Badge tone="info">{sourceLabel(m.source)}</Badge></> : null}{m.collection ? <> <Badge tone="info">{m.collection}</Badge></> : null}</div>
                {m.description ? <div className="small muted truncate">{m.description}</div> : null}
                <div className="small muted">
                  ♥ {fmtCompact(m.likes)} · ↓ {fmtCompact(m.downloads)}
                  {m.updatedAt ? ` · updated ${fmtRelative(Date.parse(m.updatedAt))}` : ""}
                  {m.gated ? " · gated" : ""}
                  {m.params ? ` · ${paramsText(m.params)}` : ""}
                  {m.license ? ` · ${m.license}` : ""}
                  {m.sizeBytes ? ` · ${(m.sizeBytes / 1e9).toFixed(2)} GB` : ""}
                </div>
                {m.fit || isNewSince(m.updatedAt, seenAt) ? (
                  <div className="row small" style={{ gap: 4 }}>
                    {m.fit ? <Badge tone={m.fit === "fits" ? "ok" : m.fit === "tight" ? "warn" : "danger"}>{m.sizeBytes ? (m.fit === "fits" ? "Fits this PC" : m.fit === "tight" ? "Tight" : "Too large") : m.fit === "fits" ? "Fits at Q4" : m.fit === "tight" ? "Tight at Q4" : "Too large at Q4"}</Badge> : null}
                    {isNewSince(m.updatedAt, seenAt) ? <Badge tone="info">new</Badge> : null}
                  </div>
                ) : null}
              </button>
            ))}
          </div>
          <div className="stack">
            {open && !detail ? <Card><div className="muted">Reading {open.repo}…</div></Card> : null}
            {detail ? (
              <>
                <Card
                  title={detail.repo.id}
                  subtitle={`${sourceLabel(open?.source)} · ${detail.repo.task || "model"} · ${detail.repo.license || "licence not stated"}`}
                  actions={<Button size="sm" variant="ghost" icon="external" onClick={() => void bridge.app.openExternal(detail.repo.url)}>Model card</Button>}
                >
                  <div className="small muted">
                    ♥ {fmtCompact(detail.repo.likes)} · ↓ {fmtCompact(detail.repo.downloads)}
                    {detail.repo.updatedAt ? ` · last updated ${fmtRelative(Date.parse(detail.repo.updatedAt))}` : ""}
                    {dev && detail.repo.commit ? ` · commit ${detail.repo.commit.slice(0, 12)}` : ""}
                  </div>
                  {detail.repo.licenceNotice ? <div style={{ marginTop: 8 }}><Callout tone="warn">{detail.repo.licenceNotice}</Callout></div> : null}
                  {detail.note ? <div style={{ marginTop: 8 }}><Callout tone="warn">{detail.note}</Callout></div> : null}
                </Card>
                <Card
                  title="Choose a download option"
                  subtitle={`${variants.filter((v) => v.loadable).length} options; badges use the nexus-fit formula on file size until you check the exact fit from the file's header`}
                  actions={
                    <Select aria-label="Context length for exact fit" value={String(ctx)} options={FIT_CONTEXTS.map((c) => ({ value: String(c), label: `${c.toLocaleString()} tokens` }))} onChange={(e) => setCtx(Number(e.target.value))} style={{ width: 150 }} />
                  }
                >
                  <div className="stack" data-testid="hub-variants">
                    {(highlighted.length ? [...highlighted, ...variants.filter((v) => !highlighted.includes(v))] : variants).map((v) => (
                      <VariantRow key={v.id} v={v} dev={dev} exact={exact[v.id]} onExact={checkExact} onDownload={(x) => void download({ repo: detail.repo.id, revision: open?.revision ?? "main", variant: x.id, source: open?.source })} />
                    ))}
                    {variants.length === 0 && !detail.note ? <div className="muted small">No GGUF, safetensors or .nxm files in this repository.</div> : null}
                  </div>
                </Card>
                <Card title="README" actions={card == null ? <Button size="sm" onClick={() => void bridge.hub.card(detail.repo.id, open?.revision, open?.source).then((r) => setCard(r.ok ? r.text : r.error))}>Show</Button> : null}>
                  {card == null ? <div className="small muted">The model card is shown as plain text.</div> : <div className="model-card-text">{card}</div>}
                </Card>
              </>
            ) : null}
          </div>
        </div>
      ) : shelf ? (
        <Shelf data={shelf} onDownload={(id) => void download({ shelf: id })} />
      ) : null}
    </div>
  );
}
