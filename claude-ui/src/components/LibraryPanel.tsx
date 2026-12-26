/**
 * File: claude-ui/src/components/LibraryPanel.tsx
 * Purpose: Section A-8 / KNOW-21 — the desktop Library card: search public sources live (Internet Archive, arXiv,
 *          Hugging Face, Zenodo, GitHub, Europe PMC, Project Gutenberg), see each item's licence and what it
 *          allows, download hand-picked items, teach them into a category database, or run one "find and train"
 *          rule. It sits above the open-knowledge catalogue card in the Model Workshop's knowledge step.
 * Inputs:  `libraryConfig`, `librarySources`, `libraryItems`, `libraryOp` runtime answers; the person's typing.
 * Outputs: `libraryConfigSet` (sensitive: native confirmation + audit) and `libraryOp` runtime calls.
 * Security:
 *  - Off by default; turning it on is a sensitive action the shell confirms (NIST AC-3, AU-2).
 *  - Every title, summary, licence and reason is plain React text (CWE-79); links open only when https.
 *  - The window sends a source and an id, never an item or a link; the runtime fetches the source's own record
 *    and enforces licences, robots.txt, pacing and size caps (CWE-345, CWE-918, CWE-400).
 */
import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import {
  buildAutoRule,
  libraryErrorText,
  paceLine,
  safeLink,
  usesLine,
  usesTone,
  type LibraryConfig,
  type LibraryRecord,
  type LibraryRow,
  type LibrarySearch,
  type LibrarySourceTerms,
} from "../lib/library";
import { Badge, Button, Callout, Card, Field, Input, Select, Switch } from "./ui";

const OFF: LibraryConfig = { enabled: false, non_commercial: false, accept_share_alike: false, use_system_proxy: false };

export function LibraryPanel() {
  const bridge = useBridge();
  const [config, setConfig] = useState<LibraryConfig>(OFF);
  const [sources, setSources] = useState<LibrarySourceTerms[]>([]);
  const [items, setItems] = useState<LibraryRecord[]>([]);
  const [source, setSource] = useState("zenodo");
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState<LibrarySearch | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [catdb, setCatdb] = useState("");
  const [category, setCategory] = useState("library/general");
  const [ruleName, setRuleName] = useState("my-rule");
  const [ruleSources, setRuleSources] = useState<string[]>(["zenodo", "europe-pmc"]);
  const [need, setNeed] = useState<"download" | "train">("train");
  const [maxItems, setMaxItems] = useState("5");
  const [plan, setPlan] = useState<{ take: boolean; source: string; id: string; title: string; reason: string }[] | null>(null);

  const refresh = async () => {
    const c = await bridge.runtime.call<{ config?: LibraryConfig }>("libraryConfig", {});
    if (c.ok && c.data?.config) setConfig({ ...OFF, ...c.data.config });
    const s = await bridge.runtime.call<{ terms?: { sources?: LibrarySourceTerms[] } }>("librarySources", {});
    if (s.ok && Array.isArray(s.data?.terms?.sources)) setSources(s.data.terms.sources);
    const i = await bridge.runtime.call<{ items?: LibraryRecord[] }>("libraryItems", {});
    if (i.ok && Array.isArray(i.data?.items)) setItems(i.data.items);
  };
  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const op = async <T,>(body: Record<string, unknown>, what: string): Promise<T | null> => {
    setBusy(what);
    const r = await bridge.runtime.call<T>("libraryOp", body);
    setBusy(null);
    if (!r.ok) {
      if (!r.declined) toast("danger", "The library refused that", libraryErrorText(r.error));
      return null;
    }
    return r.data;
  };

  const saveConfig = async (next: LibraryConfig) => {
    setBusy("config");
    const r = await bridge.runtime.call("libraryConfigSet", next);
    setBusy(null);
    if (!r.ok && !r.declined) toast("danger", "Could not change the library", r.error);
    await refresh();
  };

  const runSearch = async () => {
    const r = await op<{ search: LibrarySearch }>({ op: "search", source, query, per_page: 10 }, "search");
    if (r) setSearch(r.search);
  };
  const get = async (row: LibraryRow) => {
    const r = await op<{ record: LibraryRecord }>({ op: "get", source: row.item.source, id: row.item.id }, `get:${row.item.id}`);
    if (r) {
      toast("ok", `Downloaded ${r.record.files.length} file(s) of ${row.item.title}`);
      await refresh();
    }
  };
  const learn = async (rec: LibraryRecord) => {
    if (!catdb) return toast("danger", "Category database", "Type the name of an existing category database first.");
    const r = await op<{ learn: { taught_files: string[]; new_passages: number; skipped: [string, string][] } }>(
      { op: "learn", source: rec.item.source, id: rec.item.id, catdb, category },
      `learn:${rec.item.id}`,
    );
    if (r) {
      if (r.learn.taught_files.length === 0) toast("danger", "Nothing taught", r.learn.skipped.map(([f, why]) => `${f}: ${why}`).join("; "));
      else toast("ok", `Taught ${r.learn.new_passages} new passage(s) into ${category}`);
      await refresh();
    }
  };
  const forget = async (rec: LibraryRecord) => {
    if (await op({ op: "forget", source: rec.item.source, id: rec.item.id }, `forget:${rec.item.id}`)) await refresh();
  };
  const runRule = async (dryRun: boolean) => {
    const built = buildAutoRule(ruleName, query, ruleSources, need, Number(maxItems));
    if ("problem" in built) return toast("danger", "Rule", built.problem);
    const body: Record<string, unknown> = { op: "auto", rule: built.rule, dry_run: dryRun };
    if (!dryRun && need === "train" && catdb) {
      body.catdb = catdb;
      body.category = category;
    }
    const r = await op<{ auto: { planned: { take: boolean; source: string; id: string; title: string; reason: string }[]; downloaded: string[] } }>(body, "auto");
    if (r) {
      setPlan(r.auto.planned);
      if (!dryRun) {
        toast("ok", `Downloaded ${r.auto.downloaded.length} item(s)`);
        await refresh();
      }
    }
  };

  const automated = sources.filter((s) => s.automated);

  return (
    <Card title="Library: public books, papers and datasets" subtitle="Search sources live, see what each licence allows, download, and teach into a category database">
      <div className="stack">
        <Callout tone="info" title="What this does">
          Searches only when you ask, at each source's published pace, and downloads only the items whose licence allows
          it. Items you may not change or that need a licence you have not accepted are never taught. Every search,
          download and refusal is written to the library's own log on this computer.
        </Callout>

        <div className="row" style={{ gap: 16, flexWrap: "wrap", alignItems: "center" }}>
          <Switch checked={config.enabled} disabled={busy === "config"} onChange={(on) => void saveConfig({ ...config, enabled: on })} label="Library on" />
          <Switch
            checked={config.non_commercial}
            disabled={busy === "config"}
            onChange={(v) => void saveConfig({ ...config, non_commercial: v })}
            label="My use is non-commercial (allows NC licences)"
          />
          <Switch
            checked={config.accept_share_alike}
            disabled={busy === "config"}
            onChange={(v) => void saveConfig({ ...config, accept_share_alike: v })}
            label="I accept share-alike duties (SA, GPL, ODbL)"
          />
        </div>

        <div className="grid cols-2">
          <Field label="Source" htmlFor="lib-source">
            <Select
              id="lib-source"
              value={source}
              onChange={(e) => setSource(e.target.value)}
              options={(sources.length ? sources : [{ id: "zenodo", title: "Zenodo" } as LibrarySourceTerms]).map((s) => ({
                value: s.id,
                label: s.access === "key-needed" ? `${s.title} (needs a key)` : s.title,
              }))}
            />
          </Field>
          <Field label="Look for" htmlFor="lib-query" hint="Words in titles, subjects or descriptions">
            <Input id="lib-query" value={query} placeholder="e.g. assembly language, calculus, genome" onChange={(e) => setQuery(e.target.value)} />
          </Field>
        </div>
        {sources.find((s) => s.id === source) ? (
          <div className="small muted">
            {`${paceLine(sources.find((s) => s.id === source)!)} · terms checked ${sources.find((s) => s.id === source)!.checked}`}
          </div>
        ) : null}
        <div className="row" style={{ gap: 8 }}>
          <Button variant="primary" icon="search" disabled={!config.enabled || busy !== null || query.trim() === ""} busy={busy === "search"} onClick={() => void runSearch()}>
            Search
          </Button>
        </div>

        {search ? (
          <div className="stack" style={{ gap: 6 }} role="list" aria-label="Library search results">
            <div className="small muted">{`${search.results.length} result(s). ${search.rate_note}`}</div>
            {search.results.map((row) => (
              <div key={`${row.item.source}:${row.item.id}`} role="listitem" className="row" style={{ gap: 10, padding: "8px 10px", borderRadius: 6, border: "1px solid var(--border, rgba(128,128,128,0.25))", flexWrap: "wrap", alignItems: "center" }}>
                <div style={{ flex: 1, minWidth: 240 }}>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>{`${row.item.title}${row.item.year ? ` (${row.item.year})` : ""}`}</div>
                  <div className="small muted">{`${row.item.kind} · ${row.item.files.length} file(s)${safeLink(row.item.landing_url) ? ` · ${row.item.landing_url}` : ""}`}</div>
                  {row.uses.reasons.length ? <div className="small">{row.uses.reasons.join(" ")}</div> : null}
                </div>
                <Badge tone={usesTone(row.uses)}>{usesLine(row.uses)}</Badge>
                <Button size="sm" disabled={!row.uses.download || busy !== null} busy={busy === `get:${row.item.id}`} onClick={() => void get(row)}>
                  Download
                </Button>
              </div>
            ))}
          </div>
        ) : null}

        <div className="grid cols-2">
          <Field label="Category database" htmlFor="lib-catdb" hint="An existing database from the Category database step">
            <Input id="lib-catdb" value={catdb} placeholder="e.g. notes" onChange={(e) => setCatdb(e.target.value.trim())} />
          </Field>
          <Field label="Category" htmlFor="lib-category" hint="Where taught passages go, such as books/programming">
            <Input id="lib-category" value={category} onChange={(e) => setCategory(e.target.value.trim())} />
          </Field>
        </div>

        <Card title="Find and train (one rule, one run)" subtitle="Searches the picked sources for the words above and takes items whose licence allows what you need">
          <div className="stack" style={{ gap: 8 }}>
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              {automated.map((s) => (
                <Switch
                  key={s.id}
                  checked={ruleSources.includes(s.id)}
                  onChange={(on) => setRuleSources(on ? [...ruleSources, s.id] : ruleSources.filter((x) => x !== s.id))}
                  label={s.title}
                />
              ))}
            </div>
            <div className="grid cols-2">
              <Field label="Rule name" htmlFor="lib-rule">
                <Input id="lib-rule" value={ruleName} onChange={(e) => setRuleName(e.target.value.trim())} />
              </Field>
              <Field label="Items at most" htmlFor="lib-max">
                <Input id="lib-max" inputMode="numeric" value={maxItems} onChange={(e) => setMaxItems(e.target.value)} />
              </Field>
            </div>
            <Field label="I need" htmlFor="lib-need">
              <Select
                id="lib-need"
                value={need}
                onChange={(e) => setNeed(e.target.value === "download" ? "download" : "train")}
                options={[
                  { value: "train", label: "Items I may teach or train on" },
                  { value: "download", label: "Items I may download (reading only)" },
                ]}
              />
            </Field>
            <div className="row" style={{ gap: 8 }}>
              <Button size="sm" disabled={!config.enabled || busy !== null} busy={busy === "auto"} onClick={() => void runRule(true)}>
                Show the plan
              </Button>
              <Button size="sm" variant="primary" disabled={!config.enabled || busy !== null} onClick={() => void runRule(false)}>
                {need === "train" && catdb ? `Download and teach into ${catdb}` : "Download"}
              </Button>
            </div>
            {plan ? (
              <div className="stack" style={{ gap: 4 }} role="list" aria-label="Rule plan">
                {plan.map((p) => (
                  <div key={`${p.source}:${p.id}`} role="listitem" className="small">
                    <Badge tone={p.take ? "ok" : "neutral"}>{p.take ? "take" : "skip"}</Badge>
                    {` ${p.source}: ${p.title} — ${p.reason}`}
                  </div>
                ))}
              </div>
            ) : null}
          </div>
        </Card>

        <Card title={`In the library (${items.length})`} subtitle="Downloaded items with their licence, files and where they were taught">
          <div className="stack" style={{ gap: 6 }} role="list" aria-label="Library items">
            {items.length === 0 ? <div className="small muted">Nothing downloaded yet.</div> : null}
            {items.map((rec) => (
              <div key={`${rec.item.source}:${rec.item.id}`} role="listitem" className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                <div style={{ flex: 1, minWidth: 240 }}>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>{rec.item.title}</div>
                  <div className="small muted">
                    {`${rec.item.source} · ${rec.files.length} file(s)${rec.skipped?.length ? ` (${rec.skipped.length} refused by the source: ${rec.skipped.map((s) => `${s.name} ${s.reason}`).join(", ")})` : ""} · terms checked ${rec.terms_checked}${rec.taught.length ? ` · taught into ${rec.taught.join(", ")}` : ""}`}
                  </div>
                </div>
                <Badge tone={usesTone(rec.uses)}>{usesLine(rec.uses)}</Badge>
                <Button size="sm" disabled={busy !== null} busy={busy === `learn:${rec.item.id}`} onClick={() => void learn(rec)}>
                  Teach
                </Button>
                <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => void forget(rec)}>
                  Remove
                </Button>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </Card>
  );
}
