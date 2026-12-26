/**
 * File: claude-ui/src/components/LearnedSites.tsx
 * Purpose: Model Workshop › Category database › "Learned sites" (SL-1 in docs/features/site-learning.md). The person
 *          asks NEXUS to learn a whole site (a docs folder, a GitHub repository); the runtime reads it slowly in the
 *          background and teaches the pages to a category database. This card turns site learning on or off, sets the
 *          default refresh window, takes a link (with a "check" step that shows the scope and whether the site is
 *          already learned, without fetching anything), lists sites with progress, state and next refresh, and per
 *          site shows pages (provenance) and what changed, changes the refresh window, pauses/resumes and forgets.
 * Inputs: `sitesList`, `sitesOp` (`stats`, `suggest`, `pages`, `changes`) through the bridge; the person's typing; the
 *         catdb database names from the parent card.
 * Outputs: `sitesSettingsSet` (sensitive) and `sitesOp` (`learn`, `set_refresh`, `pause`, `resume`, `forget`) calls.
 * Security:
 *  - Off by default; `sitesSettingsSet` is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit), so a compromised
 *    window cannot switch on background fetching by itself (NIST AC-3, AU-2). The settings route cannot change the
 *    private-address exceptions, proxy, CAs or trusted bundle publishers (CWE-915, CWE-918).
 *  - The window never opens a link; `suggest` only checks it. Learning starts only on the person's click (OWASP
 *    LLM06: no agent or page text starts a crawl from here).
 *  - Links, names and numbers are checked in lib/sitelearn.ts and again by the runtime (CWE-20, CWE-400).
 *  - Page titles, links and errors from the runtime (which come from third-party sites) render as React text only,
 *    never as HTML or as clickable links (CWE-79, CWE-601).
 * Dependencies: React, the shared component kit, lib/sitelearn.ts.
 */

import { useEffect, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { forgetSiteQuestion, learnBody, learnRefusal, relTime, setRefreshBody, settingsBody, sitesSignature, statusLabel, type SiteRow } from "../lib/sitelearn";
import { Badge, Button, Callout, Field, Input, Select, Switch } from "./ui";
import { NeedsService } from "./NeedsService";
import { NumberInput } from "./pickers";
import { numberChoices } from "../lib/pickers";

interface Listing {
  config: { enabled: boolean; refresh_days: number; auto_refresh: boolean; use_sitemaps?: boolean };
  sites: SiteRow[];
  usage: { pages: number; bytes: number };
}
interface Suggestion {
  url: string;
  scope: string | null;
  category: string | null;
  refused: string | null;
  site_id: number | null;
  status: string | null;
  next_refresh_at: number | null;
}
interface PageRow {
  url: string;
  title: string;
  fetched_at: number;
  http_status: number;
  requested_by: string;
}
interface ChangeRow {
  generation: number;
  at: number;
  url: string;
  kind: string;
  title: string;
}

/** The "Learned sites" section; `databases` are the catdb names the parent card lists. */
/**
 * @param databases catdb names to learn into; @param preferDb the one picked in the Category database card.
 * @param onChanged called when sites were added, forgotten, or taught pages since the last poll, so the parent can
 *        re-read its categories and passages (SL-PC-7 recheck). Not called on the first load.
 */
export function LearnedSites({
  databases,
  preferDb,
  onChanged,
}: {
  databases: string[];
  preferDb: string;
  onChanged?: () => void;
}) {
  const bridge = useBridge();
  const [list, setList] = useState<Listing | null>(null);
  const [busy, setBusy] = useState(false);
  const [url, setUrl] = useState("");
  const [db, setDb] = useState(preferDb);
  const [wholeHost, setWholeHost] = useState(false);
  // NTI-11 follow-up: ask the runtime to render this site's pages with JavaScript (operator opt-in in sitelearn.json).
  const [renderJs, setRenderJs] = useState(false);
  const [days, setDays] = useState("");
  const [check, setCheck] = useState<Suggestion | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const [pages, setPages] = useState<PageRow[]>([]);
  const [changes, setChanges] = useState<ChangeRow[]>([]);
  const [siteDays, setSiteDays] = useState("");

  useEffect(() => setDb((d) => d || preferDb), [preferDb]);

  // Last seen site signature (null until the first load, so opening the card does not re-read the parent twice).
  const lastSig = useRef<string | null>(null);
  // The 30 s poll keeps the first render's closure, so the latest callback is read through a ref.
  const onChangedRef = useRef(onChanged);
  onChangedRef.current = onChanged;
  const refresh = async () => {
    const r = await bridge.runtime.call<Listing>("sitesList", {});
    setList(r.ok ? r.data : null);
    if (!r.ok) return;
    const sig = sitesSignature(r.data.sites);
    if (lastSig.current !== null && sig !== lastSig.current) onChangedRef.current?.();
    lastSig.current = sig;
  };
  useEffect(() => {
    void refresh();
    // Progress changes in the background; a slow poll while the card is open keeps the bars honest.
    const t = setInterval(() => void refresh(), 30_000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const op = async <T,>(body: Record<string, unknown>): Promise<T | null> => {
    const r = await bridge.runtime.call<T>("sitesOp", body);
    if (!r.ok) {
      if (!r.declined) toast("danger", "Site learning refused that", learnRefusal(r.error));
      return null;
    }
    return r.data;
  };
  const setSettings = async (s: Parameters<typeof settingsBody>[0]) => {
    setBusy(true);
    const r = await bridge.runtime.call("sitesSettingsSet", settingsBody(s));
    setBusy(false);
    if (!r.ok && !r.declined) toast("danger", "Could not change site learning", r.error);
    await refresh();
  };
  const checkLink = async () => {
    setCheck(null);
    const r = await op<{ links: Suggestion[] }>({ op: "suggest", text: url.trim() });
    const first = r?.links?.[0];
    if (!first) return toast("danger", "Learn a site", "Paste an https link to a page of the site.");
    setCheck(first);
  };
  const learn = async () => {
    const d = days.trim() ? Number(days) : undefined;
    const b = learnBody(url, db, "desktop", { wholeHost, refreshDays: d, renderJavascript: renderJs });
    if ("problem" in b) return toast("danger", "Learn a site", b.problem);
    const r = await op<{ outcome: string; next_allowed_at?: number; estimated_minutes?: number }>(b.body);
    if (!r) return;
    const msg: Record<string, string> = {
      accepted: `Queued. It is read slowly in the background (about ${r.estimated_minutes ?? "?"} minutes, longer when the site asks for more time between pages).`,
      in_progress: "Already being learned.",
      already_learned: `Already learned; it can be read again ${relTime(r.next_allowed_at ?? null)}.`,
      refresh_started: "Refresh started.",
    };
    toast("ok", "Learn a site", msg[r.outcome] ?? r.outcome);
    setUrl("");
    setCheck(null);
    await refresh();
  };
  const show = async (id: number) => {
    if (open === id) return setOpen(null);
    setOpen(id);
    setSiteDays("");
    const p = await op<PageRow[]>({ op: "pages", site_id: id, limit: 50 });
    setPages(Array.isArray(p) ? p : []);
    const c = await op<{ changes: ChangeRow[] }>({ op: "changes", site_id: id, limit: 50 });
    setChanges(c && Array.isArray(c.changes) ? c.changes : []);
  };
  const siteAction = async (body: Record<string, unknown>, done: string) => {
    if (await op(body)) {
      toast("ok", done);
      await refresh();
    }
  };
  const saveSiteRefresh = async (s: SiteRow) => {
    const b = setRefreshBody(s.id, Number(siteDays || s.refresh_days), s.auto_refresh);
    if ("problem" in b) return toast("danger", "Refresh window", b.problem);
    await siteAction(b.body, "Refresh window saved");
  };

  if (!list) {
    return <NeedsService to="learn from websites" />;
  }
  const cfg = list.config;
  return (
    <section aria-label="Learned sites" className="stack" style={{ gap: 8 }}>
      <h4>Learned sites</h4>
      <div className="row" style={{ gap: 16, flexWrap: "wrap", alignItems: "center" }}>
        <Switch checked={cfg.enabled} disabled={busy} onChange={(on) => void setSettings({ enabled: on })} label="Site learning on" />
        <span>Site learning {cfg.enabled ? "on" : "off"}</span>
        <Switch checked={cfg.auto_refresh} disabled={busy || !cfg.enabled} onChange={(a) => void setSettings({ auto_refresh: a })} label="Refresh learned sites in the background" />
        <span className="small muted">{`Refresh every ${cfg.refresh_days} days`}</span>
        <Badge tone="neutral">{`${list.usage.pages} pages read this hour`}</Badge>
      </div>
      {!cfg.enabled ? (
        <Callout tone="info">
          Off: no site is read. When on, NEXUS reads the sites you ask for slowly (one page every few seconds per site), obeys robots.txt,
          never reads private network addresses, and reads a site again at most once per refresh window. Turning it on asks you first.
        </Callout>
      ) : (
        <>
          <div className="grid cols-2">
            <Field label="Site to learn" htmlFor="sl-url" hint="Any page of the site; its folder is learned (a GitHub link learns the repository)">
              <Input id="sl-url" placeholder="https://docs.example.org/guide/" value={url} onChange={(e) => { setUrl(e.target.value); setCheck(null); }} />
            </Field>
            <Field label="Into database" htmlFor="sl-db">
              <Select id="sl-db" value={db} onChange={(e) => setDb(e.target.value)} options={databases.length ? databases.map((n) => ({ value: n, label: n })) : [{ value: "", label: "Create a database above first" }]} />
            </Field>
          </div>
          <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "center" }}>
            <Switch checked={wholeHost} onChange={setWholeHost} label="Learn the whole host" />
            <span className="small muted">Whole host instead of the link's folder</span>
            <Switch checked={renderJs} onChange={setRenderJs} label="Render JavaScript" />
            <span className="small muted">For sites that build their pages in the browser; needs the operator's opt-in and the render helper</span>
            <NumberInput aria-label="Refresh window in days for this site" placeholder={`${cfg.refresh_days} days`} style={{ width: 110 }} value={days} onChange={(e) => setDays(e.target.value)} min={1} step={1} choices={numberChoices([1,7,30,90], "days")} />
            <Button size="sm" icon="search" onClick={() => void checkLink()}>Check</Button>
            <Button size="sm" variant="primary" icon="globe" disabled={!url.trim() || !db || (check !== null && check.refused !== null)} onClick={() => void learn()}>Learn this site</Button>
          </div>
          {check ? (
            check.refused ? (
              <Callout tone="danger">{`This link cannot be learned (${check.refused}).`}</Callout>
            ) : (
              <Callout tone={check.site_id ? "ok" : "info"}>
                {check.site_id
                  ? `Already known: ${statusLabel(check.status ?? "").label.toLowerCase()}; next refresh ${relTime(check.next_refresh_at)}. Asking again inside the window changes nothing.`
                  : `Would learn ${check.scope ?? ""} into ${check.category ?? ""}. Nothing has been read yet.`}
              </Callout>
            )
          ) : null}
          {list.sites.length ? (
            <ul className="stack" style={{ listStyle: "none", padding: 0, margin: 0, gap: 6 }} aria-label="Sites">
              {list.sites.map((s) => {
                const st = statusLabel(s.status);
                const pct = s.status === "crawling" ? Math.min(100, Math.round((100 * s.pages_learned) / Math.max(1, Math.min(s.max_pages, s.pages_learned + s.queued)))) : 100;
                return (
                  <li key={s.id} className="stack" style={{ gap: 4 }}>
                    <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <Badge tone={st.tone}>{st.label}</Badge>
                      <span className="small" style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={s.scope}>{s.scope}</span>
                      <span className="small muted">{`${s.pages_learned} pages → ${s.catdb}`}</span>
                      {s.origin ? <Badge tone="accent">shared by a peer</Badge> : null}
                      <span className="small muted">{s.status === "crawling" ? `${s.queued} queued` : `next ${relTime(s.next_refresh_at)}`}</span>
                      <Button size="sm" variant="ghost" icon={open === s.id ? "chevronUp" : "chevronDown"} label={`Details of site ${s.id}`} onClick={() => void show(s.id)} />
                    </div>
                    {s.status === "crawling" ? <progress max={100} value={pct} aria-label={`Progress of site ${s.id}`} style={{ width: "100%" }} /> : null}
                    {open === s.id ? (
                      <div className="stack" style={{ gap: 6, paddingLeft: 12 }}>
                        <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                          <span className="small muted">{`Category ${s.category} · asked by ${s.requested_by} · crawl ${s.generation}${s.last_error ? ` · last error ${s.last_error}` : ""}`}</span>
                          <NumberInput aria-label={`Refresh window of site ${s.id}`} placeholder={`${s.refresh_days} days`} style={{ width: 100 }} value={siteDays} onChange={(e) => setSiteDays(e.target.value)} min={1} step={1} choices={numberChoices([1,7,30,90], "days")} />
                          <Button size="sm" onClick={() => void saveSiteRefresh(s)}>Save window</Button>
                          {s.status === "paused" ? (
                            <Button size="sm" icon="play" onClick={() => void siteAction({ op: "resume", site_id: s.id }, "Resumed")}>Resume</Button>
                          ) : s.status === "crawling" ? (
                            <Button size="sm" icon="pause" onClick={() => void siteAction({ op: "pause", site_id: s.id }, "Paused")}>Pause</Button>
                          ) : null}
                          <Button size="sm" variant="ghost" icon="trash" onClick={() => {
                              // SECURITY: deleting a site and its passages cannot be undone: ask first (SL-PC-7, ASVS V4.3).
                              if (!window.confirm(forgetSiteQuestion(s))) return;
                              void siteAction({ op: "forget", site_id: s.id, forget_passages: true }, "Site and its passages forgotten");
                            }}>Forget site and what it taught</Button>
                        </div>
                        {changes.length ? (
                          <ul className="small" style={{ margin: 0 }} aria-label={`Changes of site ${s.id}`}>
                            {changes.slice(0, 20).map((c) => <li key={`${c.generation}-${c.url}-${c.kind}`}>{`crawl ${c.generation}: ${c.kind} — ${c.title || c.url}`}</li>)}
                          </ul>
                        ) : null}
                        {pages.length ? (
                          <ul className="small" style={{ margin: 0 }} aria-label={`Pages of site ${s.id}`}>
                            {pages.map((p) => <li key={p.url} title={p.url}>{`${p.title || p.url} — read ${relTime(p.fetched_at)} (HTTP ${p.http_status})`}</li>)}
                          </ul>
                        ) : <span className="small muted">No pages yet.</span>}
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          ) : <span className="small muted">No site learned yet.</span>}
        </>
      )}
    </section>
  );
}
