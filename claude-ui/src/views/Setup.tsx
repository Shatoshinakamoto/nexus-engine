/**
 * File: claude-ui/src/views/Setup.tsx
 * Purpose: The first-run wizard (plan section 5.5): Welcome, Import (NEXUS Studio or the other NEXUS Desktop
 *          app, shown only when one of their settings files exists), Find NEXUS, Ollama, Models, Privacy and Done.
 *          It replaces the app frame while `setupDone` is false, and opens again from Home or Settings › Advanced.
 *          Import comes second, before the steps it affects: the shell builds its preview from the saved settings,
 *          and the later steps then show (and let the person change) what was imported.
 * Inputs: the saved settings (store), `bridge.setup.*` (program search and checks, import previews, Ollama),
 *         `bridge.models.pull` and its progress events, `bridge.services.*`, `bridge.config.set`.
 * Outputs: one `config.set` on Finish (the draft with `setupDone: true`) or on Skip (only `setupDone: true`); the
 *          services that start with the app are then started, and optionally a first chat opens.
 * Security:
 *  - Nothing is saved before Finish; Skip saves only `setupDone`; closing a reopened wizard saves nothing. The
 *    draft is checked with the same validator as every save, and the shell validates it again and confirms
 *    program, argument and engine-state changes in a native dialog (CWE-20, NIST CM-5).
 *  - Program paths come only from the shell's search (bundled copy, a named checkout's target/release, absolute
 *    PATH folders). A program runs (`--version`) only after the shell's native confirmation names its exact path,
 *    and only a program that answered as the expected NEXUS program can be chosen (CWE-78, CWE-345, CWE-427).
 *  - Import previews are built by the shell, which reads the source file once and never writes it back; Studio's
 *    security-relevant keys are never imported (plan section 5.6). Keeping Studio's engine state file is opt-in,
 *    off by default, and confirmed when saving (CWE-73).
 *  - Model downloads go through the shell's confirmation, which shows the download size.
 *  - Everything from files, programs and Ollama is rendered as text, never as HTML (CWE-79).
 *  - Until setup is finished or skipped the shells start no service by themselves, so the person sees which
 *    programs will run before any of them does (CWE-829).
 * Dependencies: React, the shared component kit, shared/config (validateConfig), shared/config-diff
 *               (configChanges), shared/setup (names, the suggested model and its size), shared/canonical.
 */

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Bridge, DesktopConfig, ImportItem, ImportPreview, ImportSource, OllamaInfo, ServiceStatus, SetupFindResult } from "../bridge/types";
import { Icon } from "../components/Icon";
import { Badge, Button, Callout, Card, Dialog, Meter, SettingRow, Skeleton, Switch } from "../components/ui";
import { FolderInput } from "../components/pickers";
import { Toasts } from "../layout/Shell";
import { useBridge } from "../lib/bridge-context";
import { newConversation } from "../lib/chat";
import { CATALOG_SEARCH_SENDS } from "../lib/hubModels";
import { getState, navigate, setState, toast, useApp } from "../lib/store";
import { canonicalJson } from "../shared/canonical";
import { validateConfig, type ValidateResult } from "../shared/config";
import { configChanges, type ConfigChange } from "../shared/config-diff";
import { lockEnvironment, usedExtras } from "../shared/extras";
import { PROGRAM_NAMES, SETUP_SERVICES, SUGGESTED_MODEL, approxSize, downloadBytes, type SetupService } from "../shared/setup";
import { currentDisplayMode, hasSavedLayout, setDisplayMode, type DisplayMode } from "../lib/layoutPrefs";

/* ------------------------------------------------------------------ pure helpers (unit-tested) */

export type StepId = "welcome" | "import" | "programs" | "ollama" | "models" | "privacy" | "done";

/** Title and one-line purpose of each step, as the step list and the headings show them. */
export const STEP_COPY: Readonly<Record<StepId, { label: string; title: string; text: string }>> = {
  welcome: { label: "Welcome", title: "Welcome to NEXUS Desktop", text: "A few short steps to connect the NEXUS services on this computer. You can skip any of them." },
  import: { label: "Import", title: "Bring your settings over", text: "Settings from another NEXUS app were found on this computer. See what would come over before you choose." },
  programs: { label: "Find NEXUS", title: "Find the NEXUS programs", text: "NEXUS Desktop runs nexus-proxy, and nexus-runtime if you want it. Choose which copy to use." },
  ollama: { label: "Ollama", title: "Connect Ollama", text: "Ollama runs the models. NEXUS Desktop looks for it on this computer only." },
  models: { label: "Models", title: "Choose a model", text: "The model new chats use. You can change it any time in Settings › Chat." },
  privacy: { label: "Privacy", title: "Decide what may leave this computer", text: "Each switch starts in the private position. Nothing here is sent anywhere until you turn it on." },
  done: { label: "Done", title: "Check and finish", text: "Nothing is saved until you finish. Changes marked Asks you are confirmed in a system dialog first." },
};

/** The wizard's steps in order; Import is left out when there is nothing to import. */
export function wizardSteps(hasImports: boolean): StepId[] {
  return hasImports ? ["welcome", "import", "programs", "ollama", "models", "privacy", "done"] : ["welcome", "programs", "ollama", "models", "privacy", "done"];
}

/** What Finish saves: the draft with setup marked as done, checked like every save (CWE-20). */
export function finishedConfig(draft: DesktopConfig): ValidateResult {
  return validateConfig({ ...draft, setupDone: true });
}

/** The changes Finish shows and saves, without the "setup finished" line every finish has. */
export function wizardChanges(saved: DesktopConfig, finished: DesktopConfig): ConfigChange[] {
  return configChanges(saved, finished).filter((c) => c.path !== "setupDone");
}

export type ManagedId = "proxy" | "runtime" | "gateway";
const MANAGED: readonly ManagedId[] = ["proxy", "runtime", "gateway"];
export const SERVICE_NAME: Readonly<Record<ManagedId, string>> = { proxy: "NEXUS Proxy", runtime: "NEXUS Runtime", gateway: "MCP Gateway" };

/** The settings a service's launch plan reads (shared/launch.ts), so a running copy restarts only when one changed. */
function launchInputs(c: DesktopConfig, id: ManagedId): unknown {
  if (id === "proxy") return { svc: c.services.proxy, engine: c.engineStatePath, ollama: c.services.ollama.port, mock: c.mockUpstream, gateway: [c.services.gateway.enabled, c.services.gateway.port], policies: c.mcp.toolPolicies, approvals: c.mcp.approvalTools, extras: usedExtras(c.extras, id), lock: lockEnvironment(c.extras) };
  if (id === "runtime") return { svc: c.services.runtime, models: c.modelRoots[0] ?? null, extras: usedExtras(c.extras, id), lock: lockEnvironment(c.extras) };
  return { svc: c.services.gateway, mcp: c.mcp };
}

/** True when saving `next` over `prev` changes how service `id` is started. */
export function launchChanged(prev: DesktopConfig, next: DesktopConfig, id: ManagedId): boolean {
  return canonicalJson(launchInputs(prev, id)) !== canonicalJson(launchInputs(next, id));
}

/**
 * What to do with each service once the wizard has saved: services that start with the app are started when they
 * are not running, and restarted when they run with settings that just changed. Services started elsewhere
 * (external) and services that are already changing state are left alone.
 */
export function servicesToStart(prev: DesktopConfig, next: DesktopConfig, statuses: readonly ServiceStatus[]): { id: ManagedId; action: "start" | "restart" }[] {
  const out: { id: ManagedId; action: "start" | "restart" }[] = [];
  for (const id of MANAGED) {
    const svc = next.services[id];
    if (!svc.enabled || !svc.autoStart) continue;
    const state = statuses.find((s) => s.id === id)?.state ?? "stopped";
    if (state === "stopped" || state === "crashed" || state === "unavailable") out.push({ id, action: "start" });
    else if ((state === "running" || state === "unhealthy") && launchChanged(prev, next, id)) out.push({ id, action: "restart" });
  }
  return out;
}

/**
 * After Settings saves: the services that are running with settings that just changed, so the change takes effect
 * now instead of at the next start (friction F7: turning off demo replies left the proxy answering with demos).
 * Stopped services are left alone; they pick the new settings up when they start.
 */
export function servicesToRestart(prev: DesktopConfig, next: DesktopConfig, statuses: readonly ServiceStatus[]): ManagedId[] {
  return MANAGED.filter((id) => {
    const state = statuses.find((s) => s.id === id)?.state;
    return (state === "running" || state === "unhealthy") && launchChanged(prev, next, id);
  });
}

/** True when `name` is the suggested model (a bare name counts as `:latest`). */
function sameModel(a: string, b: string): boolean {
  const bare = (n: string) => (n.endsWith(":latest") ? n.slice(0, -":latest".length) : n);
  return bare(a) === bare(b);
}

/**
 * The default chat model to preselect: the current one when Ollama has it, else the suggested model, else the
 * first model that is not an embedding model; "" when there is none.
 */
export function pickDefaultModel(models: readonly { name: string }[], current: string): string {
  if (current !== "" && models.some((m) => m.name === current)) return current;
  const suggested = models.find((m) => sameModel(m.name, SUGGESTED_MODEL));
  if (suggested) return suggested.name;
  return models.find((m) => !/embed/i.test(m.name))?.name ?? "";
}

/** Import preview lines grouped by what happens to them, in the order the step shows them. */
export function groupImportItems(items: readonly ImportItem[]): { offer: ImportItem[]; imported: ImportItem[]; skipped: ImportItem[]; left: ImportItem[] } {
  return {
    offer: items.filter((i) => i.status === "offer"),
    imported: items.filter((i) => i.status === "imported"),
    skipped: items.filter((i) => i.status === "skipped"),
    left: items.filter((i) => i.status === "not-imported"),
  };
}

/** The settings an import produces in the wizard: the preview's, plus Studio's engine state file only if kept. */
export function applyImport(preview: Extract<ImportPreview, { ok: true }>, keepEngineState: boolean): DesktopConfig {
  const next = structuredClone(preview.config);
  if (keepEngineState && preview.engineState !== null) next.engineStatePath = preview.engineState;
  return next;
}

/* ------------------------------------------------------------------ small parts */

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

type FindState = { result: SetupFindResult | null; error: string | null; busy: boolean };
type OllamaState = { status: "idle" | "loading" | "ready"; info: OllamaInfo | null; error: string | null };
type CheckState = { busy: boolean; version?: string; error?: string };
type PreviewState = { busy: boolean; preview: ImportPreview | null };

const SOURCE_LABEL: Record<"bundled" | "checkout" | "path", string> = { bundled: "Bundled with the app", checkout: "In your checkout", path: "On your PATH" };

/** Starts or restarts the services that start with the app, after a save; failures become toasts. */
async function startServices(bridge: Bridge, prev: DesktopConfig, next: DesktopConfig): Promise<void> {
  for (const { id, action } of servicesToStart(prev, next, getState().services)) {
    try {
      const s = action === "start" ? await bridge.services.start(id) : await bridge.services.restart(id);
      if (s.lastError && s.state !== "running" && s.state !== "starting") toast("danger", `${SERVICE_NAME[id]} did not start`, s.lastError);
    } catch (e) {
      toast("danger", `${SERVICE_NAME[id]} did not start`, msg(e));
    }
  }
}

function ItemList({ items }: { items: ImportItem[] }) {
  return (
    <ul className="import-items">
      {items.map((i) => (
        <li key={`${i.key}:${i.detail}`}>
          <span className="mono small truncate" title={i.key}>
            {i.key}
          </span>
          <span className="small">{i.detail}</span>
        </li>
      ))}
    </ul>
  );
}

/* ------------------------------------------------------------------ steps */

/** The three experience levels as the wizard offers them; the choice is applied when setup finishes. */
const LEVELS: { value: DisplayMode; title: string; text: string }[] = [
  { value: "simple", title: "Simple", text: "The everyday screens: chat, models, tools and help. Best to start with." },
  { value: "power", title: "Power", text: "Adds workflows, memory, making media and runtime controls." },
  { value: "advanced", title: "Developer", text: "Every screen, including the API, routers, swarm and research." },
];

function WelcomeStep({ rerun, find, level, setLevel }: { rerun: boolean; find: FindState; level: DisplayMode; setLevel: (v: DisplayMode) => void }) {
  const points: { icon: "zap" | "shield" | "lock"; title: string; text: string }[] = [
    { icon: "zap", title: "Runs NEXUS for you", text: "Starts, watches and stops the proxy and runtime, and shows what they save." },
    { icon: "shield", title: "Stays on this computer", text: "Nothing leaves this computer unless you turn it on. Services only listen on 127.0.0.1." },
    { icon: "lock", title: "Asks before it acts", text: "Running a program, changing what starts, or downloading a model asks you first." },
  ];
  return (
    <div className="stack">
      <div className="wizard-hero">
        {points.map((p) => (
          <Card key={p.title} flat>
            <div className="stack" style={{ gap: 6 }}>
              <span className="service-icon" aria-hidden="true">
                <Icon name={p.icon} />
              </span>
              <strong>{p.title}</strong>
              <span className="small muted">{p.text}</span>
            </div>
          </Card>
        ))}
      </div>
      <div className="stack" style={{ gap: 8 }}>
        <strong id="setup-level">How much do you want to see?</strong>
        <div className="grid cols-3" role="group" aria-labelledby="setup-level">
          {LEVELS.map((l) => (
            <button key={l.value} type="button" className={`card flat select-card${level === l.value ? " selected" : ""}`} aria-pressed={level === l.value} onClick={() => setLevel(l.value)}>
              <strong>{l.title}</strong>
              <div className="small muted">{l.text}</div>
            </button>
          ))}
        </div>
        <span className="small muted">Nothing is taken away: search finds every screen, and the switch in the top bar changes this at any time.</span>
      </div>
      {rerun ? <Callout tone="info">You are running setup again. Your settings change only if you finish it.</Callout> : null}
      {find.busy && !find.result ? (
        <div className="small muted" role="status">
          Looking at this computer…
        </div>
      ) : find.error && !find.result ? (
        <Callout tone="warn" title="Could not look for the NEXUS programs.">
          {find.error} You can still go on and set them later in Settings › Services.
        </Callout>
      ) : null}
    </div>
  );
}

function ImportStep(props: {
  find: SetupFindResult;
  previews: Partial<Record<ImportSource, PreviewState>>;
  open: ImportSource | null;
  onOpen: (s: ImportSource) => void;
  keepEngine: boolean;
  setKeepEngine: (v: boolean) => void;
  importedFrom: ImportSource | null;
  laterChoices: boolean;
}) {
  const { find, previews, open, onOpen, keepEngine, setKeepEngine, importedFrom, laterChoices } = props;
  const sources: { id: ImportSource; title: string; path: string }[] = [];
  if (find.imports.studio) sources.push({ id: "studio", title: "NEXUS Studio", path: find.imports.studio });
  if (find.imports.other) sources.push({ id: "other", title: find.imports.other.app, path: find.imports.other.path });
  const state = open ? previews[open] : undefined;
  const preview = state?.preview ?? null;
  return (
    <div className="stack">
      <div className="grid cols-2" role="group" aria-label="Settings to import">
        {sources.map((s) => (
          <button key={s.id} type="button" className={`card flat select-card${open === s.id ? " selected" : ""}`} aria-pressed={open === s.id} onClick={() => onOpen(s.id)}>
            <div className="row">
              <strong>{s.title}</strong>
              {importedFrom === s.id ? <Badge tone="ok" icon="check">Chosen</Badge> : null}
            </div>
            <div className="mono small muted" style={{ overflowWrap: "anywhere" }}>
              {s.path}
            </div>
          </button>
        ))}
      </div>
      {open === null ? <p className="small muted">Choose one to see what would come over. Nothing is read until you do, and the file is never changed.</p> : null}
      {state?.busy ? <Skeleton lines={4} /> : null}
      {preview && !preview.ok ? (
        <Callout tone="warn" title="These settings cannot be imported.">
          {preview.error}
        </Callout>
      ) : null}
      {preview && preview.ok ? <ImportPreviewView preview={preview} keepEngine={keepEngine} setKeepEngine={setKeepEngine} /> : null}
      {laterChoices && preview?.ok ? <Callout tone="info">Using these settings replaces the choices you made in the later steps; you can make them again.</Callout> : null}
    </div>
  );
}

function ImportPreviewView({ preview, keepEngine, setKeepEngine }: { preview: Extract<ImportPreview, { ok: true }>; keepEngine: boolean; setKeepEngine: (v: boolean) => void }) {
  const g = groupImportItems(preview.items);
  return (
    <Card title="What would come over" subtitle={<span className="mono small">{preview.path}</span>}>
      <div className="stack">
        {preview.engineState !== null ? (
          <SettingRow
            title="Keep using your existing engine state"
            description={
              <>
                The proxy keeps its memories, tool cards and artifacts in <span className="mono">{preview.engineState}</span>. Off: this app starts with its own, empty file. You confirm this when you finish.
              </>
            }
          >
            <Switch label="Keep using your existing engine state" checked={keepEngine} onChange={setKeepEngine} />
          </SettingRow>
        ) : null}
        {g.imported.length ? (
          <details className="import-group" open>
            <summary>Comes over ({g.imported.length})</summary>
            <ItemList items={g.imported} />
          </details>
        ) : (
          <p className="small muted">No setting would change.</p>
        )}
        {g.skipped.length ? (
          <details className="import-group" open>
            <summary>Skipped, with the reason ({g.skipped.length})</summary>
            <ItemList items={g.skipped} />
          </details>
        ) : null}
        {g.left.length ? (
          <details className="import-group">
            <summary>Left out on purpose ({g.left.length})</summary>
            <ItemList items={g.left} />
          </details>
        ) : null}
      </div>
    </Card>
  );
}

function ProgramsStep(props: {
  find: FindState;
  draft: DesktopConfig;
  saved: DesktopConfig;
  checks: Record<string, CheckState>;
  onCheck: (service: SetupService, path: string) => void;
  onKeep: (service: SetupService) => void;
  onLook: (checkout: string | null) => void;
}) {
  const { find, draft, saved, checks, onCheck, onKeep, onLook } = props;
  const [checkout, setCheckout] = useState(find.result?.checkout?.path ?? "");
  const r = find.result;
  return (
    <div className="stack">
      {SETUP_SERVICES.map((service) => {
        const found = r?.programs.filter((p) => p.service === service) ?? [];
        const current = draft.services[service].binary;
        const changed = current !== saved.services[service].binary;
        return (
          <Card
            key={service}
            title={
              <>
                {SERVICE_NAME[service]} {service === "runtime" ? <Badge tone="warn">Experimental</Badge> : null}
              </>
            }
            subtitle={
              <>
                Will use <span className="mono">{current}</span>
                {/[\\/]/.test(current) ? null : " (looked up on your PATH when it starts)"}
              </>
            }
            actions={
              changed ? (
                <Button size="sm" variant="ghost" onClick={() => onKeep(service)}>
                  Keep {saved.services[service].binary}
                </Button>
              ) : null
            }
          >
            {find.busy && !r ? (
              <Skeleton lines={2} />
            ) : found.length === 0 ? (
              <p className="small muted">
                No copy of {PROGRAM_NAMES[service]} was found{r?.checkout ? " in that folder or" : ""} on your PATH. Build it with{" "}
                <span className="mono">cargo build --release -p {PROGRAM_NAMES[service]}</span> in your NEXUS checkout and name that folder below, or set it later in Settings › Services.
              </p>
            ) : (
              <ul className="unstyled stack" style={{ gap: 6 }}>
                {found.map((p) => {
                  const c = checks[`${service}\n${p.path}`];
                  const chosen = current === p.path;
                  return (
                    <li key={p.path} className={`program-row${chosen ? " selected" : ""}`}>
                      <div className="path">
                        <div className="mono small">{p.path}</div>
                        <div className="small muted">
                          {SOURCE_LABEL[p.source]}
                          {c?.version ? ` · ${PROGRAM_NAMES[service]} ${c.version}` : ""}
                        </div>
                        {c?.error ? (
                          <div className="small" style={{ color: "var(--danger)" }}>
                            {c.error}
                          </div>
                        ) : null}
                      </div>
                      {chosen ? (
                        <Badge tone="ok" icon="check">
                          Chosen
                        </Badge>
                      ) : (
                        <Button size="sm" busy={c?.busy} onClick={() => onCheck(service, p.path)} title={p.source === "bundled" ? "Checks its version" : "Asks you, then checks its version"}>
                          Check and use
                        </Button>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </Card>
        );
      })}
      <Card title="Built NEXUS yourself?" subtitle="Name the folder of your NEXUS checkout to look in its target/release folder.">
        <div className="stack">
          {r?.suggestedCheckout ? (
            // SECURITY: a suggestion only. The folder is searched after this click, and each program still needs the
            // native confirmation before it runs (CWE-426).
            <Callout title="This app was built in a NEXUS checkout.">
              An engine was built in <span className="mono">{r.suggestedCheckout}</span>. Look there only if this is your own folder.{" "}
              <Button
                size="sm"
                icon="search"
                busy={find.busy}
                onClick={() => {
                  setCheckout(r.suggestedCheckout ?? "");
                  onLook(r.suggestedCheckout);
                }}
              >
                Look there
              </Button>
            </Callout>
          ) : null}
          <div className="row">
            <FolderInput aria-label="NEXUS checkout folder" placeholder="~/src/nexus-engine" value={checkout} maxLength={1024} onChange={setCheckout} onKeyDown={(e) => e.key === "Enter" && onLook(checkout.trim() || null)} style={{ flex: 1 }} />
            <Button icon="search" busy={find.busy} onClick={() => onLook(checkout.trim() || null)}>
              Look again
            </Button>
          </div>
          {r?.checkout && !r.checkout.exists ? <Callout tone="warn">That folder was not found: {r.checkout.path}</Callout> : null}
          {find.error && r ? <Callout tone="warn">{find.error}</Callout> : null}
          {r && r.skippedPathEntries > 0 ? (
            <p className="small muted">
              {r.skippedPathEntries} PATH {r.skippedPathEntries === 1 ? "entry was" : "entries were"} not searched because {r.skippedPathEntries === 1 ? "it is" : "they are"} relative, empty, on a network share or repeated. Programs there are never offered.
            </p>
          ) : null}
          <p className="small muted">A program runs only after you confirm its exact path in a system dialog, and only to print its version. A copy bundled with the app is checked without asking.</p>
        </div>
      </Card>
    </div>
  );
}

function OllamaStep({ ollama, onCheck, draft, saved, onReplies }: { ollama: OllamaState; onCheck: () => void; draft: DesktopConfig; saved: DesktopConfig; onReplies: (mock: boolean) => void }) {
  const bridge = useBridge();
  const info = ollama.info;
  return (
    <div className="stack">
      <Card
        title="Ollama on this computer"
        actions={
          <Button size="sm" icon="refresh" busy={ollama.status === "loading"} onClick={onCheck}>
            Check again
          </Button>
        }
      >
        {ollama.status === "loading" && !info ? (
          <Skeleton lines={2} />
        ) : ollama.error ? (
          <Callout tone="warn">{ollama.error}</Callout>
        ) : info?.running ? (
          <Callout tone="ok" title={`Ollama ${info.version ?? ""} is running on port ${info.port}.`.replace("  ", " ")}>
            {info.models.length === 0 ? "It has no models yet; the next step can download one." : `${info.models.length} model${info.models.length === 1 ? "" : "s"} installed.`}
          </Callout>
        ) : info ? (
          <div className="stack">
            <Callout tone="warn">{info.error ?? `Ollama is not running on port ${info.port}.`}</Callout>
            <div className="row">
              <Button icon="external" onClick={() => void bridge.app.openExternal("https://ollama.com/download")}>
                Get Ollama
              </Button>
              <span className="small muted">Install or start it, then check again. Or use demo replies below.</span>
            </div>
          </div>
        ) : null}
        {draft.services.ollama.port !== saved.services.ollama.port ? (
          <p className="small muted">
            Checked on port {saved.services.ollama.port}, the port saved now. Your imported settings use port {draft.services.ollama.port}, which NEXUS uses once you finish.
          </p>
        ) : null}
      </Card>
      <Card title="Where replies come from">
        {/* A radio group of labelled radios; a role on a <ul> would strip its list semantics (WCAG 1.3.1). */}
        <div className="choice-list" role="radiogroup" aria-label="Where replies come from">
          <label className={`choice${!draft.mockUpstream ? " selected" : ""}`}>
            <input type="radio" name="replies" checked={!draft.mockUpstream} onChange={() => onReplies(false)} />
            <span>
              <strong>Your Ollama models</strong>
              <span className="small muted" style={{ display: "block" }}>
                The proxy sends chats to Ollama on this computer.
              </span>
            </span>
          </label>
          <label className={`choice${draft.mockUpstream ? " selected" : ""}`}>
            <input type="radio" name="replies" checked={draft.mockUpstream} onChange={() => onReplies(true)} />
            <span>
              <strong>
                Demo replies <Badge tone="warn">Simulated</Badge>
              </strong>
              <span className="small muted" style={{ display: "block" }}>
                Labelled sample replies, no model needed. Good for a first look; turn it off in Settings › Services.
              </span>
            </span>
          </label>
        </div>
      </Card>
    </div>
  );
}

function ModelsStep(props: { ollama: OllamaState; onCheck: () => void; draft: DesktopConfig; onModel: (name: string) => void; pullId: string | null; onPull: () => void; pulling: boolean; offlineBlocked: boolean }) {
  const { ollama, onCheck, draft, onModel, pullId, onPull, pulling, offlineBlocked } = props;
  const progress = useApp((s) => (pullId ? s.pulls[pullId] : undefined));
  const info = ollama.info;
  const models = info?.running ? info.models : [];
  const hasSuggested = models.some((m) => sameModel(m.name, SUGGESTED_MODEL));
  const size = downloadBytes(SUGGESTED_MODEL);
  if (ollama.status === "loading" && !info) return <Skeleton lines={4} />;
  return (
    <div className="stack">
      {!info?.running ? (
        <Callout tone="info" title="Models come from Ollama, which is not running.">
          {draft.mockUpstream ? "Demo replies need no model, so you can go on. " : ""}You can download models later in Models, or start Ollama and{" "}
          <button type="button" className="link-button" onClick={onCheck}>
            check again
          </button>
          .
        </Callout>
      ) : null}
      {models.length > 0 ? (
        <Card title="Default model for new chats">
          <div className="choice-list" role="radiogroup" aria-label="Default model for new chats">
            {models.map((m) => (
              <label key={m.name} className={`choice${draft.chat.defaultModel === m.name ? " selected" : ""}`}>
                <input type="radio" name="default-model" checked={draft.chat.defaultModel === m.name} onChange={() => onModel(m.name)} />
                <span className="mono" style={{ flex: 1 }}>
                  {m.name}
                </span>
                {m.sizeBytes !== null ? <span className="small muted num">{approxSize(m.sizeBytes)}</span> : null}
                {/embed/i.test(m.name) ? <Badge>Embeddings</Badge> : null}
              </label>
            ))}
            <label className={`choice${draft.chat.defaultModel === "" ? " selected" : ""}`}>
              <input type="radio" name="default-model" checked={draft.chat.defaultModel === ""} onChange={() => onModel("")} />
              <span>Ask each time</span>
            </label>
          </div>
        </Card>
      ) : null}
      {/* The card stays while this wizard tracks a download, so "Downloaded." is still shown after the list is read again. */}
      {info?.running && (!hasSuggested || progress !== undefined) ? (
        <Card title={`Download ${SUGGESTED_MODEL}`} subtitle={`A small, quick model that can use tools${size !== null ? `: about ${approxSize(size)}` : ""}. Ollama downloads it from its own library after you confirm.`}>
          {progress ? (
            <div className="stack">
              <div className="stack" role="status" aria-live="polite">
                <Meter value={progress.completed ?? 0} max={progress.total ?? 1} label={`Download of ${progress.model}`} />
                <span className="small muted">
                  {progress.error ? `Failed: ${progress.error}` : progress.done ? "Downloaded." : `${progress.status}${progress.total ? ` · ${approxSize(progress.completed ?? 0)} of ${approxSize(progress.total)}` : ""}`}
                </span>
              </div>
              {/* A failed download can be tried again; the new attempt asks for confirmation again in the shell. */}
              {progress.error ? (
                <div className="row">
                  <Button size="sm" icon="refresh" busy={pulling} onClick={onPull}>
                    Try again
                  </Button>
                </div>
              ) : null}
            </div>
          ) : (
            <Button icon="download" busy={pulling} onClick={onPull}>
              Download {SUGGESTED_MODEL}
            </Button>
          )}
          {/* Offline Mode starts on, so the first download is refused. Say why and where to change it, instead of a dead end (friction F1 of the W6 desktop run); the safeguard itself is not switched off here. */}
          {offlineBlocked ? (
            <Callout tone="warn" title="Offline Mode is on, so nothing was downloaded.">
              That is the private default. You can go on without a model and download one later: after setup, open Models and turn Offline Mode off with the switch at the top, then choose Get models.
            </Callout>
          ) : null}
        </Card>
      ) : null}
    </div>
  );
}

function PrivacyStep({ draft, update }: { draft: DesktopConfig; update: (fn: (c: DesktopConfig) => DesktopConfig) => void }) {
  const privacy = (patch: Partial<DesktopConfig["privacy"]>) => update((c) => ({ ...c, privacy: { ...c.privacy, ...patch } }));
  return (
    <div className="stack">
      <Card title="What may leave this computer">
        <SettingRow title="Search model catalogs" description={CATALOG_SEARCH_SENDS}>
          <Switch label="Search model catalogs" checked={draft.privacy.allowCatalogSearch} onChange={(v) => privacy({ allowCatalogSearch: v })} />
        </SettingRow>
        <SettingRow title="Check for updates" description="Only when you press Check now in Settings, asks the update feed for the newest release. Sends the app version and nothing about you. Nothing is downloaded until you confirm.">
          <Switch label="Check for updates" checked={draft.privacy.allowUpdateChecks} onChange={(v) => privacy({ allowUpdateChecks: v })} />
        </SettingRow>
      </Card>
      <Card title="On this computer">
        <SettingRow title="Keep chat history" description="Saved encrypted on this computer. When off, chats are forgotten when you close the app.">
          <Switch label="Keep chat history" checked={draft.chat.keepHistory} onChange={(v) => update((c) => ({ ...c, chat: { ...c.chat, keepHistory: v } }))} />
        </SettingRow>
        <p className="small muted">No usage statistics or crash reports are collected, and the app shows no notifications.</p>
      </Card>
    </div>
  );
}

function DoneStep(props: { draft: DesktopConfig; saved: DesktopConfig; update: (fn: (c: DesktopConfig) => DesktopConfig) => void; openChat: boolean; setOpenChat: (v: boolean) => void }) {
  const { draft, saved, update, openChat, setOpenChat } = props;
  const services = useApp((s) => s.services);
  const result = useMemo(() => finishedConfig(draft), [draft]);
  const changes = result.ok ? wizardChanges(saved, result.config) : [];
  const starts = result.ok ? servicesToStart(saved, result.config, services) : [];
  const proxy = draft.services.proxy;
  return (
    <div className="stack">
      <Card title="Your choices">
        {!result.ok ? (
          <Callout tone="danger" title="This will not save:">
            {result.error}
          </Callout>
        ) : changes.length === 0 ? (
          <p className="small muted">No setting changes. Finishing only marks setup as done.</p>
        ) : (
          <ul className="unstyled stack" style={{ gap: 6 }}>
            {changes.map((c, i) => (
              <li key={i} className="row">
                {c.sensitive ? (
                  <Badge tone="warn" icon="lock">
                    Asks you
                  </Badge>
                ) : (
                  <Badge>Change</Badge>
                )}
                <span className="small" style={{ overflowWrap: "anywhere" }}>
                  {c.label}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title="After you finish">
        <SettingRow title="Start NEXUS Proxy with the app" description={proxy.enabled ? "It starts as soon as you finish, and whenever NEXUS Desktop opens." : "The proxy is turned off in Settings › Services."}>
          <Switch label="Start NEXUS Proxy with the app" checked={proxy.enabled && proxy.autoStart} disabled={!proxy.enabled} onChange={(v) => update((c) => ({ ...c, services: { ...c.services, proxy: { ...c.services.proxy, autoStart: v } } }))} />
        </SettingRow>
        <SettingRow title="Open a chat" description="Opens a new chat with your default model when setup is done.">
          <Switch label="Open a chat when setup is done" checked={openChat} onChange={setOpenChat} />
        </SettingRow>
        {starts.length ? (
          <p className="small muted">
            {starts.map((s) => `${SERVICE_NAME[s.id]} ${s.action === "start" ? "starts" : "restarts to use your choices"}`).join(". ")}.
          </p>
        ) : null}
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ the wizard */

/**
 * The first-run wizard. Rendered by App in place of the app frame while the saved settings have `setupDone:
 * false`, or while the store's `setupOpen` flag is set (opened again from Home or Settings).
 * Precondition: the saved settings are loaded (App renders it only then).
 */
export default function SetupWizard() {
  const bridge = useBridge();
  const saved = useApp((s) => s.config) as DesktopConfig;
  const rerun = saved.setupDone;
  const [draft, setDraft] = useState<DesktopConfig>(() => structuredClone(saved));
  const update = (fn: (c: DesktopConfig) => DesktopConfig) => setDraft((d) => fn(d));
  // First run starts on Simple (roadmap UIX-10); someone who already chose, or runs setup again, keeps their level.
  const [level, setLevel] = useState<DisplayMode>(() => (rerun || hasSavedLayout() ? currentDisplayMode() : "simple"));
  const [step, setStep] = useState<StepId>("welcome");
  const [visited, setVisited] = useState<Set<StepId>>(() => new Set(["welcome"]));
  const [find, setFind] = useState<FindState>({ result: null, error: null, busy: true });
  const [checks, setChecks] = useState<Record<string, CheckState>>({});
  const [previews, setPreviews] = useState<Partial<Record<ImportSource, PreviewState>>>({});
  const [openSource, setOpenSource] = useState<ImportSource | null>(null);
  const [keepEngine, setKeepEngine] = useState(false);
  const [importedFrom, setImportedFrom] = useState<ImportSource | null>(null);
  const [ollama, setOllama] = useState<OllamaState>({ status: "idle", info: null, error: null });
  const repliesTouched = useRef(false);
  const modelTouched = useRef(false);
  const [pullId, setPullId] = useState<string | null>(null);
  const [pulling, setPulling] = useState(false);
  const [offlineBlocked, setOfflineBlocked] = useState(false);
  const [openChat, setOpenChat] = useState(true);
  const [saving, setSaving] = useState(false);
  const [leaveOpen, setLeaveOpen] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const progress = useApp((s) => (pullId ? s.pulls[pullId] : undefined));

  const hasImports = Boolean(find.result && (find.result.imports.studio || find.result.imports.other));
  const steps = wizardSteps(hasImports);
  const index = Math.max(0, steps.indexOf(step));
  const copy = STEP_COPY[step];

  const look = async (checkout: string | null) => {
    setFind((f) => ({ ...f, busy: true }));
    try {
      const r = await bridge.setup.find(checkout);
      setFind((f) => (r.ok ? { result: r, error: null, busy: false } : { ...f, error: r.error, busy: false }));
    } catch (e) {
      setFind((f) => ({ ...f, error: msg(e), busy: false }));
    }
  };

  const checkOllama = async () => {
    setOllama((o) => ({ ...o, status: "loading" }));
    try {
      const info = await bridge.setup.ollama();
      setOllama({ status: "ready", info, error: null });
      // Suggest the person's own models when Ollama has some, unless they already chose where replies come from.
      if (info.running && info.models.length > 0 && !repliesTouched.current) update((c) => ({ ...c, mockUpstream: false }));
      if (info.running && !modelTouched.current) update((c) => ({ ...c, chat: { ...c.chat, defaultModel: pickDefaultModel(info.models, c.chat.defaultModel) } }));
    } catch (e) {
      setOllama((o) => ({ ...o, status: "ready", error: msg(e) }));
    }
  };

  // The program search also reports which settings can be imported, so it runs as the wizard opens.
  useEffect(() => {
    void look(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Ollama is asked once, when its step (or the models step) is first shown.
  useEffect(() => {
    if ((step === "ollama" || step === "models") && ollama.status === "idle") void checkOllama();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step]);

  // A finished download is chosen as the default model and the list is read again.
  useEffect(() => {
    if (progress?.done && !progress.error) {
      modelTouched.current = true;
      update((c) => ({ ...c, chat: { ...c.chat, defaultModel: progress.model } }));
      void checkOllama();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [progress?.done]);

  // WCAG 2.4.3: each step moves focus to its heading, so a screen reader announces where the person is.
  useEffect(() => {
    heading.current?.focus();
  }, [step]);

  const go = (to: StepId) => {
    setStep(to);
    setVisited((v) => new Set(v).add(to));
  };

  const openImport = async (source: ImportSource) => {
    setOpenSource(source);
    if (previews[source]?.preview) return;
    setPreviews((p) => ({ ...p, [source]: { busy: true, preview: null } }));
    let preview: ImportPreview;
    try {
      preview = await bridge.setup.importPreview(source);
    } catch (e) {
      preview = { ok: false, error: msg(e) };
    }
    setPreviews((p) => ({ ...p, [source]: { busy: false, preview } }));
  };

  const checkProgram = async (service: SetupService, path: string) => {
    const key = `${service}\n${path}`;
    setChecks((c) => ({ ...c, [key]: { busy: true } }));
    try {
      const r = await bridge.setup.checkProgram(service, path);
      if (r.ok) {
        setChecks((c) => ({ ...c, [key]: { busy: false, version: r.version } }));
        update((c) => ({ ...c, services: { ...c.services, [service]: { ...c.services[service], binary: path } } }));
      } else setChecks((c) => ({ ...c, [key]: { busy: false, error: r.declined ? "You said no, so nothing was run." : r.error } }));
    } catch (e) {
      setChecks((c) => ({ ...c, [key]: { busy: false, error: msg(e) } }));
    }
  };

  const pull = async () => {
    setPulling(true);
    try {
      setOfflineBlocked(false);
      const r = await bridge.models.pull(SUGGESTED_MODEL);
      if (r.ok) setPullId(r.pullId);
      else if (r.declined) toast("info", "Not downloaded", "You declined the confirmation.");
      else if (/Offline Mode is on/.test(r.error)) setOfflineBlocked(true);
      else toast("danger", "Could not start the download", r.error);
    } catch (e) {
      toast("danger", "Could not start the download", msg(e));
    } finally {
      setPulling(false);
    }
  };

  /** Next from the Import step: uses the open preview's settings when it can be used, otherwise keeps the draft. */
  const takeImport = () => {
    const p = openSource ? previews[openSource]?.preview : null;
    if (p && p.ok) {
      setDraft(applyImport(p, keepEngine));
      setImportedFrom(p.source);
      // Later steps start again from the imported settings.
      setChecks({});
      repliesTouched.current = false;
      modelTouched.current = false;
      setOllama({ status: "idle", info: null, error: null });
    }
    go(steps[index + 1]);
  };

  const skipImport = () => {
    if (importedFrom !== null) {
      setDraft(structuredClone(saved));
      setImportedFrom(null);
      setChecks({});
    }
    go(steps[index + 1]);
  };

  const finish = async () => {
    const result = finishedConfig(draft);
    if (!result.ok) return toast("danger", "Fix this first", result.error);
    setSaving(true);
    let r: Awaited<ReturnType<Bridge["config"]["set"]>>;
    try {
      r = await bridge.config.set(result.config);
    } catch (e) {
      r = { ok: false, error: msg(e) };
    }
    setSaving(false);
    if (!r.ok) {
      if (r.declined) toast("info", "Not saved", "You declined the confirmation. Your choices are still here.");
      else toast("danger", "Could not save", r.error);
      return;
    }
    const prev = saved;
    const next = r.config;
    setDisplayMode(level);
    setState({ config: next, setupOpen: false });
    toast("ok", rerun ? "Setup saved" : "Setup finished", "Change anything later in Settings.");
    await startServices(bridge, prev, next);
    if (openChat) newConversation(next.chat.defaultModel || "llama3.2");
    else navigate("home");
  };

  /** First run: saves only `setupDone`, then starts what starts with the app. Reopened: closes, saving nothing. */
  const leave = async () => {
    setLeaveOpen(false);
    if (rerun) return setState({ setupOpen: false });
    const result = validateConfig({ ...saved, setupDone: true });
    if (!result.ok) return toast("danger", "Could not skip setup", result.error);
    setSaving(true);
    let r: Awaited<ReturnType<Bridge["config"]["set"]>>;
    try {
      r = await bridge.config.set(result.config);
    } catch (e) {
      r = { ok: false, error: msg(e) };
    }
    setSaving(false);
    if (!r.ok) return toast("danger", "Could not skip setup", r.declined ? "You declined the confirmation." : r.error);
    setState({ config: r.config, setupOpen: false });
    navigate("home");
    await startServices(bridge, saved, r.config);
  };

  const draftChanged = canonicalJson(draft) !== canonicalJson(saved);
  const askLeave = () => (rerun && !draftChanged ? void leave() : setLeaveOpen(true));

  let body: ReactNode = null;
  switch (step) {
    case "welcome":
      body = <WelcomeStep rerun={rerun} find={find} level={level} setLevel={setLevel} />;
      break;
    case "import":
      body = find.result ? (
        <ImportStep
          find={find.result}
          previews={previews}
          open={openSource}
          onOpen={(s) => void openImport(s)}
          keepEngine={keepEngine}
          setKeepEngine={setKeepEngine}
          importedFrom={importedFrom}
          laterChoices={visited.has("programs")}
        />
      ) : null;
      break;
    case "programs":
      body = (
        <ProgramsStep
          find={find}
          draft={draft}
          saved={saved}
          checks={checks}
          onCheck={(s, p) => void checkProgram(s, p)}
          onKeep={(s) => update((c) => ({ ...c, services: { ...c.services, [s]: { ...c.services[s], binary: saved.services[s].binary } } }))}
          onLook={(c) => void look(c)}
        />
      );
      break;
    case "ollama":
      body = (
        <OllamaStep
          ollama={ollama}
          onCheck={() => void checkOllama()}
          draft={draft}
          saved={saved}
          onReplies={(mock) => {
            repliesTouched.current = true;
            update((c) => ({ ...c, mockUpstream: mock }));
          }}
        />
      );
      break;
    case "models":
      body = (
        <ModelsStep
          ollama={ollama}
          onCheck={() => void checkOllama()}
          draft={draft}
          onModel={(name) => {
            modelTouched.current = true;
            update((c) => ({ ...c, chat: { ...c.chat, defaultModel: name } }));
          }}
          pullId={pullId}
          onPull={() => void pull()}
          pulling={pulling}
          offlineBlocked={offlineBlocked}
        />
      );
      break;
    case "privacy":
      body = <PrivacyStep draft={draft} update={update} />;
      break;
    case "done":
      body = <DoneStep draft={draft} saved={saved} update={update} openChat={openChat} setOpenChat={setOpenChat} />;
      break;
  }

  const importPreview = openSource ? previews[openSource]?.preview : null;
  const next =
    step === "done" ? (
      <Button variant="primary" icon="check" busy={saving} disabled={!finishedConfig(draft).ok} onClick={() => void finish()}>
        Finish setup
      </Button>
    ) : step === "import" ? (
      <>
        <Button variant="ghost" onClick={skipImport}>
          Continue without importing
        </Button>
        <Button variant="primary" icon="download" disabled={!importPreview || !importPreview.ok} onClick={takeImport}>
          Use these settings
        </Button>
      </>
    ) : (
      <Button variant="primary" icon="chevronRight" busy={step === "welcome" && find.busy && !find.result && !find.error} onClick={() => go(steps[index + 1])}>
        {step === "welcome" ? "Get started" : "Next"}
      </Button>
    );

  return (
    <div className="wizard">
      {bridge.kind === "mock" ? (
        <div className="demo-banner" role="note">
          <Icon name="info" size={14} /> Demo data: this is the browser preview. Nothing here changes a real computer.
        </div>
      ) : null}
      <header className="wizard-head">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <img src="./logo.png" alt="" width={32} height={32} />
          </div>
          <div className="brand-text">
            NEXUS Desktop
            <small>{rerun ? "Setup, opened again" : "First-run setup"}</small>
          </div>
        </div>
        <span className="spacer" />
        <Button variant="ghost" size="sm" busy={saving && step !== "done"} onClick={askLeave}>
          {rerun ? "Close setup" : "Skip setup"}
        </Button>
      </header>
      <main className="wizard-main" id="main">
        <ol className="wizard-steps" aria-label={`Setup steps, step ${index + 1} of ${steps.length}`}>
          {steps.map((s, i) => (
            <li key={s} aria-current={s === step ? "step" : undefined} className={i < index ? "done" : undefined}>
              <span className="step-num" aria-hidden="true">
                {i < index ? <Icon name="check" size={12} /> : i + 1}
              </span>
              {STEP_COPY[s].label}
            </li>
          ))}
        </ol>
        <div className="wizard-title">
          <h2 ref={heading} tabIndex={-1}>
            {copy.title}
          </h2>
          <p>{copy.text}</p>
        </div>
        {body}
      </main>
      <footer className="wizard-foot">
        <Button variant="ghost" icon="chevronLeft" disabled={index === 0 || saving} onClick={() => go(steps[index - 1])}>
          Back
        </Button>
        <span className="spacer" />
        <span className="small muted wizard-count">
          Step {index + 1} of {steps.length}
        </span>
        {next}
      </footer>
      <Dialog
        open={leaveOpen}
        title={rerun ? "Close setup without saving?" : "Skip setup?"}
        onClose={() => setLeaveOpen(false)}
        footer={
          <>
            <Button variant="ghost" onClick={() => setLeaveOpen(false)}>
              Keep going
            </Button>
            <Button variant="primary" onClick={() => void leave()}>
              {rerun ? "Close without saving" : "Skip setup"}
            </Button>
          </>
        }
      >
        <p>
          {rerun
            ? "The choices you made here are not saved. Your settings stay as they are."
            : "Nothing you chose here is saved. NEXUS Desktop starts with its default settings: demo replies, and nothing sent off this computer. You can run setup again from Home or Settings › Advanced."}
        </p>
      </Dialog>
      <Toasts />
    </div>
  );
}
