/**
 * File: claude-ui/src/views/Settings.tsx
 * Purpose: Settings: every desktop setting, edited as a draft with Check, Discard and Save. Sections: Services
 *          (with a preview of exactly what the next start runs, and the engine state file), Models, Chat, Engine
 *          tuning (the proxy's live knobs, saved and re-applied on every proxy start), Privacy, Keys, Appearance,
 *          Backup and Advanced (with "Run setup again") (plan §5.4 Settings, §5.5, §5.6, ideas 36, 45, P21, P49).
 * Inputs: `bridge.config.*`, `bridge.secrets.*`, `bridge.app.info`, proxy `configGet` / `configSet` /
 *         `configReset` / `tags`, the store's saved config.
 * Security:
 *  - The draft is validated with the same `validateConfig` the shells use before anything is sent (CWE-20); the
 *    shell validates again and confirms program, argument and tool-server changes in a native dialog
 *    (shared/config-diff.ts, CWE-78, NIST CM-5). "Check a change" shows which changes will ask.
 *  - Keys are write-only: values go straight to the OS keychain through the shell and are never read back,
 *    shown, logged or kept in React state after saving (CWE-522, CWE-312, CWE-532).
 *  - The launch preview masks the gateway token and keychain values (shared/launch.ts, CWE-532).
 *  - Exports never contain keys; imports go through the same validator and confirmation (CWE-502 safe parsing:
 *    JSON only, size-capped).
 *  - An engine state file other than the app's own must be an absolute path to a SQLite file name (shared/config,
 *    CWE-22, CWE-73); choosing one is a confirmed change, and the shell checks the file itself before the dialog
 *    and before every proxy start (owner, permissions, links, SQLite header).
 * Dependencies: React, the shared component kit, shared/config, shared/config-diff, shared/launch.
 */

import { useMemo, useRef, useState, type ReactNode } from "react";
import type { DesktopConfig, ProxyTuning, SecretMeta, ServiceId, UpdateCheck as UpdateCheckResult } from "../bridge/types";
import { Badge, Button, Callout, Card, CodeBlock, Dialog, EmptyState, Field, Input, KeyValues, Page, Segmented, Select, SettingRow, Skeleton, Switch, TextArea, fmtRelative, ScrollArea, TableWrap } from "../components/ui";
import { ComboInput, FolderInput, NumberInput } from "../components/pickers";
import { ENGINES, memoryMib, numberChoices } from "../lib/pickers";
import { ModelPicker, useLocalModelSpecs } from "../components/ModelPicker";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { dailyLookOn, setDailyLook } from "../lib/updateWatch";
import {
  keepWarmEnabled,
  setAppearanceExtras,
  setKeepWarmEnabled,
  showsAdvanced,
  useAppearanceExtras,
  useLayoutPrefs,
  type AccentId,
  type UiScale,
} from "../lib/layoutPrefs";
import { getState, offlineChanged, openSetup, setState, toast, useApp, useAsync } from "../lib/store";
import { SERVICE_NAME, servicesToRestart } from "./Setup";
import { memoryChoices } from "../components/MemoryLimit";
import { FolderUseBadge, MemberNote, RolesCard, managed, useRole } from "../components/SharedComputer";
import { SettingsShare } from "../components/SettingsShare";
import { MAX_CONFIG_BYTES, SECRET_REF, TUNING_FIELDS, checkEngineStatePath, checkHfMirror, checkModelLibraryDir, defaultConfig, validateConfig, type TuningField } from "../shared/config";
import { configChanges } from "../shared/config-diff";
import { EXTRAS, extraProblem, type Extra } from "../shared/extras";
import { t } from "../strings/en";
import { launchPreview, reservedFlagIn, runtimeArgs } from "../shared/launch";
import {
  BENCH_KEY_FLAG,
  BENCH_RESULTS_FLAG,
  EPHEMERAL_FLAG,
  P2P_CONTROL_FLAG,
  SHARE_DATASETS_FLAG,
  cpuThreadsFromArgs,
  hasRuntimeFlag,
  maxSessionsFromArgs,
  parseBenchKey,
  parseBenchResults,
  parseCpuThreads,
  parseMaxSessions,
  parseRamBudget,
  ramBudgetFromArgs,
  textOptionFromArgs,
  withCpuThreads,
  withMaxSessions,
  withRamBudget,
  withRuntimeFlag,
  withTextOption,
} from "../lib/runtimeLoad";
import { ROUTER9_FLAG, registeredEnginesFromArgs, withRegisteredEngines } from "../lib/proxyEngines";
import { useTab } from "../lib/places";
import { SHORTCUT_CHOICES, shortcutFrom } from "../lib/shortcut";
import { CONNECTORS } from "../lib/connectorCatalog";
import { PROVIDERS_CURATED, PROVIDERS_MORE } from "../lib/providerCatalog";
import { CATALOG_SEARCH_SENDS } from "../lib/hubModels";

type SectionId = "services" | "models" | "chat" | "tuning" | "privacy" | "extras" | "keys" | "appearance" | "backup" | "advanced";

const SECTIONS: { id: SectionId; label: string; description: string }[] = [
  { id: "services", label: "Services", description: "Which services run, on which ports, and how they start" },
  { id: "models", label: "Models", description: "Folders scanned for model files" },
  { id: "chat", label: "Chat", description: "Default model, temperature and history" },
  { id: "tuning", label: "Engine tuning", description: "The proxy's budgets, caches and guards" },
  { id: "privacy", label: "Privacy", description: "What may leave this computer" },
  { id: "extras", label: "Extra features", description: "Features that are off until you turn them on" },
  { id: "keys", label: "Keys", description: "Tokens stored in the system keychain" },
  { id: "appearance", label: "Appearance", description: "Theme, density and motion" },
  { id: "backup", label: "Backup", description: "Export, import and reset settings" },
  { id: "advanced", label: "Advanced", description: "Files, folders and the raw settings" },
];

/** Keychain entry names: the `${secret:NAME}` rule from shared/config.ts. */
export const SECRET_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
/** Largest key value accepted (bytes); real tokens are far smaller. */
const MAX_SECRET_BYTES = 8 * 1024;

/** Splits an "one argument per line" text box into arguments, dropping empty lines. */
export function linesToArgs(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

/** Section props: the effective config (draft or saved) and an updater that edits the draft. */
interface SectionProps {
  config: DesktopConfig;
  update: (fn: (c: DesktopConfig) => DesktopConfig) => void;
}

/* ------------------------------------------------------------------ Services */

const SERVICE_COPY: Record<Exclude<ServiceId, "ollama">, { name: string; text: string }> = {
  proxy: { name: "NEXUS Proxy", text: "Packs prompts, routes tools and keeps large output in the Airlock. Other apps connect to it." },
  runtime: { name: "NEXUS Runtime", text: "Runs .nexus and .nxm models natively. Experimental." },
  gateway: { name: "MCP Gateway", text: "Connects MCP tool servers. Needs at least one server and one allowed tool (Tools › Toolkits)." },
};

function LaunchPreview({ config, id }: { config: DesktopConfig; id: Exclude<ServiceId, "ollama"> }) {
  const bridge = useBridge();
  const info = useAsync(async () => ({ ok: true as const, data: await bridge.app.info() }), []);
  if (!info.data) return <Skeleton lines={2} />;
  const windows = /^win/i.test(info.data.platform);
  const r = launchPreview(config, id, { dataDir: info.data.dataDir, sep: windows ? "\\" : "/" });
  if (!r.ok) return <Callout tone="warn">{r.error}</Callout>;
  const p = r.plan;
  const lines = [
    `# ${id === "gateway" ? "Run with Node.js (the Electron app uses its own)" : "Program"}`,
    p.program,
    "",
    "# Arguments",
    ...p.args,
    ...(p.env.length ? ["", "# Environment", ...p.env.map((e) => `${e.name}=${e.value.length > 160 ? `${e.value.slice(0, 160)}…` : e.value}`)] : []),
    "",
    `# Health check: ${p.healthUrl}`,
  ];
  return <CodeBlock code={lines.join("\n")} label={`What the next ${SERVICE_COPY[id].name} start runs`} />;
}

/**
 * The runtime's memory budget (`--ram-budget-mb`; owner request 2026-11-30: model loading options in the desktop).
 * The runtime plans with it and reports the plan; it does not limit memory (`LayerResidency` in hardware.rs), so the
 * field must not promise that. Stored as an extra argument.
 * Security: the value is checked by `parseRamBudget` (plain digits, 256 MiB to 16 TiB; CWE-20); changing args asks
 * for confirmation in the shell.
 */
function RuntimeMemoryBudget({ args, onChange }: { args: string[]; onChange: (next: string[]) => void }) {
  const current = ramBudgetFromArgs(args);
  const [text, setText] = useState(current === null ? "" : String(current));
  const parsed = parseRamBudget(text);
  return (
    <Field
      label="Memory to plan model layers with (MiB)"
      htmlFor="runtime-ram-budget"
      hint="A planning value: the runtime plans with it which layers should stay in memory, and shows that plan with each model. It does not limit memory: weights are read from the file and the system keeps what fits. Empty: plan with the free memory. Applies at the next start."
    >
      <NumberInput
        id="runtime-ram-budget"
        placeholder="free memory"
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          const p = parseRamBudget(e.target.value);
          if (p.ok) onChange(withRamBudget(args, p.value));
        }}
        min={0} step={1024} choices={memoryMib("Plan with the free memory")}
      />
      {!parsed.ok ? <span className="small" style={{ color: "var(--danger)" }}>{parsed.error}</span> : null}
    </Field>
  );
}

/**
 * How many chats the runtime runs in one shared pass (`--max-sessions`, RCR-13). Empty: chats still run side by side,
 * but each makes its own pass over the weights and they compete for the processor. With a number, the runtime's
 * batching scheduler runs that many chats together in one shared pass, which raises total speed when several are open. Stored as an extra argument like the memory budget.
 * Security: checked by `parseMaxSessions` (1 to 64; CWE-20); changing args asks for confirmation in the shell.
 */
function RuntimeSessionsCap({ args, onChange }: { args: string[]; onChange: (next: string[]) => void }) {
  const current = maxSessionsFromArgs(args);
  const [text, setText] = useState(current === null ? "" : String(current));
  const parsed = parseMaxSessions(text);
  return (
    <Field
      label="Chats served at once"
      htmlFor="runtime-max-sessions"
      hint="Empty: several chats run side by side, each with its own pass over the model. With a number (1 to 64), up to that many chats share each pass, so several open chats run faster in total, and further chats wait. Watch it under Runtime › Sessions. Applies at the next start."
    >
      <NumberInput
        id="runtime-max-sessions"
        placeholder="no shared passes"
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          const p = parseMaxSessions(e.target.value);
          if (p.ok) onChange(withMaxSessions(args, p.value));
        }}
        min={1} step={1} choices={numberChoices([2,4,8,16], "", "No shared passes")}
      />
      {!parsed.ok ? <span className="small" style={{ color: "var(--danger)" }}>{parsed.error}</span> : null}
    </Field>
  );
}

/**
 * How many processor threads one answer's calculation shares (`nexus-runtime serve --cpu-threads N`, NED-10).
 * Only a cap that the runtime obeys is offered here. The page used to offer a GPU share and a number of models too;
 * the runtime never had those options and refused to start with them, so saved ones are named and skipped at the start
 * (`runtimeArgs` in shared/launch.ts).
 * Security: digits from 1 to 64 only (CWE-20); every change of the arguments is confirmed before it is saved.
 */
function RuntimeCpuThreads({ args, onChange }: { args: string[]; onChange: (next: string[]) => void }) {
  const [text, setText] = useState(() => String(cpuThreadsFromArgs(args) ?? ""));
  const parsed = parseCpuThreads(text);
  const cleaned = runtimeArgs(args);
  return (
    <div className="stack">
      <Field
        label="CPU threads"
        htmlFor="runtime-cpu-threads"
        hint="How many processor threads the calculation of an answer shares, 1 to 64. Fewer leave more of the processor to other programs and answer more slowly. Empty: the runtime decides (at most 8). Applies at the next start."
      >
        <NumberInput
          id="runtime-cpu-threads"
          placeholder="The runtime decides"
          maxLength={3}
          min={1} max={64} step={1} choices={numberChoices([1,2,4,6,8,16,32], "threads", "The runtime decides")}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            const p = parseCpuThreads(e.target.value);
            if (p.ok) onChange(withCpuThreads(args, p.value));
          }}
        />
        {!parsed.ok ? <span className="small" style={{ color: "var(--danger)" }}>{parsed.error}</span> : null}
      </Field>
      {cleaned.length !== args.length ? (
        <Callout tone="warn" title="Saved options that do nothing.">
          An earlier version saved a GPU share or a number of models here. The runtime has no such options, so they are left out when it starts.{" "}
          <Button size="sm" onClick={() => onChange(cleaned)}>Remove them</Button>
        </Callout>
      ) : null}
    </div>
  );
}

/**
 * What "Score on this computer" (Swarm page) needs: this computer's public benchmark key and the folder with its signed
 * results. They are start options of the runtime (`--bench-pick-key`, `--bench-pick-results`), because the shell never
 * passes on the NEXUS_ variables of its own environment.
 * Security: both are checked while typing and again by the runtime (CWE-20, CWE-73); the key is public, no secret; every
 * change of the arguments is confirmed before it is saved.
 */
function RuntimeBenchPick({ args, onChange }: { args: string[]; onChange: (next: string[]) => void }) {
  const [key, setKey] = useState(() => textOptionFromArgs(args, BENCH_KEY_FLAG));
  const [folder, setFolder] = useState(() => textOptionFromArgs(args, BENCH_RESULTS_FLAG));
  const checkedKey = parseBenchKey(key);
  const checkedFolder = parseBenchResults(folder);
  const half = checkedKey.ok && checkedFolder.ok && (checkedKey.value === "") !== (checkedFolder.value === "");
  return (
    <div className="stack">
      <div className="grid cols-2">
        <Field
          label="Public benchmark key"
          htmlFor="runtime-bench-key"
          hint="For Swarm › Score on this computer. The key that signs your benchmark results: nexus-bench sign-result prints it as key. Empty: off."
        >
          <Input
            id="runtime-bench-key"
            className="mono"
            placeholder="64 characters"
            maxLength={64}
            spellCheck={false}
            value={key}
            onChange={(e) => {
              setKey(e.target.value);
              const p = parseBenchKey(e.target.value);
              if (p.ok) onChange(withTextOption(args, BENCH_KEY_FLAG, p.value));
            }}
          />
          {!checkedKey.ok ? <span className="small" style={{ color: "var(--danger)" }}>{checkedKey.error}</span> : null}
        </Field>
        <Field label="Folder with your signed results" htmlFor="runtime-bench-results" hint="The full path. The runtime reads the result files directly in it and uses only those that this key signed.">
          <FolderInput
            id="runtime-bench-results"
            className="mono"
            placeholder="/data/results or C:\results"
            maxLength={480}
            value={folder}
            onChange={(next) => {
              setFolder(next);
              const p = parseBenchResults(next);
              if (p.ok) onChange(withTextOption(args, BENCH_RESULTS_FLAG, p.value));
            }}
          />
          {!checkedFolder.ok ? <span className="small" style={{ color: "var(--danger)" }}>{checkedFolder.error}</span> : null}
        </Field>
      </div>
      {half ? <Callout tone="warn">Scoring on this computer needs both the key and the folder. They apply at the next start.</Callout> : null}
    </div>
  );
}

function ProxyRegisteredEngines({ args, onChange }: { args: string[]; onChange: (next: string[]) => void }) {
  const bridge = useBridge();
  const proxyUp = useApp((s) => s.services.some((x) => x.id === "proxy" && (x.state === "running" || x.state === "external")));
  const live = useAsync(() => asLoad(bridge.proxy.call<{ engines: { label: string; url: string; models: string[]; has_token: boolean }[] }>("registeredEnginesList")), [proxyUp]);
  const parsed = registeredEnginesFromArgs(args);
  const [label, setLabel] = useState("");
  const [url, setUrl] = useState("http://127.0.0.1:11500");
  const [modelsText, setModelsText] = useState("");
  const [err, setErr] = useState("");
  const { specs: localModels } = useLocalModelSpecs([proxyUp]);

  const addEngine = () => {
    const models = modelsText.split(",").map((s) => s.trim()).filter(Boolean);
    const nextRes = withRegisteredEngines(args, [...parsed.entries, { label, url, models }]);
    if (!nextRes.ok) {
      setErr(nextRes.error);
      return;
    }
    setErr("");
    setLabel("");
    setModelsText("");
    onChange(nextRes.args);
  };

  const removeEngine = (targetLabel: string) => {
    const nextRes = withRegisteredEngines(args, parsed.entries.filter((e) => e.label !== targetLabel));
    if (!nextRes.ok) {
      setErr(nextRes.error);
      return;
    }
    setErr("");
    onChange(nextRes.args);
  };

  return (
    <div className="panel stack" data-testid="proxy-registered-engines">
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
        <strong className="small">External engines</strong>
        <Badge tone={parsed.entries.length > 0 ? "info" : "neutral"}>{parsed.entries.length} configured</Badge>
      </div>
      <div className="small muted">
        Other model servers on this computer (127.0.0.1, localhost or [::1]). The proxy sends a request for a model you list here to that server. It
        does not translate: the chat of this app asks in Ollama's form (/api/chat), so the server must answer that, as a second Ollama does. A server that
        speaks only the OpenAI form, such as llama-server, does not answer the chat here. The change applies when the proxy starts again.
      </div>
      {parsed.error ? <Callout tone="warn">{parsed.error}</Callout> : null}
      {err ? <Callout tone="danger">{err}</Callout> : null}
      {parsed.entries.length > 0 ? (
        <ul className="checklist">
          {parsed.entries.map((e) => (
            <li key={e.label} className="row" style={{ justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <span className="small mono">{e.label} → {e.url} ({e.models.length ? e.models.join(", ") : "no models"})</span>
              <Button size="sm" variant="ghost" onClick={() => removeEngine(e.label)}>Remove</Button>
            </li>
          ))}
        </ul>
      ) : null}
      <div className="grid cols-3">
        <Field label="Engine label" htmlFor="alr2-label">
          <ComboInput id="alr2-label" placeholder="ollama-2" value={label} maxLength={64} onChange={(e) => setLabel(e.target.value)} choices={ENGINES.map((e) => ({ value: e.label, detail: e.name }))} />
        </Field>
        <Field label="Loopback URL" htmlFor="alr2-url">
          <ComboInput id="alr2-url" placeholder="http://127.0.0.1:11500" value={url} maxLength={256} onChange={(e) => setUrl(e.target.value)} choices={ENGINES.map((e) => ({ value: e.url, detail: e.name }))} />
        </Field>
        <Field label="Models (comma-separated)" htmlFor="alr2-models">
          <ComboInput id="alr2-models" placeholder="qwen2.5:7b, llama3.2:3b" value={modelsText} maxLength={256} onChange={(e) => setModelsText(e.target.value)} list="comma" choices={localModels.map((m) => ({ value: m.id, detail: m.source }))} />
        </Field>
      </div>
      <div className="row" style={{ gap: 8, alignItems: "center" }}>
        <Button size="sm" icon="plus" onClick={addEngine}>Add engine</Button>
        {live.data?.engines.length ? <Badge tone="ok">{live.data.engines.length} live on running proxy</Badge> : null}
      </div>
    </div>
  );
}

function ServiceSettings({ id, config, update }: SectionProps & { id: Exclude<ServiceId, "ollama"> }) {
  const svc = config.services[id];
  const [argsText, setArgsText] = useState(svc.args.join("\n"));
  const [showPreview, setShowPreview] = useState(false);
  const reserved = reservedFlagIn(id, linesToArgs(argsText));
  const set = (patch: Partial<typeof svc>) => update((c) => ({ ...c, services: { ...c.services, [id]: { ...c.services[id], ...patch } } }));
  return (
    <Card title={SERVICE_COPY[id].name} subtitle={SERVICE_COPY[id].text}>
      <div className="stack">
        <SettingRow title="Turned on" description="When off, the app never starts it.">
          <Switch label={`${SERVICE_COPY[id].name} turned on`} checked={svc.enabled} onChange={(v) => set({ enabled: v })} />
        </SettingRow>
        <SettingRow title="Start with the app">
          <Switch label={`Start ${SERVICE_COPY[id].name} with the app`} checked={svc.autoStart} disabled={!svc.enabled} onChange={(v) => set({ autoStart: v })} />
        </SettingRow>
        <div className="grid cols-2">
          <Field label={id === "gateway" ? "Node.js program" : "Program"} htmlFor={`${id}-bin`} hint="A program name on your PATH, or a full path. Changing it asks you to confirm.">
            <Input id={`${id}-bin`} value={svc.binary} maxLength={1024} spellCheck={false} onChange={(e) => set({ binary: e.target.value })} />
          </Field>
          <Field label="Port" htmlFor={`${id}-port`} hint="1024 to 65535. Always on 127.0.0.1.">
            <NumberInput id={`${id}-port`} type="number" min={1024} max={65535} value={String(svc.port)} onChange={(e) => set({ port: Number(e.target.value) })} />
          </Field>
        </div>
        {id === "runtime" ? <RuntimeMemoryBudget args={linesToArgs(argsText)} onChange={(next) => { setArgsText(next.join("\n")); set({ args: next }); }} /> : null}
        {id === "runtime" ? <RuntimeSessionsCap args={linesToArgs(argsText)} onChange={(next) => { setArgsText(next.join("\n")); set({ args: next }); }} /> : null}
        {id === "runtime" ? <RuntimeCpuThreads args={linesToArgs(argsText)} onChange={(next) => { setArgsText(next.join("\n")); set({ args: next }); }} /> : null}
        {id === "runtime" ? (
          <>
            <SettingRow
              title="P2P-AI control routes (--enable-p2p-control)"
              description="Off by default. Exposes owner-local /v1/nexus/p2p/control/* routes on loopback (never combined with --profile p2p-ai). Precedence: CLI flag > Settings > Default. Applies at the next start."
            >
              <Switch
                label="P2P-AI control routes"
                checked={hasRuntimeFlag(linesToArgs(argsText), P2P_CONTROL_FLAG)}
                onChange={(v) => {
                  const next = withRuntimeFlag(linesToArgs(argsText), P2P_CONTROL_FLAG, v);
                  setArgsText(next.join("\n"));
                  set({ args: next });
                }}
              />
            </SettingRow>
            <SettingRow
              title="Zero-retention ephemeral mode (--ephemeral-zero-retention)"
              description="Off by default. The runtime then keeps no prompt or answer after a request: its prompt cache stays off in memory and on disk, and it serves only inference and status routes (all others return 403). Chats in this app follow Settings › Chat › Keep chat history. Applies at the next start."
            >
              <Switch
                label="Zero-retention ephemeral mode"
                checked={hasRuntimeFlag(linesToArgs(argsText), EPHEMERAL_FLAG)}
                onChange={(v) => {
                  const next = withRuntimeFlag(linesToArgs(argsText), EPHEMERAL_FLAG, v);
                  setArgsText(next.join("\n"));
                  set({ args: next });
                }}
              />
            </SettingRow>
            <SettingRow
              title="Datasets in community sharing (--share-datasets)"
              description="Off by default. Allows packages with training or test data, both when you publish and when you install. A check for phone numbers, card numbers and e-mail addresses runs first, but it does not find names or addresses. Applies at the next start."
            >
              <Switch
                label="Datasets in community sharing"
                checked={hasRuntimeFlag(linesToArgs(argsText), SHARE_DATASETS_FLAG)}
                onChange={(v) => {
                  const next = withRuntimeFlag(linesToArgs(argsText), SHARE_DATASETS_FLAG, v);
                  setArgsText(next.join("\n"));
                  set({ args: next });
                }}
              />
            </SettingRow>
            <RuntimeBenchPick args={linesToArgs(argsText)} onChange={(next) => { setArgsText(next.join("\n")); set({ args: next }); }} />
          </>
        ) : null}
        {id === "proxy" ? (
          <SettingRow
            title="9router endpoint (--router9)"
            description="Off by default. Experimental. Serves the 9router model router under /r9 of the proxy; the 9router page needs it. It answers only this computer, but every program here can then use the providers you set up in it. Its settings are in .nexus/router9.json in your user folder. Applies at the next start."
          >
            <Switch
              label="9router endpoint"
              checked={hasRuntimeFlag(linesToArgs(argsText), ROUTER9_FLAG)}
              onChange={(v) => {
                const next = withRuntimeFlag(linesToArgs(argsText), ROUTER9_FLAG, v);
                setArgsText(next.join("\n"));
                set({ args: next });
              }}
            />
          </SettingRow>
        ) : null}
        {id === "proxy" ? <ProxyRegisteredEngines args={linesToArgs(argsText)} onChange={(next) => { setArgsText(next.join("\n")); set({ args: next }); }} /> : null}
        <Field label="Extra arguments" htmlFor={`${id}-args`} hint="One per line, passed exactly as written (no shell). Changing them asks you to confirm.">
          <TextArea
            id={`${id}-args`}
            rows={2}
            spellCheck={false}
            value={argsText}
            onChange={(e) => {
              setArgsText(e.target.value);
              set({ args: linesToArgs(e.target.value) });
            }}
          />
        </Field>
        {reserved ? <Callout tone="warn">{reserved} is set by NEXUS Desktop itself, to keep the service on this computer only. Remove that line.</Callout> : null}
        <div>
          <Button size="sm" variant="ghost" icon={showPreview ? "chevronUp" : "chevronDown"} aria-expanded={showPreview} onClick={() => setShowPreview(!showPreview)}>
            {showPreview ? "Hide" : "Show"} what the next start runs
          </Button>
        </div>
        {showPreview ? <LaunchPreview config={config} id={id} /> : null}
      </div>
    </Card>
  );
}

/** A button that reads the next shortcut pressed on it. Esc or Tab stops; Tab still moves on, so focus is never trapped. */
function ShortcutRecorder({ onKeys }: { onKeys: (shortcut: string) => void }) {
  const [on, setOn] = useState(false);
  return (
    <Button
      size="sm"
      aria-pressed={on}
      onClick={() => setOn(!on)}
      onBlur={() => setOn(false)}
      onKeyDown={(e) => {
        if (!on || e.key === "Tab") return;
        // While it listens, keys must not press the button or reach the app's own shortcuts.
        e.preventDefault();
        e.stopPropagation();
        const keys = shortcutFrom(e);
        if (keys) onKeys(keys);
        if (keys || e.key === "Escape") setOn(false);
      }}
    >
      {on ? "Press the keys now…" : "Press keys"}
    </Button>
  );
}

function Services({ config, update }: SectionProps) {
  return (
    <div className="stack">
      <Card title="Replies">
        <SettingRow
          title="Offline demo replies"
          description="The proxy answers with labelled demo replies and never contacts Ollama. Turn it off to chat with your own models."
        >
          <Switch label="Offline demo replies" checked={config.mockUpstream} onChange={(v) => update((c) => ({ ...c, mockUpstream: v }))} />
        </SettingRow>
      </Card>
      {(["proxy", "runtime", "gateway"] as const).map((id) => (
        <ServiceSettings key={id} id={id} config={config} update={update} />
      ))}
      <Card title="Ollama" subtitle="NEXUS Desktop does not start Ollama; it looks for it on this port.">
        <Field label="Port" htmlFor="ollama-port">
          <NumberInput id="ollama-port" type="number" min={1024} max={65535} value={String(config.services.ollama.port)} onChange={(e) => update((c) => ({ ...c, services: { ...c.services, ollama: { port: Number(e.target.value) } } }))} />
        </Field>
      </Card>
      <EngineState config={config} update={update} />
    </div>
  );
}

/**
 * The proxy's engine state file (`--db-path`, plan section 5.6): this app's own file, or one the person keeps
 * using, such as NEXUS Studio's.
 * Security: the typed path goes into the draft as typed, so Save refuses it until it is valid (shared/config,
 * CWE-22, CWE-73); a new file is a confirmed change, and the shell checks the file itself before the dialog.
 */
function EngineState({ config, update }: SectionProps) {
  const [text, setText] = useState(config.engineStatePath ?? "");
  const checked = checkEngineStatePath(text.trim());
  const set = (raw: string) => {
    setText(raw);
    const value = raw.trim();
    update((c) => ({ ...c, engineStatePath: value === "" ? null : value }));
  };
  return (
    <Card title="Engine state" subtitle="The file where the proxy keeps its memories, tool cards and artifacts.">
      <div className="stack">
        <Field
          label="Engine state file"
          htmlFor="engine-state"
          hint="Empty: this app's own file in its data folder. Another file must be a SQLite database in your user folder that only you can change. Choosing one asks you to confirm, and it is checked again before every proxy start."
        >
          <div className="row">
            <Input id="engine-state" value={text} placeholder="This app's own file" maxLength={1024} spellCheck={false} onChange={(e) => set(e.target.value)} style={{ flex: 1 }} />
            <Button variant="ghost" icon="x" disabled={text === "" && config.engineStatePath === null} onClick={() => set("")}>
              Use this app's own file
            </Button>
          </div>
        </Field>
        {!checked.ok ? <Callout tone="warn">{checked.error.replace(/^engineStatePath: /, "The path ")}.</Callout> : null}
      </div>
    </Card>
  );
}

/* ------------------------------------------------------------------ Models */

function Models({ config, update }: SectionProps) {
  const bridge = useBridge();
  const [next, setNext] = useState("");
  // PC finding 2026-12-13: model downloads (Discover), imports and the runtime's library can live on another drive.
  // Security: the typed path goes into the draft as typed, so Save refuses it until it is a valid absolute folder
  // (shared/config, CWE-22, CWE-73); choosing one is a confirmed change in the native settings dialog.
  const [library, setLibrary] = useState(config.modelLibraryDir ?? "");
  const libraryChecked = checkModelLibraryDir(library.trim());
  const setLibraryDir = (raw: string) => {
    setLibrary(raw);
    const value = raw.trim();
    update((c) => {
      const { modelLibraryDir: _old, ...rest } = c;
      return value === "" ? rest : { ...rest, modelLibraryDir: value };
    });
  };
  // UIX-21: who can use each folder, from the shell; a folder that was just added has no answer until it is saved.
  const info = useAsync(async () => ({ ok: true as const, data: await bridge.app.info() }), [bridge]);
  // NTI-137: Discover › Sources › Hugging Face mirror (same checks as HF_ENDPOINT, applied without restart).
  const [mirror, setMirror] = useState(config.hfMirror ?? "");
  const mirrorChecked = checkHfMirror(mirror.trim());
  const setHfMirror = (raw: string) => {
    setMirror(raw);
    const value = raw.trim();
    update((c) => {
      const { hfMirror: _old, ...rest } = c;
      return value === "" ? rest : { ...rest, hfMirror: value };
    });
  };
  const add = () => {
    const p = next.trim();
    if (!/^(?:\/|~\/|~$|[A-Za-z]:[\\/])/.test(p)) return toast("danger", "Use a full folder path", "For example ~/models, /data/models or C:\\models.");
    if (config.modelRoots.includes(p)) return toast("info", "That folder is already listed");
    if (config.modelRoots.length >= 16) return toast("danger", "At most 16 folders");
    update((c) => ({ ...c, modelRoots: [...c.modelRoots, p] }));
    setNext("");
  };
  return (
    <div className="stack">
      <Card title="Model folders" subtitle="Models › On this computer scans these folders, plus the usual Ollama, Hugging Face and NEXUS folders. The first folder is also the runtime's models folder.">
        <div className="stack">
          {config.modelRoots.length === 0 ? <div className="muted small">No extra folders. The usual locations are still scanned.</div> : null}
          <ul className="unstyled stack" style={{ gap: 6 }}>
            {config.modelRoots.map((p, i) => (
              <li key={p} className="row">
                <span className="mono small" style={{ flex: 1 }}>
                  {p}
                </span>
                {i === 0 ? <Badge tone="info">Runtime folder</Badge> : null}
                <FolderUseBadge use={info.data?.modelFolders?.find((f) => f.path === p)?.use} />
                <Button size="sm" variant="ghost" icon="trash" label={`Remove ${p}`} onClick={() => update((c) => ({ ...c, modelRoots: c.modelRoots.filter((x) => x !== p) }))} />
              </li>
            ))}
          </ul>
          <div className="row">
            <FolderInput aria-label="Folder to add" placeholder="~/models" value={next} maxLength={1024} onChange={setNext} onKeyDown={(e) => e.key === "Enter" && add()} style={{ flex: 1 }} />
            <Button icon="plus" onClick={add}>
              Add folder
            </Button>
          </div>
          <Field
            label="Model downloads folder"
            htmlFor="model-library"
            hint="Where Discover downloads, imported files and nexus get models go (for example A:\nexus-models). Empty: ~/.cache/nexus/models. Takes effect the next time NEXUS Desktop starts; files already downloaded stay where they are."
          >
            <div className="row">
              <FolderInput id="model-library" value={library} placeholder="~/.cache/nexus/models" maxLength={1024} onChange={setLibraryDir} style={{ flex: 1 }} />
              <Button variant="ghost" icon="x" disabled={library === "" && !config.modelLibraryDir} onClick={() => setLibraryDir("")}>
                Use the default folder
              </Button>
            </div>
          </Field>
          {!libraryChecked.ok ? <Callout tone="warn">{libraryChecked.error.replace(/^modelLibraryDir: /, "The folder ")}.</Callout> : null}
        </div>
      </Card>
      <Card title="Discover › Sources" subtitle="Mirror settings for Hugging Face searches and downloads in Models › Discover. Applied as soon as you save (no restart needed).">
        <div className="stack">
          <Field
            label="Hugging Face mirror"
            htmlFor="hf-mirror"
            hint="Optional https:// base URL for a public Hugging Face mirror (for example https://hf-mirror.com). Leave empty to use huggingface.co."
          >
            <div className="row">
              <ComboInput id="hf-mirror" value={mirror} placeholder="https://hf-mirror.com" maxLength={1024} spellCheck={false} onChange={(e) => setHfMirror(e.target.value)} style={{ flex: 1 }} choices={[{ value: "", label: "huggingface.co", detail: "The usual address" }, { value: "https://hf-mirror.com", detail: "Community mirror" }]} />
              <Button variant="ghost" icon="x" disabled={mirror === "" && !config.hfMirror} onClick={() => setHfMirror("")}>
                Use huggingface.co
              </Button>
            </div>
          </Field>
          {!mirrorChecked.ok ? <Callout tone="warn">{mirrorChecked.error.replace(/^hfMirror: /, "The mirror URL ")}.</Callout> : null}
          <SettingRow
            title="Trust the mirror's hashes"
            description="When off, file SHA-256 digests are still fetched from huggingface.co so a mirror cannot swap weights. Only turn on if huggingface.co itself is unreachable."
          >
            <Switch
              label="Trust the mirror's hashes"
              checked={Boolean(config.hfMirrorTrustHashes)}
              onChange={(v) =>
                update((c) => {
                  if (v) return { ...c, hfMirrorTrustHashes: true };
                  const { hfMirrorTrustHashes: _old, ...rest } = c;
                  return rest;
                })
              }
            />
          </SettingRow>
          {config.hfMirrorTrustHashes ? (
            <Callout tone="warn">Warning: SHA-256 digests will be accepted from the mirror instead of huggingface.co. Only keep this on if you trust the mirror operator completely.</Callout>
          ) : null}
        </div>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Chat */

function Chat({ config, update }: SectionProps) {
  const bridge = useBridge();
  const proxyUp = useApp((s) => s.services.some((x) => x.id === "proxy" && (x.state === "running" || x.state === "external")));
  const tags = useAsync(() => asLoad(bridge.proxy.call<{ models: { name: string }[] }>("tags")), [proxyUp]);
  const names = tags.data?.models.map((m) => m.name) ?? [];
  const { specs: localModels } = useLocalModelSpecs([proxyUp]);
  const chatSpecs = useMemo(() => {
    const byId = new Map(localModels.map((s) => [s.id, s]));
    for (const n of names) {
      if (!byId.has(n)) byId.set(n, { id: n, label: n, source: "ollama", sizeBytes: 0, isDirect: false });
    }
    return [...byId.values()];
  }, [localModels, names]);
  const chat = config.chat;
  const set = (patch: Partial<typeof chat>) => update((c) => ({ ...c, chat: { ...c.chat, ...patch } }));
  const [clearing, setClearing] = useState(false);
  const [keepWarm, setKeepWarm] = useState(() => keepWarmEnabled());
  return (
    <div className="stack">
      <Card title="Chat">
        <div className="stack">
          <Field label="Default model" htmlFor="chat-model" hint={chatSpecs.length ? "Pick a discovered local model or switch to manual entry." : "Pick a model once discovered or enter a model name manually."}>
            <ModelPicker
              id="chat-model"
              ariaLabel="Default chat model"
              value={chat.defaultModel}
              onChange={(v) => set({ defaultModel: v.trim().slice(0, 256) })}
              specs={chatSpecs}
              allowEmpty
              emptyLabel="Ask each time"
              placeholder="llama3.2"
            />
          </Field>
          <Field label={`Temperature: ${chat.temperature.toFixed(2)}`} htmlFor="chat-temp" hint="Lower is more predictable, higher is more varied. 0 to 2.">
            <input id="chat-temp" className="range" type="range" min={0} max={2} step={0.05} value={chat.temperature} onChange={(e) => set({ temperature: Number(e.target.value) })} />
          </Field>
          <SettingRow title="Show savings receipts" description="A short line under each reply with the tokens NEXUS saved.">
            <Switch label="Show savings receipts" checked={chat.showReceipts} onChange={(v) => set({ showReceipts: v })} />
          </SettingRow>
          <SettingRow title="Keep chat history" description="Saved encrypted on this computer. When off, chats are forgotten when you close the app.">
            <Switch label="Keep chat history" checked={chat.keepHistory} onChange={(v) => set({ keepHistory: v })} />
          </SettingRow>
          <SettingRow title="Keep selected model warm in memory" description="Off by default. When on, opening Chat preloads the selected model into RAM while you type; when off, models load only when you send a message.">
            <Switch
              label="Keep selected model warm in memory"
              checked={keepWarm}
              onChange={(v) => {
                setKeepWarm(v);
                setKeepWarmEnabled(v);
              }}
            />
          </SettingRow>
          <div>
            <Button
              size="sm"
              variant="danger"
              icon="trash"
              busy={clearing}
              onClick={async () => {
                setClearing(true);
                const r = await bridge.vault.write("conversations", []);
                setClearing(false);
                if (r.ok) {
                  setState({ conversations: [], activeConversation: null });
                  toast("ok", "Saved chats deleted");
                } else toast("danger", "Could not delete saved chats", r.error);
              }}
            >
              Delete saved chats
            </Button>
          </div>
        </div>
      </Card>
      <Card title="Global shortcut" subtitle="Opens NEXUS Desktop with a new chat from any app. Leave empty for none.">
        <Field label="Shortcut" htmlFor="quick-ask" hint="Choose “Press keys” and press the shortcut you want, pick one, or type it.">
          <div className="row nowrap">
            <ComboInput id="quick-ask" value={config.shortcuts.quickAsk ?? ""} choices={SHORTCUT_CHOICES} maxLength={64} spellCheck={false} placeholder="CommandOrControl+Shift+Space" onChange={(e) => update((c) => ({ ...c, shortcuts: { quickAsk: e.target.value.trim() === "" ? null : e.target.value.trim() } }))} />
            <ShortcutRecorder onKeys={(quickAsk) => update((c) => ({ ...c, shortcuts: { quickAsk } }))} />
          </div>
        </Field>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Engine tuning */

function TuningControl({ field, value, onChange }: { field: TuningField; value: unknown; onChange: (v: unknown) => void }) {
  const id = `tune-${field.key}`;
  if (field.kind === "bool") return <Switch label={field.label} checked={Boolean(value)} onChange={onChange} />;
  if (field.kind === "enum")
    return <Select id={id} aria-label={field.label} value={String(value ?? field.options[0])} onChange={(e) => onChange(e.target.value)} options={field.options.map((o) => ({ value: o, label: `${o.replace(/_/g, " ")}${field.experimental?.includes(o) ? " (experimental)" : ""}` }))} />;
  if (field.kind === "text") return <TextArea id={id} aria-label={field.label} rows={3} maxLength={field.max} value={typeof value === "string" ? value : ""} placeholder="Engine default" onChange={(e) => onChange(e.target.value)} />;
  return <NumberInput id={id} aria-label={field.label} type="number" min={field.min} max={field.max} step={field.step ?? 1} value={value === undefined || value === null ? "" : String(value)} onChange={(e) => onChange(e.target.value === "" ? undefined : Number(e.target.value))} style={{ width: 140 }} />;
}

function Tuning({ config, update }: SectionProps) {
  const bridge = useBridge();
  const proxyUp = useApp((s) => s.services.some((x) => x.id === "proxy" && (x.state === "running" || x.state === "external")));
  const live = useAsync(() => asLoad(bridge.proxy.call<{ tuning: Partial<ProxyTuning> }>("configGet")), [proxyUp]);
  const [applying, setApplying] = useState(false);
  const savedTuning = useApp((s) => s.config?.tuning);
  const tuning = config.tuning as Record<string, unknown>;
  const liveValues = (live.data?.tuning ?? {}) as Record<string, unknown>;
  const setKey = (key: string, v: unknown) =>
    update((c) => {
      const next = { ...(c.tuning as Record<string, unknown>) };
      if (v === undefined) delete next[key];
      else next[key] = v;
      return { ...c, tuning: next as Partial<ProxyTuning> };
    });

  const applyNow = async () => {
    // Only what is saved is applied, so the proxy and the settings file never disagree.
    const checked = validateConfig({ ...getState().config, tuning: savedTuning ?? {} });
    if (!checked.ok) return toast("danger", "Fix the tuning first", checked.error);
    if (Object.keys(checked.config.tuning).length === 0) return toast("info", "Nothing to apply", "Every key uses the proxy's default.");
    setApplying(true);
    // A renderer request to change live tuning asks the person first (SENSITIVE_PROXY_ACTIONS), so use `act`,
    // which reports a declined confirmation as information rather than an error.
    const r = await act(bridge.proxy.call("configSet", checked.config.tuning), "Applied to the running proxy");
    setApplying(false);
    if (r !== null) live.refresh();
  };

  const resetProxy = async () => {
    const r = await act(bridge.proxy.call("configReset", {}), "The running proxy is back to its defaults");
    if (r !== null) live.refresh();
  };

  return (
    <div className="stack">
      <Callout tone="info" title="How tuning is kept.">
        The proxy forgets tuning when it restarts. NEXUS Desktop saves your choices here and sends them again every time the proxy starts. Keys you leave on Default use the proxy's own values.
      </Callout>
      <Card
        title="Engine tuning"
        subtitle={proxyUp ? (live.data ? "The live column shows what the running proxy uses now." : live.error ?? "Reading the running proxy…") : "Start the proxy to see its live values."}
        actions={
          <>
            <Button size="sm" variant="ghost" disabled={!live.data} onClick={() => update((c) => ({ ...c, tuning: { ...(live.data?.tuning ?? {}) } }))} title="Copy the running proxy's values into these settings">
              Load from proxy
            </Button>
            <Button size="sm" icon="zap" busy={applying} disabled={!proxyUp} onClick={() => void applyNow()} title="Send the saved values to the running proxy">
              Apply saved now
            </Button>
          </>
        }
      >
        <TableWrap>
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Setting</th>
                <th scope="col">Your value</th>
                <th scope="col">Live</th>
                <th scope="col">
                  <span className="sr-only">Reset</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {TUNING_FIELDS.filter((f) => !("unused" in f)).map((f) => {
                const custom = Object.hasOwn(tuning, f.key);
                const liveValue = liveValues[f.key];
                return (
                  <tr key={f.key}>
                    <td>
                      <div>{f.label}</div>
                      <div className="small muted">{f.hint}</div>
                    </td>
                    <td>{custom ? <TuningControl field={f} value={tuning[f.key]} onChange={(v) => setKey(f.key, f.kind === "text" && typeof v === "string" && v.trim() === "" ? null : v)} /> : <Button size="sm" variant="ghost" onClick={() => setKey(f.key, liveValue ?? (f.kind === "bool" ? true : f.kind === "enum" ? f.options[0] : f.kind === "text" ? null : f.min))}>Default · change</Button>}</td>
                    <td className="small mono">{liveValue === undefined ? "—" : liveValue === null ? "default" : typeof liveValue === "string" && liveValue.length > 24 ? `${liveValue.slice(0, 24)}…` : String(liveValue)}</td>
                    <td>{custom ? <Button size="sm" variant="ghost" icon="x" label={`Use the default for ${f.label}`} onClick={() => setKey(f.key, undefined)} /> : null}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </TableWrap>
      </Card>
      <Card title="Reset the running proxy" subtitle="Puts the live proxy back to its built-in defaults until the next start. Your saved values stay; asks you to confirm.">
        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <Button variant="danger" icon="refresh" disabled={!proxyUp} onClick={() => void resetProxy()}>
            Reset live tuning
          </Button>
          <Badge tone={Object.keys(tuning).length > 0 ? "info" : "neutral"}>
            {Object.keys(tuning).length} saved override(s) vs. proxy defaults
          </Badge>
        </div>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Privacy */

/** One switch for the whole runtime (`DR-28`): refused outbound bridge calls, confirmed natively. */
function RuntimeOfflineSwitch() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const offline = useAsync(
    () =>
      runtimeUp
        ? asLoad(bridge.runtime.call<{ offline_mode: boolean }>("offlineGet"))
        : Promise.resolve({ ok: true as const, data: { offline_mode: true } }),
    [runtimeUp, bridge],
  );
  const isOffline = offline.data?.offline_mode ?? true;
  const toggle = async (next: boolean) => {
    const r = await bridge.runtime.call<{ offline_mode: boolean }>("offlineSet", { offline_mode: next, allow_lan_p2p: false });
    if (r.ok) {
      offline.refresh();
      offlineChanged();
      toast("info", next ? "Offline Mode enabled" : "Offline Mode relaxed");
    } else {
      toast("danger", "Could not change Offline Mode", r.error);
    }
  };
  return (
    <SettingRow title={t("settings.privacy.offlineTitle")} description={t("settings.privacy.offlineDescription")} help="offlineSet is confirmed in a native dialog and written to the audit log.">
      <Switch label={t("settings.privacy.offlineTitle")} checked={isOffline} onChange={(v) => void toggle(v)} />
    </SettingRow>
  );
}

function Privacy({ config, update }: SectionProps) {
  const set = (patch: Partial<DesktopConfig["privacy"]>) => update((c) => ({ ...c, privacy: { ...c.privacy, ...patch } }));
  // UIX-21: closed unless the person opened it; opening asks in the native dialog.
  const shared = EXTRAS.find((e) => e.name === "otherAccounts")!;
  const open = config.extras?.otherAccounts === true;
  const role = useRole();
  const lock = "The manager of this computer decides this. ";
  // The daily look belongs to this window, so it applies at once, without "Save" (lib/updateWatch.ts).
  const [daily, setDaily] = useState(() => dailyLookOn());
  return (
    <div className="stack">
      <Card title="What may leave this computer">
        <RuntimeOfflineSwitch />
        <SettingRow title="Search model catalogs" description={CATALOG_SEARCH_SENDS}>
          <Switch label="Search model catalogs" checked={config.privacy.allowCatalogSearch} onChange={(v) => set({ allowCatalogSearch: v })} />
        </SettingRow>
        <SettingRow title="Check for updates" description="Asks the update feed for the newest release when you press Check now, and once a day if you turn that on below. Sends the app version and nothing about you. Nothing is downloaded until you confirm.">
          <Switch label="Check for updates" checked={config.privacy.allowUpdateChecks} onChange={(v) => set({ allowUpdateChecks: v })} />
        </SettingRow>
        <SettingRow title="Look once a day" description="While this window is open. Tells you when there is a new version and does nothing else. Needs Check for updates.">
          <Switch
            label="Look for updates once a day"
            checked={daily && config.privacy.allowUpdateChecks}
            disabled={!config.privacy.allowUpdateChecks}
            onChange={(v) => {
              setDaily(v);
              setDailyLook(v);
            }}
          />
        </SettingRow>
        <UpdateCheck />
        <SettingRow title="Show mature (18+) models" description={`${managed(role, "safeguards") ? lock : ""}Lets Models › Discover list Civitai models rated above PG. Off by default. Models that sexualise minors, or that are marked as showing real people, are never shown whatever this says.`}>
          <Switch label="Show mature (18+) models" checked={config.privacy.allowMatureModels} disabled={managed(role, "safeguards") && !config.privacy.allowMatureModels} onChange={(v) => set({ allowMatureModels: v })} />
        </SettingRow>
      </Card>
      <Card title="Other people on this computer" subtitle={open ? "Everybody who is signed in here can use your services." : "Your services answer only you."}>
        <p className="small">
          Does somebody else use this computer? Give each person their own account in the settings of your system. Chats, projects, pictures, keys and settings are then separate, and the runtime and the proxy
          answer only the account that started them. Your own editors and scripts keep working without a key. An administrator of the computer can still read everything. On macOS the services cannot tell
          accounts apart yet.
        </p>
        <SettingRow title={shared.label} description={`${managed(role, "features") ? lock : ""}${shared.hint}`} help="Saving starts running services again. A program that somebody else started on the same port is never used by this app.">
          <Switch label={shared.label} checked={open} disabled={managed(role, "features") && !open} onChange={(v) => update((c) => withExtra(c, shared.name, v))} />
        </SettingRow>
      </Card>
      <RolesCard role={role} />
      <Card title="Never sent">
        <p className="small">
          <strong>{t("app.noTelemetry")}</strong> There is no telemetry switch because there is no telemetry.
        </p>
        <ul className="small checklist-plain">
          <li>Your chats, prompts, memories and tool output stay on this computer, unless you point a chat at a model that runs elsewhere.</li>
          <li>Keys stay in the system keychain. They are only handed to the services that need them when those services start.</li>
          <li>No usage statistics or crash reports are collected. Diagnostics files are only written when you ask (Help › About).</li>
        </ul>
      </Card>
    </div>
  );
}

/**
 * "Check now" and "Install" for in-app updates (plan §10.4). The app enforces the saved privacy switch and the
 * offered version; this view only shows what the app answered (feed text arrives cleaned, and React escapes it).
 */
function UpdateCheck() {
  const bridge = useBridge();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<UpdateCheckResult | null>(null);
  const check = async () => {
    setBusy(true);
    try {
      setResult(await bridge.updates.check());
    } catch (e) {
      setResult({ ok: false, error: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };
  const install = async (version: string) => {
    setBusy(true);
    try {
      const r = await bridge.updates.install(version);
      if (r.ok) toast("ok", `NEXUS Desktop ${r.installed} is installed`, "Close the app and open it again to use it.");
      else if (r.declined) toast("info", "Cancelled", "Nothing was installed.");
      else toast("danger", "The update was not installed", r.error);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="stack">
      <SettingRow title="Updates" description="Uses the saved setting: turn on Check for updates and save first.">
        <Button onClick={check} disabled={busy}>Check now</Button>
      </SettingRow>
      {result && !result.ok && <Callout tone={result.code === "E_PRIVACY_LOCK" ? "info" : "warn"}>{result.error}</Callout>}
      {result?.ok && !result.available && <Callout tone="ok">You have the newest version ({result.current}).</Callout>}
      {result?.ok && result.available && (
        <Callout tone="info" title={`NEXUS Desktop ${result.version} is available (you have ${result.current})`}>
          {result.notes && <p className="small">{result.notes}</p>}
          <Button onClick={() => install(result.version)} disabled={busy}>Install {result.version}</Button>
        </Callout>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ Keys */

/** The key names the app's own provider and connector lists use, so a stored key is found by them. */
const KEY_NAMES = [...CONNECTORS, ...PROVIDERS_CURATED, ...PROVIDERS_MORE].flatMap((c) => (c.keyName ? [{ value: c.keyName, detail: c.name }] : []));

/** One value of an optional feature: a stored key, a folder, or a line of text. */
function ExtraValue({ extra, value, keys, onChange }: { extra: Extra; value: string; keys: readonly string[]; onChange: (v: string) => void }) {
  const id = `extra-${extra.name}`;
  const problem = value.trim() === "" ? null : extraProblem(extra.kind, value.trim());
  const unknown = extra.kind === "key" && value !== "" && !problem && !keys.includes(value);
  return (
    <Field label={extra.label} htmlFor={id} hint={problem ? `This value ${problem}.` : unknown ? "No key with this name is stored yet. Add it in Keys." : extra.hint}>
      {extra.kind === "folder" ? (
        <FolderInput id={id} value={value} maxLength={1024} spellCheck={false} aria-invalid={problem ? true : undefined} onChange={onChange} />
      ) : (
        <ComboInput
          id={id}
          value={value}
          maxLength={extra.kind === "line" ? 500 : 1024}
          spellCheck={extra.kind === "line"}
          aria-invalid={problem ? true : undefined}
          choices={extra.kind === "key" ? keys.map((k) => ({ value: k })) : extra.kind === "address" ? [{ value: "http://127.0.0.1:8787" }] : extra.kind === "gigabytes" ? memoryChoices(undefined) : []}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
    </Field>
  );
}

/** The settings with one extra set, or taken out when it is off or empty (only what is set is saved). */
function withExtra(c: DesktopConfig, name: string, value: boolean | string): DesktopConfig {
  const { [name]: _old, ...others } = c.extras ?? {};
  const next = value === false || value === "" ? others : { ...others, [name]: value };
  const { extras: _all, ...rest } = c;
  return Object.keys(next).length > 0 ? { ...rest, extras: next } : rest;
}

/**
 * Settings › Extra features (UIX-11): what needed an environment variable before. Every switch starts off, its values
 * show only while it is on, and saving asks in the native dialog.
 * Security: a token is chosen by the name of its stored key and never shown here (CWE-522); nothing is filled in for an
 * authorization, because that is the person's own statement.
 */
function ExtraFeatures({ config, update }: SectionProps) {
  const bridge = useBridge();
  const stored = useAsync(async () => ({ ok: true as const, data: await bridge.secrets.list() }), []);
  const keys = (stored.data ?? []).map((k) => k.name);
  const extras = config.extras ?? {};
  const set = (name: string, value: boolean | string) => update((c) => withExtra(c, name, value));
  const field = (e: Extra) => <ExtraValue key={e.name} extra={e} value={String(extras[e.name] ?? "")} keys={keys} onChange={(v) => set(e.name, v)} />;
  return (
    <div className="stack">
      {/* The switch for other accounts is in Privacy, where people look for it. */}
      {EXTRAS.filter((e) => e.needs === "" && e.name !== "otherAccounts").map((e) => (
        <Card key={e.name}>
          {e.kind === "switch" ? (
            <>
              <SettingRow title={e.label} description={e.hint}>
                <Switch label={e.label} checked={extras[e.name] === true} onChange={(v) => set(e.name, v)} />
              </SettingRow>
              {extras[e.name] === true ? <div className="grid cols-2" style={{ marginTop: 12 }}>{EXTRAS.filter((v) => v.needs === e.name).map(field)}</div> : null}
            </>
          ) : (
            field(e)
          )}
        </Card>
      ))}
    </div>
  );
}

function Keys() {
  const bridge = useBridge();
  const list = useAsync(async () => ({ ok: true as const, data: await bridge.secrets.list() }), []);
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<SecretMeta | null>(null);
  // SECURITY: the value lives only in the uncontrolled password field and is read once on save (CWE-316).
  const valueRef = useRef<HTMLInputElement>(null);
  // Select the stable servers array and derive from it (a selector must not build a new array on every call).
  const servers = useApp((s) => s.config?.mcp.servers);
  const usedBy = useMemo(
    () => (servers ?? []).flatMap((srv) => (srv.type === "stdio" ? Object.values(srv.env).flatMap((v) => (SECRET_REF.exec(v) ? [{ server: srv.name, ref: SECRET_REF.exec(v)![1] }] : [])) : [])),
    [servers],
  );

  const save = async () => {
    const value = valueRef.current?.value ?? "";
    if (!SECRET_NAME.test(name)) return toast("danger", "Name: letters, digits, dot, underscore or hyphen, up to 64.");
    if (value.trim().length === 0) return toast("danger", "Paste the key value");
    if (new TextEncoder().encode(value).length > MAX_SECRET_BYTES) return toast("danger", "That value is too long for a key");
    setBusy("save");
    const r = await bridge.secrets.set(name, value.trim());
    setBusy(null);
    if (valueRef.current) valueRef.current.value = "";
    if (r.ok) {
      toast("ok", `${name} saved to the keychain`);
      setAdding(false);
      setName("");
      list.refresh();
    } else toast("danger", "Could not save the key", r.error);
  };

  const remove = async (s: SecretMeta) => {
    setConfirm(null);
    setBusy(s.name);
    const r = await bridge.secrets.remove(s.name);
    setBusy(null);
    if (r.ok) {
      toast("ok", `${s.name} removed`);
      list.refresh();
    } else toast("danger", "Could not remove the key", r.error);
  };

  return (
    <div className="stack">
      <Card
        title="Keys"
        subtitle="Stored in your system keychain. NEXUS Desktop never shows a key again after you save it."
        actions={
          <Button size="sm" variant="primary" icon="plus" onClick={() => setAdding(true)}>
            Add key
          </Button>
        }
      >
        {list.loading && !list.data ? (
          <Skeleton lines={2} />
        ) : (list.data ?? []).length === 0 ? (
          <EmptyState icon="key" title="No keys yet">
            Add a key when a tool server needs one, for example a GitHub token.
          </EmptyState>
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Saved</th>
                  <th scope="col">Used by</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {(list.data ?? []).map((s) => {
                  const users = usedBy.filter((u) => u.ref === s.name).map((u) => u.server);
                  return (
                    <tr key={s.name}>
                      <td>
                        <span className="mono">{s.name}</span>
                        <div className="small muted">••••••••</div>
                      </td>
                      <td>{fmtRelative(s.setAt)}</td>
                      <td>{users.length ? users.join(", ") : <span className="muted">Nothing yet</span>}</td>
                      <td>
                        <Button size="sm" variant="ghost" icon="trash" label={`Remove ${s.name}`} busy={busy === s.name} onClick={() => setConfirm(s)} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      <Card title="Using a key">
        <p className="small">
          In a tool server's environment, write <code className="code-inline">{"${secret:NAME}"}</code> instead of the value. NEXUS Desktop fills it in from the keychain when it starts the MCP Gateway, so the value never lands in a settings file.
        </p>
      </Card>

      <Dialog
        open={adding}
        title="Add a key"
        onClose={() => setAdding(false)}
        footer={
          <>
            <Button variant="ghost" onClick={() => setAdding(false)}>
              Cancel
            </Button>
            <Button variant="primary" icon="lock" busy={busy === "save"} onClick={() => void save()}>
              Save to keychain
            </Button>
          </>
        }
      >
        <div className="stack">
          <Field label="Name" htmlFor="key-name" hint="How settings refer to it, for example GITHUB_TOKEN.">
            <ComboInput id="key-name" choices={KEY_NAMES} value={name} maxLength={64} spellCheck={false} autoComplete="off" onChange={(e) => setName(e.target.value.trim())} />
          </Field>
          <Field label="Value" htmlFor="key-value">
            <Input id="key-value" ref={valueRef} type="password" autoComplete="off" spellCheck={false} />
          </Field>
          <div className="small muted">If a key with this name exists, it is replaced.</div>
        </div>
      </Dialog>
      <Dialog
        open={confirm !== null}
        title={`Remove ${confirm?.name ?? ""}?`}
        onClose={() => setConfirm(null)}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              Keep it
            </Button>
            <Button variant="danger" icon="trash" onClick={() => confirm && void remove(confirm)}>
              Remove
            </Button>
          </>
        }
      >
        <p>Tool servers that use this key will fail to start until you add it again.</p>
      </Dialog>
    </div>
  );
}

/* ------------------------------------------------------------------ Appearance */

const ACCENT_CHOICES: { value: AccentId; label: string; color: string }[] = [
  { value: "indigo", label: "Indigo", color: "#5b4bf5" },
  { value: "emerald", label: "Emerald", color: "#047857" },
  { value: "cyan", label: "Cyan", color: "#0e7490" },
  { value: "amber", label: "Amber", color: "#b45309" },
  { value: "rose", label: "Rose", color: "#be123c" },
];

function Appearance({ config, update }: SectionProps) {
  const a = config.appearance;
  const extras = useAppearanceExtras();
  const set = (patch: Partial<typeof a>) => update((c) => ({ ...c, appearance: { ...c.appearance, ...patch } }));
  return (
    <Card title="Appearance">
      <SettingRow title="Theme">
        <Segmented
          label="Theme"
          value={a.theme}
          onChange={(theme) => set({ theme })}
          options={[
            { value: "system", label: "System", icon: "monitor" },
            { value: "light", label: "Light", icon: "sun" },
            { value: "dark", label: "Dark", icon: "moon" },
          ]}
        />
      </SettingRow>
      <SettingRow title="Accent colour" description="All accents meet WCAG 2.2 AA contrast in light and dark modes.">
        <div className="row" style={{ gap: 6, flexWrap: "wrap" }} role="group" aria-label="Accent colour">
          {ACCENT_CHOICES.map((c) => (
            <Button key={c.value} size="sm" variant={extras.accent === c.value ? "primary" : "default"} aria-pressed={extras.accent === c.value} onClick={() => setAppearanceExtras({ accent: c.value })}>
              <span className="accent-swatch" style={{ background: c.color }} aria-hidden="true" />
              {c.label}
            </Button>
          ))}
        </div>
      </SettingRow>
      <SettingRow title="Text size" description="Adjust interface readability scale without zooming browser frames.">
        <Segmented<StringScale>
          label="Text size"
          value={String(extras.uiScale) as StringScale}
          onChange={(v) => setAppearanceExtras({ uiScale: Number(v) as UiScale })}
          options={[
            { value: "95", label: "95%" },
            { value: "100", label: "100%" },
            { value: "105", label: "105%" },
            { value: "110", label: "110%" },
          ]}
        />
      </SettingRow>
      <SettingRow title="Density" description="Compact fits more rows on small screens.">
        <Segmented
          label="Density"
          value={a.density}
          onChange={(density) => set({ density })}
          options={[
            { value: "comfortable", label: "Comfortable" },
            { value: "compact", label: "Compact" },
          ]}
        />
      </SettingRow>
      <SettingRow title="Reduce motion" description="Turns off animations. Your system setting is followed as well.">
        <Switch label="Reduce motion" checked={a.reduceMotion} onChange={(v) => set({ reduceMotion: v })} />
      </SettingRow>
    </Card>
  );
}
type StringScale = "95" | "100" | "105" | "110";

/* ------------------------------------------------------------------ Backup */

function Backup() {
  const bridge = useBridge();
  const [exported, setExported] = useState<string | null>(null);
  const [importText, setImportText] = useState("");
  const [confirmReset, setConfirmReset] = useState(false);
  const file = useRef<HTMLInputElement>(null);

  const doExport = async () => {
    const json = await bridge.config.exportJson();
    setExported(json);
  };
  const download = () => {
    if (!exported) return;
    // A Blob link triggers the shell's save dialog; nothing is uploaded anywhere.
    const url = URL.createObjectURL(new Blob([exported], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "nexus-desktop-settings.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const doImport = async (json: string) => {
    if (new TextEncoder().encode(json).length > MAX_CONFIG_BYTES) return toast("danger", "That file is larger than 64 KiB");
    const r = await bridge.config.importJson(json);
    if (r.ok) {
      setState({ config: r.config });
      setImportText("");
      toast("ok", "Settings imported");
    } else if (r.declined) toast("info", "Import cancelled", "You declined the confirmation.");
    else toast("danger", "Could not import", r.error);
  };
  const doReset = async () => {
    setConfirmReset(false);
    const r = await bridge.config.reset();
    if (r.ok) {
      setState({ config: r.config });
      toast("ok", "Settings reset to defaults");
    } else if (r.declined) toast("info", "Reset cancelled", "You declined the confirmation.");
    else toast("danger", "Could not reset", r.error);
  };

  return (
    <div className="stack">
      <Card title="Export settings" subtitle="A JSON file with every setting. Keys are never included.">
        <div className="stack">
          <div className="row">
            <Button icon="upload" onClick={() => void doExport()}>
              Prepare export
            </Button>
            {exported ? (
              <Button icon="download" onClick={download}>
                Save as file
              </Button>
            ) : null}
          </div>
          {exported ? <CodeBlock code={exported} label="Exported settings" /> : null}
        </div>
      </Card>
      <Card title="Import settings" subtitle="Replaces your settings after checking every value. Program and tool-server changes ask you to confirm.">
        <div className="stack">
          <div className="row">
            <input
              ref={file}
              type="file"
              accept="application/json,.json"
              className="sr-only"
              tabIndex={-1}
              aria-label="Settings file"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (!f) return;
                if (f.size > MAX_CONFIG_BYTES) return toast("danger", "That file is larger than 64 KiB");
                void f.text().then((t) => setImportText(t));
              }}
            />
            <Button icon="folder" onClick={() => file.current?.click()}>
              Choose file
            </Button>
            <span className="small muted">or paste below</span>
          </div>
          <TextArea aria-label="Settings JSON" rows={5} spellCheck={false} value={importText} onChange={(e) => setImportText(e.target.value)} placeholder='{ "version": 1, … }' />
          <div>
            <Button variant="primary" disabled={importText.trim() === ""} onClick={() => void doImport(importText)}>
              Import
            </Button>
          </div>
        </div>
      </Card>
      <SettingsShare />
      <Card title="Reset" subtitle="Puts every setting back to its default. Keys, chats and the activity log are kept.">
        <Button variant="danger" icon="refresh" onClick={() => setConfirmReset(true)}>
          Reset settings
        </Button>
      </Card>
      <Dialog
        open={confirmReset}
        title="Reset all settings?"
        onClose={() => setConfirmReset(false)}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmReset(false)}>
              Cancel
            </Button>
            <Button variant="danger" onClick={() => void doReset()}>
              Reset
            </Button>
          </>
        }
      >
        <p>Services, tool servers, tuning, privacy and appearance go back to their defaults. Export first if you may want them back.</p>
      </Dialog>
    </div>
  );
}

/* ------------------------------------------------------------------ Advanced */

function Advanced({ config, onRunSetup }: SectionProps & { onRunSetup: () => void }) {
  const bridge = useBridge();
  const info = useAsync(async () => ({ ok: true as const, data: await bridge.app.info() }), []);
  const sep = info.data && /^win/i.test(info.data.platform) ? "\\" : "/";
  return (
    <div className="stack">
      <Card
        title="First-run setup"
        subtitle="The steps shown at the first start: find the NEXUS programs, connect Ollama, choose a model, import settings and decide what may leave this computer."
        actions={
          <Button size="sm" icon="sparkles" onClick={onRunSetup}>
            Run setup again
          </Button>
        }
      >
        <p className="small muted">Nothing changes until you finish the steps; closing them keeps your settings as they are.</p>
      </Card>
      <Card title="Files and folders">
        {info.data ? (
          <KeyValues
            items={[
              ["Settings file", <span className="mono small">{info.data.configPath}</span>],
              ["Data folder", <span className="mono small">{info.data.dataDir}</span>],
              ["Engine state", <span className="mono small">{config.engineStatePath ?? [info.data.dataDir, "services", "nexus_state.db"].join(sep)}</span>],
            ]}
          />
        ) : (
          <Skeleton lines={2} />
        )}
      </Card>
      <Card title="Settings as JSON" subtitle="What Save writes, including unsaved changes. Read only.">
        <CodeBlock code={JSON.stringify(config, null, 2)} label="Settings JSON" />
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ view */

function SaveBar({ saved, draft, onDiscard, onSaved }: { saved: DesktopConfig; draft: DesktopConfig; onDiscard: () => void; onSaved: (c: DesktopConfig) => void }) {
  const bridge = useBridge();
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState(false);
  const result = useMemo(() => validateConfig(draft), [draft]);
  const changes = useMemo(() => (result.ok ? configChanges(saved, result.config) : []), [saved, result]);
  const asks = changes.some((c) => c.sensitive);

  const save = async () => {
    if (!result.ok) return toast("danger", "Fix this first", result.error);
    setBusy(true);
    const r = await bridge.config.set(result.config);
    setBusy(false);
    if (r.ok) {
      onSaved(r.config);
      toast("ok", "Settings saved");
      // Apply what a running service reads at start, so the change is real now and not at the next start (F7).
      for (const id of servicesToRestart(saved, r.config, getState().services)) {
        const s = await bridge.services.restart(id);
        if (s.state === "running") toast("ok", `${SERVICE_NAME[id]} restarted`, "It was running with the old settings.");
        else toast("danger", `${SERVICE_NAME[id]} did not restart`, "Start it from Home to use the new settings.");
      }
    } else if (r.declined) toast("info", "Not saved", "You declined the confirmation.");
    else toast("danger", "Could not save", r.error);
  };

  return (
    <div className="save-bar" role="region" aria-label="Unsaved changes">
      {checked ? (
        <ScrollArea className="save-bar-detail" label="Changes to save">
          {!result.ok ? (
            <Callout tone="danger" title="This will not save:">
              {result.error}
            </Callout>
          ) : (
            <ul className="small unstyled stack" style={{ gap: 4 }}>
              {changes.length === 0 ? <li className="muted">No real changes.</li> : null}
              {changes.map((c, i) => (
                <li key={i} className="row">
                  {c.sensitive ? <Badge tone="warn" icon="lock">Asks you</Badge> : <Badge>Change</Badge>}
                  <span>{c.label}</span>
                </li>
              ))}
            </ul>
          )}
        </ScrollArea>
      ) : null}
      <div className="row">
        <span className="small" style={{ flex: 1 }}>
          {result.ok ? `${changes.length} unsaved change${changes.length === 1 ? "" : "s"}${asks ? " · some ask you to confirm" : ""}` : "Unsaved changes need fixing"}
        </span>
        <Button size="sm" variant="ghost" aria-expanded={checked} onClick={() => setChecked(!checked)}>
          {checked ? "Hide changes" : "Check changes"}
        </Button>
        <Button size="sm" variant="ghost" onClick={onDiscard}>
          Discard
        </Button>
        <Button size="sm" variant="primary" icon="check" busy={busy} disabled={!result.ok || changes.length === 0} onClick={() => void save()}>
          Save
        </Button>
      </div>
    </div>
  );
}

const SIMPLE_SECTIONS: ReadonlySet<SectionId> = new Set(["services", "models", "chat", "privacy", "appearance", "backup"]);

export function SettingsView() {
  const saved = useApp((s) => s.config);
  const role = useRole();
  const layout = useLayoutPrefs();
  const [showAll, setShowAll] = useState(() => showsAdvanced(layout.displayMode));
  const [draft, setDraft] = useState<DesktopConfig | null>(null);
  const [section, setSection] = useTab<SectionId>("settings", "services");
  // Bumped on Save and Discard so sections with local text state (arguments, folders) start fresh.
  const [generation, setGeneration] = useState(0);
  const config = draft ?? saved;
  const update = (fn: (c: DesktopConfig) => DesktopConfig) => setDraft((d) => fn(d ?? saved ?? defaultConfig()));
  const dirty = draft !== null && saved !== null && JSON.stringify(draft) !== JSON.stringify(saved);

  if (!config) return <Page title="Settings"><Skeleton lines={6} /></Page>;
  const props: SectionProps = { config, update };
  const views: Record<SectionId, () => ReactNode> = {
    services: () => <Services {...props} />,
    models: () => <Models {...props} />,
    chat: () => <Chat {...props} />,
    tuning: () => <Tuning {...props} />,
    privacy: () => <Privacy {...props} />,
    extras: () => <ExtraFeatures {...props} />,
    keys: () => <Keys />,
    appearance: () => <Appearance {...props} />,
    backup: () => <Backup />,
    advanced: () => (
      <Advanced
        {...props}
        onRunSetup={() => {
          // Opening the wizard leaves this view, so unsaved changes would be lost: ask for a decision first.
          if (dirty) toast("info", "Save or discard your changes first", "The setup steps start from your saved settings.");
          else openSetup();
        }}
      />
    ),
  };
  const visibleSections = showAll ? SECTIONS : SECTIONS.filter((s) => SIMPLE_SECTIONS.has(s.id) || s.id === section);
  const current = SECTIONS.find((s) => s.id === section) ?? SECTIONS[0];

  return (
    <Page title="Settings" description="Changes stay a draft until you save them.">
      <MemberNote role={role} />
      <div className="side-layout">
        <nav className="side-nav" aria-label="Settings sections">
          <div style={{ marginBottom: 8 }}>
            <Segmented<"simple" | "all">
              label="Settings detail level"
              value={showAll ? "all" : "simple"}
              onChange={(v) => setShowAll(v === "all")}
              options={[
                { value: "simple", label: "Simple" },
                { value: "all", label: "All" },
              ]}
            />
          </div>
          <ul className="unstyled stack" style={{ gap: 2 }}>
            {visibleSections.map((s) => (
              <li key={s.id}>
                <button type="button" className="side-link" aria-current={s.id === section ? "page" : undefined} onClick={() => setSection(s.id)}>
                  {s.label}
                </button>
              </li>
            ))}
          </ul>
        </nav>
        <div className="stack" style={{ minWidth: 0 }}>
          <div>
            <h3 className="section-title">{current.label}</h3>
            <p className="small muted">{current.description}</p>
          </div>
          {/* Keys and Backup act immediately through the shell; everything else edits the draft. */}
          <div key={generation} className="stack">
            {views[section]()}
          </div>
        </div>
      </div>
      {dirty && saved && draft ? (
        <SaveBar
          saved={saved}
          draft={draft}
          onDiscard={() => {
            setDraft(null);
            setGeneration((g) => g + 1);
          }}
          onSaved={(c) => {
            setState({ config: c });
            setDraft(null);
            setGeneration((g) => g + 1);
          }}
        />
      ) : null}
    </Page>
  );
}
