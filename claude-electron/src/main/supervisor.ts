/**
 * File: claude-electron/src/main/supervisor.ts
 * Purpose: Starts, watches and stops the local NEXUS services (proxy, runtime, MCP gateway) and detects Ollama,
 *          following the state machine of plan section 4.4: stopped → starting → running ⇄ unhealthy → crashed →
 *          automatic restart with back-off (1, 2, 4 … 30 s, at most 5 restarts in 10 minutes), external when the
 *          port already answers, unavailable when the program is missing.
 * Inputs: the validated config (programs, ports, args), launch plans from claude-ui shared/launch.ts, keychain
 *         values for `${secret:NAME}` references, health probes on 127.0.0.1.
 * Outputs: ServiceStatus updates and LogEntry lines (forwarded to the renderer as events), audit entries.
 * Security:
 *  - Only programs from the validated config run, without a shell, bound to 127.0.0.1 (launch.ts reserves the
 *    bind flags; CWE-78, NIST SC-7). Secrets are resolved from the keychain only at spawn time and never logged
 *    (CWE-532, CWE-798); the gateway token is 32 CSPRNG bytes held in memory for this session only.
 *  - Never stops a process it did not start: services already answering on their port are "external" unless
 *    the orphan check proves they are this app's own children from the last session (CWE-283).
 *  - Bounded restarts (crash-loop guard), bounded logs, fixed timeouts (CWE-400).
 *  - No service starts by itself before the first-run setup was finished or skipped (plan section 5.5), so a
 *    program the person has not seen is never run unasked at the first launch (CWE-427, CWE-829).
 *  - An engine state file chosen in the settings (plan section 5.6) is checked before every proxy start: it must
 *    still be the person's own SQLite file that no other user can change; otherwise the proxy is not started and
 *    the refusal is audited (CWE-73, CWE-367, CWE-732; NIST AU-2).
 *  - Starts, stops, crash-loop trips and adoptions are written to the audit log (NIST AU-2, AU-12).
 *  - pids.json is written one write at a time, each with the newest records, and a shutdown returns only after
 *    the last write has finished, so quitting never leaves a half-written temporary file or an older list behind
 *    (CWE-362, CWE-459).
 * Dependencies: claude-ui shared/launch.ts, config.ts (SECRET_REF), audit.ts types; ./spawn, ./service-logs,
 *               ./http (probes), ./fsutil.
 */

import { randomBytes } from "node:crypto";
import { sep as pathSep } from "node:path";
import type { DesktopConfig, LogEntry, ServiceId, ServiceStatus } from "../../../claude-ui/src/bridge/types.ts";
import type { NewAuditEntry } from "../../../claude-ui/src/shared/audit.ts";
import { SECRET_REF } from "../../../claude-ui/src/shared/config.ts";
import { buildLaunchPlan, type LaunchPlan } from "../../../claude-ui/src/shared/launch.ts";
import { fail } from "./errors.ts";
import { readTextCapped, writeFileAtomic } from "./fsutil.ts";
import { cleanLogLine, LogRing, RateGate } from "./service-logs.ts";
import type { ChildHandle, Spawner } from "./spawn.ts";

export type ManagedId = Exclude<ServiceId, "ollama">;
export const MANAGED: readonly ManagedId[] = ["proxy", "runtime", "gateway"];
const LABELS: Record<ServiceId, string> = { proxy: "NEXUS Proxy", runtime: "NEXUS Runtime", gateway: "MCP Gateway", ollama: "Ollama" };

/** Timer functions, injectable so tests can run the state machine on a fake clock. */
export interface Clock {
  now(): number;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}
export const realClock: Clock = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => {
    const t = setTimeout(fn, ms);
    t.unref?.();
    return t;
  },
  clearTimeout: (h) => clearTimeout(h as NodeJS.Timeout),
};

export interface SupervisorDeps {
  config: () => DesktopConfig;
  dataDir: string;
  /** Starts proxy and runtime (and the gateway when no dedicated gateway spawner is given). */
  spawner: Spawner;
  /** Electron: runs the gateway script with utilityProcess. */
  gatewaySpawner?: Spawner;
  /** Bundled gateway script, or null when this build has none. */
  gatewayScript: string | null;
  probe: (port: number, path?: string) => Promise<{ ok: boolean; body: unknown }>;
  portInUse: (port: number) => Promise<boolean>;
  resolveProgram: (name: string) => Promise<string | null>;
  programVersion: (program: string) => Promise<string | null>;
  resolveSecrets: (names: readonly string[]) => Promise<Map<string, string | null>>;
  /**
   * Checks a chosen engine state file before the proxy starts (./setup engineStateProblem): null when it can be
   * used, otherwise the plain-English reason. Required, so no build can start the proxy on an unchecked file.
   */
  checkEngineState: (path: string) => Promise<string | null>;
  audit: (fields: NewAuditEntry) => Promise<unknown>;
  emitStatus: (status: ServiceStatus) => void;
  emitLog: (entry: LogEntry) => void;
  writeLog?: (entry: LogEntry) => void;
  /** Called when a service this app started reaches Running (the proxy re-applies saved tuning). */
  onRunning?: (id: ManagedId) => void;
  /** Orphan check: returns a handle when `pid` is provably this app's child from the last session. */
  adopt?: (id: ManagedId, record: PidRecord) => Promise<ChildHandle | null>;
  /** Linux process identity of a fresh child, stored in pids.json. */
  identify?: (pid: number) => Promise<{ exe: string; startTicks: string } | null>;
  pidsFile: string;
  clock?: Clock;
  /** Timings, shortened in tests. */
  timings?: Partial<Timings>;
}

export interface Timings {
  startTimeoutMs: number;
  startPollMs: number;
  healthEveryMs: number;
  healthBackgroundMs: number;
  stopGraceMs: number;
  killWaitMs: number;
  restartBaseMs: number;
  restartMaxMs: number;
  crashWindowMs: number;
  maxRestarts: number;
  failedProbesForUnhealthy: number;
}
export const DEFAULT_TIMINGS: Timings = {
  startTimeoutMs: 20_000,
  startPollMs: 250,
  healthEveryMs: 2_000,
  healthBackgroundMs: 10_000,
  stopGraceMs: 5_000,
  killWaitMs: 2_000,
  restartBaseMs: 1_000,
  restartMaxMs: 30_000,
  crashWindowMs: 10 * 60_000,
  maxRestarts: 5,
  failedProbesForUnhealthy: 3,
};

export interface PidRecord {
  pid: number;
  startedAt: number;
  exe: string;
  startTicks: string | null;
}

interface Slot {
  id: ServiceId;
  status: ServiceStatus;
  child: ChildHandle | null;
  stopping: boolean;
  busy: boolean;
  crashes: number[];
  restartTimer: unknown;
  healthTimer: unknown;
  failedProbes: number;
  logs: LogRing;
  gate: RateGate;
  lastStderr: string;
}

/** Collects the keychain names an MCP config refers to with `${secret:NAME}`. */
export function secretRefs(config: DesktopConfig): string[] {
  const names = new Set<string>();
  for (const s of config.mcp.servers) {
    if (s.type !== "stdio") continue;
    for (const v of Object.values(s.env)) {
      const m = SECRET_REF.exec(v);
      if (m) names.add(m[1]);
    }
  }
  return [...names];
}

export class Supervisor {
  private readonly slots = new Map<ServiceId, Slot>();
  private readonly t: Timings;
  private readonly clock: Clock;
  private background = false;
  private ollamaTimer: unknown = null;
  private disposed = false;
  /** One gateway token per app session, shared by the proxy and the gateway (never written to disk). */
  private readonly gatewayToken = randomBytes(32).toString("hex");
  private versions = new Map<string, string | null>();

  constructor(private readonly deps: SupervisorDeps) {
    this.t = { ...DEFAULT_TIMINGS, ...deps.timings };
    this.clock = deps.clock ?? realClock;
    const cfg = deps.config();
    for (const id of [...MANAGED, "ollama"] as ServiceId[]) {
      const port = id === "ollama" ? cfg.services.ollama.port : cfg.services[id].port;
      const clock = this.clock;
      this.slots.set(id, {
        id,
        status: { id, label: LABELS[id], state: "stopped", managed: id !== "ollama", port, url: `http://127.0.0.1:${port}`, pid: null, restarts: 0, startedAt: null, lastError: null, version: null, adopted: false },
        child: null,
        stopping: false,
        busy: false,
        crashes: [],
        restartTimer: null,
        healthTimer: null,
        failedProbes: 0,
        logs: new LogRing(),
        gate: new RateGate(undefined, () => clock.now()),
        lastStderr: "",
      });
    }
  }

  private slot(id: unknown): Slot {
    // SECURITY: only the four known ids resolve (allow-list; prototype keys are not Map entries, CWE-1321).
    const s = typeof id === "string" ? this.slots.get(id as ServiceId) : undefined;
    if (!s) fail("E_BAD_REQUEST", "Unknown service.");
    return s;
  }

  private set(s: Slot, patch: Partial<ServiceStatus>): void {
    // "Left running from last session" holds only while that same process runs: any other state ends the offer.
    const ends = patch.state !== undefined && patch.state !== "running" && patch.state !== "unhealthy";
    s.status = { ...s.status, ...patch, ...(ends && patch.adopted === undefined ? { adopted: false } : {}) };
    this.deps.emitStatus({ ...s.status });
  }

  /** Adds a line to a service's log (already-trusted system lines are cleaned the same way). */
  private log(s: Slot, stream: LogEntry["stream"], raw: string): void {
    const entry: LogEntry = { ts: this.clock.now(), service: s.id as ServiceId, stream, line: cleanLogLine(raw) };
    if (stream === "stderr" && entry.line) s.lastStderr = entry.line;
    s.logs.push(entry);
    this.deps.writeLog?.(entry);
    if (s.gate.allow()) this.deps.emitLog(entry);
  }

  list(): ServiceStatus[] {
    return [...this.slots.values()].map((s) => ({ ...s.status }));
  }

  logs(id: unknown, limit: number): LogEntry[] {
    return this.slot(id).logs.tail(limit);
  }

  /** Health checks every 2 s while the window is visible, every 10 s in the background. */
  setBackground(background: boolean): void {
    this.background = background;
  }

  /** Re-reads ports from the config (after a save); running services keep their port until restarted. */
  refreshPorts(): void {
    const cfg = this.deps.config();
    for (const s of this.slots.values()) {
      if (s.child || s.status.state === "external") continue;
      const port = s.id === "ollama" ? cfg.services.ollama.port : cfg.services[s.id as ManagedId].port;
      if (port !== s.status.port) this.set(s, { port, url: `http://127.0.0.1:${port}` });
    }
  }

  /**
   * First look at every service at app start: adopts or marks external what already runs, then auto-starts
   * enabled services that have autoStart on, once the first-run setup was finished or skipped.
   */
  async init(): Promise<void> {
    const records = await this.readPids();
    for (const id of MANAGED) {
      const s = this.slot(id);
      const probe = await this.deps.probe(s.status.port);
      if (!probe.ok) continue;
      const record = records[id];
      const handle = record && this.deps.adopt ? await this.deps.adopt(id, record) : null;
      if (handle) {
        this.attach(s, handle);
        // Keep the record, so pids.json still lets a later launch adopt the same process again.
        this.pidCache[id] = record!;
        // adopted: true shows Home's "Left running from last session: Stop / Keep" until the person answers (PR 4c).
        this.set(s, { state: "running", managed: true, pid: handle.pid, startedAt: record!.startedAt, lastError: null, adopted: true });
        this.log(s, "system", `Left running from the last session (PID ${handle.pid}); NEXUS Desktop manages it again.`);
        await this.deps.audit({ action: "services.adopt", target: id, decision: "auto", detail: `Re-attached to PID ${handle.pid} after matching its program and start time`, digest: "0".repeat(64) });
        this.watchHealth(s);
      } else {
        this.markExternal(s, probe.body);
      }
    }
    await this.writePids();
    this.pollOllama();
    const cfg = this.deps.config();
    for (const id of MANAGED) {
      const c = cfg.services[id];
      const s = this.slot(id);
      if (!(c.enabled && c.autoStart && s.status.state === "stopped")) continue;
      // SECURITY: nothing starts by itself before the first-run setup was finished or skipped. Until then the person
      // has not seen which programs the settings point at, so a program found on PATH is never run unasked
      // (plan section 5.5; CWE-427, CWE-829). The wizard starts the proxy itself when it finishes.
      if (!cfg.setupDone) {
        this.log(s, "system", "Not started automatically: the first-run setup is not finished yet.");
        continue;
      }
      await this.start(id, "Auto-start at launch").catch(() => undefined);
    }
  }

  private markExternal(s: Slot, body: unknown): void {
    const version = body && typeof body === "object" && typeof (body as { version?: unknown }).version === "string" ? String((body as { version: string }).version).slice(0, 32) : null;
    this.set(s, { state: "external", managed: false, pid: null, startedAt: null, version, lastError: null });
    this.log(s, "system", `Something already answers on 127.0.0.1:${s.status.port}; it was started outside NEXUS Desktop and is left alone.`);
    this.watchHealth(s);
  }

  /** Ollama is only detected, never started or stopped by the app. */
  private pollOllama(): void {
    const s = this.slot("ollama");
    const tick = async () => {
      if (this.disposed) return;
      const port = this.deps.config().services.ollama.port;
      const r = await this.deps.probe(port, "/api/version");
      const version = r.ok && r.body && typeof r.body === "object" && typeof (r.body as { version?: unknown }).version === "string" ? String((r.body as { version: string }).version).slice(0, 32) : null;
      const state = r.ok ? "external" : "stopped";
      if (state !== s.status.state || port !== s.status.port || version !== s.status.version) {
        this.set(s, { state, port, url: `http://127.0.0.1:${port}`, version, managed: false, lastError: r.ok ? null : "Ollama is not running (or not installed)." });
      }
      this.ollamaTimer = this.clock.setTimeout(() => void tick(), this.t.healthBackgroundMs);
    };
    void tick();
  }

  /**
   * Starts a managed service. Returns its status (also when it ends up unavailable, external, or stopped because
   * its port is taken by another program; `lastError` then says what to do).
   * @throws BridgeError E_BUSY when the service is already starting or stopping.
   */
  async start(id: unknown, reason = "Started from the app"): Promise<ServiceStatus> {
    const s = this.slot(id);
    if (s.id === "ollama") return { ...s.status };
    if (s.busy) fail("E_BUSY", `${s.status.label} is already starting or stopping.`);
    if (["starting", "running", "unhealthy", "external"].includes(s.status.state)) return { ...s.status };
    s.busy = true;
    try {
      this.clearRestart(s);
      return await this.launch(s as Slot & { id: ManagedId }, reason);
    } finally {
      s.busy = false;
    }
  }

  private async launch(s: Slot & { id: ManagedId }, reason: string): Promise<ServiceStatus> {
    const cfg = this.deps.config();
    const svc = cfg.services[s.id];
    const port = svc.port;
    if (port !== s.status.port) this.set(s, { port, url: `http://127.0.0.1:${port}` });
    if (!svc.enabled) {
      this.set(s, { state: "stopped", lastError: "Turned off in Settings › Services." });
      return { ...s.status };
    }
    const probe = await this.deps.probe(port);
    if (probe.ok) {
      this.markExternal(s, probe.body);
      return { ...s.status };
    }
    if (await this.deps.portInUse(port)) {
      // The card shows lastError with the next step; returning the status (not throwing) keeps auto-start and
      // the Home buttons on one path.
      this.set(s, { state: "stopped", lastError: `Port ${port} is used by another program. Choose another port in Settings › Services or close that program.` });
      this.log(s, "system", `Port ${port} is taken by a program that does not answer as ${s.status.label}; nothing was started.`);
      return { ...s.status };
    }

    // Find what to run.
    let program: string | null;
    let spawner = this.deps.spawner;
    if (s.id === "gateway") {
      if (!this.deps.gatewayScript) {
        this.set(s, { state: "unavailable", lastError: "This build does not include the MCP gateway." });
        return { ...s.status };
      }
      if (this.deps.gatewaySpawner) {
        spawner = this.deps.gatewaySpawner;
        program = this.deps.gatewayScript;
      } else {
        program = await this.deps.resolveProgram(svc.binary);
      }
    } else {
      program = await this.deps.resolveProgram(svc.binary);
    }
    if (!program) {
      this.set(s, { state: "unavailable", lastError: `${svc.binary} was not found. Install it, or enter its full path in Settings › Services.` });
      this.log(s, "system", `Could not find the program ${svc.binary} (searched the app's own folder and absolute PATH entries).`);
      return { ...s.status };
    }

    // Resolve keychain references just before the start; values stay in memory only.
    let secrets: Map<string, string | null> = new Map();
    if (s.id === "gateway") {
      try {
        secrets = await this.deps.resolveSecrets(secretRefs(cfg));
      } catch (error) {
        this.set(s, { state: "stopped", lastError: (error as Error).message });
        return { ...s.status };
      }
    }
    // SECURITY: the proxy's engine state file, when the person chose one, is checked again before every start: it
    // may have been replaced or opened up since it was confirmed (CWE-73, CWE-367; plan section 5.6).
    if (s.id === "proxy" && cfg.engineStatePath !== null) {
      const problem = await this.deps.checkEngineState(cfg.engineStatePath);
      if (problem !== null) {
        const message = `The engine state file was not used: ${problem} Choose another file in Settings › Services, or clear it to use this app's own.`;
        this.set(s, { state: "stopped", lastError: message });
        this.log(s, "system", message);
        await this.deps.audit({ action: "services.start", target: s.id, decision: "failed", detail: `Not started: the engine state file was refused (${problem})`.slice(0, 300), digest: "0".repeat(64) });
        return { ...s.status };
      }
    }
    const planned = buildLaunchPlan(cfg, s.id, { dataDir: this.deps.dataDir, sep: pathSep as "/" | "\\", gatewayScript: this.deps.gatewayScript ?? undefined }, { gatewayToken: this.gatewayToken, resolveSecret: (n) => secrets.get(n) ?? null });
    if (!planned.ok) {
      this.set(s, { state: "stopped", lastError: planned.error });
      this.log(s, "system", planned.error);
      return { ...s.status };
    }
    const plan: LaunchPlan = planned.plan;
    // The app may have started quitting while this start looked up the program and keys: start nothing then, so
    // no child outlives the app's shutdown.
    if (this.disposed) return { ...s.status };

    let child: ChildHandle;
    try {
      child = spawner.spawn(plan, program);
    } catch {
      this.set(s, { state: "crashed", lastError: `${svc.binary} could not be started.` });
      return { ...s.status };
    }
    s.stopping = false;
    s.failedProbes = 0;
    s.lastStderr = "";
    this.attach(s, child);
    // utilityProcess (the gateway) knows its PID only after its `spawn` event: wait for it, at most 5 s, so the
    // status and pids.json carry the PID the orphan check needs.
    if (child.spawned) {
      let timer: unknown = null;
      await Promise.race([child.spawned, new Promise<void>((r) => void (timer = this.clock.setTimeout(r, 5_000)))]);
      if (timer !== null) this.clock.clearTimeout(timer);
      // A child that ended (or was stopped) during the wait was already handled by `exited`, which set the
      // crashed or stopped state and any restart; this start must not overwrite that with Starting.
      if (s.child !== child) return { ...s.status };
    }
    const startedAt = this.clock.now();
    this.set(s, { state: "starting", managed: true, pid: child.pid, startedAt, lastError: null });
    // SECURITY: the log shows the program and arguments but never environment values (CWE-532).
    this.log(s, "system", `Starting ${program} ${plan.args.join(" ")}`.trim());
    await this.deps.audit({ action: "services.start", target: s.id, decision: "auto", detail: reason, digest: "0".repeat(64) });
    if (child.pid !== null && this.deps.identify) {
      const ident = await this.deps.identify(child.pid);
      await this.recordPid(s.id, { pid: child.pid, startedAt, exe: ident?.exe ?? program, startTicks: ident?.startTicks ?? null });
    }

    const healthy = await this.waitHealthy(s, port);
    if (healthy) {
      const version = await this.versionOf(s.id === "gateway" ? null : program);
      // The child may have ended, or been stopped and replaced, while its version was read (up to 3 s): only a
      // service that is still starting with this same child becomes Running, so a crash is never hidden.
      if (s.status.state !== "starting" || s.child !== child) return { ...s.status };
      this.set(s, { state: "running", version, lastError: null });
      this.log(s, "system", `Running on 127.0.0.1:${port}`);
      this.watchHealth(s);
      this.deps.onRunning?.(s.id);
    }
    return { ...s.status };
  }

  private async versionOf(program: string | null): Promise<string | null> {
    if (!program) return null;
    if (!this.versions.has(program)) this.versions.set(program, await this.deps.programVersion(program));
    return this.versions.get(program) ?? null;
  }

  private attach(s: Slot, child: ChildHandle): void {
    s.child = child;
    child.onLine((stream, line) => this.log(s, stream, line));
    child.onExit((code, signal) => void this.exited(s, child, code, signal));
  }

  private waitHealthy(s: Slot, port: number): Promise<boolean> {
    const deadline = this.clock.now() + this.t.startTimeoutMs;
    return new Promise((resolve) => {
      const tick = async () => {
        if (s.status.state !== "starting" || !s.child) return resolve(false);
        const r = await this.deps.probe(port);
        if (s.status.state !== "starting") return resolve(false);
        if (r.ok) return resolve(true);
        if (this.clock.now() >= deadline) {
          this.log(s, "system", `No healthy answer within ${Math.round(this.t.startTimeoutMs / 1000)} seconds; stopping it.`);
          s.status = { ...s.status, lastError: `Did not report healthy within ${Math.round(this.t.startTimeoutMs / 1000)} seconds.` };
          s.child.kill("SIGKILL");
          return resolve(false);
        }
        this.clock.setTimeout(() => void tick(), this.t.startPollMs);
      };
      void tick();
    });
  }

  private watchHealth(s: Slot): void {
    if (s.healthTimer) this.clock.clearTimeout(s.healthTimer);
    const tick = async () => {
      s.healthTimer = null;
      if (this.disposed) return;
      const state = s.status.state;
      if (state !== "running" && state !== "unhealthy" && state !== "external") return;
      const r = await this.deps.probe(s.status.port);
      if (s.status.state !== state) return;
      if (state === "external") {
        if (!r.ok) {
          this.set(s, { state: "stopped", version: null, lastError: null });
          this.log(s, "system", "The service started outside NEXUS Desktop stopped answering.");
          return;
        }
      } else if (r.ok) {
        s.failedProbes = 0;
        if (state === "unhealthy") this.set(s, { state: "running", lastError: null });
      } else if (++s.failedProbes >= this.t.failedProbesForUnhealthy && state === "running") {
        this.set(s, { state: "unhealthy", lastError: "Not answering health checks." });
        this.log(s, "system", `${this.t.failedProbesForUnhealthy} health checks in a row failed.`);
      }
      s.healthTimer = this.clock.setTimeout(() => void tick(), this.background ? this.t.healthBackgroundMs : this.t.healthEveryMs);
    };
    s.healthTimer = this.clock.setTimeout(() => void tick(), this.background ? this.t.healthBackgroundMs : this.t.healthEveryMs);
  }

  private async exited(s: Slot, child: ChildHandle, code: number | null, signal: string | null): Promise<void> {
    if (s.child !== child) return;
    s.child = null;
    if (s.healthTimer) this.clock.clearTimeout(s.healthTimer);
    s.healthTimer = null;
    // The state changes synchronously, before any file is written, so a caller that awaited the exit (stop) sees
    // the final state; pids.json is updated afterwards.
    const forget = () => this.recordPid(s.id as ManagedId, null);
    const how = signal === "SPAWN_ERROR" ? "could not be started" : signal ? `ended by signal ${signal}` : `exited with code ${code ?? "unknown"}`;
    if (s.stopping) {
      this.set(s, { state: "stopped", pid: null, startedAt: null, lastError: null });
      this.log(s, "system", `Stopped (${how}).`);
      await forget();
      return;
    }
    const now = this.clock.now();
    s.crashes = [...s.crashes.filter((t) => now - t < this.t.crashWindowMs), now];
    const detail = s.lastStderr ? `${how}: ${s.lastStderr.slice(0, 200)}` : how;
    this.log(s, "system", `Stopped unexpectedly (${how}).`);
    if (s.crashes.length > this.t.maxRestarts || this.disposed) {
      // Crash-loop guard: stop retrying and tell the person.
      const msg = `Stopped after ${s.crashes.length} crashes in ${Math.round(this.t.crashWindowMs / 60_000)} minutes. Check its log, then start it again.`;
      this.set(s, { state: this.disposed ? "stopped" : "crashed", pid: null, startedAt: null, lastError: this.disposed ? null : `${detail}. ${msg}` });
      if (!this.disposed) this.set(s, { state: "stopped" });
      await forget();
      if (!this.disposed) await this.deps.audit({ action: "services.crashLoop", target: s.id, decision: "auto", detail: msg, digest: "0".repeat(64) });
      return;
    }
    this.set(s, { state: "crashed", pid: null, startedAt: null, lastError: detail });
    const delay = Math.min(this.t.restartMaxMs, this.t.restartBaseMs * 2 ** (s.crashes.length - 1));
    this.log(s, "system", `Restarting in ${Math.round(delay / 1000)} s (attempt ${s.crashes.length} of ${this.t.maxRestarts}).`);
    s.restartTimer = this.clock.setTimeout(() => {
      s.restartTimer = null;
      if (this.disposed || s.status.state !== "crashed" || s.busy) return;
      this.set(s, { restarts: s.status.restarts + 1, state: "stopped" });
      void this.start(s.id, "Automatic restart after a crash").catch(() => undefined);
    }, delay);
    await forget();
  }

  private clearRestart(s: Slot): void {
    if (s.restartTimer) this.clock.clearTimeout(s.restartTimer);
    s.restartTimer = null;
  }

  /**
   * Keeps a service taken over from the last session ("Left running from last session: Keep"), so Home stops
   * offering Stop / Keep for it. The answer is recorded (NIST AU-2). A service that was not taken over is left as is.
   * @param id a service id (allow-listed); @returns its status.
   */
  async keep(id: unknown): Promise<ServiceStatus> {
    const s = this.slot(id);
    if (!s.status.adopted) return { ...s.status };
    this.set(s, { adopted: false });
    this.log(s, "system", "Kept running from the last session.");
    await this.deps.audit({ action: "services.keep", target: s.id, decision: "allowed", detail: `Kept PID ${s.status.pid ?? "?"} running from the last session`, digest: "0".repeat(64) });
    return { ...s.status };
  }

  /** Stops a managed service: SIGTERM to its group, then SIGKILL after 5 s. External services are left alone. */
  async stop(id: unknown, reason = "Stopped from the app"): Promise<ServiceStatus> {
    const s = this.slot(id);
    if (s.id === "ollama") return { ...s.status };
    if (s.status.state === "external") {
      this.set(s, { lastError: "Started outside NEXUS Desktop; stop it where it was started." });
      return { ...s.status };
    }
    if (s.busy && s.status.state !== "starting") fail("E_BUSY", `${s.status.label} is already changing state.`);
    this.clearRestart(s);
    const child = s.child;
    if (!child) {
      if (s.status.state !== "stopped" && s.status.state !== "unavailable") this.set(s, { state: "stopped", pid: null, startedAt: null });
      return { ...s.status };
    }
    s.stopping = true;
    if (s.healthTimer) this.clock.clearTimeout(s.healthTimer);
    s.healthTimer = null;
    const exited = new Promise<void>((resolve) => child.onExit(() => resolve()));
    child.kill("SIGTERM");
    const graceful = await this.race(exited, this.t.stopGraceMs);
    if (!graceful) {
      this.log(s, "system", `Did not stop within ${Math.round(this.t.stopGraceMs / 1000)} seconds; forcing it.`);
      child.kill("SIGKILL");
      await this.race(exited, this.t.killWaitMs);
    }
    if (s.child === child) {
      // The exit event never came; treat the process as gone. Its pids.json record is kept, so if it is in fact
      // still running, the next launch's orphan check can take it over instead of calling it external.
      s.child = null;
      this.set(s, { state: "stopped", pid: null, startedAt: null });
    }
    // pids.json is up to date before the stop is reported: the exit queued its write before this point (as in
    // the Rust supervisor, where the exit task writes before it signals the stop).
    await this.pidWritesDone();
    await this.deps.audit({ action: "services.stop", target: s.id, decision: "auto", detail: reason, digest: "0".repeat(64) });
    return { ...s.status };
  }

  async restart(id: unknown): Promise<ServiceStatus> {
    await this.stop(id, "Restart requested");
    return this.start(id, "Restart requested");
  }

  private race(p: Promise<void>, ms: number): Promise<boolean> {
    return new Promise((resolve) => {
      const timer = this.clock.setTimeout(() => resolve(false), ms);
      void p.then(() => {
        this.clock.clearTimeout(timer);
        resolve(true);
      });
    });
  }

  /** Stops every service this app started (app quit). Returns once pids.json holds the final list. */
  async shutdown(): Promise<void> {
    this.disposed = true;
    if (this.ollamaTimer) this.clock.clearTimeout(this.ollamaTimer);
    await Promise.all(MANAGED.map(async (id) => {
      const s = this.slot(id);
      this.clearRestart(s);
      if (s.child) await this.stop(id, "App closed").catch(() => undefined);
    }));
    // SECURITY: the app exits right after this; a pids.json write still in progress would be cut off and leave a
    // temporary file in the services folder (CWE-459). Each exit queues its write before a stop hears of it.
    await this.pidWritesDone();
  }

  // pids.json: what the orphan check needs at the next launch (plan section 4.8).
  private pidCache: Partial<Record<ManagedId, PidRecord>> = {};
  /** The queue of pids.json writes (see writePids). */
  private pidWrites: Promise<void> = Promise.resolve();

  private async readPids(): Promise<Partial<Record<ManagedId, PidRecord>>> {
    try {
      const text = await readTextCapped(this.deps.pidsFile, 64 * 1024);
      if (!text) return {};
      const v = JSON.parse(text) as { v?: number; services?: Record<string, PidRecord> };
      const out: Partial<Record<ManagedId, PidRecord>> = {};
      for (const id of MANAGED) {
        const r = v?.services?.[id];
        if (r && Number.isInteger(r.pid) && r.pid > 1 && typeof r.exe === "string" && typeof r.startedAt === "number") out[id] = { pid: r.pid, startedAt: r.startedAt, exe: r.exe, startTicks: typeof r.startTicks === "string" ? r.startTicks : null };
      }
      return out;
    } catch {
      return {};
    }
  }

  private async recordPid(id: ManagedId, record: PidRecord | null): Promise<void> {
    if (record) this.pidCache[id] = record;
    else delete this.pidCache[id];
    await this.writePids();
  }

  /**
   * Queues a write of pids.json. Writes run one at a time and each one reads the records when its turn comes, so
   * two exits close together can never leave the older list in the file (CWE-362); the Rust supervisor's
   * `pid_writes` turn does the same.
   */
  private writePids(): Promise<void> {
    const next = this.pidWrites.then(async () => {
      try {
        await writeFileAtomic(this.deps.pidsFile, JSON.stringify({ v: 1, services: this.pidCache }, null, 2));
      } catch {
        // The orphan check is a convenience; failing to record never blocks a service.
      }
    });
    this.pidWrites = next;
    return next;
  }

  /** Waits until every queued pids.json write has finished, including writes queued while waiting. */
  private async pidWritesDone(): Promise<void> {
    let last: Promise<void>;
    do {
      last = this.pidWrites;
      await last;
    } while (last !== this.pidWrites);
  }
}
