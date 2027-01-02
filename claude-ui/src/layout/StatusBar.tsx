/**
 * File: claude-ui/src/layout/StatusBar.tsx
 * Purpose: the bottom status bar (plan NTI-36, LM Studio's "System resources usage" readout): memory in use, CPU use,
 *          the models in memory (with the soonest idle unload; a click opens Models > Loaded), and the experience
 *          level. Polls `system.stats` every 3 seconds and the loaded models every 10 seconds, only while the window is
 *          visible. Also the number of things that need the person (SHP-19, lib/needsYou.ts), as a button to the list.
 *          UI mods add their items here (SHP-21, components/UiMods.tsx); this bar loads the mods for the whole window.
 * Inputs: bridge.system.stats, bridge.runtimeModels.loaded, develop.act needsYou. Outputs: text, one navigation
 *         button, one toast with a number.
 * Security: shows counters and model names only (React text, CWE-79); no paths. GPU memory is not probed: opening a
 *           GPU device to read it is GPU work under the owner's GPU rule (docs/security/gpu-safety-rules.md).
 * Dependencies: lib/bridge-context, lib/layoutPrefs, lib/loadedModels, lib/store.
 */

import { useEffect, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { useLayoutPrefs } from "../lib/layoutPrefs";
import { useLoadedModels } from "../lib/loadedModels";
import type { SystemStats } from "../bridge/hub-types";
import { noticeFor, POLL_MS, readNeedsYou } from "../lib/needsYou";
import { openCommand, openLoadedModels, toast, useApp } from "../lib/store";
import { loadUiMods } from "../lib/uiMods";
import { ModStatusItems } from "../components/UiMods";
import { t } from "../strings/en";

const GIB = 1024 ** 3;

/** FLM-05 minimum free OS RAM safety floor (1.0 GiB). */
export const MIN_FREE_OS_RAM_BYTES = 1024 * 1024 * 1024;

/** FLM-05 RAM-floor readout derived from `SystemStats` (exported for tests). */
export function ramFloorStatus(s: SystemStats | null): { belowFloor: boolean; label: string } {
  if (!s || s.memAvailable == null) return { belowFloor: false, label: "Floor: n/a" };
  if (s.memAvailable < MIN_FREE_OS_RAM_BYTES) {
    return { belowFloor: true, label: "FLM-05: <1.0 GiB free" };
  }
  return { belowFloor: false, label: "FLM-05: OK" };
}

/** Extracts a 7-40 hex git build SHA enclosed in parentheses from a version string (exported for tests). */
export function extractBuildSha(versionText: string | null | undefined): string | null {
  if (!versionText) return null;
  const match = versionText.match(/\(([0-9a-f]{7,40})\)/i);
  return match ? match[1] : null;
}

/** "6.2 / 16.0 GB" for used / total memory (exported for tests). */
export function memText(s: SystemStats | null): string {
  if (!s || s.memTotal == null || s.memAvailable == null) return "RAM: n/a";
  const used = Math.max(0, s.memTotal - s.memAvailable);
  return `RAM ${(used / GIB).toFixed(1)} / ${(s.memTotal / GIB).toFixed(1)} GB`;
}

/** "CPU 23 %" or "CPU …" before the second reading (exported for tests). */
export function cpuText(s: SystemStats | null): string {
  return s?.cpuPercent == null ? "CPU …" : `CPU ${Math.round(s.cpuPercent)} %`;
}

/** Minutes until the soonest TTL unload, or null (exported for tests). */
export function soonestUnloadMinutes(models: { expiresAt: number | null }[], now: number): number | null {
  const times = models.map((m) => m.expiresAt).filter((t): t is number => t !== null && t > now);
  if (!times.length) return null;
  return Math.max(1, Math.round((Math.min(...times) - now) / 60_000));
}

const LEVEL_LABEL = { simple: "Simple", power: "Power", advanced: "Developer" } as const;

export function StatusBar() {
  const bridge = useBridge();
  const prefs = useLayoutPrefs();
  const [stats, setStats] = useState<SystemStats | null>(null);
  const loaded = useLoadedModels(bridge, 10_000).list?.rows ?? null;
  useEffect(() => {
    let alive = true;
    const visible = () => typeof document === "undefined" || document.visibilityState !== "hidden";
    const readStats = () => {
      if (!visible()) return;
      void bridge.system.stats().then((s) => alive && setStats(s), () => undefined);
    };
    readStats();
    const a = setInterval(readStats, 3_000);
    return () => {
      alive = false;
      clearInterval(a);
    };
  }, [bridge]);
  // SHP-19: asked also while the window is hidden, so the number is right when the person comes back.
  const [waiting, setWaiting] = useState(0);
  const [running, setRunning] = useState(0);
  const mods = useApp((s) => s.uiMods);
  const before = useRef<number | null>(null);
  useEffect(() => {
    let alive = true;
    const look = async () => {
      // SECURITY: read again each time, so a mod whose file changed goes away (NIST CM-5).
      void loadUiMods(bridge);
      const list = await readNeedsYou(bridge);
      if (!alive || !list) return;
      const say = noticeFor(before.current, list);
      before.current = list.waiting;
      setWaiting(list.waiting);
      setRunning(list.rows.filter((r) => r.state === "running").length);
      if (say) toast("info", say);
    };
    void look();
    const timer = setInterval(() => void look(), POLL_MS);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [bridge]);
  const ttl = loaded ? soonestUnloadMinutes(loaded, Date.now()) : null;
  const floor = ramFloorStatus(stats);
  return (
    <footer className="statusbar" role="status" aria-label="System status" data-testid="status-bar">
      <span title="Memory in use on this computer">{memText(stats)}</span>
      <span data-testid="flm05-floor" title="FLM-05 minimum free OS RAM safety floor (1.0 GiB)">{floor.label}</span>
      <span title="Processor use since the last reading">{cpuText(stats)}</span>
      <button type="button" className="statusbar-link" title="Models in memory now. Click to see and eject them." onClick={openLoadedModels}>
        {loaded == null ? "Runtime: not running" : `Loaded: ${loaded.length ? loaded.map((m) => m.name).join(", ") : "none"}`}
        {ttl != null ? ` · unloads in ${ttl} min` : ""}
      </button>
      {waiting ? (
        <button type="button" className="linklike" onClick={() => openCommand("needsYou")}>
          {t("needs.count", { n: String(waiting) })}
        </button>
      ) : null}
      <ModStatusItems list={mods} waiting={waiting} running={running} />
      <span className="spacer" />
      <span title="GPU memory is not read, so the display GPU is never touched">GPU: not probed</span>
      <span title="Experience level (change it in the top bar)">{LEVEL_LABEL[prefs.displayMode]}</span>
    </footer>
  );
}
