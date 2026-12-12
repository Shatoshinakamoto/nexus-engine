/**
 * File: claude-ui/src/layout/StatusBar.tsx
 * Purpose: the bottom status bar (plan NTI-36, LM Studio's "System resources usage" readout): memory in use, CPU use,
 *          the models the runtime has loaded (with the soonest idle-TTL unload), and the experience level. Polls
 *          `system.stats` every 3 seconds and `models.loaded` every 10 seconds, only while the window is visible.
 * Inputs: bridge.system.stats, bridge.runtimeModels.loaded. Outputs: text only.
 * Security: shows counters and model names only (React text, CWE-79); no paths. GPU memory is not probed: opening a
 *           GPU device to read it is GPU work under the owner's GPU rule (docs/security/gpu-safety-rules.md).
 * Dependencies: lib/bridge-context, lib/layoutPrefs.
 */

import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { useLayoutPrefs } from "../lib/layoutPrefs";
import type { SystemStats } from "../bridge/hub-types";

const GIB = 1024 ** 3;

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
export function soonestUnloadMinutes(models: { expires_at: string }[], now: number): number | null {
  const times = models.map((m) => Date.parse(m.expires_at)).filter((t) => Number.isFinite(t) && t > now);
  if (!times.length) return null;
  return Math.max(1, Math.round((Math.min(...times) - now) / 60_000));
}

const LEVEL_LABEL = { simple: "Simple", power: "Power", advanced: "Developer" } as const;

export function StatusBar() {
  const bridge = useBridge();
  const prefs = useLayoutPrefs();
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [loaded, setLoaded] = useState<{ name: string; expires_at: string }[] | null>(null);
  useEffect(() => {
    let alive = true;
    const visible = () => typeof document === "undefined" || document.visibilityState !== "hidden";
    const readStats = () => {
      if (!visible()) return;
      void bridge.system.stats().then((s) => alive && setStats(s), () => undefined);
    };
    const readLoaded = () => {
      if (!visible()) return;
      void bridge.runtimeModels.loaded().then(
        (r) => alive && setLoaded(r.ok ? r.data.models ?? [] : null),
        () => alive && setLoaded(null),
      );
    };
    readStats();
    readLoaded();
    const a = setInterval(readStats, 3_000);
    const b = setInterval(readLoaded, 10_000);
    return () => {
      alive = false;
      clearInterval(a);
      clearInterval(b);
    };
  }, [bridge]);
  const ttl = loaded ? soonestUnloadMinutes(loaded, Date.now()) : null;
  return (
    <footer className="statusbar" role="status" aria-label="System status" data-testid="status-bar">
      <span title="Memory in use on this computer">{memText(stats)}</span>
      <span title="Processor use since the last reading">{cpuText(stats)}</span>
      <span title="Models the runtime has loaded">
        {loaded == null ? "Runtime: not running" : `Loaded: ${loaded.length ? loaded.map((m) => m.name).join(", ") : "none"}`}
        {ttl != null ? ` · unloads in ${ttl} min` : ""}
      </span>
      <span className="spacer" />
      <span title="GPU memory is not read, so the display GPU is never touched">GPU: not probed</span>
      <span title="Experience level (change it in the top bar)">{LEVEL_LABEL[prefs.displayMode]}</span>
    </footer>
  );
}
