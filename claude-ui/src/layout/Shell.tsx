/**
 * File: claude-ui/src/layout/Shell.tsx
 * Purpose: The application frame: sidebar navigation, top bar with live service pills and the search trigger,
 *          toast stack, shortcut reference, and the "Demo data" banner for the browser preview.
 * Security: renders only text from state; external links go through bridge.app.openExternal (allow-listed in the
 *          shell). No component here reads or writes secrets.
 */

import { useEffect, useState, type ReactNode } from "react";
import { Icon } from "../components/Icon";
import { Badge, Button, Dialog, Dot, Drawer, Field, Segmented, Select } from "../components/ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import {
  PRESET_DEFINITIONS,
  applyAppearanceExtras,
  applyLayoutPreset,
  canHideNavItem,
  moveNavItem,
  resetLayoutPrefs,
  setDisplayMode,
  toggleNavHidden,
  useLayoutPrefs,
  visibleNavItems,
  type DisplayMode,
  type LayoutPreset,
} from "../lib/layoutPrefs";
import { dismissToast, getState, navigate, setSidebarCollapsed, setState, useApp, useAsync, useNow, type ViewId } from "../lib/store";
import { NAV, SHORTCUTS, navItem } from "./nav";
import { P2pMenu, P2pStatusPill, WorkspaceSwitch } from "../p2p/P2pWorkspace";
import { p2pPage } from "../p2p/model";
import { t } from "../strings/en";
import { StatusBar, extractBuildSha } from "./StatusBar";
import type { ServiceStatus } from "../bridge/types";

export function serviceTone(s: ServiceStatus["state"]): "ok" | "warn" | "danger" | "neutral" {
  if (s === "running" || s === "external") return "ok";
  if (s === "starting" || s === "unhealthy") return "warn";
  if (s === "crashed") return "danger";
  return "neutral";
}

export const STATE_LABEL: Record<ServiceStatus["state"], string> = {
  running: "Running",
  starting: "Starting",
  unhealthy: "Not responding",
  crashed: "Crashed",
  stopped: "Stopped",
  external: "Running (external)",
  unavailable: "Not installed",
};

function Sidebar() {
  const view = useApp((s) => s.view);
  const workspace = useApp((s) => s.workspace);
  const collapsed = useApp((s) => s.sidebarCollapsed);
  const tuning = useApp((s) => s.config?.tuning);
  const prefs = useLayoutPrefs();
  // A screen opened from Home or search stays in the menu while it is open, also when the level hides it.
  const listed = visibleNavItems(prefs);
  const visible = workspace === "nexus" && !listed.some((n) => n.id === view) ? [...listed, navItem(view)] : listed;
  // `now` ticks once a minute, so the selector stays pure (no Date.now() inside it) and the count still ages out.
  const now = useNow(60_000);
  const auditCount = useApp((s) => s.audit.filter((a) => now - a.ts < 3_600_000 && a.decision === "declined").length);
  const groups = ["Work", "Engine", "App"] as const;
  const activeMode = String(tuning?.active_model_mode ?? "standard_proxy").replace(/_/g, " ");
  const activeTier = String(tuning?.quality_tier ?? "medium").toUpperCase();
  return (
    <nav className="sidebar" aria-label="Main">
      <div className="brand">
        <div className="brand-mark" aria-hidden="true">
          <img src="./logo.png" alt="" width={32} height={32} />
        </div>
        <div className="brand-text">
          NEXUS Desktop
          <small>Engine control center</small>
        </div>
      </div>
      {/* X5 option A: the switch sits above both menus, so one click returns to the other. */}
      <WorkspaceSwitch />
      {/* The entries scroll by themselves; brand, switch and footer stay. All entries need more height than the
          default window has, so without this the last ones (Settings) could not be reached with the mouse. */}
      <div className="nav-scroll">
        {workspace === "p2p" ? <P2pMenu /> : null}
        {workspace === "p2p" ? null : groups.map((g) => {
          const items = visible.filter((n) => n.group === g);
          if (items.length === 0) return null;
          return (
            <div key={g}>
              <div className="nav-group-label">{g}</div>
              {items.map((n) => {
                const index = visible.indexOf(n) + 1;
                return (
                  <button
                    key={n.id}
                    type="button"
                    className="nav-item"
                    aria-current={view === n.id ? "page" : undefined}
                    title={collapsed ? n.label : `${n.description}${index <= 9 ? ` (Ctrl+${index})` : ""}`}
                    onClick={() => navigate(n.id)}
                  >
                    <Icon name={n.icon} />
                    <span className="nav-label">{n.label}</span>
                    {n.badge ? (
                      <span className="nav-badge">
                        <Badge>{n.badge === "Planned" ? "Soon" : "Exp"}</Badge>
                      </span>
                    ) : null}
                    {n.id === "activity" && auditCount > 0 ? (
                      <span className="nav-badge">
                        <Badge tone="accent">{auditCount}</Badge>
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>
          );
        })}
      </div>
      <div className="sidebar-footer">
        <button type="button" className="mode-ribbon" onClick={() => navigate("settings")} title="Active model mode and quality tier (Settings › Engine tuning)">
          <span className="truncate">{activeMode}</span>
          <Badge tone="accent">{activeTier}</Badge>
        </button>
        <button type="button" className="nav-item" onClick={() => setSidebarCollapsed(!collapsed)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
          <Icon name={collapsed ? "chevronRight" : "chevronLeft"} />
          <span className="nav-label">Collapse</span>
        </button>
      </div>
    </nav>
  );
}

/**
 * DR-28 status-bar offline indicator: one always-visible pill next to the service pills.
 * While the runtime cannot be asked, the pill shows the safe default (Offline): the shell
 * refuses outbound bridge calls itself, so "Offline" is true even without the runtime.
 * The tooltip states plainly that the desktop sends no telemetry — a claim the offline
 * smoke test keeps true.
 */
function OfflinePill() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  // PC finding 2026-12-13: the pill kept "Offline" after Offline Mode was turned off, because it read the state only
  // when the runtime started. It now reads again after every change made in the app (offlineRev) and every 30 s
  // while the runtime runs (a change made from the command line or the API).
  const offlineRev = useApp((s) => s.offlineRev);
  const offline = useAsync(
    () =>
      runtimeUp
        ? asLoad(bridge.runtime.call<{ offline_mode: boolean }>("offlineGet"))
        : Promise.resolve({ ok: true as const, data: { offline_mode: true } }),
    [runtimeUp, bridge, offlineRev],
    runtimeUp ? 30_000 : undefined,
  );
  const isOffline = offline.data?.offline_mode ?? true;
  return (
    <div className="status-pills" aria-label="Offline Mode status">
      <button
        type="button"
        className="status-pill"
        onClick={() => navigate("settings")}
        title={`${isOffline ? t("shell.offlineIndicator") : t("shell.offlineOff")} — ${t("app.noTelemetry")}`}
      >
        <Dot tone={isOffline ? "ok" : "warn"} />
        {isOffline ? t("shell.offlineIndicator") : t("shell.offlineOff")}
        <span className="sr-only">{t("app.noTelemetry")}</span>
      </button>
    </div>
  );
}

function ServicePills() {
  const bridge = useBridge();
  const services = useApp((s) => s.services);
  const info = useAsync(async () => ({ ok: true as const, data: await bridge.app.info() }), [bridge]);
  const runtimeService = services.find((s) => s.id === "runtime");
  const buildSha = extractBuildSha(info.data?.version) ?? extractBuildSha(runtimeService?.version);
  const order = ["proxy", "runtime", "gateway", "ollama"];
  const sorted = [...services].sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
  const tones = sorted.map((s) => serviceTone(s.state));
  const up = tones.filter((x) => x === "ok").length;
  const tone = tones.includes("danger") ? "danger" : tones.includes("warn") ? "warn" : up > 0 ? "ok" : "neutral";
  return (
    <>
      <OfflinePill />
      {buildSha ? (
        <div className="status-pills" aria-label="Build version">
          <button
            type="button"
            className="status-pill"
            onClick={() => navigate("help")}
            title={`App: ${info.data?.version ?? "unknown"}${runtimeService?.version ? ` · Runtime: ${runtimeService.version}` : ""}`}
          >
            {`Build ${buildSha}`}
          </button>
        </div>
      ) : null}
      <div className="status-pills" role="group" aria-label="P2P-AI status">
        <P2pStatusPill />
      </div>
      {/* UIX-10: one pill for all services; Home has a card for each. The worst state sets the colour. */}
      <div className="status-pills">
        <button type="button" className="status-pill" onClick={() => navigate("home")} title={sorted.map((s) => `${s.label}: ${STATE_LABEL[s.state]} on port ${s.port}`).join("\n")}>
          <Dot tone={tone} pulse={sorted.some((s) => s.state === "starting")} />
          {`${up} of ${sorted.length} running`}
          <span className="sr-only">{`Services. ${sorted.map((s) => `${s.label}: ${STATE_LABEL[s.state]}`).join(". ")}`}</span>
        </button>
      </div>
    </>
  );
}

function TopBar({ title, onCustomize }: { title: string; onCustomize: () => void }) {
  const isMac = typeof navigator !== "undefined" && /Mac/i.test(navigator.platform);
  const prefs = useLayoutPrefs();
  return (
    <header className="topbar">
      <h1>{title}</h1>
      <span className="spacer" />
      {/* NTI-36: three experience levels (LM Studio's User / Power User / Developer). */}
      <Segmented<DisplayMode>
        label="Experience level"
        value={prefs.displayMode}
        onChange={setDisplayMode}
        options={[
          { value: "simple", label: "Simple" },
          { value: "power", label: "Power" },
          { value: "advanced", label: "Developer" },
        ]}
      />
      <Button size="sm" variant="ghost" icon="panel" onClick={onCustomize} title="Customize sidebar order, hidden tabs and presets">
        Layout
      </Button>
      {/* The visible text is the accessible name (WCAG 2.5.3), so no aria-label is set here. */}
      <button type="button" className="search-trigger" onClick={() => setState({ paletteOpen: true })}>
        <Icon name="search" size={15} />
        <span className="search-text">Search…</span>
        <kbd>{isMac ? "⌘" : "Ctrl"} K</kbd>
      </button>
      <ServicePills />
    </header>
  );
}

function LayoutCustomizerDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const prefs = useLayoutPrefs();
  const hiddenSet = new Set(prefs.hidden);
  return (
    <Drawer open={open} title="Customize workspace layout" onClose={onClose}>
      <div className="stack">
        <Field label="Display preset" htmlFor="layout-preset">
          <Select
            id="layout-preset"
            value={prefs.preset}
            onChange={(e) => applyLayoutPreset(e.target.value as LayoutPreset)}
            options={Object.entries(PRESET_DEFINITIONS).map(([value, d]) => ({ value, label: `${d.label} — ${d.description}` }))}
          />
        </Field>
        <div className="row" style={{ justifyContent: "space-between" }}>
          <strong className="small">Sidebar items</strong>
          <Button size="sm" variant="ghost" icon="refresh" onClick={resetLayoutPrefs}>
            Reset layout
          </Button>
        </div>
        <ul className="stack unstyled">
          {prefs.order.map((id, idx) => {
            const item = navItem(id);
            const hidden = hiddenSet.has(id);
            return (
              <li key={id} className="row" style={{ padding: "6px 10px", border: "1px solid var(--border)", borderRadius: 8 }}>
                <span style={{ flex: 1 }} className={hidden ? "muted" : undefined}>
                  {item.label} <span className="small muted">({item.group})</span>
                </span>
                <Button size="sm" variant="ghost" icon="chevronUp" label={`Move ${item.label} up`} disabled={idx === 0} onClick={() => moveNavItem(id, -1)} />
                <Button size="sm" variant="ghost" icon="chevronDown" label={`Move ${item.label} down`} disabled={idx === prefs.order.length - 1} onClick={() => moveNavItem(id, 1)} />
                {canHideNavItem(id) ? (
                  <Button size="sm" variant="ghost" onClick={() => toggleNavHidden(id, !hidden)}>
                    {hidden ? "+ Show" : "Hide"}
                  </Button>
                ) : (
                  <Badge>Locked</Badge>
                )}
              </li>
            );
          })}
        </ul>
      </div>
    </Drawer>
  );
}

/** The toast stack; also used by the first-run wizard, which replaces this frame while it is open. */
export function Toasts() {
  const toasts = useApp((s) => s.toasts);
  return (
    <div className="toasts" aria-live="polite" aria-atomic="false">
      {toasts.map((t) => (
        <div key={t.id} className={`toast ${t.tone}`} role={t.tone === "danger" ? "alert" : "status"}>
          <Icon name={t.tone === "ok" ? "check" : t.tone === "danger" ? "alert" : "info"} />
          <div className="toast-body">
            <div className="toast-title">{t.title}</div>
            {t.description ? <div className="toast-desc">{t.description}</div> : null}
          </div>
          <Button size="sm" variant="ghost" icon="x" label="Dismiss" onClick={() => dismissToast(t.id)} />
        </div>
      ))}
    </div>
  );
}

function ShortcutsDialog() {
  const open = useApp((s) => s.shortcutsOpen);
  return (
    <Dialog open={open} title="Keyboard shortcuts" onClose={() => setState({ shortcutsOpen: false })}>
      <table className="table">
        <tbody>
          {SHORTCUTS.map(([k, v]) => (
            <tr key={k}>
              <td style={{ width: 180 }}>
                <kbd>{k}</kbd>
              </td>
              <td>{v}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Dialog>
  );
}

/** Global keyboard shortcuts (plan section 5.2). Ignored while typing, except Ctrl/⌘ combinations. */
function useShortcuts(onNewChat: () => void) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      const typing = e.target instanceof HTMLElement && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName);
      if (mod && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setState((s) => ({ paletteOpen: !s.paletteOpen }));
      } else if (mod && e.key.toLowerCase() === "n") {
        e.preventDefault();
        onNewChat();
      } else if (mod && e.key === ",") {
        e.preventDefault();
        navigate("settings");
      } else if (mod && e.key.toLowerCase() === "b") {
        e.preventDefault();
        setSidebarCollapsed(!getState().sidebarCollapsed);
      } else if (mod && /^[1-9]$/.test(e.key)) {
        const item = NAV[Number(e.key) - 1];
        if (item) {
          e.preventDefault();
          navigate(item.id);
        }
      } else if (!mod && !typing && e.key === "?") {
        setState({ shortcutsOpen: true });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onNewChat]);
}

export function Shell({ children, onNewChat }: { children: ReactNode; onNewChat: () => void }) {
  const view = useApp((s) => s.view);
  const workspace = useApp((s) => s.workspace);
  const p2pPageId = useApp((s) => s.p2pPage);
  const collapsed = useApp((s) => s.sidebarCollapsed);
  const bridge = useBridge();
  const [customizerOpen, setCustomizerOpen] = useState(false);
  useShortcuts(onNewChat);
  useEffect(() => {
    applyAppearanceExtras();
  }, []);
  return (
    <div className="shell" data-collapsed={collapsed}>
      {/* WCAG 2.4.1 bypass blocks: the first Tab stop jumps past the sidebar. */}
      <a className="skip-link" href="#main" onClick={(e) => (e.preventDefault(), document.getElementById("main")?.focus())}>
        Skip to content
      </a>
      <Sidebar />
      <div className="main">
        {bridge.kind === "mock" ? (
          <div className="demo-banner" role="note">
            <Icon name="info" size={14} /> Demo data: this is the browser preview. Open NEXUS Desktop to manage real services.
          </div>
        ) : null}
        <TopBar title={workspace === "p2p" ? `P2P-AI Network: ${p2pPage(p2pPageId).label}` : navItem(view as ViewId).label} onCustomize={() => setCustomizerOpen(true)} />
        <main className="content" id="main" tabIndex={-1}>
          {children}
        </main>
        <StatusBar />
      </div>
      <Toasts />
      <ShortcutsDialog />
      <LayoutCustomizerDrawer open={customizerOpen} onClose={() => setCustomizerOpen(false)} />
    </div>
  );
}
