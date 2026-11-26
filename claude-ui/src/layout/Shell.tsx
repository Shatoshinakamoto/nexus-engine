/**
 * File: claude-ui/src/layout/Shell.tsx
 * Purpose: The application frame: sidebar navigation, top bar with live service pills and the search trigger,
 *          toast stack, shortcut reference, and the "Demo data" banner for the browser preview.
 * Security: renders only text from state; external links go through bridge.app.openExternal (allow-listed in the
 *          shell). No component here reads or writes secrets.
 */

import { useEffect, type ReactNode } from "react";
import { Icon } from "../components/Icon";
import { Badge, Button, Dialog, Dot } from "../components/ui";
import { asLoad, useBridge } from "../lib/bridge-context";
import { dismissToast, getState, navigate, setSidebarCollapsed, setState, useApp, useAsync, useNow, type ViewId } from "../lib/store";
import { NAV, SHORTCUTS, navItem } from "./nav";
import { t } from "../strings/en";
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
  const collapsed = useApp((s) => s.sidebarCollapsed);
  // `now` ticks once a minute, so the selector stays pure (no Date.now() inside it) and the count still ages out.
  const now = useNow(60_000);
  const auditCount = useApp((s) => s.audit.filter((a) => now - a.ts < 3_600_000 && a.decision === "declined").length);
  const groups = ["Work", "Engine", "App"] as const;
  return (
    <nav className="sidebar" aria-label="Main">
      <div className="brand">
        <div className="brand-mark" aria-hidden="true">
          <Icon name="zap" size={17} />
        </div>
        <div className="brand-text">
          NEXUS Desktop
          <small>Engine control center</small>
        </div>
      </div>
      {groups.map((g) => (
        <div key={g}>
          <div className="nav-group-label">{g}</div>
          {NAV.filter((n) => n.group === g).map((n) => {
            const index = NAV.indexOf(n) + 1;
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
                    <Badge tone="warn">Exp</Badge>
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
      ))}
      <div className="sidebar-footer">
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
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const offline = useAsync(
    () =>
      runtimeUp
        ? asLoad(bridge.runtime.call<{ offline_mode: boolean }>("offlineGet"))
        : Promise.resolve({ ok: true as const, data: { offline_mode: true } }),
    [runtimeUp, bridge],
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
  const services = useApp((s) => s.services);
  const order = ["proxy", "runtime", "gateway", "ollama"];
  const short: Record<string, string> = { proxy: "Proxy", runtime: "Runtime", gateway: "Gateway", ollama: "Ollama" };
  return (
    <>
      <OfflinePill />
      <div className="status-pills" aria-label="Service status">
        {[...services]
          .sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id))
          .map((s) => (
            <button key={s.id} type="button" className="status-pill" onClick={() => navigate("home")} title={`${s.label}: ${STATE_LABEL[s.state]} on port ${s.port}`}>
              <Dot tone={serviceTone(s.state)} pulse={s.state === "starting"} />
              {short[s.id]}
              <span className="sr-only">{STATE_LABEL[s.state]}</span>
            </button>
          ))}
      </div>
    </>
  );
}

function TopBar({ title }: { title: string }) {
  const isMac = typeof navigator !== "undefined" && /Mac/i.test(navigator.platform);
  return (
    <header className="topbar">
      <h1>{title}</h1>
      <span className="spacer" />
      {/* The visible text is the accessible name (WCAG 2.5.3), so no aria-label is set here. */}
      <button type="button" className="search-trigger" onClick={() => setState({ paletteOpen: true })}>
        <Icon name="search" size={15} />
        <span className="search-text">Search or run a command…</span>
        <kbd>{isMac ? "⌘" : "Ctrl"} K</kbd>
      </button>
      <ServicePills />
    </header>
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
  const collapsed = useApp((s) => s.sidebarCollapsed);
  const bridge = useBridge();
  useShortcuts(onNewChat);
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
        <TopBar title={navItem(view as ViewId).label} />
        <main className="content" id="main" tabIndex={-1}>
          {children}
        </main>
      </div>
      <Toasts />
      <ShortcutsDialog />
    </div>
  );
}
