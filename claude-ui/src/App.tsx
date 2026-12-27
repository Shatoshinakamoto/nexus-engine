/**
 * File: claude-ui/src/App.tsx
 * Purpose: Root component: loads app info, config, services, audit and vault data from the bridge, subscribes to
 *          shell events, applies the theme, and renders the current view inside the Shell, or the first-run wizard
 *          (views/Setup.tsx) in place of the Shell while setup is not done or was opened again.
 * Inputs: Bridge events (service, log, chat, audit, pull, navigate).
 * Security: events are shape-checked in transport.ts; navigation events may only select a known view id
 *          (allow-list), so a shell deep link cannot inject arbitrary UI state (plan idea 30).
 */

import { Suspense, lazy, useCallback, useEffect, useState, type ComponentType } from "react";
import { useBridge } from "./lib/bridge-context";
import { handleChatEvent, newConversation } from "./lib/chat";
import { getState, navigate, pushAudit, pushLog, setApprovals, setState, toast, upsertService, useApp, type Conversation, type LedgerDay, type ViewId } from "./lib/store";
import { CommandPalette } from "./layout/CommandPalette";
import { NAV } from "./layout/nav";
import { Shell } from "./layout/Shell";
import { HomeView } from "./views/Home";
import { P2pWorkspace } from "./p2p/P2pWorkspace";
import { HubStrip } from "./layout/HubStrip";
import { Skeleton } from "./components/ui";
import { ErrorBoundary } from "./components/ErrorBoundary";
import type { ThemePref } from "./bridge/types";
import { DemoBanner } from "./components/DemoMode";
import { demoOn } from "./lib/demoMode";
import { isAddMcpLink } from "./lib/deepLink";
import { studioLinkRecipe } from "./lib/mediaStudio";
import { WAKE_EVERY_MS, lookOnce } from "./lib/updateWatch";

// Views other than Home load on first use, so the window paints quickly and help pages (bundled docs) and the
// runtime fixtures are only parsed when needed.
const ChatView = lazy(() => import("./views/Chat").then((m) => ({ default: m.ChatView })));
const ModelsView = lazy(() => import("./views/Models").then((m) => ({ default: m.ModelsView })));
const ToolsView = lazy(() => import("./views/Tools").then((m) => ({ default: m.ToolsView })));
const WorkflowsView = lazy(() => import("./views/Workflows").then((m) => ({ default: m.WorkflowsView })));
const MemoryView = lazy(() => import("./views/Memory").then((m) => ({ default: m.MemoryView })));
const RuntimeView = lazy(() => import("./views/Runtime").then((m) => ({ default: m.RuntimeView })));
const ApiView = lazy(() => import("./views/Api").then((m) => ({ default: m.ApiView })));
const ActivityView = lazy(() => import("./views/Activity").then((m) => ({ default: m.ActivityView })));
const RouterView = lazy(() => import("./views/Router").then((m) => ({ default: m.RouterView })));
const Router9View = lazy(() => import("./views/Router9").then((m) => ({ default: m.Router9View })));
const OmniRouteView = lazy(() => import("./views/OmniRoute").then((m) => ({ default: m.OmniRouteView })));
const SwarmView = lazy(() => import("./views/Swarm").then((m) => ({ default: m.SwarmView })));
const FourthModeView = lazy(() => import("./views/FourthMode").then((m) => ({ default: m.FourthModeView })));
// ARTEX agent-security panel (ARX-10, 2026-12-12); remove this line and the `artex` VIEWS entry to drop the feature.
const ArtexView = lazy(() => import("./views/Artex").then((m) => ({ default: m.ArtexView })));
const ResearchView = lazy(() => import("./views/Research").then((m) => ({ default: m.ResearchView })));
const StudioView = lazy(() => import("./views/Studio").then((m) => ({ default: m.StudioView })));
const ConnectionsView = lazy(() => import("./views/Connections").then((m) => ({ default: m.ConnectionsView })));
// Develop tab and the IDE page (owner 2026-12-05, plan DEV-1..DEV-9; "Choose your IDE", plan FQK-3); remove these lines and the two
// VIEWS entries to drop the feature.
const DevelopView = lazy(() => import("./views/Develop").then((m) => ({ default: m.DevelopView })));
const IdeView = lazy(() => import("./views/IdeChooser").then((m) => ({ default: m.IdeChooserView })));
// SHP-22: the form of a command that was picked in the palette.
const CommandForm = lazy(() => import("./components/CommandForm"));
const HelpView = lazy(() => import("./views/Help").then((m) => ({ default: m.HelpView })));
const SettingsView = lazy(() => import("./views/Settings").then((m) => ({ default: m.SettingsView })));
// The first-run wizard is shown once, so it loads only when needed.
const SetupWizard = lazy(() => import("./views/Setup"));

const VIEWS: Record<ViewId, ComponentType> = {
  home: HomeView,
  chat: ChatView,
  models: ModelsView,
  tools: ToolsView,
  workflows: WorkflowsView,
  memory: MemoryView,
  runtime: RuntimeView,
  api: ApiView,
  connections: ConnectionsView,
  activity: ActivityView,
  help: HelpView,
  settings: SettingsView,
  router: RouterView,
  router9: Router9View,
  omniroute: OmniRouteView,
  swarm: SwarmView,
  fourth: FourthModeView,
  research: ResearchView,
  studio: StudioView,
  develop: DevelopView,
  ide: IdeView,
  artex: ArtexView,
};

function useTheme() {
  const appearance = useApp((s) => s.config?.appearance);
  const [systemDark, setSystemDark] = useState(() => window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false);
  useEffect(() => {
    const q = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (!q) return;
    const on = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    q.addEventListener("change", on);
    return () => q.removeEventListener("change", on);
  }, []);
  useEffect(() => {
    const pref = appearance?.theme ?? "system";
    const theme = pref === "system" ? (systemDark ? "dark" : "light") : pref;
    const root = document.documentElement;
    root.dataset.theme = theme;
    root.dataset.density = appearance?.density ?? "comfortable";
    root.dataset.reduceMotion = String(appearance?.reduceMotion ?? false);
  }, [appearance, systemDark]);
}

/**
 * Looks for an update once a day when the person turned that on (LTX-X6). It only tells them; the app checks its own
 * privacy switch on every look, and installing stays behind their confirmation.
 */
function useUpdateWatch(): void {
  const bridge = useBridge();
  const allowed = useApp((s) => s.config?.privacy.allowUpdateChecks) ?? false;
  useEffect(() => {
    if (!allowed) return;
    const look = async () => {
      const version = await lookOnce(allowed, () => bridge.updates.check());
      if (version) toast("info", `NEXUS Desktop ${version} is available`, "Settings › Privacy › Check now shows what is new and installs it.");
    };
    void look();
    const timer = setInterval(() => void look(), WAKE_EVERY_MS);
    return () => clearInterval(timer);
  }, [allowed, bridge]);
}

export function App() {
  const bridge = useBridge();
  const view = useApp((s) => s.view);
  const workspace = useApp((s) => s.workspace);
  const setupDone = useApp((s) => s.config?.setupDone);
  const setupOpen = useApp((s) => s.setupOpen);
  useTheme();
  useUpdateWatch();

  useEffect(() => {
    const off = bridge.events.on((e) => {
      switch (e.type) {
        case "service":
          upsertService(e.status);
          if (e.status.state === "crashed") toast("danger", `${e.status.label} stopped unexpectedly`, e.status.lastError ?? undefined);
          break;
        case "log":
          pushLog(e.entry);
          break;
        case "chat":
          handleChatEvent(bridge, e.event);
          break;
        case "audit":
          pushAudit(e.entry);
          break;
        case "approvals":
          setApprovals(e.pending);
          break;
        case "pull":
          setState((s) => ({ pulls: { ...s.pulls, [e.progress.pullId]: e.progress } }));
          if (e.progress.done) {
            if (e.progress.error) toast("danger", `Download of ${e.progress.model} failed`, e.progress.error);
            else toast("ok", `${e.progress.model} is ready`);
          }
          break;
        case "navigate":
          // SECURITY: only known view ids are accepted from the shell (allow-list).
          if (NAV.some((n) => n.id === e.view)) navigate(e.view as ViewId);
          break;
        case "link":
          // NTI-96: a clicked "Add to NEXUS" link opens the review card in Connections; nothing is saved here
          // (the card reads it through localMcp.fromLink and Save still asks natively, NTI-37).
          if (isAddMcpLink(e.kind, e.link)) {
            setState({ pendingLink: e.link });
            navigate("connections");
          } else {
            // LTX-D1: `nexus://studio/<recipe>` opens Studio with that recipe picked. SECURITY: it starts nothing.
            const recipe = studioLinkRecipe(e.kind, e.link);
            if (recipe) {
              setState({ studioRecipe: recipe });
              navigate("studio");
            }
          }
          break;
      }
    });
    void (async () => {
      const [config, services, audit, conversations, ledger, approvals] = await Promise.all([
        bridge.config.get(),
        bridge.services.list(),
        bridge.audit.list(200),
        bridge.vault.read<Conversation[]>("conversations"),
        bridge.vault.read<LedgerDay[]>("ledger"),
        bridge.approvals.pending(),
      ]);
      // A confirmation that started before the window loaded is still listed; later changes arrive as events.
      setApprovals(approvals);
      const convs = conversations.ok && Array.isArray(conversations.value) ? conversations.value : [];
      setState({
        config,
        services,
        audit,
        conversations: convs,
        activeConversation: convs[0]?.id ?? null,
        ledger: ledger.ok && Array.isArray(ledger.value) ? ledger.value : [],
        vaultAvailable: conversations.ok,
      });
    })().catch((e: unknown) => toast("danger", "Could not load the app state", e instanceof Error ? e.message : String(e)));
    return off;
  }, [bridge]);

  const onNewChat = useCallback(() => {
    const cfg = getState().config;
    newConversation(cfg?.chat.defaultModel || "llama3.2");
  }, []);

  const onTheme = useCallback(
    (theme: ThemePref) => {
      const cfg = getState().config;
      if (!cfg) return;
      const next = { ...cfg, appearance: { ...cfg.appearance, theme } };
      void bridge.config.set(next).then((r) => r.ok && setState({ config: r.config }));
    },
    [bridge],
  );

  // The wizard replaces the frame (no sidebar, palette or shortcuts) until setup is finished or skipped; the
  // events above keep flowing, so service and download updates still reach the store.
  if (setupDone === false || (setupOpen && setupDone !== undefined)) {
    return (
      <>
        {/* SHP-23: the wizard has no Shell, and the demo needs its label everywhere. */}
        {demoOn() ? <DemoBanner /> : null}
        <Suspense fallback={<Skeleton lines={6} />}>
          <SetupWizard />
        </Suspense>
      </>
    );
  }

  const View = VIEWS[view] ?? HomeView;
  return (
    <>
      <Shell onNewChat={onNewChat}>
        {/* SECURITY: a crashing view shows a short message instead of a blank window (CWE-209, availability). */}
        <ErrorBoundary key={workspace === "p2p" ? "p2p" : view}>
          {workspace === "p2p" ? (
            // X5 option A: the P2P-AI Network workspace (its own menu, 15 pages) replaces the NEXUS view.
            <P2pWorkspace />
          ) : (
            <>
              {/* App-wide hubs (plan QAH-8): related views show one strip of sub-panel tabs. */}
              <HubStrip view={view} />
              <Suspense fallback={<Skeleton lines={6} />}>
                <View />
              </Suspense>
            </>
          )}
        </ErrorBoundary>
      </Shell>
      <CommandPalette onNewChat={onNewChat} onTheme={onTheme} />
      <Suspense fallback={null}>
        <CommandForm />
      </Suspense>
    </>
  );
}
