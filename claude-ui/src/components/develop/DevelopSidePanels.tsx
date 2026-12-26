/**
 * File: claude-ui/src/components/develop/DevelopSidePanels.tsx
 * Purpose: the right-hand side panels of a Develop chat (Claude desktop's side panes), several open at once:
 *          Context window, Subthreads, Artifacts, Progress (the project's todos and checks) and Environment (model,
 *          mode, style, folders, knowledge, Bypass permissions, tools). The person toggles each panel in the chat
 *          header and chooses Stack (one column, panels above each other) or Columns (one column per panel), like
 *          Claude desktop's multiple side views. The choice is kept in localStorage (lib/develop loadPanels).
 * Inputs: the board, the open chat's thread and conversation, the context breakdown (lib/develop contextBreakdown).
 * Outputs: callbacks only (open a thread, start a subthread, compact, close a panel); no board writes of its own.
 *          Test rail (SHP-8, TestRailPanel.tsx) reads the shell's saved test runs by itself.
 *          UI mods add panels of their own (SHP-21, components/UiMods.tsx); they come after the built-in ones.
 * Security: display only. Artifact and message text renders through Markdown/CodeBlock (no HTML, CWE-79); the
 *          saved panel choice is parsed with an allow-list (CWE-20). Starting a subthread uses the same person
 *          action as the header button.
 * Attribution: Claude desktop side panes (context, artifacts, progress). Ideas only; see CREDITS.md.
 */

import type { ReactNode } from "react";
import type { DevBoard, DevNote, DevThread } from "../../bridge/develop-types";
import type { WorkspaceInfo } from "../../bridge/types";
import { bypassLeft, CHAT_MODE_LABEL, SIDE_PANEL_LABEL, STYLE_LABEL, type ChatMode, type ContextBreakdown, type PanelLayout, type ResponseStyle, type SidePanel } from "../../lib/develop";
import { Badge, Button, Callout, Meter } from "../ui";
import { Icon } from "../Icon";
import { ArtifactTile, ArtifactViewer } from "./DevelopHome";
import { KIND_ICON, KIND_LABEL } from "./DevelopRail";
import TestRailPanel from "./TestRailPanel";
import { ModBlocks } from "../UiMods";
import type { OpenPanel } from "../../lib/uiMods";

function fmtK(n: number): string {
  return n >= 1000 ? `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k` : String(n);
}

/** Minutes and seconds left, e.g. "14:05". */
export function fmtLeft(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

export interface SidePanelsProps {
  open: SidePanel[];
  layout: PanelLayout;
  setLayout: (l: PanelLayout) => void;
  close: (p: SidePanel) => void;
  /** Open panels of UI mods (SHP-21). */
  mods: OpenPanel[];
  closeMod: (key: string) => void;
  board: DevBoard;
  projectId: string;
  thread: DevThread;
  breakdown: ContextBreakdown | null;
  streaming: boolean;
  compacting: boolean;
  onCompact: () => void;
  artifacts: DevNote[];
  shownArtifact: DevNote | null;
  openArtifact: (id: string) => void;
  openThread: (id: string) => void;
  startSubthread: () => void;
  // Environment panel
  model: string;
  mode: ChatMode;
  style: ResponseStyle;
  thinking: boolean;
  temp: number;
  workspaces: WorkspaceInfo[];
  now: number;
  onStopBypass: () => void;
}

/** One panel's frame: title, close button, scrollable body. */
function Pane({ id, title, onClose, children, actions }: { id: SidePanel | "mod"; title: string; onClose: () => void; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className={`dev-pane dev-pane-${id}`} aria-label={title}>
      <header className="dev-pane-head">
        <strong>{title}</strong>
        <span className="row">
          {actions}
          <Button size="sm" variant="ghost" icon="x" label={`Close ${title}`} onClick={onClose} />
        </span>
      </header>
      <div className="dev-pane-body">{children}</div>
    </section>
  );
}

export function DevelopSidePanels(p: SidePanelsProps) {
  const count = p.open.length + p.mods.length;
  if (!count) return null;
  const pct = p.breakdown ? Math.round(p.breakdown.share * 100) : 0;
  const children = p.board.threads.filter((t) => t.parentId === p.thread.id);
  const parent = p.thread.parentId ? p.board.threads.find((t) => t.id === p.thread.parentId) : null;
  const siblings = parent ? p.board.threads.filter((t) => t.parentId === parent.id && t.id !== p.thread.id) : [];
  const project = p.board.projects.find((x) => x.id === p.projectId) ?? null;
  const left = bypassLeft(project, p.now);
  const items = p.board.items.filter((i) => i.projectId === p.projectId && ["now", "review", "blocked", "queued"].includes(i.state));
  const linked = items.filter((i) => i.threadIds.includes(p.thread.id));
  const checks = p.board.checks.filter((c) => c.projectId === p.projectId);

  const body: Record<SidePanel, () => ReactNode> = {
    rail: () => <TestRailPanel />,
    context: () =>
      p.breakdown ? (
        <div className="stack">
          <p className="small">
            <strong className="num">
              {fmtK(p.breakdown.used)} / {fmtK(p.breakdown.limit)}
            </strong>{" "}
            tokens ({pct}%){p.breakdown.measured ? ", measured by the runtime" : ", estimated"}.
          </p>
          <div className="dev-ctxbar" role="img" aria-label={`Context: ${p.breakdown.parts.map((x) => `${x.label} ${x.tokens}`).join(", ")}`}>
            {p.breakdown.parts
              .filter((x) => x.tokens > 0)
              .map((x) => (
                <span key={x.key} className={`dev-ctxbar-part part-${x.key}`} style={{ flexGrow: x.tokens }} title={`${x.label}: ${x.tokens}`} />
              ))}
          </div>
          <ul className="plain-list dev-ctxlist">
            {p.breakdown.parts.map((x) => (
              <li key={x.key} className="row small">
                <span className={`dev-ctxdot part-${x.key}`} aria-hidden="true" />
                <span style={{ flex: 1 }}>{x.label}</span>
                <span className="num">{x.tokens.toLocaleString()}</span>
                <span className="muted num" style={{ width: 40, textAlign: "right" }}>
                  {Math.round((x.tokens / p.breakdown!.limit) * 100)}%
                </span>
              </li>
            ))}
          </ul>
          {p.breakdown.dropped ? <Callout tone="warn">{`${p.breakdown.dropped} older message${p.breakdown.dropped === 1 ? "" : "s"} no longer fit.`}</Callout> : null}
          <Meter value={pct} label="Context used" />
          <Button size="sm" variant="primary" icon="layers" disabled={p.streaming || p.compacting} onClick={p.onCompact}>
            {p.compacting ? "Compacting…" : "Compact now"}
          </Button>
        </div>
      ) : null,
    subthreads: () => (
      <div className="stack">
        {parent ? (
          <button type="button" className="dev-pane-row" onClick={() => p.openThread(parent.id)}>
            <Icon name="chat" size={14} /> <span className="dev-tree-title">↑ {parent.title}</span>
          </button>
        ) : null}
        {children.length ? (
          children.map((t) => (
            <button type="button" key={t.id} className="dev-pane-row" onClick={() => p.openThread(t.id)}>
              <Icon name={KIND_ICON[t.kind]} size={14} />
              <span className="dev-tree-title">{t.title}</span>
              <Badge tone={t.status === "active" ? "ok" : t.status === "waiting" ? "warn" : "neutral"}>{t.status}</Badge>
            </button>
          ))
        ) : (
          <p className="muted small">No subthreads yet. A subthread is a subagent chat that works on one part and reports back here.</p>
        )}
        {siblings.length ? (
          <>
            <span className="muted small">Same parent</span>
            {siblings.map((t) => (
              <button type="button" key={t.id} className="dev-pane-row" onClick={() => p.openThread(t.id)}>
                <Icon name={KIND_ICON[t.kind]} size={14} />
                <span className="dev-tree-title">{t.title}</span>
                <span className="muted small">{KIND_LABEL[t.kind]}</span>
              </button>
            ))}
          </>
        ) : null}
        <Button size="sm" icon="users" onClick={p.startSubthread}>
          New subthread
        </Button>
      </div>
    ),
    artifacts: () =>
      p.artifacts.length ? (
        <div className="stack">
          <ArtifactViewer note={p.shownArtifact ?? p.artifacts[0]} />
          {p.artifacts.length > 1
            ? p.artifacts.map((n) => <ArtifactTile key={n.id} note={n} active={n.id === (p.shownArtifact ?? p.artifacts[0]).id} onOpen={() => p.openArtifact(n.id)} />)
            : null}
        </div>
      ) : (
        <p className="muted small">No artifacts yet. Ask the model to write a plan, a spec or code as an artifact.</p>
      ),
    progress: () => (
      <div className="stack">
        {linked.length ? <span className="muted small">Linked to this chat</span> : null}
        {(linked.length ? linked : items).slice(0, 20).map((i) => (
          <div key={i.id} className="dev-pane-row static">
            <Icon name={i.state === "now" ? "play" : i.state === "review" ? "eye" : i.state === "blocked" ? "lock" : "layers"} size={14} />
            <span className="dev-tree-title">{i.title}</span>
            <Badge tone={i.state === "now" ? "ok" : i.state === "blocked" ? "warn" : "neutral"}>{i.state}</Badge>
          </div>
        ))}
        {!items.length ? <p className="muted small">Nothing queued. Planning chats add goals and todos here.</p> : null}
        {checks.length ? <span className="muted small">Checks</span> : null}
        {checks.slice(0, 12).map((c) => (
          <div key={c.id} className="dev-pane-row static">
            <Icon name={c.passed ? "check" : c.approved ? "shield" : "alert"} size={14} />
            <span className="dev-tree-title">{c.name}</span>
            <Badge tone={c.passed ? "ok" : c.approved ? "info" : "warn"}>{c.passed ? "passed" : c.approved ? "approved" : "needs approval"}</Badge>
          </div>
        ))}
      </div>
    ),
    environment: () => (
      <dl className="dev-envlist small">
        <dt>Model</dt>
        <dd>{p.model}</dd>
        <dt>Mode</dt>
        <dd>{CHAT_MODE_LABEL[p.mode]}</dd>
        <dt>Style</dt>
        <dd>{STYLE_LABEL[p.style]}</dd>
        <dt>Extended thinking</dt>
        <dd>{p.thinking ? "On" : "Off"}</dd>
        <dt>Temperature</dt>
        <dd className="num">{p.temp}</dd>
        <dt>Bypass permissions</dt>
        <dd>
          {left > 0 ? (
            <span className="row">
              <Badge tone="danger">{`On, ${fmtLeft(left)} left`}</Badge>
              <Button size="sm" variant="danger" onClick={p.onStopBypass}>
                Stop bypass
              </Button>
            </span>
          ) : (
            "Off"
          )}
        </dd>
        <dt>Folders</dt>
        <dd>{p.workspaces.length ? p.workspaces.map((w) => w.name).join(", ") : "None attached (Checks › attach)"}</dd>
        <dt>Knowledge</dt>
        <dd>{project?.knowledge?.length ? project.knowledge.join(", ") : "None"}</dd>
        <dt>Tools</dt>
        <dd>Develop board (nexus-develop blocks; also served over MCP by nexus-develop mcp)</dd>
      </dl>
    ),
  };

  return (
    <aside className={`dev-panes layout-${p.layout}`} aria-label="Side panels" style={p.layout === "columns" ? { gridTemplateColumns: `repeat(${count}, minmax(260px, 1fr))` } : undefined}>
      <div className="dev-panes-bar row small">
        <span className="muted">{count} panel{count === 1 ? "" : "s"}</span>
        <span style={{ flex: 1 }} />
        <div className="dev-env-modes" role="radiogroup" aria-label="Panel layout">
          {(["stack", "columns"] as PanelLayout[]).map((l) => (
            <button key={l} type="button" role="radio" aria-checked={p.layout === l} className={`dev-env-mode${p.layout === l ? " on" : ""}`} onClick={() => p.setLayout(l)}>
              {l === "stack" ? "Stack" : "Side by side"}
            </button>
          ))}
        </div>
      </div>
      {p.open.map((id) => (
        <Pane key={id} id={id} title={SIDE_PANEL_LABEL[id]} onClose={() => p.close(id)}>
          {body[id]()}
        </Pane>
      ))}
      {p.mods.map((m) => (
        <Pane key={m.key} id="mod" title={m.title} onClose={() => p.closeMod(m.key)}>
          <ModBlocks blocks={m.blocks} from={m.key} />
        </Pane>
      ))}
    </aside>
  );
}
