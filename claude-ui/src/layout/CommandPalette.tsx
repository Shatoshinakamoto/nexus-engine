/**
 * File: claude-ui/src/layout/CommandPalette.tsx
 * Purpose: Ctrl/⌘ K palette: fuzzy search across views, actions, services, conversations and argument commands
 *          such as "pull llama3.2" (plan P1, idea 40). Keyboard first: Up/Down, Enter, Esc; listbox semantics with
 *          aria-activedescendant (pattern from TandemForge).
 * Security: commands only call bridge methods that already enforce approvals in the shell; argument commands
 *          validate their argument before calling (e.g. Ollama pull references, OLLAMA_PULL_REF).
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { Icon, type IconName } from "../components/Icon";
import { useBridge } from "../lib/bridge-context";
import { fuzzyFilter } from "../lib/fuzzy";
import { paletteCommands } from "../lib/commandCatalog";
import { demoOn, enterDemo } from "../lib/demoMode";
import { modCommands } from "../lib/uiMods";
import { navigate, openCommand, openP2pPage, setState, toast, useApp } from "../lib/store";
import { p2pPaletteEntries } from "../p2p/model";
import { t } from "../strings/en";
import { OLLAMA_PULL_REF } from "../shared/catalog";
import { NAV } from "./nav";
import type { ServiceId } from "../bridge/types";

interface Command {
  id: string;
  section: "Go to" | "Actions" | "Develop" | "Services" | "Conversations";
  label: string;
  hint?: string;
  icon: IconName;
  run: () => void;
}

export function CommandPalette({ onNewChat, onTheme }: { onNewChat: () => void; onTheme: (t: "light" | "dark" | "system") => void }) {
  const open = useApp((s) => s.paletteOpen);
  const uiMods = useApp((s) => s.uiMods);
  const services = useApp((s) => s.services);
  const conversations = useApp((s) => s.conversations);
  const p2pRole = useApp((s) => s.p2pRole);
  const bridge = useBridge();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const close = () => setState({ paletteOpen: false });

  useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
      setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  const commands = useMemo<Command[]>(() => {
    const list: Command[] = NAV.map((n, i) => ({ id: `go-${n.id}`, section: "Go to", label: n.label, hint: i < 9 ? `Ctrl ${i + 1}` : undefined, icon: n.icon, run: () => navigate(n.id) }));
    // X5: Ctrl/Cmd K searches both menus; P2P-AI Network pages open the P2P-AI workspace.
    for (const e of p2pPaletteEntries(p2pRole)) list.push({ id: e.id, section: "Go to", label: e.label, icon: "globe", run: () => openP2pPage(e.page) });
    list.push(
      { id: "new-chat", section: "Actions", label: "New chat", hint: "Ctrl N", icon: "plus", run: onNewChat },
      { id: "theme-dark", section: "Actions", label: "Theme: dark", icon: "moon", run: () => onTheme("dark") },
      { id: "theme-light", section: "Actions", label: "Theme: light", icon: "sun", run: () => onTheme("light") },
      { id: "theme-system", section: "Actions", label: "Theme: follow system", icon: "monitor", run: () => onTheme("system") },
      { id: "shortcuts", section: "Actions", label: "Keyboard shortcuts", hint: "?", icon: "book", run: () => setState({ shortcutsOpen: true }) },
      {
        id: "diagnostics",
        section: "Actions",
        label: "Save a diagnostics report (redacted)",
        icon: "download",
        run: () =>
          void bridge.app.diagnostics().then((r) => (r.ok ? toast("ok", "Diagnostics saved", r.path) : toast("danger", "Could not save diagnostics", r.error))),
      },
    );
    // SHP-23: the window loads again on the fake backend.
    if (!demoOn()) list.push({ id: "demo", section: "Actions", label: t("demo.start"), icon: "play", run: enterDemo });
    for (const s of services) {
      if (s.id === "ollama") continue;
      const running = s.state === "running" || s.state === "starting" || s.state === "unhealthy";
      list.push({
        id: `svc-${s.id}`,
        section: "Services",
        label: `${running ? "Stop" : "Start"} ${s.label}`,
        icon: running ? "stop" : "play",
        run: () => void (running ? bridge.services.stop(s.id as ServiceId) : bridge.services.start(s.id as ServiceId)),
      });
      if (running) list.push({ id: `svc-restart-${s.id}`, section: "Services", label: `Restart ${s.label}`, icon: "refresh", run: () => void bridge.services.restart(s.id as ServiceId) });
    }
    for (const c of conversations.slice(0, 30)) {
      list.push({ id: `conv-${c.id}`, section: "Conversations", label: c.title, icon: "chat", run: () => setState({ view: "chat", activeConversation: c.id }) });
    }
    // SHP-22: every board, coordinator and guard-rail command, from the same table as the terminal and MCP. Last, so
    // that the short list without a query stays what it was.
    for (const c of paletteCommands()) list.push({ id: `cmd-${c.id}`, section: "Develop", label: c.title, icon: "layers", run: () => void openCommand(c.id) });
    // SHP-21: commands of UI mods, with the mod's title behind the label.
    for (const c of modCommands(uiMods)) list.push({ id: `mod-${c.key}`, section: "Develop", label: c.label, hint: t("mods.from", { mod: c.from }), icon: "layers", run: () => void openCommand(c.command, c.with) });
    return list;
  }, [services, conversations, bridge, onNewChat, onTheme, p2pRole, uiMods]);

  const results = useMemo(() => {
    const pull = /^pull\s+(.+)$/i.exec(query.trim());
    const route = /^route:\s*(.+)$/i.exec(query.trim());
    const extra: Command[] = [];
    if (pull) {
      const ref = pull[1].trim();
      extra.push({
        id: "arg-pull",
        section: "Actions",
        label: OLLAMA_PULL_REF.test(ref) ? `Download ${ref} with Ollama` : `"${ref.slice(0, 40)}" is not a valid Ollama model name`,
        icon: "download",
        run: () => {
          if (!OLLAMA_PULL_REF.test(ref)) return;
          void bridge.models.pull(ref).then((r) => (r.ok ? toast("info", "Download started", ref) : r.declined ? toast("info", "Cancelled") : toast("danger", "Download failed", r.error)));
          navigate("models");
        },
      });
    }
    if (route) {
      extra.push({ id: "arg-route", section: "Actions", label: `Which tools would "${route[1].slice(0, 40)}" get?`, icon: "wrench", run: () => setState({ view: "tools", routeQuery: route[1].slice(0, 1024) }) });
    }
    return [...extra, ...fuzzyFilter(commands, pull || route ? "" : query, (c) => `${c.section} ${c.label}`, 40).filter(() => !(pull || route))];
  }, [commands, query, bridge]);

  if (!open) return null;

  const runAt = (i: number) => {
    const cmd = results[i];
    if (!cmd) return;
    close();
    cmd.run();
  };

  let lastSection = "";
  return (
    <>
      <div className="scrim" onClick={close} />
      <div className="palette" role="dialog" aria-modal="true" aria-label="Command palette">
        <div className="palette-input">
          <Icon name="search" />
          <input
            ref={inputRef}
            value={query}
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-list"
            aria-activedescendant={results[active] ? `pal-${results[active].id}` : undefined}
            aria-label="Type a command, a view, or 'pull <model>'"
            placeholder="Type a command, a view, or 'pull llama3.2'"
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((a) => Math.min(results.length - 1, a + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((a) => Math.max(0, a - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                runAt(active);
              } else if (e.key === "Escape") {
                e.preventDefault();
                close();
              }
            }}
          />
          <kbd>Esc</kbd>
        </div>
        <ul className="palette-list" id="palette-list" role="listbox" aria-label="Results">
          {results.length === 0 ? <li className="palette-section">No matches</li> : null}
          {results.map((c, i) => {
            const header = c.section !== lastSection ? c.section : null;
            lastSection = c.section;
            return (
              <li key={c.id} role="presentation">
                {header ? <div className="palette-section">{header}</div> : null}
                <div
                  id={`pal-${c.id}`}
                  role="option"
                  aria-selected={i === active}
                  className="palette-item"
                  onMouseEnter={() => setActive(i)}
                  onClick={() => runAt(i)}
                >
                  <Icon name={c.icon} size={16} />
                  {c.label}
                  {c.hint ? <span className="palette-hint">{c.hint}</span> : null}
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </>
  );
}
