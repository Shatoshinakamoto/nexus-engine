/**
 * File: claude-ui/src/components/SubPanelHub.tsx
 * Purpose: the universal "hub with sub-panels" used across the app (plan QAH-7/QAH-8, owner request 2026-12-07):
 *          one tab strip over several panels that used to be separate pages or tabs, plus an optional second panel
 *          shown beside the first ("Show beside"), so two related panels can be watched at once (for example the
 *          Security audit next to Checks). Develop › Quality uses it; any view can.
 * Inputs: the panel list (id, label, render) from the caller; the person's choices. Outputs: rendered panels.
 * Security: the remembered choice is plain UI state in localStorage, read back only when it names a panel in the
 *           current list (allow-list, CWE-20); nothing secret is stored. Panels render their own content.
 * Dependencies: React, components/ui (Tabs, Select).
 */

import { useEffect, useState, type ReactNode } from "react";
import { Select, Tabs } from "./ui";

export interface SubPanel<T extends string> {
  id: T;
  label: string;
  count?: number;
  /** Renders the panel. Called only for the shown panels. */
  render: () => ReactNode;
}

/** Reads a remembered id, or null when it is not one of `ids` (CWE-20). */
function remembered<T extends string>(
  key: string | undefined,
  ids: readonly T[],
): T | null {
  if (!key) return null;
  try {
    const v = window.localStorage.getItem(key);
    return v !== null && (ids as readonly string[]).includes(v)
      ? (v as T)
      : null;
  } catch {
    return null;
  }
}

function remember(key: string | undefined, v: string): void {
  if (!key) return;
  try {
    window.localStorage.setItem(key, v);
  } catch {
    /* storage may be off; the choice just is not kept */
  }
}

/**
 * A tab strip over sub-panels with an optional second panel beside the first.
 * @param label accessible name of the tab strip.
 * @param panels the sub-panels, in order.
 * @param value the shown panel when the caller controls it (for example from a route); otherwise local state.
 * @param onChange told when the person picks another panel.
 * @param storageKey when set, the "beside" choice is remembered under this key.
 */
export function SubPanelHub<T extends string>({
  label,
  panels,
  value,
  onChange,
  storageKey,
}: {
  label: string;
  panels: SubPanel<T>[];
  value?: T;
  onChange?: (v: T) => void;
  storageKey?: string;
}) {
  const ids = panels.map((p) => p.id);
  const [local, setLocal] = useState<T>(value ?? ids[0]!);
  const [beside, setBeside] = useState<T | "">(
    () =>
      remembered(storageKey ? `${storageKey}.beside` : undefined, ids) ?? "",
  );
  useEffect(() => {
    if (value !== undefined) setLocal(value);
  }, [value]);
  const shown = ids.includes(local) ? local : ids[0]!;
  const main = panels.find((p) => p.id === shown)!;
  const second =
    beside && beside !== shown
      ? panels.find((p) => p.id === beside)
      : undefined;
  const besideId = `${label.replace(/[^A-Za-z0-9]+/g, "-")}-beside`;
  const pick = (v: T) => {
    setLocal(v);
    onChange?.(v);
  };
  return (
    <div className="subhub stack">
      <div className="row subhub-bar">
        {/* PC check 2026-12-13 (1280x820): the tabs did not wrap and ran under "Show beside", so Docs, Checks and
            Credits could not be clicked. The tabs now wrap onto more lines and the beside picker moves as one block. */}
        <div className="subhub-tabs">
          <Tabs<T>
            label={label}
            value={shown}
            onChange={pick}
            tabs={panels.map((p) => ({
              value: p.id,
              label: p.label,
              count: p.count,
            }))}
          />
        </div>
        <div className="row subhub-beside-pick">
          <label className="small muted" htmlFor={besideId}>
            Show beside
          </label>
          <Select
            id={besideId}
            aria-label={`${label}: panel shown beside`}
            value={beside}
            onChange={(e) => {
              const v = e.target.value as T | "";
              setBeside(v);
              remember(storageKey ? `${storageKey}.beside` : undefined, v);
            }}
            options={[
              { value: "", label: "Nothing" },
              ...panels
                .filter((p) => p.id !== shown)
                .map((p) => ({ value: p.id, label: p.label })),
            ]}
          />
        </div>
      </div>
      <div className={second ? "subhub-cols" : undefined}>
        <section aria-label={main.label} className="subhub-panel">
          {main.render()}
        </section>
        {second ? (
          <section
            aria-label={`${second.label} (beside)`}
            className="subhub-panel subhub-beside"
          >
            <h3 className="small muted">{second.label}</h3>
            {second.render()}
          </section>
        ) : null}
      </div>
    </div>
  );
}
