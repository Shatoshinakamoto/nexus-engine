/**
 * File: claude-ui/src/layout/HubStrip.tsx
 * Purpose: the strip shown above a view that belongs to an app-wide hub (layout/hubs.ts, plan QAH-8): the hub's
 *          name and its members as tabs, so related views read as one view with sub-panels.
 * Security: tabs only switch between allow-listed view ids (CWE-20); no data is shown.
 */

import { navigate, type ViewId } from "../lib/store";
import { Tabs } from "../components/ui";
import { hubOf } from "./hubs";

export function HubStrip({ view }: { view: ViewId }) {
  const hub = hubOf(view);
  if (!hub) return null;
  return (
    <div className="hub-strip" title={hub.why}>
      <span className="hub-name small">{hub.label}</span>
      <Tabs<ViewId> label={`${hub.label} views`} value={view} onChange={(v) => navigate(v)} tabs={hub.members.map((m) => ({ value: m.view, label: m.label }))} />
    </div>
  );
}
