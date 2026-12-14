/**
 * File: claude-ui/src/views/RuntimeMediaRules.tsx
 * Purpose: "Media safety rules" card on Runtime › Safeguards. Lists the runtime's media rules (`media_safeguards.rs`)
 *          with a lock badge, a hover hint and a switch. It is the desktop home of the child-safety "broad screen"
 *          switch the owner asked for on 2026-12-13: the broad word screen false-flags ordinary prompts (a coding
 *          prompt with "explicit" and "kind"), so it can be switched off with a disclaimer, while the narrow
 *          high-precision core stays locked.
 * Inputs: `mediaSafeguardsGet` / `mediaSafeguardsToggle` through the bridge (management calls on the local runtime).
 * Outputs: the card; a switch change goes to the runtime after the person confirms.
 * Security:
 *   - Locked rules get no working switch; the runtime refuses to switch them off anyway (defence in depth, NIST AC-3).
 *   - Switching a rule off first shows its fixed warning in a dialog (the broad screen's warning is the owner's
 *     disclaimer), then the bridge's own approval prompt (the action is in SENSITIVE_RUNTIME_ACTIONS) and the change is
 *     written to the activity log (NIST AU-2, AU-12).
 *   - Runtime text is parsed in `lib/mediaRules.ts` (allow-listed fields, capped sizes, CWE-20) and rendered as React
 *     text (CWE-79). Hover hints are fixed strings, never built from runtime data.
 *   - A `{ ok: false, refused }` answer is shown as a failure, never as success.
 * Dependencies: React, the shared UI kit.
 */
import { useState } from "react";
import { asLoad, useBridge } from "../lib/bridge-context";
import { toast, useAsync } from "../lib/store";
import { BROAD_SCREEN_ID, mediaRuleHint, mediaRuleRows, mediaRuleTitle, parseMediaSafeguards, type MediaRuleRow, type MediaToggleAnswer } from "../lib/mediaRules";
import { Badge, Button, Callout, Card, Dialog, Hint, Skeleton, Switch } from "../components/ui";

/** The card. */
export function MediaRulesCard() {
  const bridge = useBridge();
  const got = useAsync(() => asLoad(bridge.runtime.call<unknown>("mediaSafeguardsGet")), []);
  const [busy, setBusy] = useState<string | null>(null);
  // The row waiting for the person to confirm "switch off" in the dialog.
  const [confirmOff, setConfirmOff] = useState<MediaRuleRow | null>(null);
  // The id whose "why" text is shown inline (the same text as the hover hint, for keyboard and touch users).
  const [why, setWhy] = useState<string | null>(null);

  const parsed = got.data ? parseMediaSafeguards(got.data) : null;
  const rows = parsed ? mediaRuleRows(parsed) : [];

  /** Sends the switch change to the runtime and reports the runtime's own answer. */
  const send = async (row: MediaRuleRow, enabled: boolean) => {
    setBusy(row.rule.id);
    const r = await bridge.runtime.call<MediaToggleAnswer>("mediaSafeguardsToggle", { rule_id: row.rule.id, enabled });
    setBusy(null);
    if (!r.ok) {
      if (r.declined) toast("info", "Cancelled", "You declined the confirmation.");
      else toast("danger", "That did not work", r.error);
      return;
    }
    // SECURITY: the runtime answers 200 with ok:false when it refuses (for example a locked rule); never call that success.
    if (!r.data || r.data.ok !== true) {
      toast("danger", "The runtime refused", typeof r.data?.refused === "string" ? r.data.refused.slice(0, 300) : undefined);
      got.refresh();
      return;
    }
    toast(enabled ? "ok" : "info", `${mediaRuleTitle(row.rule.id)} turned ${enabled ? "on" : "off"}`, enabled ? undefined : "Until the runtime restarts. Set it at start-up with NEXUS_CHILD_SAFETY_BROAD_SCREEN for the broad screen.");
    got.refresh();
  };

  /** Switch handler: turning off goes through the warning dialog first. */
  const onSwitch = (row: MediaRuleRow, next: boolean) => {
    if (row.locked) return;
    if (!next && row.rule.switch_off_warning) {
      setConfirmOff(row);
      return;
    }
    void send(row, next);
  };

  return (
    <Card
      title="Media safety rules"
      subtitle="Checks on prompts and media the runtime makes. Locked rules cannot be switched off. Switching a rule off shows what it risks first and is written to the activity log."
      actions={
        <Button size="sm" icon="refresh" busy={got.loading} onClick={() => got.refresh()}>
          Refresh
        </Button>
      }
    >
      {!parsed && got.loading ? <Skeleton lines={4} /> : null}
      {!parsed && got.error ? <div className="small muted">The runtime did not answer: {got.error}</div> : null}
      {got.data && !parsed ? <div className="small muted">The runtime answered in a shape this app does not know.</div> : null}
      {parsed ? (
        <div className="stack">
          {!parsed.lockedCoreIntact ? (
            <Callout tone="danger" title="The locked child-safety core is not on.">
              This should never happen. Restart the runtime; it turns the core back on at start.
            </Callout>
          ) : null}
          {rows.map((row) => {
            const id = row.rule.id;
            const title = mediaRuleTitle(id);
            const hint = mediaRuleHint(row);
            return (
              <div key={id} className="setting-row" style={{ alignItems: "flex-start" }} data-rule={id}>
                <div className="setting-text">
                  <div className="setting-title row">
                    {title}
                    {row.locked ? (
                      <Badge icon="lock" tone="accent">
                        Locked
                      </Badge>
                    ) : id === BROAD_SCREEN_ID ? (
                      <Badge tone="warn">Switchable until fully reliable</Badge>
                    ) : null}
                    {!row.locked && !row.enabled ? <Badge tone="warn">Off</Badge> : null}
                    <Hint text={hint} />
                  </div>
                  <div className="setting-desc">{row.rule.summary}</div>
                  <button type="button" className="link-button small" aria-expanded={why === id} onClick={() => setWhy(why === id ? null : id)}>
                    {why === id ? "Hide" : row.locked ? "Why is this locked?" : "Why can this be switched off?"}
                  </button>
                  {why === id ? (
                    <div className="stack small" style={{ marginTop: 8 }}>
                      <div>{hint}</div>
                      {row.rule.source ? <div className="muted">Source: {row.rule.source}</div> : null}
                    </div>
                  ) : null}
                </div>
                <div className="setting-control">
                  {row.locked ? (
                    <Switch label={`${title} (locked, always on)`} checked disabled onChange={() => undefined} />
                  ) : (
                    <Switch label={title} checked={row.enabled} disabled={busy === id} onChange={(v) => onSwitch(row, v)} />
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ) : null}
      <Dialog
        open={confirmOff !== null}
        title={confirmOff ? `Switch off: ${mediaRuleTitle(confirmOff.rule.id)}?` : "Switch off?"}
        onClose={() => setConfirmOff(null)}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmOff(null)}>
              Keep it on
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                const row = confirmOff;
                setConfirmOff(null);
                if (row) void send(row, false);
              }}
            >
              Switch off
            </Button>
          </>
        }
      >
        {confirmOff ? (
          <div className="stack">
            <Callout tone="warn" title="Read this first.">
              {confirmOff.rule.switch_off_warning}
            </Callout>
            {confirmOff.rule.id === BROAD_SCREEN_ID ? <div className="small">{mediaRuleHint(confirmOff)}</div> : null}
            <div className="small muted">The change lasts until the runtime restarts and is written to the activity log.</div>
          </div>
        ) : null}
      </Dialog>
    </Card>
  );
}
