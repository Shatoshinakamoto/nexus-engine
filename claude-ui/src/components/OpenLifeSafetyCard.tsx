/**
 * File: claude-ui/src/components/OpenLifeSafetyCard.tsx
 * Purpose: Place for the OpenLife safety controls (`NXH-CON-06`). No agent is connected to the app yet, so every
 *          control is disabled and says "Not built yet" (VID-1). `evaluateOpenLifeAction` is the rule a real Enable
 *          control will have to follow.
 * Security: no control may suggest that it stops or starts an agent when it does not (CWE-655). React text nodes only
 *           (`CWE-79`); no timers (`CCR-1`, `CCR-5`).
 */
import { Button, Callout, Card, Field, Select } from "./ui";

export type OpenLifeCardState =
  | "DISABLED_DEFAULT"
  | "RUNNING"
  | "PAUSED_NEEDS_HUMAN"
  | "PAUSED_SPEND_CAP"
  | "PAUSED_KILL_SWITCH";

export function evaluateOpenLifeAction(params: {
  state: OpenLifeCardState;
  wakeSecs: number;
  dailyCapCents: number;
  spentCents: number;
  captchaQueue: string[];
}): { canEnable: boolean; nextState: OpenLifeCardState; reason: string } {
  if (params.state === "PAUSED_KILL_SWITCH") {
    return { canEnable: false, nextState: "PAUSED_KILL_SWITCH", reason: "kill_switch_engaged" };
  }
  if (params.captchaQueue.length > 0) {
    return { canEnable: false, nextState: "PAUSED_NEEDS_HUMAN", reason: "captcha_requires_human" };
  }
  if (params.wakeSecs < 60) {
    return { canEnable: false, nextState: params.state, reason: "wake_interval_below_60s_ccr5" };
  }
  if (params.spentCents >= params.dailyCapCents) {
    return { canEnable: false, nextState: "PAUSED_SPEND_CAP", reason: "daily_spend_cap_reached" };
  }
  return { canEnable: true, nextState: "RUNNING", reason: "ok" };
}

/** The only choice of a select that no code reads. */
const NOT_BUILT = [{ value: "", label: "Not built yet" }];

/** The card. Security: no state and no handlers, so it cannot show an agent as enabled or stopped. */
export function OpenLifeSafetyCard() {
  return (
    <Card title="OpenLife safety controls (NXH-CON-06)" subtitle="Not built yet. No agent runs from this app.">
      <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
        <Field label="Adaptive wake cadence">
          <Select disabled value="" options={NOT_BUILT} />
        </Field>
        <Field label="Daily spend ceiling">
          <Select disabled value="" options={NOT_BUILT} />
        </Field>
      </div>

      <div className="row" style={{ gap: 8, marginTop: 12, flexWrap: "wrap" }}>
        <Button disabled>Enable (not built yet)</Button>
        <Button disabled>Kill switch (not built yet)</Button>
      </div>

      <div style={{ marginTop: 12 }}>
        <Callout tone="info">
          These controls start nothing and stop nothing. There is no CAPTCHA queue and no token quarantine to show.
        </Callout>
      </div>
    </Card>
  );
}
