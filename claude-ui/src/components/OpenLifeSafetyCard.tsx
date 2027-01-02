/**
 * File: claude-ui/src/components/OpenLifeSafetyCard.tsx
 * Purpose: Picker-first (`CCR-2`, `CCR-3`) OpenLife consumer safety dashboard
 *          (`NXH-CON-06`): `default_enabled: false`, adaptive wake >= 60 s,
 *          daily spend ceiling, `PAUSED_NEEDS_HUMAN` CAPTCHA queue, unsolicited
 *          token/memecoin quarantine bin (auto-claim blocked), and kill switch.
 * Security: React text nodes only (`CWE-79`); zero background timers (`CCR-1`, `CCR-5`).
 */
import { useState } from "react";
import { Badge, Button, Callout, Card, Field, Select } from "./ui";

export type OpenLifeCardState =
  | "DISABLED_DEFAULT"
  | "RUNNING"
  | "PAUSED_NEEDS_HUMAN"
  | "PAUSED_SPEND_CAP"
  | "PAUSED_KILL_SWITCH";

export interface QuarantinedToken {
  symbol: string;
  sender: string;
  autoClaimed: false;
}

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

const WAKE_OPTIONS = [
  { value: "60", label: "1 min (CCR-5 floor)" },
  { value: "300", label: "5 min (Recommended)" },
  { value: "900", label: "15 min (Low power)" },
];

const CAP_OPTIONS = [
  { value: "50", label: "$0.50 / day" },
  { value: "100", label: "$1.00 / day" },
  { value: "500", label: "$5.00 / day" },
];

export function OpenLifeSafetyCard() {
  const [state, setState] = useState<OpenLifeCardState>("DISABLED_DEFAULT");
  const [wakeSecs, setWakeSecs] = useState("300");
  const [dailyCapCents, setDailyCapCents] = useState("100");
  const [captchaQueue, setCaptchaQueue] = useState<string[]>([]);
  const [quarantine, setQuarantine] = useState<QuarantinedToken[]>([]);
  const [notice, setNotice] = useState("");

  const handleEnable = () => {
    const res = evaluateOpenLifeAction({
      state,
      wakeSecs: Number(wakeSecs),
      dailyCapCents: Number(dailyCapCents),
      spentCents: 0,
      captchaQueue,
    });
    setState(res.nextState);
    setNotice(res.canEnable ? "Agent enabled explicitly by user." : `Blocked: ${res.reason}`);
  };

  const handleSimCaptcha = () => {
    setCaptchaQueue((q) => [...q, `captcha-${q.length + 1}`]);
    setState("PAUSED_NEEDS_HUMAN");
    setNotice("CAPTCHA detected: paused immediately (no automated bypass).");
  };

  const handleSimAirdrop = () => {
    setQuarantine((items) => [
      ...items,
      { symbol: `AIRDROP${items.length + 1}`, sender: "0xuntrusted", autoClaimed: false },
    ]);
    setNotice("Unsolicited token quarantined (auto-claim disabled).");
  };

  const handleKillSwitch = () => {
    setState("PAUSED_KILL_SWITCH");
    setNotice("Kill switch engaged: outbound actions halted.");
  };

  const tone =
    state === "RUNNING"
      ? "ok"
      : state === "PAUSED_NEEDS_HUMAN" || state === "PAUSED_KILL_SWITCH"
        ? "danger"
        : "neutral";

  return (
    <Card
      title="OpenLife Consumer Safety Controls (NXH-CON-06)"
      subtitle="Default off (`default_enabled: false`) with adaptive wake >= 60 s, hard CAPTCHA pause, airdrop quarantine, and kill switch."
    >
      <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
        <Badge tone={tone}>{state}</Badge>
        <Badge tone="neutral">default_enabled: false</Badge>
        <Badge tone={captchaQueue.length > 0 ? "warn" : "ok"}>
          CAPTCHA queue: {captchaQueue.length}
        </Badge>
        <Badge tone="neutral">Quarantined tokens: {quarantine.length}</Badge>
      </div>

      <div className="row" style={{ gap: 12, marginTop: 12, flexWrap: "wrap" }}>
        <Field label="Adaptive wake cadence">
          <Select value={wakeSecs} onChange={(e) => setWakeSecs(e.target.value)} options={WAKE_OPTIONS} />
        </Field>
        <Field label="Daily spend ceiling">
          <Select
            value={dailyCapCents}
            onChange={(e) => setDailyCapCents(e.target.value)}
            options={CAP_OPTIONS}
          />
        </Field>
      </div>

      <div className="row" style={{ gap: 8, marginTop: 12, flexWrap: "wrap" }}>
        <Button onClick={handleEnable}>Enable (explicit)</Button>
        <Button onClick={handleSimCaptcha}>Simulate CAPTCHA</Button>
        <Button onClick={handleSimAirdrop}>Quarantine airdrop</Button>
        <Button onClick={handleKillSwitch}>Kill switch</Button>
      </div>

      {notice ? (
        <Callout tone={state === "PAUSED_KILL_SWITCH" || state === "PAUSED_NEEDS_HUMAN" ? "warn" : "info"} title="Safety status">
          {notice}
        </Callout>
      ) : null}

      {quarantine.length > 0 ? (
        <div className="stack" style={{ marginTop: 8 }}>
          {quarantine.map((item) => (
            <div key={item.symbol} className="small">
              <code>{item.symbol}</code> from <code>{item.sender}</code> — auto-claim: <code>false</code>
            </div>
          ))}
        </div>
      ) : null}
    </Card>
  );
}
