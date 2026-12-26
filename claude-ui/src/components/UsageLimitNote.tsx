/**
 * File: claude-ui/src/components/UsageLimitNote.tsx
 * Purpose: SHP-15 in both chats (views/Chat.tsx, develop/DevelopThreads.tsx): the provider of this chat says that the
 *          account's usage limit is reached. The person picks another model, which gets the chat so far, or stays.
 * Inputs: the typed limit of the last answer (cleaned by lib/usageLimit.ts) and the models the chat can use.
 * Outputs: `onSwitch(model)`: the last message goes to that model once. Nothing is sent before the click.
 * Security: nothing switches by itself, and no model is preselected (OWASP LLM06, NIST AC-6). Only a code of the shell's
 *          closed list is shown, as text (CWE-79, CWE-20). A model on a connection still asks in the native dialog of the
 *          shell before anything leaves the computer (core/src/remote_chat_bridge.rs, NIST AC-4).
 * Attribution: the idea is Sheprd's (Apache-2.0, CREDITS.md); no code copied.
 */

import { useState } from "react";
import type { UsageLimit } from "../lib/usageLimit";
import { t } from "../strings/en";
import { Button, Callout, Select } from "./ui";

export default function UsageLimitNote({ limit, current, models, busy, onSwitch }: { limit: UsageLimit; current: string; models: { value: string; label: string }[]; busy: boolean; onSwitch: (model: string) => void }) {
  const [to, setTo] = useState("");
  const [stay, setStay] = useState(false);
  const others = models.filter((m) => m.value !== current);
  if (stay) return <p className="muted small">{t("limit.stayed", { model: current })}</p>;
  return (
    <Callout tone="warn" title={t("limit.title")}>
      <p>{t("limit.body", { model: current, code: limit.code })}</p>
      {limit.retryAfter ? <p>{t("limit.wait", { time: new Date(Date.now() + limit.retryAfter * 1000).toLocaleString() })}</p> : null}
      <div className="row" style={{ flexWrap: "wrap" }}>
        <Select aria-label={t("limit.pick")} value={to} options={[{ value: "", label: t("limit.pick") }, ...others]} onChange={(e) => setTo(e.target.value)} />
        <Button size="sm" variant="primary" disabled={busy || !to} onClick={() => onSwitch(to)}>
          {t("limit.switch")}
        </Button>
        <Button size="sm" onClick={() => setStay(true)}>
          {t("limit.stay")}
        </Button>
      </div>
    </Callout>
  );
}
