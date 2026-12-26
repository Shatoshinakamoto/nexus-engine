/**
 * File: claude-ui/src/components/DemoMode.tsx
 * Purpose: SHP-23: the label that every screen of demo mode has, with the journal and the way out; and the card in
 *          Settings that starts it.
 * Security: the label shows only when the page really runs on the demo bridge (lib/demoMode.ts), so it can never say
 *          "nothing is real" over the real app (CWE-451). Journal lines render as text (CWE-79).
 */

import { useState } from "react";
import { clearJournal, demoOn, enterDemo, leaveDemo, useJournal, type Would } from "../lib/demoMode";
import { t } from "../strings/en";
import { Icon } from "./Icon";
import { Button, Card } from "./ui";

const WOULD: Record<Would, () => string> = {
  program: () => t("demo.would.program"),
  model: () => t("demo.would.model"),
  internet: () => t("demo.would.internet"),
  develop: () => t("demo.would.develop"),
  save: () => t("demo.would.save"),
  run: () => t("demo.would.run"),
  other: () => t("demo.would.other"),
};

export function DemoBanner() {
  const lines = useJournal();
  const [open, setOpen] = useState(false);
  return (
    <div className="demo-mode" data-testid="demo-label">
      <div className="demo-banner" role="note">
        <Icon name="info" size={14} />
        <strong>{t("demo.label")}</strong>
        <span>{t("demo.text")}</span>
        <span className="spacer" />
        <Button size="sm" aria-expanded={open} onClick={() => setOpen(!open)}>
          {t("demo.journal", { n: String(lines.length) })}
        </Button>
        <Button size="sm" onClick={leaveDemo}>
          {t("demo.leave")}
        </Button>
      </div>
      {open ? (
        <section className="demo-journal" aria-label={t("demo.journalTitle")} tabIndex={0} data-testid="demo-journal">
          <div className="row">
            <strong>{t("demo.journalTitle")}</strong>
            <Button size="sm" variant="ghost" disabled={!lines.length} onClick={clearJournal}>
              {t("demo.clear")}
            </Button>
          </div>
          {lines.length ? (
            <ul className="plain-list small">
              {lines.map((l) => (
                <li key={l.key}>
                  <strong>{WOULD[l.would]()}</strong>
                  {l.count > 1 ? ` (${l.count}×)` : ""} <span className="mono">{l.what}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="small">{t("demo.empty")}</p>
          )}
        </section>
      ) : null}
    </div>
  );
}

export function DemoCard() {
  if (demoOn()) return null;
  return (
    <Card
      title={t("demo.title")}
      subtitle={t("demo.subtitle")}
      actions={
        <Button size="sm" icon="play" onClick={enterDemo}>
          {t("demo.start")}
        </Button>
      }
    >
      <p className="small muted">{t("demo.note")}</p>
    </Card>
  );
}
