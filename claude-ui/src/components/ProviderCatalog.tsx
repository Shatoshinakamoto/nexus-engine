/**
 * File: claude-ui/src/components/ProviderCatalog.tsx
 * Purpose: "Browse providers" on the Connections page (owner request 2026-12-06): pick one of the API-key providers
 *          9router supports, or any OpenAI-compatible provider in the models.dev catalog, to prefill the Add form.
 * Inputs: static presets (lib/providerCatalog.ts); the saved key names (to preselect the key if it exists).
 * Outputs: onPick(preset) — the page fills its draft; nothing is saved until the person presses Save (native dialog).
 * Security: display only; preset text rendered as text (React escaping, CWE-79); docs links are https and open through
 *           the app's normal external-link path. The "more" list is labelled unvetted.
 */
import { useMemo, useState } from "react";
import { PROVIDERS_CURATED, PROVIDERS_MORE, type ProviderPreset } from "../lib/providerCatalog";
import { Badge, Button, Card, Input } from "./ui";

/** Case-insensitive match on name, id or host. */
export function matchPreset(p: ProviderPreset, q: string): boolean {
  const s = q.trim().toLowerCase();
  if (!s) return true;
  return p.name.toLowerCase().includes(s) || p.id.includes(s) || p.baseUrl.toLowerCase().includes(s);
}

export function ProviderCatalog({ keyNames, onPick, onClose }: { keyNames: string[]; onPick: (p: ProviderPreset) => void; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [showMore, setShowMore] = useState(false);
  const curated = useMemo(() => PROVIDERS_CURATED.filter((p) => matchPreset(p, q)), [q]);
  const more = useMemo(() => (showMore || q.trim() ? PROVIDERS_MORE.filter((p) => matchPreset(p, q)).slice(0, 300) : []), [q, showMore]);
  const row = (p: ProviderPreset) => (
    <li key={p.id} className="provider-row">
      <span>
        <strong>{p.name}</strong> <code className="muted small">{new URL(p.baseUrl).host}</code>
        {p.keyName ? (
          <span className="muted small">
            {" "}
            key <code>{p.keyName}</code> {keyNames.includes(p.keyName) ? <Badge tone="ok">stored</Badge> : null}
          </span>
        ) : null}
      </span>
      <Button size="sm" onClick={() => onPick(p)} aria-label={`Use ${p.name}`}>
        Use
      </Button>
    </li>
  );
  return (
    <Card
      className="provider-catalog"
      title="Browse providers"
      subtitle={`${PROVIDERS_CURATED.length} well-known providers (every API-key provider 9router lists that speaks the OpenAI API) and ${PROVIDERS_MORE.length} more from the models.dev catalog.`}
      actions={<Button size="sm" variant="ghost" icon="x" label="Close providers" onClick={onClose} />}
    >
      <div className="stack small">
        <Input aria-label="Search providers" placeholder="Search providers (name or address)" value={q} maxLength={80} onChange={(e) => setQ(e.target.value)} />
        <ul className="plain-list provider-list" aria-label="Well-known providers">
          {curated.map(row)}
        </ul>
        {!q.trim() && !showMore ? (
          <Button size="sm" variant="ghost" onClick={() => setShowMore(true)}>
            {`Show ${PROVIDERS_MORE.length} more providers`}
          </Button>
        ) : null}
        {more.length ? (
          <>
            <p className="muted small">More providers from the community-maintained models.dev catalog. Being listed is not a check of the provider: read its terms before sending it your chats.</p>
            <ul className="plain-list provider-list" aria-label="More providers">
              {more.map(row)}
            </ul>
          </>
        ) : null}
        <p className="muted small">
          Picking one fills the form below; you still press Save (the app asks first) and add the key under Settings › Keys. Subscription logins (Claude Code, Codex, Copilot, Cursor, Kiro, Antigravity) are not offered: they reuse
          another app's sign-in outside its terms.
        </p>
      </div>
    </Card>
  );
}
