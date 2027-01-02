/**
 * File: claude-ui/src/components/Router9Spending.tsx
 * Purpose: two parts of the "9router" tab (ECO-REF-06..08): "Spending" (what each app and model used, prices and
 *          spending limits) and "Apps with their own key" (a key per app, its models and its requests per minute).
 * Inputs: bridge action r9Spend (GET /r9/api/spend) and the router configuration being edited.
 * Outputs: edits to that configuration; the tab saves it through the native dialog, which names every app and limit.
 * Security:
 *  - A key is made here from 32 bytes of the browser's secure random source (CWE-338), shown once, and never stored or
 *    logged. Only its SHA-256 goes into the configuration (CWE-256, CWE-312).
 *  - Names and models from the router render as React text (CWE-79). The router checks every value again (CWE-20).
 * Dependencies: React, the shared UI kit.
 */
import { useCallback, useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, Skeleton, TableWrap } from "./ui";

export interface Price {
  in: number;
  out: number;
}
export interface Budget {
  scope: string;
  usd: number;
  period: "day" | "month";
}
export interface AppKey {
  name: string;
  key_sha256: string;
  models?: string[];
  per_minute?: number;
}
export interface SpendingConfig {
  providers: { id: string }[];
  prices?: Record<string, Price>;
  price_file?: string | null;
  budgets?: Budget[];
  clients?: AppKey[];
}
interface Row {
  calls: number;
  tokens_in: number;
  tokens_out: number;
  usd: number;
  unpriced: number;
}
export interface SpendSnap {
  today: string;
  days: Record<string, Record<string, Record<string, Row>>>;
  budgets: (Budget & { spent: number })[];
  prices: Record<string, Price | null>;
  price_file: string;
  problem: string | null;
}
type Edit = (f: (c: SpendingConfig) => SpendingConfig) => void;

const usd = (n: number) => `$${n < 1 && n > 0 ? n.toFixed(4) : n.toFixed(2)}`;
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** Makes an app key and the SHA-256 the router stores (same form as `nexus-router9 --new-key`). */
export async function makeKey(): Promise<{ key: string; hash: string }> {
  const key = `r9-${hex(crypto.getRandomValues(new Uint8Array(32)))}`;
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key))));
  return { key, hash };
}

/** Adds up the days that start with `prefix` (a day or a month) per app and model, most expensive first. */
export function totals(days: SpendSnap["days"], prefix: string): (Row & { app: string; model: string })[] {
  const out = new Map<string, Row & { app: string; model: string }>();
  for (const [day, apps] of Object.entries(days)) {
    if (!day.startsWith(prefix)) continue;
    for (const [app, models] of Object.entries(apps)) {
      for (const [model, r] of Object.entries(models)) {
        const k = JSON.stringify([app, model]);
        const t = out.get(k) ?? { app, model, calls: 0, tokens_in: 0, tokens_out: 0, usd: 0, unpriced: 0 };
        out.set(k, { app, model, calls: t.calls + r.calls, tokens_in: t.tokens_in + r.tokens_in, tokens_out: t.tokens_out + r.tokens_out, usd: t.usd + r.usd, unpriced: t.unpriced + (r.unpriced ?? 0) });
      }
    }
  }
  return [...out.values()].sort((a, b) => b.usd - a.usd || b.tokens_out - a.tokens_out);
}

export function Spending({ cfg, edit }: { cfg: SpendingConfig; edit: Edit }) {
  const bridge = useBridge();
  const [snap, setSnap] = useState<SpendSnap | null>(null);
  const [error, setError] = useState("");
  const [span, setSpan] = useState<"day" | "month">("month");
  const [model, setModel] = useState("");
  const [price, setPrice] = useState({ in: "", out: "" });
  const [scope, setScope] = useState("all");
  const [amount, setAmount] = useState("");
  const [period, setPeriod] = useState<Budget["period"]>("month");
  const load = useCallback(async () => {
    const r = await bridge.proxy.call<SpendSnap>("r9Spend");
    if (r.ok) setSnap(r.data as SpendSnap);
    setError(r.ok ? "" : (r.error ?? "The router did not answer."));
  }, [bridge]);
  useEffect(() => {
    void load();
  }, [load]);

  const rows = snap ? totals(snap.days, span === "day" ? snap.today : snap.today.slice(0, 7)) : [];
  const unknown = snap ? Object.entries(snap.prices).filter(([, p]) => !p).map(([m]) => m) : [];
  const n = (s: string) => (s.trim() === "" ? NaN : Number(s));
  const priceOk = model.includes("/") && n(price.in) >= 0 && n(price.out) >= 0;
  const scopes = [
    { value: "all", label: "Everything" },
    ...cfg.providers.map((p) => ({ value: `provider:${p.id}`, label: `Provider ${p.id}` })),
    ...(cfg.clients ?? []).map((c) => ({ value: `client:${c.name}`, label: `App ${c.name}` })),
  ];
  const scopeLabel = (s: string) => scopes.find((x) => x.value === s)?.label ?? s;

  return (
    <>
      {error ? <Callout tone="warn" title="Spending">{error}</Callout> : null}
      {snap?.problem ? <Callout tone="danger" title="Paid models with a limit are stopped">{snap.problem}</Callout> : null}
      <Card
        title="Used so far"
        subtitle="Counted by this router. Your provider's invoice is what you pay."
        actions={
          <>
            <Select aria-label="Time span" value={span} onChange={(e) => setSpan(e.target.value as "day" | "month")} options={[{ value: "month", label: "This month (UTC)" }, { value: "day", label: "Today (UTC)" }]} />
            <Button size="sm" variant="ghost" icon="refresh" onClick={() => void load()}>Refresh</Button>
          </>
        }
      >
        {!snap && !error ? <Skeleton lines={3} /> : null}
        {rows.length ? (
          <TableWrap label="Spending">
            <table className="table">
              <thead><tr><th>App</th><th>Model</th><th>Calls</th><th>Tokens in</th><th>Tokens out</th><th>Cost</th></tr></thead>
              <tbody>
                {rows.slice(0, 200).map((r) => (
                  <tr key={`${r.app}|${r.model}`}>
                    <td>{r.app || "No app key"}</td>
                    <td><code>{r.model}</code></td>
                    <td>{r.calls.toLocaleString()}</td>
                    <td>{r.tokens_in.toLocaleString()}</td>
                    <td>{r.tokens_out.toLocaleString()}</td>
                    <td>{r.unpriced ? <Badge tone="warn">{r.usd ? `${usd(r.usd)} + unknown` : "unknown price"}</Badge> : r.usd ? usd(r.usd) : "free"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        ) : snap ? <p className="muted small">Nothing yet. Every request through the router is counted here.</p> : null}
      </Card>

      <Card title="Spending limits" subtitle="When a limit is reached the router stops using paid models and goes on with free ones on this computer, if the combo has any.">
        {(cfg.budgets ?? []).map((b, i) => {
          const spent = snap?.budgets.find((x) => x.scope === b.scope && x.period === b.period && x.usd === b.usd)?.spent;
          return (
            <div className="row" key={`${b.scope}-${b.period}-${i}`}>
              <strong>{scopeLabel(b.scope)}</strong>
              <span>{usd(b.usd)} per {b.period}</span>
              {spent !== undefined ? <Badge tone={spent >= b.usd ? "danger" : spent >= 0.8 * b.usd ? "warn" : "ok"}>{usd(spent)} used</Badge> : <Badge tone="neutral">not saved yet</Badge>}
              <Button size="sm" variant="ghost" icon="x" label={`Remove limit for ${scopeLabel(b.scope)}`} onClick={() => edit((c) => ({ ...c, budgets: (c.budgets ?? []).filter((_, k) => k !== i) }))} />
            </div>
          );
        })}
        <div className="row">
          <Select aria-label="Limit for" value={scope} onChange={(e) => setScope(e.target.value)} options={scopes} />
          <Input aria-label="Dollars" type="number" min={0} step="0.01" placeholder="Dollars" value={amount} onChange={(e) => setAmount(e.target.value.slice(0, 12))} />
          <Select aria-label="Per" value={period} onChange={(e) => setPeriod(e.target.value as Budget["period"])} options={[{ value: "day", label: "per day" }, { value: "month", label: "per month" }]} />
          <Button disabled={!(n(amount) >= 0)} onClick={() => { edit((c) => ({ ...c, budgets: [...(c.budgets ?? []), { scope, usd: n(amount), period }] })); setAmount(""); }}>Add limit</Button>
        </div>
        <p className="muted small">A model with no known price is refused while a limit applies to it. Requests that are already running finish, so the total can end slightly over the limit.</p>
      </Card>

      <Card title="Prices" subtitle="US dollars per million tokens. Models on this computer are free. Used for limits and for the lowest cost strategy.">
        {unknown.length ? <Callout tone="info" title="No price known">{unknown.join(", ")}</Callout> : null}
        {Object.entries(cfg.prices ?? {}).map(([m, p]) => (
          <div className="row" key={m}>
            <code>{m}</code>
            <span className="muted">{p.in} in, {p.out} out</span>
            <Button size="sm" variant="ghost" icon="x" label={`Remove price of ${m}`} onClick={() => edit((c) => { const prices = { ...c.prices }; delete prices[m]; return { ...c, prices }; })} />
          </div>
        ))}
        <div className="row">
          <Input aria-label="Model" placeholder="provider/model or provider/*" value={model} onChange={(e) => setModel(e.target.value.slice(0, 256))} />
          <Input aria-label="Price in" type="number" min={0} step="0.01" placeholder="In" value={price.in} onChange={(e) => setPrice({ ...price, in: e.target.value.slice(0, 12) })} />
          <Input aria-label="Price out" type="number" min={0} step="0.01" placeholder="Out" value={price.out} onChange={(e) => setPrice({ ...price, out: e.target.value.slice(0, 12) })} />
          <Button disabled={!priceOk} onClick={() => { edit((c) => ({ ...c, prices: { ...c.prices, [model.trim()]: { in: n(price.in), out: n(price.out) } } })); setModel(""); setPrice({ in: "", out: "" }); }}>Set price</Button>
        </div>
        <Field label="Price file" hint="Optional: full path of a model_prices_and_context_window.json you downloaded from the LiteLLM project. The router never downloads it.">
          <Input value={cfg.price_file ?? ""} onChange={(e) => { const v = e.target.value.slice(0, 512); edit((c) => ({ ...c, price_file: v || null })); }} />
        </Field>
        {snap?.price_file ? <p className="muted small">Price file: {snap.price_file}</p> : null}
      </Card>
    </>
  );
}

export function AppKeys({ cfg, edit }: { cfg: SpendingConfig; edit: Edit }) {
  const [name, setName] = useState("");
  const [models, setModels] = useState("");
  const [speed, setSpeed] = useState("");
  const [made, setMade] = useState<{ name: string; key: string } | null>(null);
  const clients = cfg.clients ?? [];
  const ok = /^[A-Za-z0-9_.-]{1,64}$/.test(name) && !clients.some((c) => c.name === name);
  const add = async () => {
    const { key, hash } = await makeKey();
    const entry: AppKey = { name, key_sha256: hash, models: models.split(",").map((m) => m.trim()).filter(Boolean).slice(0, 64), per_minute: Math.max(0, Math.floor(Number(speed) || 0)) };
    edit((c) => ({ ...c, clients: [...(c.clients ?? []), entry] }));
    // SECURITY: the only time the key is visible; it is dropped when this section closes.
    setMade({ name, key });
    setName("");
    setModels("");
    setSpeed("");
  };
  return (
    <Card title="Apps with their own key" subtitle="See what each app uses, limit it, and take its key away without touching the others.">
      {clients.length ? (
        <Callout tone="info">Every program now needs a key, so the test box and model list in this window stay empty. Remove all apps to go back to no keys.</Callout>
      ) : null}
      {clients.map((c) => (
        <div className="row" key={c.name}>
          <strong>{c.name}</strong>
          <span className="muted">{c.models?.length ? c.models.join(", ") : "every model"} · {c.per_minute ? `${c.per_minute} requests a minute` : "no speed limit"}</span>
          <Button size="sm" variant="ghost" icon="x" label={`Remove ${c.name}`} onClick={() => edit((x) => ({ ...x, clients: (x.clients ?? []).filter((k) => k.name !== c.name), budgets: (x.budgets ?? []).filter((b) => b.scope !== `client:${c.name}`) }))} />
        </div>
      ))}
      <div className="row">
        <Input aria-label="App name" placeholder="App name" value={name} onChange={(e) => setName(e.target.value.slice(0, 64))} />
        <Input aria-label="Allowed models" placeholder="Models, comma separated (empty: all)" value={models} onChange={(e) => setModels(e.target.value.slice(0, 2000))} />
        <Input aria-label="Requests a minute" type="number" min={0} placeholder="Requests a minute" value={speed} onChange={(e) => setSpeed(e.target.value.slice(0, 6))} />
        <Button disabled={!ok} onClick={() => void add()}>Make key</Button>
      </div>
      {made ? (
        <Callout tone="ok" title={`Key for ${made.name}: copy it now, it is not shown again`}>
          <CodeBlock label={`Key for ${made.name}`} code={made.key} />
          It works after you press Save routing.
        </Callout>
      ) : null}
    </Card>
  );
}
