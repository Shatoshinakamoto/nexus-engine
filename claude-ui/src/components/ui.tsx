/**
 * File: claude-ui/src/components/ui.tsx
 * Purpose: The shared component kit (buttons, cards, form controls, overlays, data display) used by every view.
 *          Hand-written so the app carries no UI framework dependency.
 * Security:
 *  - Everything renders through React text nodes; no component uses dangerouslySetInnerHTML (CWE-79).
 *  - Dialog and Drawer trap focus while open and restore it on close (WCAG 2.4.3), and close on Escape.
 *  - CodeBlock copies via the async Clipboard API only on an explicit click.
 */

import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type ComponentProps,
  type ReactNode,
  type SelectHTMLAttributes,
} from "react";
import { Icon, type IconName } from "./Icon";

const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");

/* ---------------------------------------------------------------- Buttons */

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "default" | "primary" | "ghost" | "danger";
  size?: "md" | "sm";
  icon?: IconName;
  /**
   * With an `icon` and no `children`: an icon-only button, and `label` is its accessible name and tooltip.
   * With neither `icon` nor `children`: `label` is the visible text. (It used to draw an empty, invisible button:
   * PC check CSH-PC-3, 2026-12-22.)
   */
  label?: string;
  busy?: boolean;
}

export function Button({ variant = "default", size = "md", icon, label, busy, className, children, ...rest }: ButtonProps) {
  const iconOnly = children === undefined && label !== undefined && icon !== undefined;
  // A button must always show something: without an icon the label is the text.
  const text = children ?? (icon === undefined ? label : undefined);
  return (
    <button
      type="button"
      {...rest}
      aria-label={iconOnly ? label : rest["aria-label"]}
      title={iconOnly ? label : rest.title}
      aria-busy={busy || undefined}
      disabled={rest.disabled || busy}
      className={cx("btn", variant !== "default" && variant, size === "sm" && "sm", iconOnly && "icon", className)}
    >
      {busy ? <Spinner /> : icon ? <Icon name={icon} size={size === "sm" ? 14 : 16} /> : null}
      {text}
    </button>
  );
}

export function Spinner({ size = 14 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" className="spin">
      <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M21 12a9 9 0 0 0-9-9" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round">
        <animateTransform attributeName="transform" type="rotate" from="0 12 12" to="360 12 12" dur="0.8s" repeatCount="indefinite" />
      </path>
    </svg>
  );
}

/* ---------------------------------------------------------------- Layout */

export function Page({ title, description, actions, children }: { title: string; description?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h2>{title}</h2>
          {description ? <p>{description}</p> : null}
        </div>
        {actions ? <div className="actions">{actions}</div> : null}
      </header>
      {children}
    </div>
  );
}

export function Card({
  title,
  subtitle,
  actions,
  children,
  className,
  flat,
  bodyClassName,
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  flat?: boolean;
  bodyClassName?: string;
}) {
  return (
    <section className={cx("card", flat && "flat", className)}>
      {title || actions ? (
        <div className="card-head">
          <div>
            {title ? <h3>{title}</h3> : null}
            {subtitle ? <div className="card-sub">{subtitle}</div> : null}
          </div>
          {actions ? <div className="card-actions">{actions}</div> : null}
        </div>
      ) : null}
      {children !== undefined ? <div className={cx("card-body", bodyClassName)}>{children}</div> : null}
    </section>
  );
}

export function Stat({ label, value, foot, icon, hint }: { label: string; value: ReactNode; foot?: ReactNode; icon?: IconName; hint?: string }) {
  return (
    <section className="card stat">
      <div className="stat-label">
        {icon ? <Icon name={icon} size={15} /> : null}
        {label}
        {hint ? <Hint text={hint} /> : null}
      </div>
      <div className="stat-value">{value}</div>
      {foot ? <div className="stat-foot">{foot}</div> : null}
    </section>
  );
}

/* ---------------------------------------------------------------- Status */

export type Tone = "neutral" | "ok" | "warn" | "danger" | "info" | "accent";

export function Badge({ tone = "neutral", children, icon }: { tone?: Tone; children: ReactNode; icon?: IconName }) {
  return (
    <span className={cx("badge", tone !== "neutral" && tone)}>
      {icon ? <Icon name={icon} size={12} /> : null}
      {children}
    </span>
  );
}

export function Dot({ tone, pulse }: { tone: "ok" | "warn" | "danger" | "neutral"; pulse?: boolean }) {
  return <span className={cx("dot", tone !== "neutral" && tone, pulse && "pulse")} aria-hidden="true" />;
}

export function Hint({ text }: { text: string }) {
  return (
    <span className="hint" tabIndex={0} aria-label={text} role="note">
      <Icon name="info" size={14} />
      <span className="hint-bubble" aria-hidden="true">
        {text}
      </span>
    </span>
  );
}

export function Callout({ tone = "info", title, children }: { tone?: "info" | "warn" | "danger" | "ok"; title?: string; children: ReactNode }) {
  const icon: IconName = tone === "ok" ? "check" : tone === "info" ? "info" : "alert";
  return (
    <div className={cx("callout", tone !== "info" && tone)} role={tone === "danger" ? "alert" : "status"}>
      <Icon name={icon} size={16} />
      <div>
        {title ? <strong>{title} </strong> : null}
        {children}
      </div>
    </div>
  );
}

export function EmptyState({ icon = "sparkles", title, children, action }: { icon?: IconName; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-icon">
        <Icon name={icon} size={22} />
      </div>
      <h4>{title}</h4>
      {children ? <p>{children}</p> : null}
      {action ? <div style={{ marginTop: 8 }}>{action}</div> : null}
    </div>
  );
}

export function Skeleton({ lines = 3 }: { lines?: number }) {
  return (
    // ARIA 1.2 does not allow a name on a plain div, so the placeholder is a status region whose only text is
    // "Loading…" for screen readers; the shimmering bars are decoration (WCAG 1.3.1, 4.1.2).
    <div className="stack" role="status">
      <span className="sr-only">Loading…</span>
      {Array.from({ length: lines }, (_, i) => (
        <div key={i} className="skeleton" aria-hidden="true" style={{ width: `${90 - i * 14}%` }} />
      ))}
    </div>
  );
}

export function Meter({ value, max = 100, label }: { value: number; max?: number; label: string }) {
  const pct = max > 0 ? Math.min(100, Math.max(0, (value / max) * 100)) : 0;
  return (
    <div className="meter" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={max} aria-valuenow={value}>
      <span style={{ width: `${pct}%` }} />
    </div>
  );
}

/** Tiny SVG sparkline; values are numbers only, so nothing from data reaches markup as text. */
export function Sparkline({ values, label }: { values: number[]; label: string }) {
  const w = 200;
  const h = 44;
  if (values.length < 2) return <svg className="spark" viewBox={`0 0 ${w} ${h}`} role="img" aria-label={label} />;
  const max = Math.max(...values, 1);
  const step = w / (values.length - 1);
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(h - 4 - (v / max) * (h - 8)).toFixed(1)}`);
  return (
    <svg className="spark" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" role="img" aria-label={label}>
      <defs>
        <linearGradient id="spark-fill" x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor="var(--accent)" stopOpacity="0.28" />
          <stop offset="1" stopColor="var(--accent)" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={`M0,${h} L${pts.join(" L")} L${w},${h} Z`} fill="url(#spark-fill)" />
      <path d={`M${pts.join(" L")}`} fill="none" stroke="var(--accent)" strokeWidth="2" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export function KeyValues({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="kv">
      {items.map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * A box that may scroll. When its content is wider or taller than the box it becomes a named, focusable region,
 * so keyboard users can scroll it (WCAG 2.1.1, axe `scrollable-region-focusable`); otherwise it stays out of the
 * tab order. The name comes from `label`, else the enclosing card's title, else `fallback`.
 */
export function ScrollArea({ label, fallback = "Scrollable area", className, children }: { label?: string; fallback?: string; className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [region, setRegion] = useState<string | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const check = () => {
      const scrolls = el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1;
      setRegion(scrolls ? (label ?? el.closest(".card")?.querySelector(".card-head h3")?.textContent ?? fallback) : null);
    };
    check();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(check);
    ro.observe(el);
    if (el.firstElementChild) ro.observe(el.firstElementChild);
    return () => ro.disconnect();
  }, [label, fallback]);
  return (
    <div ref={ref} className={className} {...(region ? { tabIndex: 0, role: "region", "aria-label": region } : {})}>
      {children}
    </div>
  );
}

/** Wrapper for wide tables: a ScrollArea with the table frame. */
export function TableWrap({ label, className, children }: { label?: string; className?: string; children: ReactNode }) {
  return (
    <ScrollArea label={label} fallback="Table" className={cx("table-wrap", className)}>
      {children}
    </ScrollArea>
  );
}

/* ---------------------------------------------------------------- Forms */

export function Field({ label, hint, help, children, htmlFor }: { label: string; hint?: string; help?: string; children: ReactNode; htmlFor?: string }) {
  return (
    <div className="field">
      <label className="field-label" htmlFor={htmlFor}>
        {label}
        {help ? <Hint text={help} /> : null}
      </label>
      {children}
      {hint ? <div className="field-hint">{hint}</div> : null}
    </div>
  );
}

/** React 19 passes `ref` as an ordinary prop, so ComponentProps<"input"> lets callers attach one (Keys dialog). */
export function Input(props: ComponentProps<"input">) {
  return <input {...props} className={cx("input", props.className)} />;
}

export function TextArea(props: ComponentProps<"textarea">) {
  return <textarea {...props} className={cx("textarea", props.className)} />;
}

export function Select({ options, ...props }: SelectHTMLAttributes<HTMLSelectElement> & { options: { value: string; label: string }[] }) {
  return (
    <select {...props} className={cx("select", props.className)}>
      {options.map((o) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  );
}

export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (next: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      className="switch"
      onClick={() => onChange(!checked)}
    />
  );
}

export function Segmented<T extends string>({ value, options, onChange, label }: { value: T; options: { value: T; label: string; icon?: IconName; disabled?: boolean; title?: string }[]; onChange: (v: T) => void; label: string }) {
  return (
    <div className="segmented" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} disabled={o.disabled} title={o.title} onClick={() => onChange(o.value)}>
          {o.icon ? <Icon name={o.icon} size={14} /> : null} {o.label}
        </button>
      ))}
    </div>
  );
}

export function SettingRow({ title, description, help, children }: { title: string; description?: ReactNode; help?: string; children: ReactNode }) {
  return (
    <div className="setting-row">
      <div className="setting-text">
        <div className="setting-title">
          {title}
          {help ? <Hint text={help} /> : null}
        </div>
        {description ? <div className="setting-desc">{description}</div> : null}
      </div>
      <div className="setting-control">{children}</div>
    </div>
  );
}

export function Tabs<T extends string>({ value, tabs, onChange, label }: { value: T; tabs: { value: T; label: string; count?: number }[]; onChange: (v: T) => void; label: string }) {
  const idx = Math.max(0, tabs.findIndex((t) => t.value === value));
  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    // DR-30 / WCAG 2.1.1: arrow keys move between tabs, Home/End jump to the ends, and the
    // roving tabindex keeps one tab in the tab order (ARIA tabs pattern).
    const last = tabs.length - 1;
    let next = idx;
    if (e.key === "ArrowRight") next = idx >= last ? 0 : idx + 1;
    else if (e.key === "ArrowLeft") next = idx <= 0 ? last : idx - 1;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = last;
    else return;
    e.preventDefault();
    onChange(tabs[next].value);
    // Move focus to the newly selected tab so keyboard and screen-reader users follow.
    const el = e.currentTarget.querySelector<HTMLElement>(`[role="tab"]:nth-child(${next + 1})`);
    el?.focus();
  };
  return (
    <div className="tabs" role="tablist" aria-label={label} onKeyDown={onKeyDown}>
      {tabs.map((t, i) => (
        <button key={t.value} type="button" role="tab" aria-selected={t.value === value} tabIndex={i === idx ? 0 : -1} className="tab" onClick={() => onChange(t.value)}>
          {t.label}
          {t.count !== undefined ? (
            <span className="muted small num" style={{ marginLeft: 6 }}>
              {t.count}
            </span>
          ) : null}
        </button>
      ))}
    </div>
  );
}

/* ---------------------------------------------------------------- Code */

export function CodeBlock({ code, label = "Code" }: { code: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = useCallback(() => {
    void navigator.clipboard?.writeText(code).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    });
  }, [code]);
  return (
    <div style={{ position: "relative" }}>
      {/* A code block can scroll sideways, so it takes keyboard focus to be scrollable without a mouse (WCAG 2.1.1). */}
      <pre className="code" aria-label={label} tabIndex={0}>
        <code>{code}</code>
      </pre>
      <Button size="sm" variant="ghost" className="code-copy" icon={copied ? "check" : "copy"} label={copied ? "Copied" : "Copy"} onClick={copy} />
    </div>
  );
}

/* ---------------------------------------------------------------- Overlays */

function useFocusTrap(open: boolean, onClose: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  // Kept in a ref: a caller that passes a new function on each render must not restart the trap, because that moved
  // the focus back to the first control while the person was typing (WCAG 3.2.2).
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    if (!open) return;
    const previous = document.activeElement as HTMLElement | null;
    const node = ref.current;
    const focusables = () =>
      node ? [...node.querySelectorAll<HTMLElement>('button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])')].filter((el) => !el.hasAttribute("disabled") && el.tabIndex >= 0) : [];
    (focusables()[0] ?? node)?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        // An open list of choices takes the first Escape for itself (components/pickers.tsx).
        const at = document.activeElement;
        if (at?.getAttribute("role") === "combobox" && at.getAttribute("aria-expanded") === "true" && node?.contains(at)) return;
        e.stopPropagation();
        close.current();
      } else if (e.key === "Tab") {
        const els = focusables();
        if (els.length === 0) return;
        const first = els[0];
        const last = els[els.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      previous?.focus?.();
    };
  }, [open]);
  return ref;
}

export function Dialog({ open, title, onClose, children, footer }: { open: boolean; title: string; onClose: () => void; children: ReactNode; footer?: ReactNode }) {
  const ref = useFocusTrap(open, onClose);
  const id = useId();
  if (!open) return null;
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <div className="dialog" role="dialog" aria-modal="true" aria-labelledby={id} ref={ref} tabIndex={-1}>
        <div className="dialog-head">
          <h3 id={id}>{title}</h3>
          <span style={{ flex: 1 }} />
          <Button variant="ghost" icon="x" label="Close" onClick={onClose} />
        </div>
        <div className="dialog-body">{children}</div>
        {footer ? <div className="dialog-foot">{footer}</div> : null}
      </div>
    </>
  );
}

export function Drawer({ open, title, onClose, children }: { open: boolean; title: string; onClose: () => void; children: ReactNode }) {
  const ref = useFocusTrap(open, onClose);
  const id = useId();
  if (!open) return null;
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" aria-labelledby={id} ref={ref} tabIndex={-1}>
        <div className="dialog-head">
          <h3 id={id}>{title}</h3>
          <span style={{ flex: 1 }} />
          <Button variant="ghost" icon="x" label="Close" onClick={onClose} />
        </div>
        <div className="dialog-body" style={{ flex: 1 }}>
          {children}
        </div>
      </aside>
    </>
  );
}

/* ---------------------------------------------------------------- Formatting */

export function fmtNumber(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(n);
}

export function fmtCompact(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  return new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

export function fmtBytes(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function fmtTime(ts: number | null | undefined): string {
  if (!ts) return "—";
  return new Date(ts).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function fmtRelative(ts: number | null | undefined, now = Date.now()): string {
  if (!ts) return "—";
  const s = Math.round((now - ts) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  return new Date(ts).toLocaleDateString();
}

export function fmtDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${Math.round(s % 60)} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

export { cx };
