/**
 * File: claude-ui/src/components/pickers.tsx
 * Purpose: "Pick, don't type" controls (roadmap UIX-07, rule CCR-3), used in place of a plain text box wherever the app
 *          can offer the answer:
 *            - ComboInput: a text box with a list of choices. Any value can still be typed. With `list`, the box holds
 *              several entries and each choice is added or removed.
 *            - NumberInput: a number box with minus and plus buttons and, with `choices`, named values.
 *            - AddFolder: adds a known or browsed folder to a box that holds one folder per line.
 *          Both boxes take every attribute of a plain `<input>` and report changes through the same `onChange`, so a
 *          screen swaps one in without other changes.
 * Inputs: choices from the screen, usually read from the app or a local service.
 * Security: choices are capped and drawn as text (lib/pickers.ts; CWE-79, CWE-400). A picked value goes through the same
 *           `onChange`, `maxLength` and checks as a typed one, so a choice can never skip a check (CWE-20).
 * Accessibility: the WAI-ARIA editable combobox pattern: focus stays in the box, `aria-activedescendant` marks the
 *           choice, Down/Up move, Enter picks, Escape closes, Alt+Down opens (WCAG 2.1.1, 4.1.2). The small buttons are
 *           at least 24 px (2.5.8) and stay out of the tab order because the arrow keys do the same.
 */

import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ComponentProps, type CSSProperties, type KeyboardEvent } from "react";
import { cleanChoices, matchChoices, moveActive, splitList, stepNumber, toggleInList, typedPart, type Choice, type ListSeparator } from "../lib/pickers";
import { useBridge } from "../lib/bridge-context";
import { usePlaces } from "../lib/suggestions";
import { toast } from "../lib/store";
import { Icon } from "./Icon";
import { Button, Input, Select, cx } from "./ui";

/**
 * Sets a controlled input's value the way typing does, so the screen's own `onChange` runs.
 * React keeps the last value it wrote on the element, so the prototype setter is used and an `input` event sent.
 */
function typeInto(el: HTMLInputElement, value: string): void {
  // SECURITY: script can pass `maxLength`, so the limit the screen set is applied here too (CWE-20).
  const v = el.maxLength > 0 ? value.slice(0, el.maxLength) : value;
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(el, v);
  el.dispatchEvent(new Event("input", { bubbles: true }));
}

type InputProps = Omit<ComponentProps<"input">, "ref" | "list">;

export interface ComboInputProps extends InputProps {
  /** The choices. With none, this is a plain text box. */
  choices: readonly (string | Choice)[];
  /** The box holds several entries with this separator; a choice is added, or removed when it is already there. */
  list?: ListSeparator;
  /** Shows minus and plus buttons (used by NumberInput). */
  stepper?: boolean;
}

/**
 * A text box with choices. `style` applies to the whole control, all other attributes to the box.
 * The list is drawn in the browser's top layer (popover), so no card or dialog cuts it off.
 */
export function ComboInput({ choices, list, stepper, style, className, onKeyDown, onFocus, onBlur, onClick, ...input }: ComboInputProps) {
  const listId = useId();
  const box = useRef<HTMLDivElement>(null);
  const el = useRef<HTMLInputElement>(null);
  const pop = useRef<HTMLUListElement>(null);
  const [open, setOpen] = useState(false);
  // True while every choice shows (opened with the button, a click or an arrow key), false while typing narrows it.
  const [browse, setBrowse] = useState(true);
  const [active, setActive] = useState(-1);
  const [place, setPlace] = useState<CSSProperties>({});

  const all = useMemo(() => cleanChoices(choices), [choices]);
  // `type="number"` hides half-typed text from the page and may not carry the combobox role, so such a box is drawn as
  // text that takes only the characters of a number. `draft` keeps what the person is typing until they leave the box:
  // "1." is on its way to 1.5, and "3" on its way to 300 in a box whose lower limit is 10.
  const numeric = input.type === "number";
  const [draft, setDraft] = useState<string | null>(null);
  const given = String(input.value ?? "");
  // The same draft lets a person type the comma of a list that the screen stores as separate entries.
  const text = (numeric || list) && draft !== null ? draft : given;
  const shown = useMemo(() => matchChoices(all, typedPart(text, list), browse), [all, text, list, browse]);
  const picked = useMemo(() => new Set(list ? splitList(text, list) : [text]), [text, list]);
  const usable = all.length > 0 && !input.disabled && !input.readOnly;
  const visible = open && usable && shown.length > 0;

  const show = (every: boolean) => {
    setBrowse(every);
    setActive(-1);
    setOpen(true);
  };
  const hide = () => {
    setOpen(false);
    setActive(-1);
  };

  // Place the list under the box, or above it when there is more room there.
  useLayoutEffect(() => {
    if (!visible || !box.current) return;
    const r = box.current.getBoundingClientRect();
    const below = window.innerHeight - r.bottom - 12;
    const above = r.top - 12;
    const up = below < 180 && above > below;
    const width = Math.min(Math.max(r.width, 220), window.innerWidth - 16);
    setPlace({
      left: Math.max(8, Math.min(r.left, window.innerWidth - width - 8)),
      width,
      maxHeight: Math.min(300, Math.max(80, up ? above : below)),
      ...(up ? { bottom: window.innerHeight - r.top + 4, top: "auto" } : { top: r.bottom + 4, bottom: "auto" }),
    });
    const p = pop.current;
    // Older web views have no popover; the list is then an ordinary fixed element and still works.
    if (p && typeof p.showPopover === "function" && !p.matches(":popover-open")) p.showPopover();
  }, [visible, shown.length]);

  // A scrolled or resized page would leave the list behind, so it closes.
  useEffect(() => {
    if (!visible) return;
    const away = (e: Event) => {
      if (e.target instanceof Node && pop.current?.contains(e.target)) return;
      hide();
    };
    window.addEventListener("scroll", away, true);
    window.addEventListener("resize", away);
    return () => {
      window.removeEventListener("scroll", away, true);
      window.removeEventListener("resize", away);
    };
  }, [visible]);

  useEffect(() => {
    if (visible && active >= 0) document.getElementById(`${listId}-${active}`)?.scrollIntoView({ block: "nearest" });
  }, [visible, active, listId]);

  const pick = (c: Choice) => {
    if (!el.current) return;
    typeInto(el.current, list ? toggleInList(text, c.value, list) : c.value);
    el.current.focus();
    // A list of entries stays open, so several can be picked in a row.
    if (list) show(true);
    else hide();
  };

  const key = (e: KeyboardEvent<HTMLInputElement>) => {
    if (usable && (e.key === "ArrowDown" || e.key === "ArrowUp") && !(stepper && !visible && !e.altKey)) {
      e.preventDefault();
      if (!visible) show(true);
      else setActive((a) => moveActive(a, e.key === "ArrowDown" ? 1 : -1, shown.length));
      return;
    }
    if (visible && e.key === "Escape") {
      // Only the list closes; a dialog around it stays open (see useFocusTrap in ui.tsx).
      e.preventDefault();
      e.stopPropagation();
      hide();
      return;
    }
    if (visible && e.key === "Enter" && active >= 0) {
      e.preventDefault();
      pick(shown[active]);
      return;
    }
    if (stepper && !e.altKey && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      bump(e.key === "ArrowUp" ? 1 : -1);
      return;
    }
    onKeyDown?.(e);
  };

  const num = (v: unknown) => (v === undefined || v === "" || !Number.isFinite(Number(v)) ? undefined : Number(v));
  const bump = (by: 1 | -1) => {
    if (el.current) typeInto(el.current, stepNumber(text, by, { min: num(input.min), max: num(input.max), step: num(input.step) }));
  };

  return (
    <div className={cx("combo", stepper && "stepper", className)} style={style} ref={box}>
      <Input
        {...input}
        {...(numeric ? { type: "text", min: undefined, max: undefined, step: undefined } : {})}
        value={text}
        ref={el}
        autoComplete={input.autoComplete ?? "off"}
        {...(usable
          ? {
              role: "combobox",
              "aria-autocomplete": "list" as const,
              "aria-expanded": visible,
              "aria-controls": visible ? listId : undefined,
              "aria-activedescendant": visible && active >= 0 ? `${listId}-${active}` : undefined,
            }
          : {})}
        onChange={(e) => {
          if (numeric) {
            // SECURITY: only the characters of a plain number reach a screen that expects one (CWE-20).
            if (!/^-?\d{0,20}(?:\.\d{0,20})?$/.test(e.target.value)) return;
          }
          if (numeric || list) setDraft(e.nativeEvent.isTrusted ? e.target.value : null);
          input.onChange?.(e);
          // Only a person's typing opens the list; `isTrusted` is false for the value a choice or button sets.
          if (usable && e.nativeEvent.isTrusted) show(false);
        }}
        onKeyDown={key}
        onFocus={onFocus}
        onClick={(e) => {
          onClick?.(e);
          if (usable && !visible) show(true);
        }}
        onBlur={(e) => {
          hide();
          setDraft(null);
          onBlur?.(e);
        }}
      />
      {usable ? (
        <button
          type="button"
          tabIndex={-1}
          className="combo-btn"
          aria-label="Show choices"
          // Keep the focus in the box, so the list does not close and open again.
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => {
            if (visible) return hide();
            el.current?.focus();
            show(true);
          }}
        >
          <Icon name="chevronDown" size={14} />
        </button>
      ) : null}
      {stepper ? (
        <>
          <button type="button" tabIndex={-1} className="combo-btn" aria-label="Decrease" disabled={input.disabled} onMouseDown={(e) => e.preventDefault()} onClick={() => bump(-1)}>
            <span aria-hidden="true">−</span>
          </button>
          <button type="button" tabIndex={-1} className="combo-btn" aria-label="Increase" disabled={input.disabled} onMouseDown={(e) => e.preventDefault()} onClick={() => bump(1)}>
            <span aria-hidden="true">+</span>
          </button>
        </>
      ) : null}
      {visible ? (
        <ul id={listId} ref={pop} popover="manual" role="listbox" aria-label="Choices" aria-multiselectable={list ? true : undefined} className="combo-list" style={place}>
          {shown.map((c, i) => (
            <li
              key={c.value}
              id={`${listId}-${i}`}
              role="option"
              aria-selected={picked.has(c.value)}
              className={cx("combo-option", i === active && "active")}
              onMouseDown={(e) => e.preventDefault()}
              onMouseEnter={() => setActive(i)}
              onClick={() => pick(c)}
            >
              <span className="combo-check" aria-hidden="true">{picked.has(c.value) ? <Icon name="check" size={12} /> : null}</span>
              <span className="combo-label">{c.label ?? c.value}</span>
              {c.detail ? <span className="combo-detail">{c.detail}</span> : null}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

const NO_CHOICES: readonly Choice[] = [];

export interface NumberInputProps extends InputProps {
  /** Named values, for example `{ value: "8192", label: "8K" }`, and an empty value for "Automatic". */
  choices?: readonly (string | Choice)[];
}

/** A number box with minus and plus buttons. `min`, `max` and `step` also limit the buttons; typing stays free. */
export function NumberInput({ choices = NO_CHOICES, ...rest }: NumberInputProps) {
  return <ComboInput inputMode="decimal" {...rest} choices={choices} stepper />;
}

/**
 * Adds a folder to a box that holds one folder per line: the folders already attached to the app, or one chosen in the
 * system's own folder window.
 * @param value The box's text. @param onChange Gets the text with the folder added.
 * SECURITY: this only fills in text. The shell still asks before any folder is attached or read (CWE-22, NIST AC-3).
 */
export function AddFolder({ value, onChange }: { value: string; onChange: (next: string) => void }) {
  const bridge = useBridge();
  const places = usePlaces();
  const add = (path: string) => {
    const lines = value.split("\n").map((l) => l.trim()).filter(Boolean);
    if (path && !lines.includes(path)) onChange([...lines, path].join("\n"));
  };
  const browse = async () => {
    const r = await bridge.dialog.pickFolder().catch(() => null);
    if (r === null) toast("danger", "Could not open the folder window", "Type or paste the folder's path instead.");
    else if (!r.cancelled && r.paths[0]) add(r.paths[0]);
  };
  return (
    <div className="row">
      {places.length > 0 ? (
        <Select aria-label="Add a known folder" value="" onChange={(e) => add(e.target.value)} options={[{ value: "", label: "Add a known folder…" }, ...places.map((p) => ({ value: p.value, label: p.label ?? p.value }))]} style={{ width: "auto", flex: 1 }} />
      ) : null}
      <Button size="sm" icon="folder" onClick={() => void browse()}>
        Browse…
      </Button>
    </div>
  );
}

/**
 * A folder box: known folders as choices, a Browse button, and typing. Takes the attributes of a plain input except
 * `onChange`, which gets the new path.
 */
export function FolderInput({ value, onChange, ...rest }: Omit<InputProps, "value" | "onChange"> & { value: string; onChange: (path: string) => void }) {
  const bridge = useBridge();
  const places = usePlaces();
  const browse = async () => {
    const r = await bridge.dialog.pickFolder().catch(() => null);
    if (r === null) toast("danger", "Could not open the folder window", "Type or paste the folder's path instead.");
    else if (!r.cancelled && r.paths[0]) onChange(r.paths[0]);
  };
  return (
    <div className="row nowrap" style={{ flex: 1, minWidth: 0 }}>
      <ComboInput spellCheck={false} {...rest} choices={places} value={value} onChange={(e) => onChange(e.target.value)} />
      <Button size="sm" icon="folder" disabled={rest.disabled} onClick={() => void browse()}>
        Browse…
      </Button>
    </div>
  );
}
