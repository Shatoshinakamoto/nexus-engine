/**
 * File: claude-ui/src/components/develop/PagePicker.tsx
 * Purpose: SHP-7: point at a place on a web page for the agent of a Develop chat. The person opens a page (a dev server on
 *          this computer or an https site), sees it as a picture, clicks an element or marks an area, writes a note, and
 *          puts everything into the message box. A page of this computer may offer one result for the agent.
 * Inputs: the person's address, clicks and notes; `browse.pick` answers (made from the page, untrusted, cleaned by
 *         claude-rust core/src/pick_bridge.rs).
 * Outputs: `onPrompt` (text for the message box) and `onImages` (cut-out pictures as attachments). It sends nothing: the
 *          person reads the message and presses Send.
 * Security:
 *  - The core asks in a native dialog before a page opens (CWE-862); this window cannot click or type on the page.
 *  - Page text renders as React text (CWE-79); pictures are base64 that the core checked, in `data:` addresses.
 * Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
 * Dependencies: React, lib/pagePick.ts, the component kit.
 */
import { useEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";

import type { PagePick, PagePickRequest, PageView } from "../../bridge/browse-types";
import { useBridge } from "../../lib/bridge-context";
import type { AttachedImage } from "../../lib/images";
import { boxOf, moveCross, pressMeans, shareOf, spotAt, type Box, type Spot } from "../../lib/pagePick";
import { toast } from "../../lib/store";
import { t } from "../../strings/en";
import { Button, Callout, Card, Field, Input } from "../ui";

/** A picked place, or the page's own result (`own`), with the person's note. */
interface Item {
  id: number;
  title: string;
  detail: string;
  note: string;
  crop: string;
}

/** What a place is called in the list. Pure. */
export const pickTitle = (p: PagePick): string => p.name || p.text.slice(0, 80) || p.selector || p.tag;

export function PagePicker({ room, onPrompt, onImages, onClose }: { room: number; onPrompt: (text: string) => void; onImages: (x: AttachedImage[]) => void; onClose: () => void }) {
  const bridge = useBridge();
  const [url, setUrl] = useState("http://localhost:");
  const [view, setView] = useState<PageView | null>(null);
  const [items, setItems] = useState<Item[]>([]);
  const [busy, setBusy] = useState(false);
  const [mark, setMark] = useState<Box | null>(null);
  const [cross, setCross] = useState<Spot | null>(null);
  const [withPictures, setWithPictures] = useState(true);
  const from = useRef<Spot | null>(null);

  // The private browser ends with this card.
  useEffect(() => () => void bridge.browse.pick({ op: "stop" }), [bridge]);

  const ask = async (req: PagePickRequest) => {
    setBusy(true);
    try {
      const r = await bridge.browse.pick(req);
      if (!r.ok) {
        if (!r.declined) toast("danger", t("pick.title"), r.error);
        if (r.code === "E_UNAVAILABLE") {
          setView(null);
          setItems([]);
        }
        return null;
      }
      if (r.view) {
        setView(r.view);
        setUrl(r.view.url);
        setMark(null);
      }
      return r;
    } finally {
      setBusy(false);
    }
  };

  const add = (x: Item) => setItems((cur) => (cur.some((i) => i.id === x.id) ? cur : [...cur, x].slice(0, 10)));
  const pick = async (req: PagePickRequest) => {
    const p = (await ask(req))?.pick;
    if (!p) return;
    setMark(p.rect);
    add({ id: p.id, title: pickTitle(p), detail: p.selector, note: "", crop: p.crop });
  };

  const at = (e: PointerEvent) => spotAt({ x: e.clientX, y: e.clientY }, e.currentTarget.getBoundingClientRect(), view!);
  const up = (e: PointerEvent) => {
    const a = from.current;
    from.current = null;
    if (a && !busy) void pick(pressMeans(a, at(e)));
  };
  const key = (e: KeyboardEvent) => {
    if (!view) return;
    const now = cross ?? { x: Math.round(view.width / 2), y: Math.round(view.height / 2) };
    const next = moveCross(now, e.key, e.shiftKey, view);
    if (next) setCross(next);
    else if ((e.key === "Enter" || e.key === " ") && !busy) void pick({ op: "point", ...now });
    else return;
    e.preventDefault();
  };

  const finish = async () => {
    const r = await ask({ op: "prompt", items: items.map(({ id, note }) => ({ id, note: note.trim() })) });
    if (!r?.prompt) return;
    if (withPictures) onImages(items.filter((i) => i.crop).slice(0, room).map((i, n) => ({ name: `page-${n + 1}.png`, bytes: Math.round((i.crop.length * 3) / 4), png: i.crop })));
    onPrompt(r.prompt);
    onClose();
  };

  const result = view?.result;
  return (
    <Card title={t("pick.title")} subtitle={t("pick.subtitle")} actions={<Button size="sm" variant="ghost" icon="x" label={t("pick.close")} onClick={onClose} />}>
      <div className="stack">
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            void ask({ op: "start", url });
          }}
        >
          <Field label={t("pick.address")} hint={t("pick.addressHint")} htmlFor="pick-url">
            <Input id="pick-url" value={url} maxLength={2048} spellCheck={false} onChange={(e) => setUrl(e.target.value)} />
          </Field>
          <Button type="submit" variant={view ? "default" : "primary"} busy={busy && !view} disabled={busy || !url.trim()}>
            {t("pick.open")}
          </Button>
        </form>
        {view ? (
          <>
            <div className="row small">
              <span className="muted">{view.title || view.url}</span>
              <Button size="sm" variant="ghost" disabled={busy || view.scrollY === 0} onClick={() => void ask({ op: "scroll", dy: -600 })}>
                {t("pick.up")}
              </Button>
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void ask({ op: "scroll", dy: 600 })}>
                {t("pick.down")}
              </Button>
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void ask({ op: "view" })}>
                {t("pick.again")}
              </Button>
            </div>
            <div
              className="page-pick"
              role="application"
              aria-label={t("pick.picture", { title: view.title || view.url })}
              aria-busy={busy}
              tabIndex={0}
              onKeyDown={key}
              onPointerDown={(e) => {
                e.currentTarget.setPointerCapture(e.pointerId);
                from.current = at(e);
                setCross(null);
                setMark(null);
              }}
              onPointerMove={(e) => {
                if (from.current) setMark(boxOf(from.current, at(e)));
              }}
              onPointerUp={up}
              onPointerCancel={() => (from.current = null)}
            >
              <img src={`data:image/jpeg;base64,${view.image}`} alt="" draggable={false} width={view.width} height={view.height} />
              {mark ? <span className="page-pick-mark" style={shareOf(mark, view)} /> : null}
              {cross ? <span className="page-pick-cross" style={shareOf({ ...cross, w: 0, h: 0 }, view)} /> : null}
            </div>
            {result && !items.some((i) => i.id === result.id) ? (
              <Callout tone="info" title={t("pick.result")}>
                <p>{result.summary}</p>
                <Button size="sm" onClick={() => add({ id: result.id, title: result.summary, detail: t("pick.fromPage"), note: "", crop: "" })}>
                  {t("pick.take")}
                </Button>
              </Callout>
            ) : null}
          </>
        ) : null}
        {items.length ? (
          <>
            <ul className="plain-list stack" aria-label={t("pick.list")}>
              {items.map((x, n) => (
                <li key={x.id} className="stack small">
                  <div className="row">
                    <strong>{`${n + 1}. ${x.title}`}</strong>
                    <code className="muted">{x.detail}</code>
                    <Button size="sm" variant="ghost" aria-label={t("pick.removeN", { n: n + 1 })} onClick={() => setItems((cur) => cur.filter((i) => i.id !== x.id))}>
                      {t("review.remove")}
                    </Button>
                  </div>
                  <Input aria-label={t("pick.noteN", { n: n + 1 })} placeholder={t("pick.note")} maxLength={1000} value={x.note} onChange={(e) => setItems((cur) => cur.map((i) => (i.id === x.id ? { ...i, note: e.target.value } : i)))} />
                </li>
              ))}
            </ul>
            <div className="row">
              <Button variant="primary" busy={busy} onClick={() => void finish()}>
                {t("review.send")}
              </Button>
              <label className="row small">
                <input type="checkbox" checked={withPictures} onChange={(e) => setWithPictures(e.target.checked)} /> {t("pick.pictures")}
              </label>
            </div>
          </>
        ) : null}
      </div>
    </Card>
  );
}
