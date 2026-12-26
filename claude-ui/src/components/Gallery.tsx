/**
 * File: claude-ui/src/components/Gallery.tsx
 * Purpose: The gallery of everything NEXUS made on this computer (roadmap UIX-15): pictures, sound and text, newest
 *          first; open one, compare two, use the same settings again, start a change from it, check where it came from,
 *          save a copy, or delete it.
 * Inputs: `galleryList`, `galleryItem`, `galleryVerify` runtime answers; remembered settings (lib/gallery.ts).
 * Outputs: `galleryRemove` (a SENSITIVE_RUNTIME_ACTION: the shell asks in a native dialog); a file through the web
 *          view's own save; `onUse` with a filled picture form.
 * Security: ids are checked before use (CWE-22); pictures come from checked base64 and texts are React text (CWE-79);
 *           sound plays through Web Audio, so the Content-Security-Policy stays as it is; one file is read at a time
 *           (CWE-400). Outputs locked after a revoked consent are only counted, never shown.
 * Dependencies: React, the shared component kit, lib/gallery.ts, the browser's Web Audio API.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { NEW_PICTURE, bytesOf, forgetMade, madeWith, originText, readGallery, readItem, type MadeWith, type Opened, type Output, type PictureForm } from "../lib/gallery";
import { toast, useNow } from "../lib/store";
import { NeedsService } from "./NeedsService";
import { useRuntimeUp } from "./PictureMaker";
import { Badge, Button, Callout, Card, CodeBlock, Dialog, Drawer, EmptyState, KeyValues, Segmented, fmtRelative } from "./ui";

/** How many cards one page adds. */
const PAGE = 12;
type Filter = "all" | "image" | "sound" | "text";
const NAME: Record<string, string> = { image: "Picture", speech: "Speech", music: "Music", audio: "Sound", video: "Video", text: "Text", transcript: "Transcript" };
const mediaName = (m: string): string => NAME[m] ?? "File";
const fits = (o: Output, f: Filter): boolean => f === "all" || (f === "image" ? o.media === "image" || o.media === "video" : f === "text" ? o.media === "text" || o.media === "transcript" : !["image", "video", "text", "transcript"].includes(o.media));

/** Saves a copy with the web view's own save (nothing is uploaded). */
function saveCopy(o: Output, item: Opened): void {
  const a = document.createElement("a");
  let url = "";
  if (item.kind === "picture") a.href = item.src;
  else {
    const data = item.kind === "sound" ? new Blob([bytesOf(item.base64)], { type: "audio/wav" }) : new Blob([item.text], { type: "text/plain" });
    a.href = url = URL.createObjectURL(data);
  }
  a.download = `nexus-${o.id.slice(4)}.${item.kind === "sound" ? "wav" : item.kind === "text" ? "txt" : item.src.startsWith("data:image/gif") ? "gif" : "png"}`;
  a.click();
  if (url) setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Plays one clip at a time. */
function usePlayer(): { play: (base64: string) => Promise<void>; stop: () => void; playing: boolean } {
  const ctx = useRef<AudioContext | null>(null);
  const src = useRef<AudioBufferSourceNode | null>(null);
  const [playing, setPlaying] = useState(false);
  const stop = useCallback(() => {
    src.current?.stop();
    src.current = null;
    setPlaying(false);
  }, []);
  useEffect(() => () => void ctx.current?.close(), []);
  const play = async (base64: string) => {
    stop();
    try {
      ctx.current ??= new AudioContext();
      const node = ctx.current.createBufferSource();
      node.buffer = await ctx.current.decodeAudioData(bytesOf(base64).buffer);
      node.connect(ctx.current.destination);
      node.onended = () => src.current === node && stop();
      src.current = node;
      setPlaying(true);
      node.start();
    } catch {
      setPlaying(false);
      toast("danger", "This clip could not be played", "Save a copy and open it in another program.");
    }
  };
  return { play, stop, playing };
}

export function Gallery({ onUse }: { onUse: (form: PictureForm) => void }) {
  const bridge = useBridge();
  const up = useRuntimeUp();
  const now = useNow(30_000);
  const player = usePlayer();
  const [data, setData] = useState<ReturnType<typeof readGallery> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [count, setCount] = useState(PAGE);
  const [items, setItems] = useState<Record<string, Opened | "failed">>({});
  const [open, setOpen] = useState<Output | null>(null);
  const [made, setMade] = useState<MadeWith | null>(null);
  const [origin, setOrigin] = useState<ReturnType<typeof originText> | null>(null);
  const [pair, setPair] = useState<string[]>([]);
  const [comparing, setComparing] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const r = await bridge.runtime.call("galleryList");
    setError(r.ok ? null : (r.error ?? "The gallery could not be read."));
    if (r.ok) setData(readGallery(r.data));
  }, [bridge]);
  useEffect(() => {
    if (up) void load();
  }, [up, load]);

  const all = (data?.outputs ?? []).filter((o) => fits(o, filter));
  const shown = all.slice(0, count);

  // One file at a time: pictures of the visible cards, and whatever is open.
  const next = [...shown.filter((o) => o.media === "image"), ...(open ? [open] : [])].find((o) => !items[o.id]);
  const nextId = next?.id;
  useEffect(() => {
    if (!nextId) return;
    let live = true;
    void bridge.runtime.call("galleryItem", { id: nextId }).then((r) => {
      if (live) setItems((s) => ({ ...s, [nextId]: (r.ok ? readItem(r.data) : null) ?? "failed" }));
    });
    return () => {
      live = false;
    };
  }, [bridge, nextId]);

  const show = (o: Output) => {
    setOpen(o);
    setOrigin(null);
    setMade(madeWith(o.id));
  };
  const close = () => {
    player.stop();
    setOpen(null);
  };
  const check = async (o: Output) => {
    setBusy(true);
    const r = await bridge.runtime.call("galleryVerify", { id: o.id });
    setBusy(false);
    if (r.ok) setOrigin(originText(r.data));
    else toast("danger", "Could not check it", r.error);
  };
  const remove = async (o: Output) => {
    setBusy(true);
    const r = await bridge.runtime.call("galleryRemove", { id: o.id });
    setBusy(false);
    if (!r.ok) {
      if (!r.declined) toast("danger", "Could not delete it", r.error);
      return;
    }
    forgetMade(o.id);
    setPair((p) => p.filter((x) => x !== o.id));
    close();
    toast("ok", `${mediaName(o.media)} deleted`);
    void load();
  };
  const use = (form: PictureForm) => {
    close();
    onUse(form);
  };
  const toggle = (id: string) => setPair((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id].slice(-2)));

  const picture = (id: string, alt: string, width: number) => {
    const it = items[id];
    if (it === "failed") return <span className="small muted">Too large to show here</span>;
    return it?.kind === "picture" ? <img src={it.src} alt={alt} width={width} style={{ maxWidth: "100%", height: "auto", borderRadius: 8 }} /> : <span className="small muted">Loading…</span>;
  };
  const item = open ? items[open.id] : undefined;

  return (
    <Card
      title="Gallery"
      subtitle={data ? `${data.total} made on this computer, newest first` : "Everything NEXUS made on this computer"}
      actions={
        <>
          <Segmented<Filter>
            label="Show"
            value={filter}
            onChange={(v) => {
              setFilter(v);
              setCount(PAGE);
            }}
            options={[
              { value: "all", label: "All" },
              { value: "image", label: "Pictures" },
              { value: "sound", label: "Sound" },
              { value: "text", label: "Text" },
            ]}
          />
          <Button size="sm" disabled={pair.length !== 2} onClick={() => setComparing(true)}>
            Compare{pair.length ? ` (${pair.length} of 2)` : ""}
          </Button>
          <Button size="sm" icon="refresh" disabled={!up} onClick={() => void load()}>
            Refresh
          </Button>
        </>
      }
    >
      <NeedsService to="open the gallery" />
      {error ? <Callout tone="warn">{error}</Callout> : null}
      {data && data.locked > 0 ? <Callout tone="info">{data.locked} more were locked away because a consent was taken back.</Callout> : null}
      {data && all.length === 0 ? (
        <EmptyState icon="sparkles" title={filter === "all" ? "Nothing made yet" : "Nothing of this kind yet"}>
          What you make in Studio is kept here.
        </EmptyState>
      ) : null}
      <ul className="gallery" aria-label="Finished work">
        {shown.map((o) => (
          <li key={o.id} className="stack" style={{ gap: 6 }}>
            <button type="button" className="gallery-open" onClick={() => show(o)}>
              {o.media === "image" ? picture(o.id, "", 200) : <span className="muted">{mediaName(o.media)}</span>}
              <span className="sr-only">{`Open ${mediaName(o.media)} ${o.id.slice(-6)}`}</span>
            </button>
            <div className="small truncate" title={o.model}>
              {o.model || mediaName(o.media)}
            </div>
            <div className="row nowrap small muted">
              <span style={{ flex: 1 }}>{fmtRelative(Date.parse(o.created), now)}</span>
              {o.media === "image" ? (
                <label>
                  <input type="checkbox" checked={pair.includes(o.id)} onChange={() => toggle(o.id)} aria-label={`Compare ${o.id.slice(-6)}`} /> Compare
                </label>
              ) : null}
            </div>
          </li>
        ))}
      </ul>
      {all.length > shown.length ? <Button onClick={() => setCount((n) => n + PAGE)}>Show more</Button> : null}
      <div className="row small muted" style={{ marginTop: 8 }}>
        <span style={{ flex: 1 }}>What you typed is remembered in this window only, so you can use it again. The runtime never stores it.</span>
        <Button
          size="sm"
          variant="ghost"
          onClick={() => {
            forgetMade();
            setMade(null);
            toast("ok", "Remembered settings cleared", "The files stay in the gallery.");
          }}
        >
          Forget what I typed
        </Button>
      </div>

      <Drawer open={open !== null} title={open ? mediaName(open.media) : ""} onClose={close}>
        {open ? (
          <div className="stack">
            {open.media === "image" ? picture(open.id, made ? `Generated picture: ${made.prompt}` : "Generated picture", 512) : null}
            {item === "failed" && open.media !== "image" ? <Callout tone="warn">This one is too large to open here, or its file was changed.</Callout> : null}
            {item && item !== "failed" && item.kind === "text" ? <CodeBlock code={item.text} label="Text" /> : null}
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              {item && item !== "failed" && item.kind === "sound" ? (
                <Button variant="primary" icon={player.playing ? "stop" : "play"} onClick={() => (player.playing ? player.stop() : void player.play(item.base64))}>
                  {player.playing ? "Stop" : "Play"}
                </Button>
              ) : null}
              {open.media === "image" ? (
                <Button variant="primary" icon="edit" onClick={() => use({ ...NEW_PICTURE, task: "change", from: open.id, prompt: made?.prompt ?? "" })}>
                  Change this picture
                </Button>
              ) : null}
              {made?.picture ? <Button icon="refresh" onClick={() => made.picture && use(made.picture)}>Use these settings again</Button> : null}
              <Button icon="download" disabled={!item || item === "failed"} onClick={() => item && item !== "failed" && saveCopy(open, item)}>
                Save a copy
              </Button>
              <Button icon="shield" busy={busy} onClick={() => void check(open)}>
                Check where it came from
              </Button>
              <Button variant="danger" icon="trash" busy={busy} onClick={() => void remove(open)}>
                Delete…
              </Button>
            </div>
            {origin ? <Callout tone={origin.tone}>{origin.text}</Callout> : null}
            <KeyValues
              items={[
                ...(made ? ([["You typed", made.prompt]] as [string, string][]) : []),
                ...(made?.picture?.seed ? ([["Seed", made.picture.seed]] as [string, string][]) : []),
                ["Model", open.model || "unknown"],
                ["Made", Number.isFinite(Date.parse(open.created)) ? new Date(open.created).toLocaleString() : "unknown"],
                ["Signed", open.signed ? "yes" : "no"],
                ["Record", <span className="mono small">{open.id}</span>],
                ["SHA-256", <span className="mono small">{open.sha256}</span>],
              ]}
            />
            <Badge tone="info">AI-generated</Badge>
          </div>
        ) : null}
      </Drawer>

      <Dialog open={comparing && pair.length === 2} title="Compare" onClose={() => setComparing(false)}>
        <div className="grid cols-2">
          {pair.map((id) => {
            const m = madeWith(id);
            return (
              <div key={id} className="stack" style={{ gap: 6 }}>
                {picture(id, m ? `Generated picture: ${m.prompt}` : `Picture ${id.slice(-6)}`, 400)}
                <span className="small">{m?.prompt ?? "Made without remembered settings"}</span>
                {m?.picture ? <span className="small muted">{`Seed ${m.picture.seed || "random"}, ${m.picture.side} px, ${m.picture.steps || "usual"} steps`}</span> : null}
              </div>
            );
          })}
        </div>
      </Dialog>
    </Card>
  );
}
