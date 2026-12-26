/**
 * File: claude-ui/src/components/StudioAssets.tsx
 * Purpose: Studio's list of stored files (LTX-D2): every picture, clip, sound and text the runtime made on this computer,
 *          newest first, with a small picture each. One can be opened, asked about in Chat, or changed by a recipe.
 *          Manual: docs/features/studio-assets.md.
 * Inputs: the runtime's output registry and single files through the bridge (`outputsList`, `outputGet`).
 * Outputs: pictures, sound and text shown in the page; `chatPictures` in the store (a picture for the next chat message);
 *          `onChange` with the picture a recipe shall change.
 * Security:
 *  - Records are path-free: the page knows ids, never folders or file names (CWE-200, CWE-22).
 *  - All runtime text is React text (CWE-79); files become `data:` URLs only after the checks in lib/mediaStudio.ts.
 *  - "Ask about this" only puts the picture beside the message box. Nothing is sent until the person sends it (CWE-359).
 *  - CWE-400: 12 files at a time, one request after the other, and only small copies are kept for the list.
 * Dependencies: React, the shared component kit, lib/mediaAssets.ts, lib/images.ts.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { MAX_IMAGES_PER_MESSAGE, toPngAttachment } from "../lib/images";
import { ASSET_PAGE, pictureFile, readAssetFile, readAssets, searchAssets, smallCopy, type Asset, type AssetFile, type AssetKind, type AssetList } from "../lib/mediaAssets";
import { relTime } from "../lib/sitelearn";
import { getState, navigate, setState, useApp } from "../lib/store";
import { Icon } from "./Icon";
import { PlaySound } from "./StudioRecipes";
import { Badge, Button, Callout, Card, Input, KeyValues, Segmented } from "./ui";

const KIND_WORDS: Record<AssetKind, string> = { picture: "Picture", clip: "Clip", sound: "Sound", text: "Text" };
const KIND_ICONS = { picture: "image", clip: "play", sound: "volume", text: "book" } as const;

/** Small copies by record id. They outlive the page; a record never changes, so a copy never gets old. */
const thumbs = new Map<string, string>();
/** Small copies kept. */
const MAX_THUMBS = 240;

/** A picture for a recipe that changes pictures. */
export interface ChosenPicture {
  output: string;
  /** What to call it in the form. */
  prompt: string;
}

const label = (a: Asset) => `${KIND_WORDS[a.kind]}, ${a.model || "model not recorded"}, ${relTime(a.made)}`;

/**
 * Asks the runtime for one file.
 * @returns the checked file, or a sentence that says why there is none.
 */
async function fetchFile(bridge: ReturnType<typeof useBridge>, id: string): Promise<AssetFile | string> {
  const r = await bridge.runtime.call<unknown>("outputGet", { output: id });
  if (!r.ok) return r.status === 404 ? "The file is no longer there." : r.status === 410 ? "This file is set aside, because a permission was withdrawn." : r.error;
  return readAssetFile(r.data) ?? "This file is stored, but it can't be shown here.";
}

/** The opened file with its facts and what can be done with it. */
function OpenAsset({ asset, onChange }: { asset: Asset; onChange?: (p: ChosenPicture) => void }) {
  const bridge = useBridge();
  const [file, setFile] = useState<AssetFile | string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const top = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    let live = true;
    setFile(null);
    setProblem(null);
    top.current?.focus();
    void fetchFile(bridge, asset.id).then((f) => live && setFile(f));
    return () => {
      live = false;
    };
  }, [bridge, asset.id]);
  const shown = file !== null && typeof file !== "string" ? file : null;

  const ask = async () => {
    if (shown?.kind !== "picture") return;
    try {
      const png = await toPngAttachment(pictureFile(asset.id, shown.src));
      setState({ chatPictures: [...getState().chatPictures, png].slice(-MAX_IMAGES_PER_MESSAGE) });
      navigate("chat");
    } catch (e) {
      setProblem(e instanceof Error ? e.message : "The picture could not be prepared.");
    }
  };

  return (
    <div className="stack" role="region" aria-label="Opened file">
      <h4 ref={top} tabIndex={-1}>
        {label(asset)}
      </h4>
      {file === null ? <span className="small muted">Loading the file</span> : null}
      {typeof file === "string" ? <Callout tone="warn">{file}</Callout> : null}
      {shown?.kind === "picture" ? <img src={shown.src} alt={label(asset)} style={{ maxWidth: "min(100%, 640px)", height: "auto", borderRadius: 8 }} /> : null}
      {shown?.kind === "sound" ? <PlaySound src={shown.src} /> : null}
      {shown?.kind === "text" ? (
        <pre className="small" tabIndex={0} aria-label="Stored text" style={{ whiteSpace: "pre-wrap", maxHeight: 320, overflow: "auto" }}>
          {shown.text}
        </pre>
      ) : null}
      {shown?.kind === "picture" ? (
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Button icon="chat" onClick={() => void ask()}>
            Ask about this
          </Button>
          {onChange && asset.kind === "picture" ? (
            <Button icon="sparkles" onClick={() => onChange({ output: asset.id, prompt: label(asset) })}>
              Change this picture
            </Button>
          ) : null}
        </div>
      ) : null}
      {problem ? <Callout tone="warn">{problem}</Callout> : null}
      <KeyValues
        items={[
          ["Made", new Date(asset.made).toLocaleString()],
          ["Model", asset.model || "not recorded"],
          ["Engine", asset.engine || "not recorded"],
          ["Output record", asset.id],
          ["SHA-256", asset.sha256 || "not recorded"],
          ["Signed mark", asset.signed ? "yes" : "no"],
        ]}
      />
    </div>
  );
}

/**
 * The card.
 * @param refresh changes when a job of this page has ended, so that the list is read again.
 * @param onChange told which picture a recipe shall change; without it there is no such button.
 */
export function StudioAssets({ refresh, onChange }: { refresh?: unknown; onChange?: (p: ChosenPicture) => void }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const [list, setList] = useState<AssetList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [again, setAgain] = useState(0);
  const [kind, setKind] = useState<AssetKind | "all">("all");
  const [query, setQuery] = useState("");
  const [count, setCount] = useState(ASSET_PAGE);
  const [open, setOpen] = useState<string | null>(null);
  const [, redraw] = useState(0);

  useEffect(() => {
    if (!runtimeUp) return;
    let live = true;
    void bridge.runtime.call<unknown>("outputsList").then((r) => {
      if (!live) return;
      const got = r.ok ? readAssets(r.data) : null;
      setList(got);
      setError(r.ok ? (got ? null : "The runtime's answer could not be read.") : r.error);
    });
    return () => {
      live = false;
    };
  }, [bridge, runtimeUp, refresh, again]);

  const found = useMemo(() => searchAssets(list?.assets ?? [], kind, query), [list, kind, query]);
  const shown = found.slice(0, count);
  const wanted = shown.filter((a) => a.kind === "picture" || a.kind === "clip").map((a) => a.id).join(" ");

  // Small copies for the pictures in view, one after the other. A copy that fails keeps the icon and is not asked again.
  useEffect(() => {
    let live = true;
    void (async () => {
      for (const id of wanted.split(" ").filter((x) => x && !thumbs.has(x))) {
        const file = await fetchFile(bridge, id);
        if (!live) return;
        const small = typeof file !== "string" && file.kind === "picture" ? await smallCopy(file.src) : null;
        thumbs.set(id, small ?? "");
        if (thumbs.size > MAX_THUMBS) thumbs.delete(thumbs.keys().next().value ?? "");
        if (!live) return;
        redraw((n) => n + 1);
      }
    })();
    return () => {
      live = false;
    };
  }, [bridge, wanted]);

  const opened = list?.assets.find((a) => a.id === open) ?? null;
  return (
    <Card
      title="Stored files"
      subtitle="Everything this computer made, newest first"
      actions={
        <Button size="sm" icon="refresh" disabled={!runtimeUp} onClick={() => setAgain((n) => n + 1)}>
          Refresh
        </Button>
      }
    >
      {!runtimeUp ? <Callout tone="warn">Start the NEXUS runtime (Home, or Settings › Services) to see the files.</Callout> : null}
      {runtimeUp && error ? <Callout tone="warn">{error}</Callout> : null}
      {list && !list.assets.length ? <span className="small muted">Nothing is stored yet. What you make on this page appears here.</span> : null}
      {list?.assets.length ? (
        <div className="stack">
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <Segmented
              label="Kind of file"
              value={kind}
              onChange={(v) => {
                setKind(v);
                setCount(ASSET_PAGE);
              }}
              options={[{ value: "all", label: "All" }, ...(["picture", "clip", "sound", "text"] as const).map((k) => ({ value: k, label: `${KIND_WORDS[k]}s` }))]}
            />
            <Input aria-label="Search stored files" placeholder="Search: model, engine, record id" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          <div className="grid cols-4" role="list" aria-label="Stored files">
            {shown.map((a) => (
              <div key={a.id} role="listitem">
                <button type="button" className="recipe-tile" aria-pressed={a.id === open} aria-label={label(a)} onClick={() => setOpen(a.id === open ? null : a.id)}>
                  {thumbs.get(a.id) ? <img className="asset-thumb" src={thumbs.get(a.id)} alt="" /> : <span className="asset-thumb asset-icon"><Icon name={KIND_ICONS[a.kind]} /></span>}
                  <span className="small">{`${KIND_WORDS[a.kind]}, ${relTime(a.made)}`}</span>
                  <span className="small muted">{a.model}</span>
                </button>
              </div>
            ))}
          </div>
          {!shown.length ? <span className="small muted">No stored file has these words.</span> : null}
          <div className="row" style={{ gap: 8 }}>
            <span className="small muted" role="status">{`${shown.length} of ${found.length} shown`}</span>
            {found.length > shown.length ? (
              <Button size="sm" onClick={() => setCount((n) => n + ASSET_PAGE)}>
                Show more
              </Button>
            ) : null}
          </div>
          {opened ? <OpenAsset asset={opened} onChange={onChange} /> : null}
        </div>
      ) : null}
      {list?.setAside ? (
        <span className="small muted">
          <Badge tone="neutral">Set aside</Badge> {`${list.setAside} not listed, because a permission was withdrawn.`}
        </span>
      ) : null}
    </Card>
  );
}
