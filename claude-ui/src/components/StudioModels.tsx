/**
 * File: claude-ui/src/components/StudioModels.tsx
 * Purpose: The models that Studio needs, with what each is for, its size and licence, and a button to get it (roadmap
 *          UIX-25). Before this, the page named a script. Models that are there show a tick; a running download shows
 *          its progress with pause, resume, retry and cancel.
 * Inputs: bridge.hub.shelf() (the list compiled into the app, claude-rust/core/src/hub_studio.rs) and bridge.hub.downloads().
 * Outputs: bridge.hub.download({ studio, acceptLicence }); the shell asks natively before anything is downloaded.
 * Security: the window sends an id and the licence tick only; files, hashes and folders are the shell's (CWE-20, CWE-494).
 *           The tick starts empty and the shell refuses without it. All text is drawn as React text (CWE-79), and the
 *           licence page opens through the allow-listed openExternal.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { HubJob, StudioModel } from "../bridge/hub-types";
import { useBridge } from "../lib/bridge-context";
import { gb, jobActions, jobText } from "../lib/hubModels";
import { studioJobs, studioState } from "../lib/studioModels";
import { navigate, toast } from "../lib/store";
import { Badge, Button, Callout, Card, Dialog, Meter } from "./ui";

const GROUPS: { id: string; title: string }[] = [
  { id: "pictures", title: "Pictures" },
  { id: "music", title: "Music" },
  { id: "speech", title: "Speech" },
  { id: "text", title: "Text" },
];
/** How often running downloads are read. */
const POLL_MS = 1500;

export function StudioModels({ onInstalled }: { onInstalled: () => void }) {
  const bridge = useBridge();
  const [list, setList] = useState<StudioModel[] | null>(null);
  const [jobs, setJobs] = useState<HubJob[]>([]);
  const [problem, setProblem] = useState<string | null>(null);
  /** The model whose licence is being read, and the tick. */
  const [asking, setAsking] = useState<StudioModel | null>(null);
  const [agreed, setAgreed] = useState(false);
  /** Set when the safety check arrives while the runtime runs, because the runtime loads it at its start. */
  const [restart, setRestart] = useState(false);
  const before = useRef<Map<string, boolean> | null>(null);

  const read = useCallback(async () => {
    const [shelf, downloads] = await Promise.all([bridge.hub.shelf(), bridge.hub.downloads()]);
    if (downloads.ok) setJobs(downloads.jobs);
    if (!shelf.ok) return setProblem(shelf.error);
    const next = shelf.studio ?? [];
    const arrived = next.filter((m) => m.installed && before.current?.get(m.id) === false);
    before.current = new Map(next.map((m) => [m.id, m.installed]));
    setList(next);
    if (arrived.some((m) => m.folder.startsWith("safety/"))) setRestart(true);
    if (arrived.length > 0) onInstalled();
  }, [bridge, onInstalled]);

  const busy = jobs.some((j) => j.state === "running" || j.state === "queued");
  useEffect(() => {
    void read().catch(() => setProblem("The list of models could not be read."));
    if (!busy) return;
    const timer = setInterval(() => void read().catch(() => undefined), POLL_MS);
    return () => clearInterval(timer);
  }, [read, busy]);

  const get = async (m: StudioModel) => {
    if (m.terms && !agreed) {
      setAsking(m);
      return;
    }
    setAsking(null);
    setAgreed(false);
    const r = await bridge.hub.download({ studio: m.id, acceptLicence: m.terms !== null });
    if (!r.ok) toast("info", m.title, r.error);
    await read();
  };
  const act = async (j: HubJob, action: ReturnType<typeof jobActions>[number]) => {
    const r = await bridge.hub.control(j.id, action);
    if (!r.ok) toast("danger", j.label, r.error);
    await read();
  };

  if (problem) return <Callout tone="warn" title="Models">{problem}</Callout>;
  if (!list || list.length === 0) return null;
  const missing = list.filter((m) => !m.installed).length;
  return (
    <Card title="Models for Studio" subtitle={missing === 0 ? "Everything is there." : "Get only what you want to use. Files are checked before they are kept."}>
      {restart ? (
        <Callout tone="info" title="Restart the runtime once">
          <div className="row">
            The runtime loads the picture safety check when it starts.
            <Button size="sm" onClick={() => navigate("runtime")}>Open Runtime</Button>
          </div>
        </Callout>
      ) : null}
      {GROUPS.map((g) => {
        const rows = list.filter((m) => m.group === g.id);
        const there = rows.filter((m) => m.installed).length;
        return (
          <details key={g.id} open={there === 0 || rows.some((m) => studioState(m, jobs) === "busy") || undefined} data-testid={`studio-models-${g.id}`}>
            <summary style={{ padding: "6px 0" }}>
              <strong>{g.title}</strong> <span className="small muted">{`${there} of ${rows.length} there`}</span>
            </summary>
            <ul className="checklist">
              {rows.map((m) => {
                const mine = studioJobs(m, jobs);
                const state = studioState(m, jobs);
                return (
                  <li key={m.id} style={{ flexWrap: "wrap" }}>
                    <div style={{ flex: 1, minWidth: 220 }}>
                      <strong>{m.title}</strong> <span className="small muted">{gb(m.sizeBytes)} · licence {m.license}</span>
                      <div className="small muted">{m.why}</div>
                    </div>
                    {state === "there" ? <Badge tone="ok" icon="check">There</Badge> : null}
                    {state === "missing" ? (
                      <Button size="sm" icon="download" aria-label={`Get ${m.title}`} onClick={() => void get(m)}>
                        {m.terms ? "Get…" : "Get"}
                      </Button>
                    ) : null}
                    {state === "busy" ? (
                      <div className="stack" style={{ gap: 6, flexBasis: "100%" }}>
                        {mine.map((j) => (
                          <div key={j.id} className="row">
                            <div style={{ flex: 1, minWidth: 160 }}>
                              <Meter value={j.doneBytes} max={Math.max(1, j.totalBytes)} label={`${m.title} from ${j.repo}: download progress`} />
                              <div className="small muted">{jobText(j)}</div>
                            </div>
                            {jobActions(j).map((a) => (
                              <Button key={a} size="sm" variant={a === "cancel" ? "ghost" : "default"} aria-label={`${a[0].toUpperCase()}${a.slice(1)} ${m.title}`} onClick={() => void act(j, a)}>
                                {a[0].toUpperCase() + a.slice(1)}
                              </Button>
                            ))}
                          </div>
                        ))}
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </details>
        );
      })}
      <Dialog
        open={asking !== null}
        title={asking ? `Licence of “${asking.title}”` : "Licence"}
        onClose={() => {
          setAsking(null);
          setAgreed(false);
        }}
        footer={
          <Button variant="primary" icon="download" disabled={!agreed} onClick={() => asking && void get(asking)}>
            Get {asking ? gb(asking.sizeBytes) : ""}
          </Button>
        }
      >
        {asking ? (
          <div className="stack">
            <p>{asking.terms}</p>
            <div>
              <Button size="sm" icon="external" onClick={() => void bridge.app.openExternal(asking.page)}>Read the full licence</Button>
            </div>
            <label className="row" style={{ gap: 8 }}>
              <input type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} />
              I accept the licence {asking.license}
            </label>
          </div>
        ) : null}
      </Dialog>
    </Card>
  );
}
