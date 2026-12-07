/**
 * File: claude-ui/src/views/RuntimeDriveHealth.tsx
 * Purpose: DRV-11 drive-health card on Runtime › Safeguards: the drive safeguards' report of the last slice run
 *          (reads) and the last slice fuse (writes), and the models drive's temperature and NVMe health when the
 *          `storage_drive_health` switch is on. The switches themselves stay in the Safeguards list below the card.
 * Inputs: `storageReports` through the bridge (management read on the local runtime).
 * Outputs: a read-only card; a Refresh button.
 * Security: every field is shape-checked in `lib/driveHealth.ts` (CWE-20) and rendered as React text (CWE-79); the
 *           card never asks the runtime to read a drive (that only happens when the person turned the switch on).
 * Dependencies: React, the shared UI kit, BigModelTools' summary helpers.
 */
import { asLoad, useBridge } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import { ago, driveSummary, driveTone, readStorageReports } from "../lib/driveHealth";
import { storageSummary, writeSummary, type StorageReport, type WriteReport } from "../components/BigModelTools";
import { Badge, Button, Card, KeyValues, Skeleton } from "../components/ui";

/** The card; `reloadKey` changes when a switch is toggled so the reading follows the switch. */
export function DriveHealthCard({ reloadKey }: { reloadKey: number }) {
  const bridge = useBridge();
  const got = useAsync(() => asLoad(bridge.runtime.call<unknown>("storageReports")), [reloadKey]);
  const r = got.data ? readStorageReports(got.data) : null;
  const now = Date.now() / 1000;
  const tone = r ? driveTone(r) : "neutral";
  return (
    <Card
      title="Drive health"
      subtitle="What the drive safeguards saw on the last big-model run, and the models drive right now."
      actions={
        <Button size="sm" icon="refresh" busy={got.loading} onClick={() => got.refresh()}>
          Refresh
        </Button>
      }
    >
      {!r && got.loading ? <Skeleton lines={3} /> : null}
      {!r && got.error ? <div className="small muted">The runtime did not answer: {got.error}</div> : null}
      {r ? (
        <div className="stack">
          <div className="row" style={{ gap: 8, alignItems: "flex-start" }}>
            <Badge tone={tone}>{tone === "danger" ? "Check this drive" : tone === "warn" ? "Hot" : tone === "ok" ? "Normal" : "No reading"}</Badge>
            <span className="small">{driveSummary(r)}</span>
          </div>
          <KeyValues
            items={[
              ["Last slice run (reads)", r.read ? `${storageSummary(r.read.report as unknown as StorageReport)} · ${ago(r.read.finished_at, now)}` : "none since the runtime started"],
              ["Last slice fuse (writes)", r.write ? `${writeSummary(r.write.report as unknown as WriteReport)} · ${ago(r.write.finished_at, now)}` : "none since the runtime started"],
            ]}
          />
          {tone === "danger" ? (
            <div className="small">
              The drive reports media errors or a critical warning. Copy anything important off it and run the drive maker&apos;s check tool before the next long run.
            </div>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}
