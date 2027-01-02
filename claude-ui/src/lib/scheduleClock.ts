/**
 * File: claude-ui/src/lib/scheduleClock.ts
 * Purpose: Starts due scheduled tasks (roadmap UIX-18) once a minute while the app is open. Mounted once, in App; apart
 *          from the Scheduled screen so that the app does not load that screen at start.
 * Outputs: `schedules.tick` bridge calls. Security: the call names nothing; the shell starts only schedules a person
 *          allowed, one background run at a time (CWE-862, CWE-770).
 * Dependencies: React.
 */

import { useEffect } from "react";
import { useBridge } from "./bridge-context";

const TICK_MS = 60_000;

export function useScheduleClock(): void {
  const bridge = useBridge();
  useEffect(() => {
    const t = setInterval(() => void bridge.schedules.tick().catch(() => undefined), TICK_MS);
    return () => clearInterval(t);
  }, [bridge]);
}
