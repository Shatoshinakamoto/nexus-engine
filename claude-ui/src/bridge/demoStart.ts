/**
 * File: claude-ui/src/bridge/demoStart.ts
 * Purpose: SHP-23: starts demo mode when the page asks for it. main.tsx imports this file first, because other modules
 *          read localStorage while they load.
 * Security: nothing of the app has run yet when the wall is built (lib/demoMode.ts).
 */
import { startDemoMode } from "../lib/demoMode";

if (typeof window !== "undefined") startDemoMode(window);
