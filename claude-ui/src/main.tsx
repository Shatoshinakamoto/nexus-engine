/**
 * File: claude-ui/src/main.tsx
 * Purpose: Entry point: picks the bridge (Electron, Tauri or the browser-preview mock) and mounts the app.
 *          demoStart is imported first: demo mode (SHP-23) must stand before any other module runs.
 * Security: no global error handler prints stack traces to the page; failures show a short message only
 *          (fail securely, no internals in user-facing errors).
 */

import "./bridge/demoStart";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { detectBridge } from "./bridge/transport";
import { BridgeProvider } from "./lib/bridge-context";
import "./styles/tokens.css";
import "./styles/app.css";

const rootEl = document.getElementById("root");
if (rootEl) {
  detectBridge()
    .then((bridge) => {
      createRoot(rootEl).render(
        <StrictMode>
          <BridgeProvider bridge={bridge}>
            <App />
          </BridgeProvider>
        </StrictMode>,
      );
    })
    .catch(() => {
      rootEl.textContent = "NEXUS Desktop could not start its interface. Restart the app; if it keeps happening, save a diagnostics report from the tray menu.";
    });
}
