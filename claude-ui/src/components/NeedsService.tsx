/**
 * File: claude-ui/src/components/NeedsService.tsx
 * Purpose: The notice a screen shows when it needs a service that is not running (roadmap UIX-09): it says what for, and
 *          its button starts the service right there. Before, such screens sent the person to Home.
 * Inputs: the service's state from the store. Outputs: one `services.start` call, made only by the person's click.
 * Security: the shell starts the program it already manages, with its saved settings and its own checks; no path, command
 *           or argument comes from here (CWE-78). Errors are shown as text (CWE-79).
 */

import { useState } from "react";
import type { ServiceId } from "../bridge/types";
import { useBridge } from "../lib/bridge-context";
import { navigate, toast, useApp } from "../lib/store";
import { Button, Callout } from "./ui";

const NAME: Record<ServiceId, string> = { proxy: "NEXUS proxy", runtime: "NEXUS runtime", gateway: "MCP gateway", ollama: "Ollama" };

/**
 * @param service The service this screen needs.
 * @param to What it is needed for, to follow "to", for example "make audio".
 * @returns Nothing while the service runs.
 */
export function NeedsService({ service = "runtime", to }: { service?: Exclude<ServiceId, "ollama">; to: string }) {
  const bridge = useBridge();
  const state = useApp((s) => s.services.find((x) => x.id === service)?.state);
  const [busy, setBusy] = useState(false);
  if (state === "running" || state === "external") return null;
  const name = NAME[service];
  const start = async () => {
    setBusy(true);
    try {
      await bridge.services.start(service);
    } catch (e) {
      toast("danger", `${name} did not start`, e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const starting = state === "starting" || busy;
  return (
    <Callout tone="warn">
      <div className="row">
        <span style={{ flex: 1, minWidth: 200 }}>
          {starting ? `The ${name} is starting…` : state === "unavailable" ? `Set up the ${name} to ${to}.` : `Start the ${name} to ${to}.`}
        </span>
        {state === "unavailable" ? (
          <Button size="sm" icon="settings" onClick={() => navigate("settings")}>
            Set up
          </Button>
        ) : (
          <Button size="sm" variant="primary" icon="play" busy={starting} onClick={() => void start()}>
            {`Start the ${name}`}
          </Button>
        )}
      </div>
    </Callout>
  );
}
