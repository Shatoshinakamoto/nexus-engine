/**
 * File: claude-ui/src/components/TurnOn.tsx
 * Purpose: the way from a page whose feature is off to its switch in Settings › Extra features (UIX-11), so nobody has
 *          to know the name of an environment variable.
 * Security: it only opens the settings page; the person switches the feature on there and confirms it in the native
 *           question (NIST CM-5).
 */

import { goTo } from "../lib/places";
import { Button } from "./ui";

/**
 * A button that opens the settings page with the switch.
 * @param tab The settings tab: Extra features unless the switch is with the services.
 */
export function TurnOn({ tab = "extras" }: { tab?: "extras" | "services" }) {
  return (
    <Button size="sm" icon="settings" onClick={() => goTo("settings", tab)}>
      Turn it on in Settings
    </Button>
  );
}
