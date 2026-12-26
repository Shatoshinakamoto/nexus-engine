/**
 * File: claude-ui/src/components/TurnOn.tsx
 * Purpose: the way from a page whose feature is off to its switch in Settings › Extra features (UIX-11), so nobody has
 *          to know the name of an environment variable.
 * Security: it only opens the settings page; the person switches the feature on there and confirms it in the native
 *           question (NIST CM-5).
 */

import { goTo } from "../lib/places";
import { Button } from "./ui";

/** A button that opens Settings › Extra features. */
export function TurnOn() {
  return (
    <Button size="sm" icon="settings" onClick={() => goTo("settings", "extras")}>
      Turn it on in Settings
    </Button>
  );
}
