/**
 * File: claude-ui/src/lib/shortcut.ts
 * Purpose: Turns keys a person presses into the text of a global shortcut, so nobody has to know how to spell one
 *          (roadmap UIX-07). Settings › Advanced uses it.
 * Inputs: one key press in this window. Outputs: text such as "CommandOrControl+Shift+Space", or null.
 * Security: only keys on the list the settings accept give a result (allow-list, CWE-20); the settings check it again.
 */

/** The parts of a key press this file reads. */
export interface KeyPress {
  key: string;
  code: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
}

export const SHORTCUT_CHOICES: readonly string[] = ["CommandOrControl+Shift+Space", "Alt+Space", "CommandOrControl+Alt+N", "CommandOrControl+Shift+F9"];

/**
 * The shortcut a key press stands for. `code` is read rather than `key`, because Shift and Alt change the character.
 * @returns null while only modifiers are down, for a key a shortcut cannot use, and without Ctrl, ⌘ or Alt: a shortcut
 *          of one letter would take that letter away from every other program.
 */
export function shortcutFrom(e: KeyPress): string | null {
  const key = /^Key([A-Z])$/.exec(e.code)?.[1] ?? /^Digit([0-9])$/.exec(e.code)?.[1] ?? /^(F(?:[1-9]|1[0-2])|Space)$/.exec(e.code)?.[1];
  if (!key || !(e.ctrlKey || e.metaKey || e.altKey)) return null;
  const mods = [e.ctrlKey || e.metaKey ? "CommandOrControl" : "", e.altKey ? "Alt" : "", e.shiftKey ? "Shift" : ""].filter(Boolean);
  return [...mods, key].join("+");
}
