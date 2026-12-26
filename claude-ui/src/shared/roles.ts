/**
 * File: claude-ui/src/shared/roles.ts
 *
 * Purpose: the text of the roles file of a shared computer (UIX-21) and the commands that put it in its place. The
 * window writes nothing itself: only an administrator of the computer can write there, and that is the protection.
 *
 * Inputs: names typed by the person, the place of the file from the shell. Outputs: text to copy.
 * Security: names are checked against a closed form, so that a name cannot leave the quotes of the command that a
 * person pastes into an administrator's terminal (CWE-78). The rules themselves are held by the shell
 * (claude-rust core/src/computer_policy.rs), never here (CWE-602).
 */

/** What a manager decides about; the same words as in computer_policy.rs. */
export const ROLE_AREAS = [
  { id: "models", label: "Models", hint: "Download, add, change and remove models" },
  { id: "safeguards", label: "Safeguards", hint: "Safety rules and mature content" },
  { id: "features", label: "Programs and extra features", hint: "Settings › Extra features, programs and their arguments, updates" },
  { id: "tools", label: "Outside tools", hint: "Tool servers, connectors and web access" },
  { id: "sharing", label: "Sharing with other computers", hint: "P2P-AI, swarms and sharing models" },
] as const;

export type RoleArea = (typeof ROLE_AREAS)[number]["id"];

/** Letters and digits of any language, and `. _ - \\ @` and spaces inside; no quotes, `$` or line breaks. */
const NAME = /^[\p{L}\p{N}_][\p{L}\p{N}._\\@ -]{0,254}$/u;

/** Splits a typed list ("alice, bob"), or says which name cannot be used. */
export function managerNames(text: string): { ok: true; names: string[] } | { ok: false; error: string } {
  const names = [...new Set(text.split(/[,;\n]/).map((n) => n.trim()).filter(Boolean))];
  if (names.length === 0) return { ok: false, error: "Name at least one manager, or nobody could change these things." };
  if (names.length > 256) return { ok: false, error: "At most 256 managers." };
  const bad = names.find((n) => !NAME.test(n));
  return bad === undefined ? { ok: true, names } : { ok: false, error: `"${bad.slice(0, 60)}" is not a name of an account.` };
}

/** The text of the file. */
export function policyText(managers: string[], membersMay: RoleArea[]): string {
  return JSON.stringify({ version: 1, managers, membersMay }, null, 2);
}

/** Commands for a terminal with administrator rights that write the file so that only administrators can change it. */
export function installCommands(file: string, text: string): string {
  if (/^[A-Za-z]:\\/.test(file)) {
    const dir = file.slice(0, file.lastIndexOf("\\"));
    return [
      "# PowerShell, started with \"Run as administrator\"",
      `New-Item -ItemType Directory -Force '${dir}' | Out-Null`,
      `@'\n${text}\n'@ | Set-Content -Encoding utf8 '${file}'`,
      // S-1-5-32-544 = Administrators, S-1-5-18 = SYSTEM, S-1-5-32-545 = Users: numbers work in every language.
      `icacls '${dir}' /setowner '*S-1-5-32-544' /T`,
      `icacls '${dir}' /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'`,
    ].join("\n");
  }
  const dir = file.slice(0, file.lastIndexOf("/"));
  return [`sudo install -d -o 0 -g 0 -m 755 '${dir}'`, `sudo tee '${file}' > /dev/null <<'EOF'\n${text}\nEOF`, `sudo chmod 644 '${file}'`].join("\n");
}
