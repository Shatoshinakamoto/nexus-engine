/**
 * File: claude-rust/tests/scripts/installer-hooks.test.mjs
 * Purpose: Static checks of the Windows installer hook (src-tauri/windows/installer-hooks.nsh), which stops the
 *          services before an install or uninstall (friction F13). The behaviour itself is tested on a Windows PC.
 * Run: npm --prefix claude-rust test (Node.js built-in test runner; no dependencies).
 * Security: guards the properties that keep the hook safe: no kill by program name, the folder passed through the
 *           environment and not the command text, the system PowerShell by absolute path, and a failure that stops
 *           the installer (CWE-283, CWE-78, CWE-427, CWE-391).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const hook = readFileSync(join(root, "src-tauri", "windows", "installer-hooks.nsh"), "utf8");
const pack = readFileSync(join(root, "scripts", "package.mjs"), "utf8");

test("the hook runs before install and before uninstall", () => {
  assert.match(hook, /!macro NSIS_HOOK_PREINSTALL[\s\S]*NEXUS_STOP_SERVICES/);
  assert.match(hook, /!macro NSIS_HOOK_PREUNINSTALL[\s\S]*NEXUS_STOP_SERVICES/);
});

test("only processes inside the install folder's bin folder are stopped, never by name", () => {
  assert.doesNotMatch(hook, /taskkill|\/IM|-Name|Get-Process\s+-?\w*\s*['"]?nexus/i);
  assert.match(hook, /StartsWith\(\$\$d/);
  assert.match(hook, /NEXUS_INSTDIR/);
  // The folder is never spliced into the command text.
  assert.doesNotMatch(hook, /-Command "[^"]*\$INSTDIR/);
});

test("the system PowerShell is used by absolute path, and a survivor stops the installer with code 5", () => {
  assert.match(hook, /"\$SYSDIR\\WindowsPowerShell\\v1\.0\\powershell\.exe"/);
  assert.match(hook, /SetErrorLevel 5[\s\S]*Abort/);
  assert.match(hook, /\/SD IDOK/);
});

test("package.mjs hands the hook to the NSIS bundle", () => {
  assert.match(pack, /installerHooks: join\(here, "src-tauri", "windows", "installer-hooks\.nsh"\)/);
});

const wxs = readFileSync(join(root, "src-tauri", "windows", "msi-install-dir.wxs"), "utf8");

test("F17: a fresh per-machine MSI install goes to Program Files and never uses the per-user NSIS folder", () => {
  const code = wxs.replace(/<!--[\s\S]*?-->/g, "");
  assert.doesNotMatch(code, /LocalAppData|LOCALAPPDATA/i);
  // Both places NSIS records its folder are read into separate properties, only to recognise where INSTALLDIR came from.
  assert.match(code, /<Property Id="NEXUS_USER_INSTALLDIR">\s*<RegistrySearch[^>]*Root="HKCU"[^>]*Name="InstallDir"/);
  assert.match(code, /<Property Id="NEXUS_NSIS_INSTALLDIR">\s*<RegistrySearch(?![^>]*Name=)[^>]*Root="HKCU"/, "the key's default value has no Name");
  // WiX 3 drops a Condition attribute on SetDirectory: the condition must be the element text.
  assert.doesNotMatch(code, /<SetDirectory[^>]*Condition=/);
  const m = code.match(/<SetDirectory Id="INSTALLDIR" Value="\[ProgramFiles64Folder\]NEXUS Desktop"[^>]*>([^<]+)<\/SetDirectory>/);
  assert.ok(m, "SetDirectory with its condition as element text");
  const cond = m[1].trim();
  assert.match(cond, /^NOT Installed AND NOT WIX_UPGRADE_DETECTED AND /);
  assert.match(cond, /NEXUS_USER_INSTALLDIR AND \(INSTALLDIR = NEXUS_USER_INSTALLDIR\)/);
  assert.match(cond, /NEXUS_NSIS_INSTALLDIR AND \(INSTALLDIR = NEXUS_NSIS_INSTALLDIR\)/);
  // AppSearch overwrites a command-line INSTALLDIR: it is saved before AppSearch and restored right after it,
  // and the restore is conditional on a value having been given.
  assert.match(code, /<Property Id="NEXUS_CMDLINE_INSTALLDIR" Secure="yes" \/>/);
  assert.match(code, /<SetProperty Id="NEXUS_CMDLINE_INSTALLDIR" Value="\[INSTALLDIR\]" Before="AppSearch"[^>]*>INSTALLDIR<\/SetProperty>/);
  assert.match(code, /<SetProperty Action="NexusRestoreInstallDir" Id="INSTALLDIR" Value="\[NEXUS_CMDLINE_INSTALLDIR\]" After="AppSearch"[^>]*>NEXUS_CMDLINE_INSTALLDIR<\/SetProperty>/);
  assert.doesNotMatch(code, /<SetProperty[^>]*Condition=/, "SetProperty conditions are element text too");
  assert.match(code, /<Component Id="NexusMsiInstallDirMarker"/);
  // The fragment is only linked when something references it, so package.mjs must name both the file and the component.
  assert.match(pack, /fragmentPaths: \[join\(here, "src-tauri", "windows", "msi-install-dir\.wxs"\)\]/);
  assert.match(pack, /componentRefs: \["NexusMsiInstallDirMarker"\]/);
});

test("F17: the NSIS uninstaller removes the per-user install-folder value", () => {
  assert.match(hook, /!macro NSIS_HOOK_POSTUNINSTALL[\s\S]*DeleteRegKey HKCU "Software\\NEXUS Engine\\NEXUS Desktop"/);
});

test("WebView2 is embedded at build time, never downloaded and run from %TEMP% at install time", () => {
  assert.match(pack, /webviewInstallMode: \{ type: "embedBootstrapper", silent: true \}/);
  assert.doesNotMatch(pack, /downloadBootstrapper/);
});
