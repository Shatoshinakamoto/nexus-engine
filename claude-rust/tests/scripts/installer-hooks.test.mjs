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
  assert.match(pack, /fragmentPaths: \[join\(here, "src-tauri", "windows", "msi-install-dir\.wxs"\)[,\]]/);
  assert.match(pack, /componentRefs: \["NexusMsiInstallDirMarker"[,\]]/);
});

test("F17: the NSIS uninstaller removes the per-user install-folder value", () => {
  assert.match(hook, /!macro NSIS_HOOK_POSTUNINSTALL[\s\S]*DeleteRegKey HKCU "Software\\NEXUS Engine\\NEXUS Desktop"/);
});

test("WebView2 is embedded at build time, never downloaded and run from %TEMP% at install time", () => {
  assert.match(pack, /webviewInstallMode: \{ type: "embedBootstrapper", silent: true \}/);
  assert.doesNotMatch(pack, /downloadBootstrapper/);
});

// NTI-PC-8: `nexus` from a new terminal after install, and nothing left on PATH after uninstall.
test("NSIS: the user's PATH gets <install>\\bin after install and loses it on uninstall, safely", () => {
  assert.match(hook, /!macro NSIS_HOOK_POSTINSTALL[\s\S]*FileExists\} "\$INSTDIR\\bin\\nexus\.exe"[\s\S]*NEXUS_USER_PATH add/);
  assert.match(hook, /!macro NSIS_HOOK_POSTUNINSTALL[\s\S]*NEXUS_USER_PATH remove/);
  const m = hook.match(/!macro NEXUS_USER_PATH MODE([\s\S]*?)!macroend/);
  assert.ok(m, "the PATH macro");
  const body = m[1];
  // Per user only (no admin), read raw so %VARIABLES% survive, written back with the value's own type.
  assert.match(body, /\[Microsoft\.Win32\.Registry\]::CurrentUser\.OpenSubKey\('Environment', \$\$true\)/);
  assert.doesNotMatch(body, /LocalMachine|HKLM|setx/i, "never the machine PATH, never setx (1024-character limit)");
  assert.match(body, /'DoNotExpandEnvironmentNames'/);
  assert.match(body, /GetValueKind\('Path'\)/);
  // Appended last (never shadows other programs), and only the exact folder is ever removed.
  assert.match(body, /\$\$parts \+= \$\$d/);
  assert.match(body, /\$\$_\.TrimEnd\('\\'\) -ne \$\$n/);
  // The folder and the mode travel in the environment, never in the command text (CWE-78).
  assert.match(body, /SetEnvironmentVariable\(t "NEXUS_INSTDIR", t "\$INSTDIR"\)/);
  assert.doesNotMatch(body, /-Command "[^"]*\$INSTDIR/);
  assert.match(body, /"\$SYSDIR\\WindowsPowerShell\\v1\.0\\powershell\.exe"/);
  // A failed PATH edit is reported, not fatal.
  assert.match(body, /DetailPrint "Could not update your PATH/);
  assert.doesNotMatch(body, /Abort|SetErrorLevel/);
});

test("MSI: <install>\\bin goes on the machine PATH through the Environment table and leaves on uninstall", () => {
  const p = readFileSync(join(root, "src-tauri", "windows", "msi-path.wxs"), "utf8").replace(/<!--[\s\S]*?-->/g, "");
  assert.match(p, /<Environment Id="NexusBinOnPath" Name="PATH" Value="\[INSTALLDIR\]bin" Part="last" Action="set" System="yes" Permanent="no" \/>/);
  assert.match(p, /<Component Id="NexusMsiPath" Guid="[0-9a-f-]{36}">/);
  assert.match(pack, /"msi-path\.wxs"\)\]/);
  assert.match(pack, /componentRefs: \[[^\]]*"NexusMsiPath"\]/);
});

