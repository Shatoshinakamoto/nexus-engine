; File: claude-rust/src-tauri/windows/installer-hooks.nsh
; Purpose: NSIS hooks for the NEXUS Desktop installer and uninstaller (Tauri `bundle.windows.nsis.installerHooks`).
;          Before files are replaced or removed, any program running from "<install folder>\bin" (nexus-proxy.exe,
;          nexus-runtime.exe) is stopped, because Windows cannot delete or overwrite a running program. If one
;          cannot be stopped the installer stops with a clear message instead of reporting success (friction F13).
; Inputs:  $INSTDIR (the install folder chosen by the person or the current-user default).
; Security: only processes whose program path lies INSIDE "$INSTDIR\bin\" are touched, never a process chosen by name
;          (CWE-283); the install folder reaches PowerShell through an environment variable, never inside the
;          command text, so a folder name with quotes cannot inject commands (CWE-78); the system PowerShell is
;          run by absolute path ($SYSDIR) (CWE-427); a process that survives is a failure, not silently ignored
;          (CWE-391). Silent installs (/S) show no dialog and exit with code 5.
; Dependencies: Windows PowerShell 5.1 (part of every supported Windows version).

!macro NEXUS_STOP_SERVICES
  ; The folder travels in the environment of the child process only.
  System::Call 'Kernel32::SetEnvironmentVariable(t "NEXUS_INSTDIR", t "$INSTDIR")'
  nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$d = (Join-Path $$env:NEXUS_INSTDIR 'bin') + '\'; $$f = { Get-Process | Where-Object { $$_.Path -and $$_.Path.StartsWith($$d, [StringComparison]::OrdinalIgnoreCase) } }; & $$f | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 1000; if (@(& $$f).Count -gt 0) { exit 1 } else { exit 0 }"`
  Pop $0
  Pop $1
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "NEXUS Desktop's services (nexus-proxy.exe or nexus-runtime.exe) are still running and could not be stopped. Close NEXUS Desktop, end those two programs in Task Manager, and run this again." /SD IDOK
    SetErrorLevel 5
    Abort
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro NEXUS_STOP_SERVICES
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro NEXUS_STOP_SERVICES
!macroend

; F17: the per-user install-folder value must not outlive the per-user install. It is what a later per-machine MSI used
; to read to choose its folder (CWE-732). Uninstalling removes it (the MSI also ignores it: see msi-install-dir.wxs).
!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegKey HKCU "Software\NEXUS Engine\NEXUS Desktop"
!macroend
