<#
.SYNOPSIS
  Screen-reader pass: records what Windows Narrator says while Tab moves through the NEXUS Desktop window.
.DESCRIPTION
  TEST TOOLING for workstream W7. Starts Narrator, and for a number of Tab presses asks Narrator to copy its last
  phrase (Narrator key + Ctrl + X), which this script reads from the clipboard and writes to the report. Run it only
  when the person at the PC has agreed: it speaks aloud and sends keys.
  Inputs / trust boundary: the id of a NEXUS Desktop process started by the test. Output: -Report, one line per step.
  Security controls: a key is sent only while the foreground window belongs to that process, otherwise the run stops,
  so nothing is ever typed into another program (CWE-441); only Tab, Escape and the Narrator copy chord are sent; the
  person's text clipboard is restored at the end; phrases are read only while the test app is in front, so no other
  window's content is recorded (CWE-359). Narrator is stopped again unless it was already running.
  Dependencies: PowerShell 7, Windows Narrator.
.PARAMETER ProcessId
  The NEXUS Desktop process to read.
.PARAMETER Report
  File to write.
.PARAMETER Steps
  Number of Tab presses (default 25).
.PARAMETER Label
  A heading written before the phrases.
.EXAMPLE
  pwsh -File scripts/win/narrator-pass.ps1 -ProcessId 1234 -Report narrator.txt -Steps 20 -Label Home
#>
param([Parameter(Mandatory)][int]$ProcessId, [Parameter(Mandatory)][string]$Report, [ValidateRange(1, 80)][int]$Steps = 25, [string]$Label = '')
$ErrorActionPreference = 'Stop'
Add-Type -Namespace W7 -Name Input -MemberDefinition @'
[DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
'@

<# True when the window in front belongs to the test app. #>
function Test-Front {
  $front = [uint32]0
  [void][W7.Input]::GetWindowThreadProcessId([W7.Input]::GetForegroundWindow(), [ref]$front)
  return $front -eq $ProcessId
}
<# Presses the keys in order and releases them in reverse. Extended keys (Insert) carry the extended flag. #>
function Send-Chord([byte[]]$Keys) {
  foreach ($k in $Keys) { [W7.Input]::keybd_event($k, 0, $(if ($k -eq 0x2D) { 1 } else { 0 }), [UIntPtr]::Zero) }
  [array]::Reverse($Keys)
  foreach ($k in $Keys) { [W7.Input]::keybd_event($k, 0, $(if ($k -eq 0x2D) { 3 } else { 2 }), [UIntPtr]::Zero) }
}

$wasRunning = [bool](Get-Process Narrator -ErrorAction SilentlyContinue)
$saved = Get-Clipboard -Raw -ErrorAction SilentlyContinue
try {
  if (-not $wasRunning) { Start-Process (Join-Path $env:SystemRoot 'System32\Narrator.exe'); Start-Sleep -Seconds 6 }
  # Activate only when needed: re-activating would pull focus out of an open dialog of the same process.
  if (-not (Test-Front)) {
    [void](New-Object -ComObject WScript.Shell).AppActivate($ProcessId)
    [void][W7.Input]::SetForegroundWindow((Get-Process -Id $ProcessId).MainWindowHandle)
    Start-Sleep -Seconds 2
  }
  if (-not (Test-Front)) { Add-Content $Report "STOPPED ${Label}: the app window could not be brought to the front"; exit 2 }
  if ($Label) { Add-Content $Report "== $Label" }
  # Step 0 is what was announced before any key (for a dialog: its opening announcement).
  for ($i = 0; $i -le $Steps; $i++) {
    if (-not (Test-Front)) { Add-Content $Report "STOPPED at step ${i}: another window came to the front"; exit 2 }
    Set-Clipboard -Value 'w7-nothing'
    if ($i -gt 0) { Send-Chord ([byte[]](0x09)); Start-Sleep -Milliseconds 1800 }  # Tab
    if (-not (Test-Front)) { Add-Content $Report "STOPPED at step ${i}: another window came to the front"; exit 2 }
    Send-Chord ([byte[]](0x2D, 0x11, 0x58))        # Narrator (Insert) + Ctrl + X
    Start-Sleep -Milliseconds 700
    $said = (Get-Clipboard -Raw)
    $said = if ($said -eq 'w7-nothing' -or -not $said) { '(nothing copied)' } else { ($said -replace '\s+', ' ').Trim().Replace($env:USERPROFILE, '%USERPROFILE%') }
    Add-Content $Report ("{0,2}: {1}" -f $i, $said)
  }
} finally {
  if ($null -ne $saved) { Set-Clipboard -Value $saved } else { Set-Clipboard -Value ' ' }
  if (-not $wasRunning) { Get-Process Narrator -ErrorAction SilentlyContinue | Stop-Process -Force }
}
