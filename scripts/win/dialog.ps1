<#
.SYNOPSIS
  Reads (and optionally answers) a native Windows dialog of one process through UI Automation.
.DESCRIPTION
  TEST TOOLING for workstream W7. The app's confirmations are native task dialogs, which the page cannot see. This
  lists the dialog windows owned by -ProcessId with their texts, their buttons and which button has keyboard focus
  (what Enter would press), as one JSON line. With -Press it invokes that button.
  Inputs / trust boundary: a process id and a button name from the calling test. Output: JSON on stdout.
  Security controls: only windows that belong to the given process are read or pressed (CWE-441); no keystrokes are
  sent to the desktop, so nothing typed elsewhere can be affected. Dependencies: .NET UIAutomationClient (built in).
.PARAMETER ProcessId
  Process whose dialogs are inspected.
.PARAMETER Press
  Name of the button to invoke (exact match). Optional.
.PARAMETER WaitSeconds
  How long to wait for a dialog to appear (default 8).
.EXAMPLE
  pwsh -File scripts/win/dialog.ps1 -ProcessId 1234 -Press Cancel
#>
param([Parameter(Mandatory)][int]$ProcessId, [string]$Press = '', [int]$WaitSeconds = 8)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -Namespace W7 -Name User32 -MemberDefinition '[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);'
$auto = [System.Windows.Automation.AutomationElement]
$scope = [System.Windows.Automation.TreeScope]
$byPid = New-Object System.Windows.Automation.PropertyCondition($auto::ProcessIdProperty, $ProcessId)

<# Returns the process's dialog windows (window class #32770), top level or owned by its main window. #>
function Get-Dialog {
  $tops = $auto::RootElement.FindAll($scope::Children, $byPid)
  $found = @()
  $isDialog = New-Object System.Windows.Automation.PropertyCondition($auto::ClassNameProperty, '#32770')
  foreach ($t in $tops) {
    if ($t.Current.ClassName -eq '#32770') { $found += $t }
    $found += @($t.FindAll($scope::Children, $isDialog))
  }
  return @($found)
}

$end = (Get-Date).AddSeconds($WaitSeconds)
do { $dialogs = @(Get-Dialog); if ($dialogs.Count) { break }; Start-Sleep -Milliseconds 300 } while ((Get-Date) -lt $end)
$out = @{ count = $dialogs.Count; dialogs = @(); pressed = $false }
$focused = $auto::FocusedElement
foreach ($d in $dialogs) {
  $all = $d.FindAll($scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
  $buttons = @(); $texts = @()
  foreach ($e in $all) {
    $type = $e.Current.ControlType.ProgrammaticName
    # Task dialog buttons are classic CCPushButton windows; this client sees them as panes without InvokePattern.
    if ($type -eq 'ControlType.Button' -or $e.Current.ClassName -eq 'CCPushButton') {
      $buttons += @{ name = $e.Current.Name; focused = $e.Current.HasKeyboardFocus }
      if ($Press -and $e.Current.Name -eq $Press -and -not $out.pressed -and $e.Current.AutomationId -match '_(\d+)$') {
        # TDM_CLICK_BUTTON (WM_USER+102) to this dialog only, with the button's own id; works without focus.
        $out.pressed = [W7.User32]::PostMessage([IntPtr]$d.Current.NativeWindowHandle, 0x0466, [IntPtr][int]$Matches[1], [IntPtr]::Zero)
      }
    } elseif ($e.Current.Name) { $texts += $e.Current.Name }
  }
  $out.dialogs += @{ title = $d.Current.Name; texts = @($texts | Select-Object -Unique); buttons = $buttons }
}
$out | ConvertTo-Json -Depth 6 -Compress
