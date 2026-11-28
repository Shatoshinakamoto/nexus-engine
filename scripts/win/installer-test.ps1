<#
.SYNOPSIS
  NSIS install, upgrade, downgrade and uninstall checks for NEXUS Desktop on a real Windows account.
.DESCRIPTION
  TEST TOOLING for workstream W7. Runs the per-user NSIS installers silently (/S, no elevation) and records, after
  each step, what Windows holds: the uninstall entry, the install folder, shortcuts and file versions. It launches
  the installed app once per step with a separate data folder (--nexus-data-dir), so the person's real app data in
  %APPDATA% is never opened by a test build.
  Inputs / trust boundary: installer files built from this repository (their SHA-256 is printed). Output: -Work
  folder (created, must not exist) with report.txt and the test data folder.
  Security controls: refuses to run if NEXUS Desktop is already installed or running, so a real installation is
  never replaced or removed (CWE-73); no elevation; paths passed as arguments, no shell (CWE-78); the report writes
  the profile folder as %USERPROFILE% (CWE-359). Dependencies: PowerShell 7 only.
.PARAMETER Previous
  Installer of the older build.
.PARAMETER Current
  Installer of the build under test.
.PARAMETER Newer
  Installer with a higher version number (for the version-upgrade and downgrade checks).
.PARAMETER Work
  New folder for the report and test data.
.EXAMPLE
  pwsh -File scripts/win/installer-test.ps1 -Previous prev-setup.exe -Current cur.exe -Newer new.exe -Work C:\t\w7
#>
param(
  [Parameter(Mandatory)][string]$Previous,
  [Parameter(Mandatory)][string]$Current,
  [Parameter(Mandatory)][string]$Newer,
  [Parameter(Mandatory)][string]$Work
)
$ErrorActionPreference = 'Stop'
# Inputs are checked first so a typo fails with a clear message before anything is created (CWE-20).
foreach ($f in @($Previous, $Current, $Newer)) { if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "installer is not a file: $f" } }
if (Test-Path $Work) { throw "-Work already exists: $Work" }
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NEXUS Desktop'
$installDir = Join-Path $env:LOCALAPPDATA 'NEXUS Desktop'
# SECURITY: never touch an existing installation or a running copy.
if ((Test-Path $uninstallKey) -or (Test-Path $installDir)) { throw 'NEXUS Desktop is already installed; not running the test' }
if (Get-Process nexus-desktop -ErrorAction SilentlyContinue) { throw 'NEXUS Desktop is running; not running the test' }
$Work = (New-Item -ItemType Directory $Work).FullName
$data = Join-Path $Work 'data'
$report = Join-Path $Work 'report.txt'
$script:failed = 0

<# Writes one report line with the profile folder masked. #>
function Write-Line([string]$Text) {
  $Text.Replace($env:USERPROFILE, '%USERPROFILE%') | Tee-Object -FilePath $report -Append
}
<# Records one check as PASS or FAIL. #>
function Assert-Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
  if (-not $Ok) { $script:failed++ }
  Write-Line ("{0} {1} {2}" -f ($(if ($Ok) { 'PASS' } else { 'FAIL' })), $Name, $Detail)
}
<# Runs an installer or uninstaller silently and returns its exit code (5 minute limit). #>
function Invoke-Silent([string]$Exe, [string[]]$Arguments = @('/S')) {
  $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru
  if (-not $p.WaitForExit(300000)) { $p.Kill($true); return -1 }
  return $p.ExitCode
}
<# Records the installed state: registry entry, files, versions, shortcuts, and leftover processes. #>
function Write-State([string]$Step) {
  Write-Line "--- state after $Step"
  if (Test-Path $uninstallKey) {
    $e = Get-ItemProperty $uninstallKey
    Write-Line "  entry: $($e.DisplayName) $($e.DisplayVersion) publisher=$($e.Publisher) location=$($e.InstallLocation)"
  } else { Write-Line '  entry: none' }
  if (Test-Path $installDir) {
    Get-ChildItem $installDir -Recurse -File | ForEach-Object {
      $v = $_.VersionInfo.FileVersion
      Write-Line ("  file: {0} {1} {2} {3}" -f $_.FullName.Substring($installDir.Length), $_.Length, (Get-FileHash $_.FullName).Hash.Substring(0, 12), $v)
    }
  } else { Write-Line '  install folder: none' }
  foreach ($l in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\NEXUS Desktop.lnk",
      "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\NEXUS Desktop\NEXUS Desktop.lnk",
      "$([Environment]::GetFolderPath('Desktop'))\NEXUS Desktop.lnk")) {
    if (Test-Path $l) { Write-Line "  shortcut: $l" }
  }
}
<# Starts the installed app with the test data folder, waits, records its processes, then closes its window. #>
function Test-Launch([string]$Step) {
  $exe = Join-Path $installDir 'nexus-desktop.exe'
  $p = Start-Process $exe -ArgumentList "--nexus-data-dir=$data" -PassThru
  Start-Sleep -Seconds 12
  $p.Refresh()
  Assert-Check "$Step app is running" (-not $p.HasExited)
  if ($p.HasExited) { Write-Line "  exit code $($p.ExitCode)"; return }
  Assert-Check "$Step window has a title" ($p.MainWindowTitle -ne '') "'$($p.MainWindowTitle)'"
  $kids = Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -eq $p.Id } | Select-Object -ExpandProperty Name
  Write-Line "  child processes: $($kids -join ', ')"
  [void]$p.CloseMainWindow()
  Assert-Check "$Step closes by window close within 20 s" ($p.WaitForExit(20000))
  if (-not $p.HasExited) { $p.Kill($true) }
  Start-Sleep -Seconds 3
  $left = @(Get-Process nexus-desktop, nexus-proxy, nexus-runtime, nexus-gateway -ErrorAction SilentlyContinue)
  Assert-Check "$Step leaves no NEXUS process behind" ($left.Count -eq 0) ($left.Name -join ',')
  $left | Stop-Process -Force -ErrorAction SilentlyContinue
}
<# Hash of the settings file, to show an upgrade keeps it. #>
function Get-SettingsHash { $f = Join-Path $data 'claude-desktop.json'; if (Test-Path $f) { (Get-FileHash $f).Hash } else { 'missing' } }

foreach ($f in $Previous, $Current, $Newer) { Write-Line "installer $(Split-Path $f -Leaf) sha256=$((Get-FileHash $f).Hash)" }

# 1. fresh install of the previous build
$c = Invoke-Silent $Previous; Assert-Check 'install previous exit 0' ($c -eq 0) "exit $c"; Write-State 'install previous'
Test-Launch 'previous'
# A marked settings file: the upgrade must keep it.
$settings = @{ version = 1; setupDone = $true; appearance = @{ theme = 'dark'; density = 'compact'; reduceMotion = $true } } | ConvertTo-Json -Depth 4
New-Item -ItemType Directory -Force $data | Out-Null
Set-Content (Join-Path $data 'claude-desktop.json') $settings
# 2. upgrade to the build under test (same version number)
$c = Invoke-Silent $Current; Assert-Check 'upgrade previous -> current exit 0' ($c -eq 0) "exit $c"; Write-State 'upgrade to current'
Test-Launch 'current'
$j = Get-Content (Join-Path $data 'claude-desktop.json') -Raw | ConvertFrom-Json
Assert-Check 'upgrade keeps settings' ($j.appearance.theme -eq 'dark' -and $j.appearance.density -eq 'compact' -and $j.setupDone)
# 3. upgrade while the app is running
$exe = Join-Path $installDir 'nexus-desktop.exe'
$p = Start-Process $exe -ArgumentList "--nexus-data-dir=$data" -PassThru; Start-Sleep -Seconds 12
$before = Get-SettingsHash
$c = Invoke-Silent $Newer; $p.Refresh()
Write-Line "upgrade to newer while app running: exit $c, old app still running: $(-not $p.HasExited)"
Start-Sleep -Seconds 3
Get-Process nexus-desktop, nexus-proxy, nexus-runtime, nexus-gateway -ErrorAction SilentlyContinue | ForEach-Object { Write-Line "  still running: $($_.Name)"; $_ | Stop-Process -Force }
Write-State 'upgrade to newer'
Assert-Check 'entry shows the newer version' ((Get-ItemProperty $uninstallKey).DisplayVersion -eq '0.1.1')
Assert-Check 'settings unchanged by installer' ((Get-SettingsHash) -eq $before)
Test-Launch 'newer'
# 4. downgrade must not silently replace the newer version (allowDowngrades = false)
$hash = (Get-FileHash $exe).Hash
$c = Invoke-Silent $Current
Write-Line "downgrade attempt exit $c"
Assert-Check 'downgrade leaves the newer program in place' ((Get-FileHash $exe).Hash -eq $hash -and (Get-ItemProperty $uninstallKey).DisplayVersion -eq '0.1.1') "entry=$((Get-ItemProperty $uninstallKey).DisplayVersion)"
# 5. uninstall: program gone, user data kept
$u = Join-Path $installDir 'uninstall.exe'
$c = Invoke-Silent $u; Start-Sleep -Seconds 8
Assert-Check 'uninstall exit 0' ($c -eq 0) "exit $c"
Write-State 'uninstall'
Assert-Check 'uninstall removes the entry' (-not (Test-Path $uninstallKey))
Assert-Check 'uninstall removes the program folder' (-not (Test-Path $installDir))
Assert-Check 'uninstall keeps user data' (Test-Path (Join-Path $data 'claude-desktop.json'))
foreach ($k in 'HKCU:\Software\NEXUS Engine\NEXUS Desktop', 'HKCU:\Software\nexusengine\NEXUS Desktop') {
  if (Test-Path $k) { Write-Line "  leftover registry key: $k" }
}
Write-Line "failed checks: $script:failed"
exit [int]($script:failed -gt 0)
