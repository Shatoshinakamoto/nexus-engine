<#
.SYNOPSIS
  MSI install, upgrade, downgrade and uninstall checks for NEXUS Desktop (per-machine; needs elevation).
.DESCRIPTION
  TEST TOOLING for workstream W7. Run once per phase from an elevated PowerShell (one UAC prompt each):
    -Phase Install    installs the previous MSI, upgrades to the current one, upgrades to the higher version, then
                      tries the current one again (downgrade). Leaves the higher version installed.
    -Phase Uninstall  uninstalls it. Run while the app is running to see whether files and processes are left.
  The app itself is NOT started by this script, so it never runs elevated.
  Inputs / trust boundary: MSI files built from this repository (their SHA-256 is printed); -Work holds the report.
  Security controls: Install refuses when NEXUS Desktop is already installed (CWE-73); only msiexec from System32 is
  run, with an argument string of quoted paths and no shell (CWE-78, CWE-427); nothing is downloaded.
  SECURITY-WARNING: this phase runs elevated; read the script before approving the prompt.
  Dependencies: PowerShell 7, Windows Installer.
.PARAMETER Phase
  Install or Uninstall.
.PARAMETER Work
  Folder for msi-report.txt and the verbose msiexec logs. Created if missing.
.PARAMETER Previous
  Older MSI (Install phase).
.PARAMETER Current
  MSI under test (Install phase).
.PARAMETER Newer
  MSI with a higher version (Install phase).
.EXAMPLE
  pwsh -File scripts/win/msi-test.ps1 -Phase Install -Work C:\t\msi1 -Previous a.msi -Current b.msi -Newer c.msi
#>
param(
  [Parameter(Mandatory)][ValidateSet('Install', 'Uninstall')][string]$Phase,
  [Parameter(Mandatory)][string]$Work,
  [string]$Previous, [string]$Current, [string]$Newer,
  # Product code of an earlier run of this test, removed first (Install phase). Optional.
  [string]$RemoveProductCode = ''
)
$ErrorActionPreference = 'Stop'
$msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
$programFiles = Join-Path $env:ProgramFiles 'NEXUS Desktop'
# SECURITY: the value becomes an msiexec argument, so only a product code is accepted (CWE-88).
if ($RemoveProductCode -and $RemoveProductCode -notmatch '^\{[0-9A-F-]{36}\}$') { throw 'bad -RemoveProductCode' }
New-Item -ItemType Directory -Force $Work | Out-Null
$report = Join-Path $Work 'msi-report.txt'

<# Appends one line with the profile folder masked. #>
function Write-Line([string]$Text) { $Text.Replace($env:USERPROFILE, '%USERPROFILE%') | Tee-Object -FilePath $report -Append }
<# Records one check. #>
function Assert-Check([string]$Name, [bool]$Ok, [string]$Detail = '') { Write-Line ("{0} {1} {2}" -f ($(if ($Ok) { 'PASS' } else { 'FAIL' })), $Name, $Detail) }
<# Installed NEXUS Desktop entries from the uninstall registry keys. #>
function Get-Entry {
  Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'NEXUS Desktop' }
}
<# The folder the installed entry names, else the Program Files folder. The MSI can install elsewhere. #>
function Get-InstallDir {
  $e = @(Get-Entry | Where-Object { $_.PSObject.Properties['InstallLocation'] -and $_.InstallLocation })
  if ($e.Count) { $e[0].InstallLocation.TrimEnd('\') } else { $programFiles }
}
<# Runs msiexec quietly with a verbose log and returns its exit code. #>
function Invoke-Msi([string]$Verb, [string]$Target, [string]$Tag) {
  $log = Join-Path $Work "msi-$Tag.log"
  $p = Start-Process $msiexec -ArgumentList "$Verb `"$Target`" /qn /norestart /l*v `"$log`"" -Wait -PassThru
  return $p.ExitCode
}
<# Records entries, files, program hash and shortcuts. #>
function Write-State([string]$Step) {
  Write-Line "--- state after $Step"
  if (Get-Entry) { $script:installDir = Get-InstallDir }
  Write-Line "  install folder: $installDir"
  foreach ($e in @(Get-Entry)) { Write-Line "  entry: $($e.DisplayName) $($e.DisplayVersion) $($e.PSChildName)" }
  if (-not (Get-Entry)) { Write-Line '  entry: none' }
  if (Test-Path $installDir) {
    Get-ChildItem $installDir -Recurse -File | ForEach-Object { Write-Line ("  file: {0} {1} {2}" -f $_.FullName.Substring($installDir.Length), $_.Length, (Get-FileHash $_.FullName).Hash.Substring(0, 12)) }
  } else { Write-Line '  install folder: none' }
  foreach ($l in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\NEXUS Desktop\NEXUS Desktop.lnk",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\NEXUS Desktop.lnk", "$env:PUBLIC\Desktop\NEXUS Desktop.lnk",
    "$([Environment]::GetFolderPath('Desktop'))\NEXUS Desktop.lnk") { if (Test-Path $l) { Write-Line "  shortcut: $l" } }
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'this phase needs an elevated PowerShell' }

$installDir = Get-InstallDir
if ($Phase -eq 'Install') {
  if ($RemoveProductCode) { $c = Invoke-Msi '/x' $RemoveProductCode 'remove-first'; Write-Line "removed $RemoveProductCode first, exit $c" }
  # The per-user key that the NSIS and MSI installers share steers the MSI into the user folder: start without it.
  Remove-Item 'HKCU:\Software\NEXUS Engine\NEXUS Desktop' -Recurse -ErrorAction SilentlyContinue
  if ((Get-Entry) -or (Test-Path $programFiles)) { Write-Line 'REFUSED: NEXUS Desktop is already installed'; exit 2 }
  foreach ($f in $Previous, $Current, $Newer) { Write-Line "msi $(Split-Path $f -Leaf) sha256=$((Get-FileHash $f).Hash)" }
  $c = Invoke-Msi '/i' $Previous 'previous'; Assert-Check 'install previous' ($c -eq 0) "exit $c"; Write-State 'install previous'
  Assert-Check 'installs under Program Files' ((Get-InstallDir) -eq $programFiles) (Get-InstallDir)
  $before = (Get-FileHash (Join-Path (Get-InstallDir) 'nexus-desktop.exe')).Hash
  $c = Invoke-Msi '/i' $Current 'current'; Assert-Check 'upgrade to current (same version number)' ($c -eq 0) "exit $c"; Write-State 'upgrade to current'
  Assert-Check 'same-version upgrade replaced the program' ((Get-FileHash (Join-Path (Get-InstallDir) 'nexus-desktop.exe')).Hash -ne $before)
  Assert-Check 'one installed entry after same-version upgrade' (@(Get-Entry).Count -eq 1) "$(@(Get-Entry).Count)"
  $c = Invoke-Msi '/i' $Newer 'newer'; Assert-Check 'upgrade to higher version' ($c -eq 0) "exit $c"; Write-State 'upgrade to newer'
  Assert-Check 'one installed entry with the higher version' (@(Get-Entry).Count -eq 1 -and @(Get-Entry)[0].DisplayVersion -eq '0.1.1')
  $hash = (Get-FileHash (Join-Path (Get-InstallDir) 'nexus-desktop.exe')).Hash
  $c = Invoke-Msi '/i' $Current 'downgrade'; Write-Line "downgrade attempt exit $c"
  Assert-Check 'downgrade leaves the higher version' ((Get-FileHash (Join-Path (Get-InstallDir) 'nexus-desktop.exe')).Hash -eq $hash -and @(Get-Entry).Count -eq 1) "entries=$(@(Get-Entry).Count)"
  Write-State 'downgrade attempt'
  Write-Line 'phase Install done'
} else {
  $entries = @(Get-Entry)
  Write-Line "running before uninstall: $((Get-Process nexus-desktop, nexus-proxy, nexus-runtime -ErrorAction SilentlyContinue).Name -join ',')"
  $i = 0
  foreach ($e in $entries) { $i++; $c = Invoke-Msi '/x' $e.PSChildName "uninstall$i"; Assert-Check "uninstall $($e.DisplayVersion)" ($c -eq 0) "exit $c (3010 = restart needed)" }
  Start-Sleep -Seconds 5
  Write-State 'uninstall'
  Assert-Check 'uninstall removes the entry' (-not (Get-Entry))
  Assert-Check 'uninstall removes the program folder' (-not (Test-Path $installDir)) $installDir
  $left = @(Get-Process nexus-desktop, nexus-proxy, nexus-runtime -ErrorAction SilentlyContinue)
  Assert-Check 'uninstall leaves no NEXUS process' ($left.Count -eq 0) ($left.Name -join ',')
  Write-Line 'phase Uninstall done'
}
