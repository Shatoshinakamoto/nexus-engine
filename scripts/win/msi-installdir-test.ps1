<#
.SYNOPSIS
  Where the NEXUS Desktop MSI installs (friction F17), checked in one elevated run.
.DESCRIPTION
  TEST TOOLING for workstream W7. Needs elevation. Cases:
    1  the value the NSIS installer leaves (default value of the per-user key) -> must install into Program Files
    2  the named per-user value InstallDir                                    -> must install into Program Files
    3  msiexec INSTALLDIR=<custom folder> with the NSIS value present         -> must keep the custom folder
    4  major upgrade of case 3 to the higher version                          -> must keep the custom folder
  Every install is removed again and the per-user key deleted at the end. The app is never started.
  Inputs / trust boundary: two MSI files built from this repository. Output: -Report text file.
  Security controls: refuses when NEXUS Desktop is already installed (CWE-73); only msiexec from System32, quoted
  paths, no shell (CWE-78); the custom folder is a fixed name under Program Files.
  SECURITY-WARNING: runs elevated; read it before approving the prompt. Dependencies: PowerShell 7, Windows Installer.
.PARAMETER Current
  MSI under test.
.PARAMETER Newer
  The same code with a higher version number.
.PARAMETER Report
  Report file; its folder also receives the msiexec logs.
.EXAMPLE
  pwsh -File scripts/win/msi-installdir-test.ps1 -Current a.msi -Newer b.msi -Report C:\t\f17\report.txt
#>
param([Parameter(Mandatory)][string]$Current, [Parameter(Mandatory)][string]$Newer, [Parameter(Mandatory)][string]$Report)
$ErrorActionPreference = 'Stop'
$msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
$standard = Join-Path $env:ProgramFiles 'NEXUS Desktop'
$custom = Join-Path $env:ProgramFiles 'NEXUS Custom'
$userFolder = Join-Path $env:LOCALAPPDATA 'NEXUS Desktop'
$userKey = 'HKCU:\Software\NEXUS Engine\NEXUS Desktop'
$logs = Split-Path $Report -Parent
New-Item -ItemType Directory -Force $logs | Out-Null

<# Appends one line with the profile folder masked. #>
function Write-Line([string]$Text) { $Text.Replace($env:USERPROFILE, '%USERPROFILE%') | Tee-Object -FilePath $Report -Append }
<# Records one check. #>
function Assert-Check([string]$Name, [bool]$Ok, [string]$Detail = '') { Write-Line ("{0} {1} {2}" -f ($(if ($Ok) { 'PASS' } else { 'FAIL' })), $Name, $Detail) }
<# Installed NEXUS Desktop entries. #>
function Get-Entry {
  Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'NEXUS Desktop' }
}
<# Quiet msiexec with a verbose log; returns the exit code. #>
function Invoke-Msi([string]$Arguments, [string]$Tag) {
  (Start-Process $msiexec -ArgumentList "$Arguments /qn /norestart /l*v `"$(Join-Path $logs "msi-$Tag.log")`"" -Wait -PassThru).ExitCode
}
<# Sets the per-user key to exactly one value pointing at the user folder. Name '' is the default value. #>
function Set-UserValue([string]$Name) {
  Remove-Item $userKey -Recurse -ErrorAction SilentlyContinue
  New-Item $userKey -Force | Out-Null
  if ($Name) { Set-ItemProperty $userKey -Name $Name -Value $userFolder } else { Set-Item $userKey -Value $userFolder }
}
<# Checks that the program is in $Expected and nowhere else, and writes what the entry says. #>
function Assert-Folder([string]$Case, [string]$Expected) {
  $e = @(Get-Entry)
  $said = if ($e.Count) { "$($e[0].DisplayVersion) $($e[0].InstallLocation)" } else { 'no entry' }
  Assert-Check "$Case program is in the expected folder" (Test-Path (Join-Path $Expected 'nexus-desktop.exe')) "$Expected (entry: $said)"
  foreach ($other in $standard, $custom, $userFolder) {
    if ($other -ne $Expected -and (Test-Path (Join-Path $other 'nexus-desktop.exe'))) { Assert-Check "$Case nothing installed elsewhere" $false $other }
  }
  Assert-Check "$Case one installed entry" ($e.Count -eq 1) "$($e.Count)"
}
<# Removes every installed entry and checks the folders are gone. #>
function Remove-All([string]$Case) {
  foreach ($e in @(Get-Entry)) { $c = Invoke-Msi "/x $($e.PSChildName)" "$Case-remove"; Assert-Check "$Case uninstall" ($c -eq 0) "exit $c" }
  foreach ($f in $standard, $custom) { Assert-Check "$Case folder removed" (-not (Test-Path $f)) $f }
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'this test needs an elevated PowerShell' }
if ((Get-Entry) -or (Test-Path $standard) -or (Test-Path $custom) -or (Test-Path (Join-Path $userFolder 'nexus-desktop.exe'))) { Write-Line 'REFUSED: NEXUS Desktop is already installed'; exit 2 }
foreach ($f in $Current, $Newer) { Write-Line "msi $(Split-Path $f -Leaf) sha256=$((Get-FileHash $f).Hash)" }
try {
  Set-UserValue ''
  $c = Invoke-Msi "/i `"$Current`"" 'case1'; Assert-Check 'case1 (NSIS default value) install' ($c -eq 0) "exit $c"
  Assert-Folder 'case1' $standard
  Remove-All 'case1'

  Set-UserValue 'InstallDir'
  $c = Invoke-Msi "/i `"$Current`"" 'case2'; Assert-Check 'case2 (named InstallDir value) install' ($c -eq 0) "exit $c"
  Assert-Folder 'case2' $standard
  Remove-All 'case2'

  Set-UserValue ''
  $c = Invoke-Msi "/i `"$Current`" INSTALLDIR=`"$custom`"" 'case3'; Assert-Check 'case3 (command-line INSTALLDIR) install' ($c -eq 0) "exit $c"
  Assert-Folder 'case3' $custom

  $c = Invoke-Msi "/i `"$Newer`"" 'case4'; Assert-Check 'case4 (major upgrade) install' ($c -eq 0) "exit $c"
  Assert-Folder 'case4' $custom
  Remove-All 'case4'
} finally {
  foreach ($e in @(Get-Entry)) { [void](Invoke-Msi "/x $($e.PSChildName)" 'final-remove') }
  Remove-Item $userKey -Recurse -ErrorAction SilentlyContinue
  Write-Line "left installed: $(@(Get-Entry).Count); done"
}
