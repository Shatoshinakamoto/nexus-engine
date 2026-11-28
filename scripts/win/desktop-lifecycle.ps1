<#
.SYNOPSIS
  Real-window lifecycle checks of an installed NEXUS Desktop on Windows: settings restart, confirmation dialogs,
  view tour, quit, crash, single instance and uninstall while running.
.DESCRIPTION
  TEST TOOLING for workstream W7. Installs the given NSIS build per user, drives its real WebView2 window (cdp.mjs),
  reads its native dialogs (dialog.ps1) and checks processes, logs and the activity log. Uninstalls at the end.
  Inputs / trust boundary: an installer built from this repository. Output: PASS/FAIL lines in -Work\report.txt.
  Security controls: refuses to run when NEXUS Desktop is already installed or running; uses a separate data folder
  (--nexus-data-dir), never the person's own; no elevation; chat model names are never written to the report, because
  they list what the person has installed (CWE-359). SECURITY-WARNING: the app is started with a loopback WebView2
  debugging port for the length of the test; run it only on a test data folder.
  Dependencies: PowerShell 7, Node.js 22+.
.PARAMETER Installer
  NSIS setup .exe of the build under test.
.PARAMETER Work
  New folder for the report, data folder and logs. Must not exist.
.EXAMPLE
  pwsh -File scripts/win/desktop-lifecycle.ps1 -Installer nexus-desktop_0.1.0_x64-setup.exe -Work C:\t\life1
#>
param([Parameter(Mandatory)][string]$Installer, [Parameter(Mandatory)][string]$Work)
$ErrorActionPreference = 'Stop'
# Inputs are checked first so a typo fails with a clear message before anything is created (CWE-20).
if (-not (Test-Path -LiteralPath $Installer -PathType Leaf)) { throw "-Installer is not a file: $Installer" }
$app = Join-Path $env:LOCALAPPDATA 'NEXUS Desktop'
# SECURITY: never touch an existing installation or a running copy (CWE-73).
if ((Test-Path $app) -or (Get-Process nexus-desktop, nexus-proxy, nexus-runtime -ErrorAction SilentlyContinue)) { throw 'NEXUS is installed or running; not running the test' }
if (Test-Path $Work) { throw "-Work already exists: $Work" }
$Work = (New-Item -ItemType Directory $Work).FullName
$data = Join-Path $Work 'data'
$report = Join-Path $Work 'report.txt'
$port = 9333
$script:failed = 0
$here = $PSScriptRoot
$cdp = ([Uri](Join-Path $here 'cdp.mjs')).AbsoluteUri
$peek = Join-Path $Work 'peek.mjs'
Set-Content $peek "import { connect } from '$cdp'; const c = await connect($port, 20000); console.log(await c.evaluate(process.argv[2])); c.close();"

<# Records one check. #>
function Assert-Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
  if (-not $Ok) { $script:failed++ }
  "{0} {1} {2}" -f ($(if ($Ok) { 'PASS' } else { 'FAIL' })), $Name, $Detail.Replace($env:USERPROFILE, '%USERPROFILE%') | Tee-Object -FilePath $report -Append
}
<# Evaluates JavaScript in the app window. `go(name)` opens a view. #>
function Invoke-Page([string]$Js) {
  $prelude = "const s=(ms)=>new Promise(r=>setTimeout(r,ms)); const go=async(n)=>{[...document.querySelectorAll('nav button')].find(b=>b.innerText.trim().startsWith(n)).click(); await s(2500)}; const btn=(t)=>[...document.querySelectorAll('button')].filter(b=>b.innerText.trim()===t);"
  return (& node $peek "(async()=>{$prelude $Js})()") -join "`n"
}
<# Names and ids of running service processes. #>
function Get-Service-List { (Get-Process nexus-proxy, nexus-runtime -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { "$($_.Name)#$($_.Id)" }) -join ',' }
<# Starts the installed app on the test data folder. #>
function Start-App { $p = Start-Process (Join-Path $app 'nexus-desktop.exe') "--nexus-data-dir=$data" -PassThru; Start-Sleep 15; $p }
<# Number of native dialogs the app shows. #>
function Get-DialogCount($p, [int]$Wait = 1) { (& pwsh -NoProfile -File (Join-Path $here 'dialog.ps1') -ProcessId $p.Id -WaitSeconds $Wait | ConvertFrom-Json) }

"installer sha256=$((Get-FileHash $Installer).Hash)" | Tee-Object -FilePath $report -Append
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = "--remote-debugging-port=$port"
try {
  Start-Process $Installer '/S' -Wait
  New-Item -ItemType Directory -Force $data | Out-Null
  Set-Content (Join-Path $data 'claude-desktop.json') (@{ version = 1; setupDone = $true; services = @{ proxy = @{ enabled = $true; autoStart = $true }; runtime = @{ enabled = $true; autoStart = $true } } } | ConvertTo-Json -Depth 5)
  $p = Start-App
  Assert-Check 'services start with the app' ((Get-Service-List) -match 'proxy.*runtime') (Get-Service-List)
  $listen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -in (Get-Process nexus-proxy, nexus-runtime).Id })
  Assert-Check 'services listen on loopback only' (@($listen | Where-Object LocalAddress -ne '127.0.0.1').Count -eq 0) (($listen.LocalAddress | Sort-Object -Unique) -join ',')

  # View tour: names for screen readers, selected state, keyboard reach, no errors.
  & node (Join-Path $here 'desktop-views.mjs') $port *> (Join-Path $Work 'views.log')
  $bad = @(Select-String (Join-Path $Work 'views.log') -CaseSensitive -Pattern '^FAIL' | ForEach-Object Line)
  Assert-Check 'view tour has no failure' ($bad.Count -eq 0) ($bad -join ' ; ')

  # Page isolation in the real WebView2 window.
  $iso = Invoke-Page "let f='blocked'; try{await fetch('http://127.0.0.1:11435/health'); f='allowed'}catch{} return [typeof window.__TAURI__, f, window.open('https://example.com')===null, Object.isFrozen(Object.prototype)].join(' ')"
  Assert-Check 'no Tauri global, no page network, no popups, frozen prototypes' ($iso -eq 'undefined blocked true true') $iso

  # Settings: turning off demo replies restarts the proxy and leaves no demo model selected (F7).
  [void](Invoke-Page "await go('Settings'); [...document.querySelectorAll('main input[type=checkbox],main [role=switch]')].find(e=>(e.labels?.[0]?.innerText||e.getAttribute('aria-label'))==='Offline demo replies').click(); await s(800); btn('Save').pop().click(); await s(8000)")
  $mock = @(Select-String (Join-Path $data 'logs\proxy.log') -Pattern 'mock_ollama: (\w+)' | ForEach-Object { $_.Matches[0].Groups[1].Value })
  Assert-Check 'saving restarts the proxy without demo replies' ($mock.Count -ge 2 -and $mock[-1] -eq 'false') ($mock -join ' -> ')

  # An unanswered confirmation: one dialog, Cancel focused, gone after expiry (F8), nothing applied.
  [void](Invoke-Page "await go('Home'); await go('Chat'); btn('Mamba')[0].click()")
  $d = Get-DialogCount $p 6
  $focus = @($d.dialogs.buttons | Where-Object focused | ForEach-Object name)
  Assert-Check 'one confirmation with Cancel focused' ($d.count -eq 1 -and $focus -contains 'Cancel') "count=$($d.count) focus=$($focus -join ',')"
  Start-Sleep 130
  Assert-Check 'dialog closes when the request expires' ((Get-DialogCount $p).count -eq 0)
  $last = Get-Content (Join-Path $data 'audit.jsonl') -Tail 1 | ConvertFrom-Json
  Assert-Check 'expiry is recorded' ($last.decision -eq 'expired') "$($last.action) $($last.decision)"
  $mode = (Invoke-RestMethod http://127.0.0.1:11435/nexus/config | ConvertTo-Json -Depth 6 -Compress)
  Assert-Check 'proxy mode unchanged after expiry' ($mode -match '"active_model_mode":"standard_proxy"')

  # Decline leaves the state unchanged.
  [void](Invoke-Page "btn('Native')[0].click()")
  [void](Get-DialogCount $p 6)
  & pwsh -NoProfile -File (Join-Path $here 'dialog.ps1') -ProcessId $p.Id -WaitSeconds 2 -Press Cancel | Out-Null
  Start-Sleep 2
  $last = Get-Content (Join-Path $data 'audit.jsonl') -Tail 1 | ConvertFrom-Json
  Assert-Check 'declining closes the dialog and is recorded' ((Get-DialogCount $p).count -eq 0 -and $last.decision -eq 'declined') $last.decision

  # Window close quits and stops both services cleanly.
  [void]$p.CloseMainWindow()
  Assert-Check 'window close quits' ($p.WaitForExit(30000))
  Start-Sleep 2
  Assert-Check 'quit leaves no service' ((Get-Service-List) -eq '') (Get-Service-List)
  foreach ($n in 'proxy', 'runtime') {
    $line = Select-String (Join-Path $data "logs\$n.log") -Pattern 'Stopped \(exited with code (-?\d+)\)' | Select-Object -Last 1
    Assert-Check "$n stops with exit code 0" ($line.Matches[0].Groups[1].Value -eq '0') $line.Matches[0].Value
  }

  # Second copy hands over; a killed app takes its services with it (F12).
  $p = Start-App
  $q = Start-Process (Join-Path $app 'nexus-desktop.exe') "--nexus-data-dir=$data" -PassThru
  Assert-Check 'second copy hands over and exits' ($q.WaitForExit(15000) -and @(Get-Process nexus-desktop).Count -eq 1)
  Stop-Process -Id $p.Id -Force; Start-Sleep 5
  Assert-Check 'killing the app ends its services' ((Get-Service-List) -eq '') (Get-Service-List)

  # Uninstall while the app and services run (F13).
  $p = Start-App
  Assert-Check 'relaunch after kill runs both services' ((Get-Service-List) -match 'proxy.*runtime') (Get-Service-List)
  $u = Start-Process (Join-Path $app 'uninstall.exe') '/S' -PassThru; [void]$u.WaitForExit(90000); Start-Sleep 8
  Assert-Check 'uninstall exit 0' ($u.ExitCode -eq 0)
  Assert-Check 'uninstall removes the program folder' (-not (Test-Path $app))
  Assert-Check 'uninstall leaves no process' (-not (Get-Process nexus-desktop, nexus-proxy, nexus-runtime -ErrorAction SilentlyContinue))
} finally {
  Remove-Item Env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS -ErrorAction SilentlyContinue
  Get-Process nexus-desktop, nexus-proxy, nexus-runtime -ErrorAction SilentlyContinue | Stop-Process -Force
  $u = Join-Path $app 'uninstall.exe'
  if (Test-Path $u) { Start-Process $u '/S' -Wait }
}
"failed checks: $script:failed" | Tee-Object -FilePath $report -Append
exit [int]($script:failed -gt 0)
