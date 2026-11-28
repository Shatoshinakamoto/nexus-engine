[CmdletBinding()]
param(
    [string]$OutputRoot = 'e2e-reports/windows-rust',
    [switch]$SkipTier5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not (Test-Path (Join-Path $repoRoot 'Cargo.toml'))) {
    throw "Could not find Cargo.toml at repository root: $repoRoot"
}

if ([System.IO.Path]::IsPathRooted($OutputRoot)) {
    $outputBase = $OutputRoot
} else {
    $outputBase = Join-Path $repoRoot $OutputRoot
}
$runId = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$runDir = Join-Path $outputBase $runId
New-Item -ItemType Directory -Path $runDir -Force | Out-Null
$results = New-Object 'System.Collections.Generic.List[object]'
$transcriptPath = Join-Path $runDir 'session-transcript.log'

function Invoke-LoggedCommand {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )

    $logPath = Join-Path $runDir ($Name + '.log')
    $display = $Executable + ' ' + ($Arguments -join ' ')
    $started = (Get-Date).ToUniversalTime().ToString('o')
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Host "`n=== $Name ===" -ForegroundColor Cyan
    Write-Host "> $display"
    Add-Content -Path $logPath -Value "> $display"

    $resolved = Get-Command $Executable -ErrorAction SilentlyContinue
    if (-not $resolved) {
        $message = "Required command not found: $Executable"
        Write-Warning $message
        Add-Content -Path $logPath -Value $message
        $results.Add([pscustomobject]@{
            name = $Name; command = $display; status = 'blocked'; exit_code = 127
            started_at_utc = $started; duration_seconds = 0; log = (Split-Path $logPath -Leaf)
        })
        return 127
    }

    try {
        Push-Location $repoRoot
        # Native tools write progress and warnings to stderr. With 'Stop', Windows PowerShell 5.1 turns the first
        # such line into a terminating error and a passing cargo or npm step was reported as failed. The step's
        # result is its exit code only.
        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $Executable @Arguments 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $logPath -Append
        } finally {
            $ErrorActionPreference = $previousPreference
        }
        $exitCode = $LASTEXITCODE
        if ($null -eq $exitCode) { $exitCode = 0 }
    } catch {
        $exitCode = 1
        $failure = "Command invocation failed: $($_.Exception.Message)"
        Write-Error $failure -ErrorAction Continue
        Add-Content -Path $logPath -Value $failure
    } finally {
        Pop-Location
        $timer.Stop()
    }

    $status = if ($exitCode -eq 0) { 'passed' } else { 'failed' }
    $results.Add([pscustomobject]@{
        name = $Name; command = $display; status = $status; exit_code = [int]$exitCode
        started_at_utc = $started; duration_seconds = [Math]::Round($timer.Elapsed.TotalSeconds, 3)
        log = (Split-Path $logPath -Leaf)
    })
    Write-Host "[$status] $Name (exit $exitCode) - $logPath"
    return [int]$exitCode
}

# The py launcher counts only when it can really start Python 3 (a stale registration breaks "py -3").
$pyWorks = $false
if (Get-Command 'py' -ErrorAction SilentlyContinue) {
    try { & py -3 -c "" 2>$null; $pyWorks = ($LASTEXITCODE -eq 0) } catch { $pyWorks = $false }
}

Push-Location $repoRoot
try {
    Start-Transcript -Path $transcriptPath -Force | Out-Null

    Invoke-LoggedCommand -Name 'environment-git' -Executable 'git' -Arguments @('status', '--short', '--branch') | Out-Null
    Invoke-LoggedCommand -Name 'environment-commit' -Executable 'git' -Arguments @('rev-parse', 'HEAD') | Out-Null
    Invoke-LoggedCommand -Name 'environment-rustc' -Executable 'rustc' -Arguments @('--version') | Out-Null
    Invoke-LoggedCommand -Name 'environment-cargo' -Executable 'cargo' -Arguments @('--version') | Out-Null
    if (Get-Command 'rustup' -ErrorAction SilentlyContinue) {
        Invoke-LoggedCommand -Name 'environment-rustup' -Executable 'rustup' -Arguments @('show', 'active-toolchain') | Out-Null
    }
    if (Get-Command 'node' -ErrorAction SilentlyContinue) {
        Invoke-LoggedCommand -Name 'environment-node' -Executable 'node' -Arguments @('--version') | Out-Null
    }
    if (Get-Command 'npm' -ErrorAction SilentlyContinue) {
        Invoke-LoggedCommand -Name 'environment-npm' -Executable 'npm' -Arguments @('--version') | Out-Null
    }
    if ($pyWorks) {
        Invoke-LoggedCommand -Name 'environment-python' -Executable 'py' -Arguments @('-3', '--version') | Out-Null
    } elseif (Get-Command 'python' -ErrorAction SilentlyContinue) {
        Invoke-LoggedCommand -Name 'environment-python' -Executable 'python' -Arguments @('--version') | Out-Null
    }

    Invoke-LoggedCommand -Name 'npm-clean-install' -Executable 'npm' -Arguments @('ci', '--no-audit', '--no-fund') | Out-Null
    Invoke-LoggedCommand -Name 'npm-workspace-build' -Executable 'npm' -Arguments @('run', 'build') | Out-Null
    Invoke-LoggedCommand -Name 'npm-workspace-tests' -Executable 'npm' -Arguments @('test') | Out-Null

    Invoke-LoggedCommand -Name 'rustfmt-check' -Executable 'cargo' -Arguments @('fmt', '--all', '--', '--check') | Out-Null
    Invoke-LoggedCommand -Name 'cargo-clippy' -Executable 'cargo' -Arguments @('clippy', '--workspace', '--all-targets', '--locked', '--', '-D', 'warnings') | Out-Null
    Invoke-LoggedCommand -Name 'cargo-release-build' -Executable 'cargo' -Arguments @('build', '--release', '--workspace', '--locked') | Out-Null
    Invoke-LoggedCommand -Name 'cargo-workspace-tests' -Executable 'cargo' -Arguments @('test', '--workspace', '--locked') | Out-Null
    Invoke-LoggedCommand -Name 'tier5-rust-policy' -Executable 'cargo' -Arguments @('test', '--locked', '-p', 'nexus-proxy', 'tier5_adversarial', '--', '--nocapture') | Out-Null

    $jsInstall = $results | Where-Object { $_.name -eq 'npm-clean-install' } | Select-Object -Last 1
    $jsBuild = $results | Where-Object { $_.name -eq 'npm-workspace-build' } | Select-Object -Last 1
    $rustBuild = $results | Where-Object { $_.name -eq 'cargo-release-build' } | Select-Object -Last 1
    $integrationLog = Join-Path $runDir 'gateway-proxy-live-integration.log'
    if ($jsInstall.status -eq 'passed' -and $jsBuild.status -eq 'passed' -and
        $rustBuild.status -eq 'passed' -and (Get-Command 'node' -ErrorAction SilentlyContinue)) {
        Invoke-LoggedCommand -Name 'gateway-proxy-live-integration' -Executable 'node' -Arguments @(
            'tests/security/run_gateway_proxy_integration.mjs', $runDir
        ) | Out-Null
    } else {
        $reason = 'Blocked because npm install/build, release proxy build, or Node.js is unavailable/failed.'
        Set-Content -Path $integrationLog -Value $reason -Encoding UTF8
        $results.Add([pscustomobject]@{
            name = 'gateway-proxy-live-integration'; command = 'node tests/security/run_gateway_proxy_integration.mjs'
            status = 'blocked'; exit_code = 127; started_at_utc = (Get-Date).ToUniversalTime().ToString('o')
            duration_seconds = 0; log = (Split-Path $integrationLog -Leaf)
        })
    }

    if (-not $SkipTier5) {
        $tierReportPath = Join-Path $runDir 'tier5-adversarial.json'
        if ($pyWorks) {
            Invoke-LoggedCommand -Name 'tier5-full' -Executable 'py' -Arguments @('-3', 'tests/security/run_tier5.py', '--report', $tierReportPath) | Out-Null
        } else {
            Invoke-LoggedCommand -Name 'tier5-full' -Executable 'python' -Arguments @('tests/security/run_tier5.py', '--report', $tierReportPath) | Out-Null
        }
        if (Test-Path $tierReportPath) {
            $tierReport = Get-Content -Path $tierReportPath -Raw | ConvertFrom-Json
            $rustBlocked = @($tierReport.results | Where-Object { $_.status -eq 'blocked' }).Count -gt 0
            $tierFailed = @($tierReport.results | Where-Object { $_.status -eq 'failed' }).Count -gt 0
            if ($rustBlocked -and -not $tierFailed -and $results.Count -gt 0) {
                $lastResult = $results[$results.Count - 1]
                $lastResult.status = 'blocked'
            }
        }
    }
} finally {
    try { Stop-Transcript | Out-Null } catch { }
    Pop-Location
}

$failed = @($results | Where-Object { $_.status -eq 'failed' }).Count -gt 0
$blocked = @($results | Where-Object { $_.status -eq 'blocked' }).Count -gt 0
$overall = if ($failed) { 'failed' } elseif ($blocked) { 'blocked' } else { 'passed' }
$manifest = [ordered]@{
    suite = 'NEXUS Windows Rust validation bundle'
    status = $overall
    generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    repository_root = $repoRoot
    branch = (git branch --show-current 2>$null | Select-Object -First 1)
    commit = (git rev-parse HEAD 2>$null | Select-Object -First 1)
    results = @($results)
    notes = @(
        'Logs capture command output only; this script does not collect environment variable values or credentials.',
        'Attach the generated ZIP to the NEXUS Engine Arena conversation. Keep the raw JSON and per-command logs for local reference.'
    )
}
$manifestPath = Join-Path $runDir 'summary.json'
$manifest | ConvertTo-Json -Depth 8 | Set-Content -Path $manifestPath -Encoding UTF8

$archivePath = $runDir + '.zip'
Compress-Archive -Path (Join-Path $runDir '*') -DestinationPath $archivePath -Force
Write-Host "`nValidation status: $overall" -ForegroundColor $(if ($overall -eq 'passed') { 'Green' } elseif ($overall -eq 'blocked') { 'Yellow' } else { 'Red' })
Write-Host "Logs: $runDir"
Write-Host "Attach this file: $archivePath"

if ($overall -eq 'passed') { exit 0 }
exit 1
