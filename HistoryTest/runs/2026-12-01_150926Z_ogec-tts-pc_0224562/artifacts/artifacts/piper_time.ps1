<#
.SYNOPSIS
  OGEC-6 Piper timing helper: synthesises each fixed test sentence with the Piper CLI
  (CPU, ONNX Runtime) twice (cold, then warm) and writes one JSON line per run.
.DESCRIPTION
  Wall time is measured around the whole piper.exe process (Python start, model load,
  synthesis, WAV write), because Piper's CLI writes the file only at the end; there is
  no separate first-audio point, so first-audio = total for Piper. Audio seconds are read
  from the WAV header. The sentence goes on stdin, as the run brief asks.
  Security: fixed benign sentences; arguments passed as an array (no shell string, CWE-78);
  no --cuda flag, so the GPU is not used; writes only under the given output folder.
.PARAMETER Model  Path to the Piper .onnx voice.
.PARAMETER OutDir Output folder for WAVs and piper_times.jsonl.
#>
param(
  [Parameter(Mandatory)][string]$Model,
  [Parameter(Mandatory)][string]$OutDir
)
$ErrorActionPreference = 'Stop'
$piper = 'A:\nexus-tests\ogec6\venv\Scripts\piper.exe'
$sentences = @(
  'The quick brown fox jumps over the lazy dog.',
  'Please turn off the kitchen lights before you go to bed.',
  'Our meeting starts at nine thirty tomorrow morning.'
)
New-Item -ItemType Directory -Force $OutDir | Out-Null
$jsonl = Join-Path $OutDir 'piper_times.jsonl'
Remove-Item -ErrorAction SilentlyContinue $jsonl

# Reads the duration of a PCM WAV from its fmt and data chunks.
function Get-WavSeconds([string]$path) {
  $b = [IO.File]::ReadAllBytes($path)
  $rate = [BitConverter]::ToInt32($b, 24); $blockAlign = [BitConverter]::ToInt16($b, 32)
  $i = 12
  while ($i -lt $b.Length - 8) {
    $id = [Text.Encoding]::ASCII.GetString($b, $i, 4); $sz = [BitConverter]::ToInt32($b, $i + 4)
    if ($id -eq 'data') { return [math]::Round($sz / $blockAlign / $rate, 3) }
    $i += 8 + $sz
  }
  return $null
}

for ($n = 1; $n -le $sentences.Count; $n++) {
  $s = $sentences[$n - 1]
  foreach ($pass in 'cold', 'warm') {
    $wav = Join-Path $OutDir ("s{0}.wav" -f $n)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $s | & $piper --model $Model --output_file $wav 2>$null
    $sw.Stop()
    if ($LASTEXITCODE -ne 0) { throw "piper failed on sentence $n ($pass): exit $LASTEXITCODE" }
    $sec = Get-WavSeconds $wav
    $ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
    [ordered]@{ engine = 'piper-1.8.0-ljspeech-medium'; sentence = $n; text = $s; pass = $pass
      total_ms = $ms; first_audio_ms = $ms; audio_s = $sec; rtf = [math]::Round(($ms / 1000) / $sec, 4)
      sample_rate = [BitConverter]::ToInt32([IO.File]::ReadAllBytes($wav), 24) } |
      ConvertTo-Json -Compress | Add-Content -Encoding utf8 $jsonl
  }
}
Get-Content $jsonl
