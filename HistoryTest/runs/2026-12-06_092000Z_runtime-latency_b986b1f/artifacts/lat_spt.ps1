# LAT-A12 focused A/B on the owner's PC: shards per matvec thread 1 / 2 / 4, rotated, 3 rounds, both models.
# Same work exe for all (the variable only changes the row split; results are identical). CPU only.
$ErrorActionPreference = 'Continue'
$root = 'A:\nexus-tests\lat'
$out  = "$root\ab-spt"
New-Item -ItemType Directory -Force $out | Out-Null
$exe = "$root\tgt-work\release\examples\latency_lab.exe"
$models = [ordered]@{
  'smollm2' = "$root\models\smollm2-135m-instruct-gguf\SmolLM2-135M-Instruct-Q8_0.gguf"
  'qwen05'  = "$root\models\qwen2.5-0.5b-instruct-gguf\qwen2.5-0.5b-instruct-q8_0.gguf"
}
foreach ($round in 1, 2, 3) {
  # Rotate the order each round so slow drift (heat, background) does not favour one setting.
  $order = @(@(1, 2, 4), @(2, 4, 1), @(4, 1, 2))[$round - 1]
  foreach ($m in $models.Keys) {
    foreach ($spt in $order) {
      $env:NEXUS_MATVEC_SHARDS_PER_THREAD = "$spt"
      $t = Get-Date
      & $exe $models[$m] '3' 1> "$out\spt$spt-$m-$round.json" 2> "$out\spt$spt-$m-$round.err"
      "spt$spt-$m-$round exit {0} {1:N1}s" -f $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds
      Remove-Item Env:NEXUS_MATVEC_SHARDS_PER_THREAD
    }
  }
}
'ALL DONE'
