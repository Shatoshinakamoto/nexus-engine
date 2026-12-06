# LAT-12 PC run: runs latency_lab base / new / new+rayon sequentially (CPU only).
# Inputs: exes built under A:\nexus-tests\lat\tgt-*; models under A:\nexus-tests\lat\models.
# Outputs: JSON on stdout and stderr per run into A:\nexus-tests\lat\out. No network, no GPU.
$ErrorActionPreference = 'Continue'
$root = 'A:\nexus-tests\lat'
$out  = "$root\out"
$base = "$root\tgt-base\release\examples\latency_lab.exe"
$new  = "$root\tgt-new\release\examples\latency_lab.exe"
$models = @{
  'smollm2-135m' = "$root\models\smollm2-135m-instruct-gguf\SmolLM2-135M-Instruct-Q8_0.gguf"
  'qwen2.5-0.5b' = "$root\models\qwen2.5-0.5b-instruct-gguf\qwen2.5-0.5b-instruct-q8_0.gguf"
}
function Invoke-Lab($exe, $name, [string[]]$labArgs) {
  $t = Get-Date
  & $exe @labArgs 1> "$out\$name.json" 2> "$out\$name.err"
  "{0} exit {1} {2:N1}s" -f $name, $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds
}
Remove-Item Env:NEXUS_MATVEC_POOL -ErrorAction SilentlyContinue
Remove-Item Env:LAT_ONLY -ErrorAction SilentlyContinue
foreach ($m in 'smollm2-135m', 'qwen2.5-0.5b') {
  $p = $models[$m]
  Invoke-Lab $base "base-$m" @($p, '3')
  Invoke-Lab $new  "new-$m"  @($p, '3')
  $env:NEXUS_MATVEC_POOL = 'rayon'
  Invoke-Lab $new  "newrayon-$m" @($p, '3')
  Remove-Item Env:NEXUS_MATVEC_POOL
}
$env:LAT_ONLY = 'pool'
Invoke-Lab $base 'base-pool' @()
Invoke-Lab $new  'new-pool'  @()
Remove-Item Env:LAT_ONLY
'ALL DONE'
