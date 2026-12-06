# LAT A/B on the owner's PC (CPU only): baseline fc5528c6 (tgt-new) vs the work tree (tgt-work).
# Runs one benchmark at a time; outputs JSON lines into A:\nexus-tests\lat\ab. No network, no GPU.
$ErrorActionPreference = 'Continue'
$root = 'A:\nexus-tests\lat'
$out  = "$root\ab"
New-Item -ItemType Directory -Force $out | Out-Null
$exe = @{ base = "$root\tgt-new\release\examples\latency_lab.exe"; work = "$root\tgt-work\release\examples\latency_lab.exe" }
$models = [ordered]@{
  'smollm2' = "$root\models\smollm2-135m-instruct-gguf\SmolLM2-135M-Instruct-Q8_0.gguf"
  'qwen05'  = "$root\models\qwen2.5-0.5b-instruct-gguf\qwen2.5-0.5b-instruct-q8_0.gguf"
}
$vars = 'NEXUS_BATCHED_FORWARD','NEXUS_PREFILL_SUBCHUNK','NEXUS_MATVEC_SHARDS_PER_THREAD','NEXUS_MATVEC_THREADS','LAT_ONLY','LAT_TOKENS'
function Clear-LabEnv { foreach ($v in $vars) { Remove-Item "Env:$v" -ErrorAction SilentlyContinue } }
# Runs one lab invocation with the given env (hashtable) and saves stdout/stderr under $name.
function Invoke-Ab($which, $name, $envs, [string[]]$labArgs) {
  Clear-LabEnv
  foreach ($k in $envs.Keys) { Set-Item "Env:$k" $envs[$k] }
  $t = Get-Date
  & $exe[$which] @labArgs 1> "$out\$name.json" 2> "$out\$name.err"
  "{0} exit {1} {2:N1}s" -f $name, $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds
  Clear-LabEnv
}
# 1. Pool dispatch microbenchmark.
Invoke-Ab base 'pool-base' @{ LAT_ONLY = 'pool' } @()
Invoke-Ab work 'pool-work' @{ LAT_ONLY = 'pool' } @()
Invoke-Ab base 'pool-base2' @{ LAT_ONLY = 'pool' } @()
Invoke-Ab work 'pool-work2' @{ LAT_ONLY = 'pool' } @()
# 2. Full lab, both models, alternating base / work twice.
foreach ($m in $models.Keys) {
  foreach ($round in 1, 2) {
    Invoke-Ab base "full-$m-base-$round" @{} @($models[$m], '3')
    Invoke-Ab work "full-$m-work-$round" @{} @($models[$m], '3')
  }
}
# 3. Token-by-token prefill (the path hybrids and big models take): LAT-A1.
foreach ($m in $models.Keys) {
  foreach ($round in 1, 2, 3) {
    Invoke-Ab base "tok-$m-base-$round" @{ NEXUS_BATCHED_FORWARD = '0'; LAT_ONLY = 'prefill'; LAT_TOKENS = '512' } @($models[$m])
    Invoke-Ab work "tok-$m-work-$round" @{ NEXUS_BATCHED_FORWARD = '0'; LAT_ONLY = 'prefill'; LAT_TOKENS = '512' } @($models[$m])
  }
}
# 4. Prefill sub-chunk 64 vs 128 (LAT-A15), 1,536-token prompt.
foreach ($m in $models.Keys) {
  foreach ($round in 1, 2, 3) {
    foreach ($sc in 64, 128) {
      Invoke-Ab work "sub$sc-$m-$round" @{ NEXUS_PREFILL_SUBCHUNK = "$sc"; LAT_ONLY = 'prefill' } @($models[$m])
    }
  }
}
# 5. Shards per thread 1 / 2 / 4 (LAT-A12) and 12 threads, full lab.
foreach ($m in $models.Keys) {
  foreach ($spt in 2, 4) {
    Invoke-Ab work "spt$spt-$m" @{ NEXUS_MATVEC_SHARDS_PER_THREAD = "$spt" } @($models[$m], '3')
  }
  Invoke-Ab work "thr12-$m" @{ NEXUS_MATVEC_THREADS = '12' } @($models[$m], '3')
}
'ALL DONE'
