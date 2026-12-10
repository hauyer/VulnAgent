# Stage 5 mechanism ablation pilot: archive-seeds / dict channels on one real ARVO target.
# Honest scope: n=1 per arm, short budget -> records what the axis does to coverage,
# not a statistical claim about crash rate.
param(
  [string]$Target = "arvo:40617",
  [int]$Seconds = 120,
  [int]$Repeats = 1,
  [string]$OutRoot = "artifacts\stage5_ablation_2026-12"
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$py = Join-Path $repo ".venv\Scripts\python.exe"
$env:PYTHONPATH = "src;."

$arms = @(
  @{ name = "all_on";           flags = @() },
  @{ name = "no_archive_seeds"; flags = @("--no-archive-seeds") },
  @{ name = "no_dict";          flags = @("--no-dict") }
)

foreach ($r in 1..$Repeats) {
  foreach ($arm in $arms) {
    $dir = Join-Path $repo (Join-Path $OutRoot ("{0}\{1}\run{2}" -f $Target.Replace(':', '-'), $arm.name, $r))
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $log = Join-Path $repo (Join-Path $OutRoot ("{0}_{1}_run{2}.log" -f $Target.Replace(':', '-'), $arm.name, $r))
    $argv = @("-m", "vulnagent.benchmark.course_arvo_campaign",
              "--task", $Target, "--out-dir", $dir,
              "--fuzz-seconds", "$Seconds") + $arm.flags
    & $py @argv *> $log
    Write-Output "done $($arm.name) run$r -> $dir (exit $LASTEXITCODE)"
  }
}