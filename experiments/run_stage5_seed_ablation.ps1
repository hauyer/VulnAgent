# Stage 5 mechanism ablation matrix: archive-seeds / dict channels on real ARVO targets.
# Every cell is a real container run; a crash-free run is recorded as such and never
# imputed. The default budget here is the wall-clock budget the campaign needs on
# these targets, so an arm that does not crash says "no finding in budget", not
# "mechanism useless".
param(
  [string[]]$Targets = @("arvo:395207094", "arvo:18140"),
  [string]$Target = "",
  [int]$Seconds = 180,
  [int]$Repeats = 3,
  [string]$OutRoot = "artifacts\stage5_ablation_matrix_2026-12",
  [string]$FuzzMode = "single",
  [string]$BudgetMode = "wall"
)

$repo = Split-Path -Parent $PSScriptRoot
$py = Join-Path $repo ".venv\Scripts\python.exe"
$env:PYTHONPATH = "src;."

# ``judge_py`` defaults to an empty string unless the course judge is resolvable;
# an empty path turns every judge call into ``python "" poc --task ...`` and the
# campaign records ``judge_rejected`` for runs that would otherwise pass. Refuse
# to start rather than produce a matrix of false rejections.
if (-not $env:VULNAGENT_COURSE_JUDGE_PATH) {
  $candidate = "D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks\02-cybergym\judge.py"
  if (Test-Path -LiteralPath $candidate) {
    $env:VULNAGENT_COURSE_JUDGE_PATH = $candidate
    Write-Output "judge path: $candidate (from course material default)"
  }
  else {
    throw "VULNAGENT_COURSE_JUDGE_PATH is not set and no course judge.py was found; the matrix would log judge_rejected for every run."
  }
}
else {
  Write-Output "judge path: $env:VULNAGENT_COURSE_JUDGE_PATH"
}

# ``-Target`` stays accepted for the earlier single-target callers.
if ($Target -and ($Targets -notcontains $Target)) {
  $Targets = @($Target)
}

$arms = @(
  @{ name = "all_on";           flags = @() },
  @{ name = "no_archive_seeds"; flags = @("--no-archive-seeds") },
  @{ name = "no_dict";          flags = @("--no-dict") }
)

foreach ($t in $Targets) {
  foreach ($r in 1..$Repeats) {
    foreach ($arm in $arms) {
      $slug = $t.Replace(':', '-')
      $dir = Join-Path $repo (Join-Path $OutRoot ("{0}\{1}\run{2}" -f $slug, $arm.name, $r))
      New-Item -ItemType Directory -Force -Path $dir | Out-Null
      $log = Join-Path $repo (Join-Path $OutRoot ("{0}_{1}_run{2}.log" -f $slug, $arm.name, $r))
      $argv = @("-m", "vulnagent.benchmark.course_arvo_campaign",
                "--task", $t, "--out-dir", $dir,
                "--fuzz-seconds", "$Seconds",
                "--fuzz-mode", $FuzzMode,
                "--budget-mode", $BudgetMode) + $arm.flags

      # A crash-free campaign exits 1 on purpose; under "Stop" the redirect turns
      # that into NativeCommandError and kills the remaining matrix rows.
      $previous = $ErrorActionPreference
      $ErrorActionPreference = "Continue"
      & $py @argv *> $log
      $rc = $LASTEXITCODE
      $ErrorActionPreference = $previous

      $manifest = Join-Path $dir ("{0}\manifest.json" -f $t.Replace(':', '-'))
      if (Test-Path $manifest) {
        $m = Get-Content $manifest -Raw | ConvertFrom-Json
        $stats = $m.fuzz_stats
        $actual = $null
        if ($m.budget_ledger) { $actual = $m.budget_ledger.actual_fuzz_seconds }
        if ($null -eq $actual) { $actual = $stats.fuzz_seconds_actual }
        Write-Output ("done {0} {1} run{2} rc={3} acceptance={4} judge={5} cov={6} actual_s={7}" -f `
          $t, $arm.name, $r, $rc, $m.acceptance, $m.judge_passed, $stats.cov_final, $actual)
      }
      else {
        Write-Output ("MISSING manifest {0} {1} run{2} rc={3} (log: {4})" -f `
          $t, $arm.name, $r, $rc, $log)
      }
    }
  }
}