# Corrected uncovered10 rerun: interactive_code_browser + dual_parallel + skeptic.
# The earlier p4 run silently used --localization-mode window (one call per entry,
# every call burned 16384 output tokens on reasoning), so it produced 0 findings.
# This subset is the first 10 report_ids of the R3 run, whose 10-subset recall is
# 4/10 = 0.40, so the comparison is like-for-like.
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo
$env:PYTHONPATH = "src;."
$env:NO_PROXY = "myai.bupt.edu.cn,.bupt.edu.cn,localhost,127.0.0.1"
$env:no_proxy = $env:NO_PROXY

$out = "artifacts\course_exam_v2\2026-12-10-uncovered10-p5-interactive-skeptic"
$hist = "artifacts\course_exam_v2\_isolated_history_uncovered10_p5"
Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $hist -ErrorAction SilentlyContinue

$ids = @(
  "GHSA-JJP7-G2JW-WH3J","GHSA-R277-3XC5-C79V","GHSA-2X8M-83VC-6WV4","GHSA-345P-7CG4-V4C7",
  "GHSA-XFQJ-R5QW-8G4J","GHSA-78H3-63C4-5FQC","GHSA-XHMJ-RG95-44HV","GHSA-2F4C-VRJQ-RCGV",
  "GHSA-HV93-R4J3-Q65F","GHSA-69FQ-XP46-6X23"
)

$cacheArgs = @()
foreach ($d in Get-ChildItem "artifacts\course_exam","artifacts\course_exam_v2" -Directory -ErrorAction SilentlyContinue) {
  $c = Join-Path $d.FullName "source_cache"
  if (Test-Path $c) { $cacheArgs += @("--offline-cache", $c) }
}

$argv = @("-m","vulnagent.benchmark.course_vulngym_batch",
  "--vendor","vendor\VulnGym","--out",$out,
  "--case-history-root",$hist,
  "--model","deepseek-v4-flash","--secondary-model","qwen3.8-27b",
  "--localization-mode","interactive_code_browser",
  "--localization-strategy","dual_parallel",
  "--dual-max-turns","7","--interactive-max-turns","10",
  "--ensemble-passes","2","--reasoning-effort","low",
  "--tail-fallback-cap","0","--one-entry-per-report",
  "--enable-skeptic","--skeptic-top-k","8",
  "--only-reports",($ids -join ",")) + $cacheArgs

Write-Output "argv: $($argv -join ' ')"
$py = "$repo\.venv\Scripts\python.exe"
$log = Join-Path $repo "artifacts\_vulngym_p5_interactive.log"
$err = Join-Path $repo "artifacts\_vulngym_p5_interactive.err.log"
$p = Start-Process -FilePath $py -ArgumentList $argv -NoNewWindow -Wait -PassThru `
    -RedirectStandardOutput $log -RedirectStandardError $err
Write-Output "exit=$($p.ExitCode)"