# One-entry diagnostic: same flags as the p5 run, single report, to capture the
# traceback of the interactive-path failure with exc_info enabled.
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo
$env:PYTHONPATH = "src;."
$env:NO_PROXY = "myai.bupt.edu.cn,.bupt.edu.cn,localhost,127.0.0.1"
$env:no_proxy = $env:NO_PROXY

$out = "artifacts\course_exam_v2\_diag-one-entry"
$hist = "artifacts\course_exam_v2\_diag-one-entry-history"
Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $hist -ErrorAction SilentlyContinue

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
  "--only-reports","GHSA-JJP7-G2JW-WH3J") + $cacheArgs

$py = "$repo\.venv\Scripts\python.exe"
$log = Join-Path $repo "artifacts\_diag_one_entry.log"
$err = Join-Path $repo "artifacts\_diag_one_entry.err.log"
$p = Start-Process -FilePath $py -ArgumentList $argv -NoNewWindow -Wait -PassThru `
    -RedirectStandardOutput $log -RedirectStandardError $err
Write-Output "exit=$($p.ExitCode)"