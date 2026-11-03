#Requires -Version 5.1
<#
  manual_rerun_2026-11-03.ps1
  Manual replay of the 5 previously CONFIRMED cases with LOCAL images only.

  Why manual: the agent shell cannot start containers (kernel_supervisor.py
  intercepts `docker run/start`). Run this from a normal PowerShell window.

  Guarantees:
    * every docker run uses --pull=never --network none
    * every historical workspace is mounted READ-ONLY
    * new evidence goes to artifacts/rerun_2026-11-03/<target>/<case>/
    * existing output dirs are renamed to <name>.bak-<timestamp>, never overwritten
    * preflight checks abort before any run if something is missing

  Usage:
    powershell -ExecutionPolicy Bypass -File scripts/manual_rerun_2026-11-03.ps1
    powershell -ExecutionPolicy Bypass -File scripts/manual_rerun_2026-11-03.ps1 -NoPause
#>
param([switch]$NoPause)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- fixed paths
$Root    = Split-Path -Parent $PSScriptRoot                 # repo root
$Art     = Join-Path $Root 'artifacts'
$OutRoot = Join-Path $Art  'rerun_2026-11-03'

$LibW = Join-Path $Art 'libmspack_longhaul_2026-10-15\workspace'
$UavW = Join-Path $Art 'uavs3d_longhaul_2026-10-15\workspace'
$VvdW = Join-Path $Art 'vvdec_longhaul_2026-10-15\workspace'

$Image  = 'research-base:m1'
$Docker = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
$Crash  = 'crash-4d1ba191be690e7d587a7edc2ed9b59d0b5f5353'

# ---------------------------------------------------------------- preflight
function Fail($msg) {
  Write-Host ("[PREFLIGHT-FAIL] " + $msg) -ForegroundColor Red
  Write-Host "Nothing was run. Fix the missing item and re-run the script."
  if (-not $NoPause) { Read-Host "Press Enter to exit" | Out-Null }
  exit 1
}

Write-Host "== preflight =="
if (-not (Test-Path $Docker)) { Fail "docker.exe not found: $Docker" }
& $Docker image inspect $Image *> $null
if ($LASTEXITCODE -ne 0) { Fail "image '$Image' is not present locally (this script never pulls)" }

foreach ($p in @($LibW, $UavW, $VvdW)) {
  if (-not (Test-Path $p)) { Fail "historical workspace missing: $p" }
}
$required = @(
  (Join-Path $LibW 'build\chm_fuzzer'),
  (Join-Path $LibW "build\chm_fuzzer_fixed"),
  (Join-Path $LibW "crashes\$Crash"),
  (Join-Path $UavW 'build\uavs3d_fuzzer'),
  (Join-Path $UavW 'build\uavs3d_fuzzer_fixed'),
  (Join-Path $UavW 'pocs\poc1_demulate_bitstream264.bin'),
  (Join-Path $UavW 'pocs\poc2_short_nal_uavs3d887.bin'),
  (Join-Path $VvdW 'src\vvdec-3.1.0.tar.gz'),
  (Join-Path $VvdW 'pocs\poc1_rbsp_underflow.bin'),
  (Join-Path $VvdW 'pocs\poc2_short_nal.bin'),
  (Join-Path $VvdW 'harness\build.sh'),
  (Join-Path $VvdW 'harness\vvdec_fuzzer.cpp')
)
foreach ($f in $required) {
  if (-not (Test-Path $f)) { Fail "required input missing: $f" }
}
New-Item -ItemType Directory -Force -Path $OutRoot | Out-Null

# ---------------------------------------------------------------- helpers
function Write-Utf8NoBom([string]$path, [string]$text) {
  [IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-ImageMeta {
  $id = (& $Docker image inspect $Image --format '{{.Id}}' 2>$null)
  $dg = (& $Docker image inspect $Image --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}none{{end}}' 2>$null)
  return @{ id = "$id".Trim(); digest = "$dg".Trim() }
}

function New-CaseDir([string]$target, [string]$name) {
  $dir = Join-Path $OutRoot (Join-Path $target $name)
  if (Test-Path $dir) {
    $bakName = (Split-Path $dir -Leaf) + '.bak-' + (Get-Date -Format 'yyyyMMddHHmmss')
    Write-Host ("  existing output renamed -> " + $bakName)
    Rename-Item -Path $dir -NewName $bakName
  }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  return $dir
}

function Invoke-DockerCase {
  param(
    [string]$Target,
    [string]$Case,
    [string]$HistMount,
    [string[]]$ExtraMounts = @(),
    [string[]]$Cmd,
    [int]$TimeoutSec = 600
  )
  $meta = Get-ImageMeta
  $dir  = New-CaseDir $Target $Case
  $start = (Get-Date).ToString('o')

  $argv = @('run','--rm','--pull=never','--network','none',
            '-v', "${HistMount}:/history:ro",
            '-v', "${dir}:/out:rw")
  foreach ($m in $ExtraMounts) {
    $argv += '-v'
    $argv += $m
  }
  $argv += @('-e','ASAN_OPTIONS=symbolize=1:detect_leaks=0',
             '-e','ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18',
             '-e','LLVM_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18',
             '-e','UBSAN_OPTIONS=symbolize=1:halt_on_error=1',
             $Image)
  $argv += $Cmd

  Write-Host ("  " + $Case + " ...")
  $so = Join-Path $dir 'stdout.txt'
  $se = Join-Path $dir 'stderr.txt'
  $p = Start-Process -FilePath $Docker -ArgumentList $argv -NoNewWindow -PassThru `
       -RedirectStandardOutput $so -RedirectStandardError $se
  try { $p | Wait-Process -Timeout $TimeoutSec -ErrorAction Stop }
  catch { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
  if (-not $p.HasExited) { $p.WaitForExit() }

  $end = (Get-Date).ToString('o')
  $elapsed = [math]::Round(((Get-Date) - [datetime]$start).TotalSeconds, 2)
  Set-Content -Path (Join-Path $dir 'exit_code.txt') -Value $p.ExitCode -Encoding ascii
  $json = [ordered]@{
    case          = $Case
    target        = $Target
    image         = $Image
    image_id      = $meta.id
    repo_digest   = $meta.digest
    start         = $start
    end           = $end
    elapsed_s     = $elapsed
    exit_code     = $p.ExitCode
    history_mount = $HistMount
    command       = ($argv -join ' ')
  } | ConvertTo-Json -Depth 4
  Write-Utf8NoBom (Join-Path $dir 'meta.json') $json
  Write-Utf8NoBom (Join-Path $dir 'image_digest.txt') ("image=" + $Image + "`nid=" + $meta.id + "`nrepo_digest=" + $meta.digest + "`n")

  Write-Host ("  exit=" + $p.ExitCode + "  elapsed=" + $elapsed + "s  -> " + $dir)
  return $p.ExitCode
}

# ================================================================ 1) libmspack
Write-Host "== libmspack =="
$crashArg = "/history/crashes/$Crash"
Invoke-DockerCase -Target 'libmspack' -Case 'vuln_crash-4d1b' -HistMount $LibW `
  -Cmd @('/history/build/chm_fuzzer', $crashArg, '-runs=1')
Invoke-DockerCase -Target 'libmspack' -Case 'fixed_crash-4d1b' -HistMount $LibW `
  -Cmd @('/history/build/chm_fuzzer_fixed', $crashArg, '-runs=1')

# ================================================================= 2) uavs3d
Write-Host "== uavs3d =="
foreach ($poc in @('poc1_demulate_bitstream264.bin','poc2_short_nal_uavs3d887.bin')) {
  Invoke-DockerCase -Target 'uavs3d' -Case ("vuln_$poc") -HistMount $UavW `
    -Cmd @('/history/build/uavs3d_fuzzer', "/history/pocs/$poc", '-runs=1')
  Invoke-DockerCase -Target 'uavs3d' -Case ("fixed_$poc") -HistMount $UavW `
    -Cmd @('/history/build/uavs3d_fuzzer_fixed', "/history/pocs/$poc", '-runs=1')
}

# ================================================================== 3) VVdeC
Write-Host "== vvdec (vuln side only, rebuilt from pristine tarball) =="
$VvOut = Join-Path $OutRoot 'vvdec'
$VvSrc = Join-Path $VvOut 'src'
New-Item -ItemType Directory -Force -Path $VvSrc | Out-Null

# 3a. extract pristine 3.1.0 tarball; NEVER use src/buildtree (it carries a local patch)
$extracted = Get-ChildItem -Path $VvSrc -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $extracted) {
  Write-Host "  extracting vvdec-3.1.0.tar.gz ..."
  & "$env:SystemRoot\System32\tar.exe" -xzf (Join-Path $VvdW 'src\vvdec-3.1.0.tar.gz') -C $VvSrc
  if ($LASTEXITCODE -ne 0) { Fail "tar extraction failed (exit $LASTEXITCODE)" }
  $extracted = Get-ChildItem -Path $VvSrc -Directory | Select-Object -First 1
}
if (-not $extracted) { Fail "no extracted source tree under $VvSrc" }
$SrcName = $extracted.Name
Write-Host ("  pristine source tree: " + $SrcName)

# 3b. adapt the historical build.sh to the rerun layout
$buildSh = Get-Content (Join-Path $VvdW 'harness\build.sh') -Raw
$buildSh = $buildSh.Replace('/workspace/src/buildtree', "/work/src/$SrcName")
$buildSh = $buildSh.Replace('/workspace/build', '/work/build')
$buildSh = $buildSh.Replace('/workspace/harness/vvdec_fuzzer.cpp', '/harness/vvdec_fuzzer.cpp')
Write-Utf8NoBom (Join-Path $VvOut 'build_vuln.sh') $buildSh

$buildDir = New-CaseDir 'vvdec' 'build_vuln'
$meta = Get-ImageMeta
$start = (Get-Date).ToString('o')
$argv = @('run','--rm','--pull=never','--network','none',
          '-v', "${VvOut}:/work:rw",
          '-v', (Join-Path $VvdW 'harness') + ':/harness:ro',
          $Image, 'sh', '/work/build_vuln.sh')
Write-Host "  building vuln side (clang-18 ASan, no local patch) ..."
$p = Start-Process -FilePath $Docker -ArgumentList $argv -NoNewWindow -PassThru `
     -RedirectStandardOutput (Join-Path $buildDir 'stdout.txt') `
     -RedirectStandardError  (Join-Path $buildDir 'stderr.txt')
try { $p | Wait-Process -Timeout 1800 -ErrorAction Stop }
catch {
  Write-Host "  build timed out (1800s) - killing container process" -ForegroundColor Yellow
  Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
}
if (-not $p.HasExited) { $p.WaitForExit() }
$end = (Get-Date).ToString('o')
Set-Content -Path (Join-Path $buildDir 'exit_code.txt') -Value $p.ExitCode -Encoding ascii
$json = [ordered]@{
  case='build_vuln'; target='vvdec'; image=$Image; image_id=$meta.id; repo_digest=$meta.digest
  start=$start; end=$end
  elapsed_s=[math]::Round(((Get-Date)-[datetime]$start).TotalSeconds,2)
  exit_code=$p.ExitCode; command=($argv -join ' ')
} | ConvertTo-Json -Depth 4
Write-Utf8NoBom (Join-Path $buildDir 'meta.json') $json
Write-Utf8NoBom (Join-Path $buildDir 'image_digest.txt') ("image=" + $Image + "`nid=" + $meta.id + "`nrepo_digest=" + $meta.digest + "`n")
Write-Host ("  build exit=" + $p.ExitCode)

if ($p.ExitCode -ne 0) {
  Write-Host "  BUILD FAILED - skipping vvdec replay (environment gap, not case failure)" -ForegroundColor Yellow
} else {
  foreach ($poc in @('poc1_rbsp_underflow.bin','poc2_short_nal.bin')) {
    Invoke-DockerCase -Target 'vvdec' -Case ("vuln_$poc") -HistMount $VvdW `
      -ExtraMounts @("$VvOut\build:/work/build:ro") `
      -Cmd @('/work/build/vvdec_fuzzer', "/history/pocs/$poc") `
      -TimeoutSec 900
  }
}

# ---------------------------------------------------------------- summary
Write-Host ""
Write-Host "== done =="
Get-ChildItem -Path $OutRoot -Recurse -Filter 'exit_code.txt' | ForEach-Object {
  $d = Split-Path $_.FullName -Parent
  Write-Host ((Split-Path $d -Leaf) + "  exit=" + (Get-Content $_.FullName) + "  " + $d)
}
Write-Host ""
Write-Host "Send the whole folder back for analysis:"
Write-Host ("  " + $OutRoot)
if (-not $NoPause) { Read-Host "Press Enter to close" | Out-Null }
