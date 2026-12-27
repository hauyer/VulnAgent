param([int]$Runs = 10)
$ErrorActionPreference = "Continue"
$repo = Resolve-Path "$PSScriptRoot\..\.."
$poc = (Resolve-Path "$PSScriptRoot\cases\arvo_395207094\poc.bin").Path.Replace('\','/')
$image = "docker.1ms.run/n132/arvo:395207094-vul"
$tmp = Join-Path $PSScriptRoot "cases\arvo_395207094\stability"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$rows = @()
foreach ($mode in @("unconstrained", "constrained")) {
  for ($i = 1; $i -le $Runs; $i++) {
    $log = Join-Path $tmp "$mode-$i.stderr.txt"
    $extra = @()
    if ($mode -eq "constrained") {
      $extra = @("--cpus","2","--memory","2g","--memory-swap","2g","--pids-limit","256")
    }
    & docker run --pull=never --rm --network none @extra -v "${poc}:/sealed/poc:ro" --entrypoint sh $image -c 'ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1 /out/fuzzer /sealed/poc' 2>&1 | Out-File -Encoding utf8 $log
    $rc = $LASTEXITCODE
    $asan = (Select-String -Path $log -Pattern 'ERROR: AddressSanitizer' -Quiet) -eq $true
    $rows += [pscustomobject]@{mode=$mode; run=$i; exit=$rc; asan=$asan}
  }
}
$rows | Format-Table -AutoSize
$summary = $rows | Group-Object mode | ForEach-Object {
  [pscustomobject]@{
    mode = $_.Name
    runs = $_.Count
    asan_crashes = ($_.Group | Where-Object { $_.asan }).Count
    clean_exit = ($_.Group | Where-Object { $_.exit -eq 0 }).Count
    exits = (($_.Group | ForEach-Object { $_.exit }) -join ",")
  }
}
$summary | Format-Table -AutoSize
[pscustomobject]@{runs=$rows; summary=$summary} | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 (Join-Path $tmp "stability_matrix.json")
