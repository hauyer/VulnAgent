param([string]$Ids = "", [string]$Registry = "docker.1ms.run")
$idsList = $Ids.Split(",") | Where-Object { $_.Trim() -ne "" }
$manifest = @{}
function Get-Layers($ref) {
  if ($manifest.ContainsKey($ref)) { return $manifest[$ref] }
  $raw = docker manifest inspect $ref 2>&1
  if ($LASTEXITCODE -ne 0) { $manifest[$ref] = $null; return $null }
  $m = ($raw | Out-String) | ConvertFrom-Json
  $list = @()
  foreach ($l in $m.layers) { $list += [pscustomobject]@{digest=$l.digest; size=[int64]$l.size} }
  $manifest[$ref] = $list
  return $list
}
$pairs = @()
foreach ($id in $idsList) {
  $v = Get-Layers "$Registry/n132/arvo:$id-vul"
  $f = Get-Layers "$Registry/n132/arvo:$id-fix"
  if (-not $v -or -not $f) { $pairs += [pscustomobject]@{id=$id; ok=$false}; continue }
  $vSet = @{}
  foreach ($l in $v) { $vSet[$l.digest] = $l.size }
  $fixNew = 0L
  foreach ($l in $f) { if (-not $vSet.ContainsKey($l.digest)) { $fixNew += $l.size } }
  $pairs += [pscustomobject]@{
    id = $id
    ok = $true
    vul_bytes = ($v | Measure-Object -Property size -Sum).Sum
    fix_bytes = ($f | Measure-Object -Property size -Sum).Sum
    fix_shared = (($f | Measure-Object -Property size -Sum).Sum) - $fixNew
    fix_new_bytes = $fixNew
    pair_bytes = ($v | Measure-Object -Property size -Sum).Sum + $fixNew
  }
}
$union = @{}
foreach ($p in $pairs) {
  if (-not $p.ok) { continue }
  foreach ($ref in @("$Registry/n132/arvo:$($p.id)-vul", "$Registry/n132/arvo:$($p.id)-fix")) {
    foreach ($l in $manifest[$ref]) { $union[$l.digest] = $l.size }
  }
}
$pairs | Format-Table -AutoSize
$unionBytes = ($union.Values | Measure-Object -Sum).Sum
"UNION_DISTINCT_BYTES=$unionBytes"
"UNION_DISTINCT_GIB=$([math]::Round($unionBytes/1GB,3))"
$pairs | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 "$PSScriptRoot\budget_plan.json"
