param(
  [string]$Registry = "docker.1ms.run",
  [string]$Ids = ""
)
$idsList = $Ids.Split(",") | Where-Object { $_.Trim() -ne "" }
$rows = @()
foreach ($id in $idsList) {
  foreach ($side in @("vul","fix")) {
    $ref = "$Registry/n132/arvo:$id-$side"
    $raw = docker manifest inspect $ref 2>&1
    if ($LASTEXITCODE -ne 0) {
      $err = ($raw | Out-String).Trim() -replace "`r?`n"," | "
      $rows += [pscustomobject]@{id=$id; side=$side; ref=$ref; ok=$false; bytes=$null; gb=$null; error=$err.Substring(0,[Math]::Min(160,$err.Length))}
      continue
    }
    try {
      $m = ($raw | Out-String) | ConvertFrom-Json
      $bytes = 0
      foreach ($l in $m.layers) { $bytes += [int64]$l.size }
      $rows += [pscustomobject]@{id=$id; side=$side; ref=$ref; ok=$true; bytes=$bytes; gb=[math]::Round($bytes/1GB,3); error=""}
    } catch {
      $rows += [pscustomobject]@{id=$id; side=$side; ref=$ref; ok=$false; bytes=$null; gb=$null; error="parse-error"}
    }
  }
}
$rows | Format-Table -AutoSize
$rows | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 "$PSScriptRoot\manifest_probe.json"
