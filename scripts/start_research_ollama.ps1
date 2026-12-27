[CmdletBinding()]
param(
    [string]$ModelDirectory = 'D:\123pan\vulnagent-llm\models',
    [string]$Endpoint = 'http://127.0.0.1:11435',
    [string[]]$RequiredModels = @(
        'qwen2.5:7b-instruct-q4_K_M',
        'qwen2.5:3b-instruct-q4_K_M'
    ),
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$modelRoot = [IO.Path]::GetFullPath($ModelDirectory)
$uri = [Uri]$Endpoint
if ($uri.Scheme -ne 'http' -or $uri.Host -notin @('127.0.0.1', 'localhost', '::1') -or
    $uri.UserInfo -or $uri.Query -or $uri.Fragment) {
    throw 'Endpoint must be a credential-free HTTP loopback URL.'
}

$manifestRoot = Join-Path $modelRoot 'manifests'
if (-not (Test-Path -LiteralPath $manifestRoot -PathType Container)) {
    throw "Ollama manifests are missing at '$manifestRoot'; this script never downloads models."
}

$ollama = Get-Command ollama -ErrorAction Stop
if (-not $ollama.Source) {
    throw 'The installed Ollama executable could not be resolved.'
}
$tagsUri = $Endpoint.TrimEnd('/') + '/api/tags'

function Get-LocalModelNames {
    try {
        $response = Invoke-RestMethod -Uri $tagsUri -TimeoutSec 2
        return @($response.models | ForEach-Object {
            if ($_.name) { [string]$_.name } elseif ($_.model) { [string]$_.model }
        })
    }
    catch {
        return $null
    }
}

$modelNames = Get-LocalModelNames
if ($null -eq $modelNames) {
    if ($CheckOnly) {
        throw "Ollama endpoint '$Endpoint' is unavailable."
    }

    $tcp = [Net.Sockets.TcpClient]::new()
    try {
        $connect = $tcp.ConnectAsync($uri.Host, $uri.Port)
        $portIsBusy = $connect.Wait(500) -and $tcp.Connected
    }
    catch {
        $portIsBusy = $false
    }
    finally {
        $tcp.Dispose()
    }
    if ($portIsBusy) {
        throw "Port $($uri.Port) is occupied but does not serve Ollama at '$Endpoint'."
    }

    $env:OLLAMA_MODELS = $modelRoot
    $env:OLLAMA_HOST = "$($uri.Host):$($uri.Port)"
    $env:OLLAMA_NO_CLOUD = 'true'
    $serverProcess = Start-Process -FilePath $ollama.Source -ArgumentList 'serve' `
        -WindowStyle Hidden -PassThru

    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    do {
        if ($serverProcess.HasExited) {
            throw "Ollama exited with code $($serverProcess.ExitCode)."
        }
        Start-Sleep -Milliseconds 500
        $modelNames = Get-LocalModelNames
    } while ($null -eq $modelNames -and [DateTime]::UtcNow -lt $deadline)

    if ($null -eq $modelNames) {
        throw "Ollama did not become ready at '$Endpoint' within 45 seconds."
    }
}

$missingModels = @($RequiredModels | Where-Object { $_ -notin $modelNames })
if ($missingModels.Count -gt 0) {
    throw "Endpoint is missing local model(s): $($missingModels -join ', '). No pull was attempted. Confirm the model directory and restart this script."
}

Write-Output "Ollama ready at $Endpoint using model directory $modelRoot"
Write-Output "Available required models: $($RequiredModels -join ', ')"
