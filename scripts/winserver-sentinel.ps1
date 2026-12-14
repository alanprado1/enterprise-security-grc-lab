<#
winserver-sentinel.ps1 - ship selected Windows Security events from INTERNAL-SRV01
to Microsoft Sentinel (WindowsSecurityEvents_CL) via the Azure Monitor
Logs Ingestion API. See docs/adrs/adr-06.

Runs every minute from a Scheduled Task as SYSTEM.
Secrets and IDs live in C:\Scripts\winserver-sentinel.env (ACL: SYSTEM and
Administrators only), never in this file. Keys:
  AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET,
  DCR_ENDPOINT, DCR_IMMUTABLE_ID, DCR_STREAM
#>
$ErrorActionPreference = 'Stop'
$EnvFile   = 'C:\Scripts\winserver-sentinel.env'
$StateFile = 'C:\Scripts\winserver-sentinel.state'
$LogFile   = 'C:\Scripts\winserver-sentinel.log'
$EventIds  = 4624, 4625, 4648, 4672, 4720, 4732
$ApiVersion = '2023-01-01'
$MaxBatchBytes = 900000   # Logs Ingestion API limit is 1 MB per call
$MaxEventsPerRun = 5000

function Write-Log([string]$msg) {
    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-Content -Path $LogFile -Value "$ts $msg"
}

function Read-EnvFile([string]$path) {
    $cfg = @{}
    foreach ($line in Get-Content $path) {
        $l = $line.Trim()
        if ($l -and -not $l.StartsWith('#') -and $l.Contains('=')) {
            $k, $v = $l.Split('=', 2)
            $cfg[$k.Trim()] = $v.Trim().Trim('"').Trim("'")
        }
    }
    foreach ($k in 'AZURE_TENANT_ID','AZURE_CLIENT_ID','AZURE_CLIENT_SECRET','DCR_ENDPOINT','DCR_IMMUTABLE_ID','DCR_STREAM') {
        if (-not $cfg[$k]) { throw "missing $k in $path" }
    }
    return $cfg
}

try {
    $cfg = Read-EnvFile $EnvFile

    # Last shipped EventRecordID. First run: start from "now" so we don't flood history.
    $lastId = 0
    if (Test-Path $StateFile) { $lastId = [int64](Get-Content $StateFile -Raw).Trim() }
    if ($lastId -eq 0) {
        $newest = Get-WinEvent -LogName Security -MaxEvents 1
        Set-Content -Path $StateFile -Value $newest.RecordId
        Write-Log "initialised state at RecordId $($newest.RecordId)"
        exit 0
    }

    $idFilter = ($EventIds | ForEach-Object { "EventID=$_" }) -join ' or '
    $xpath = "*[System[($idFilter) and EventRecordID > $lastId]]"
    $events = @(Get-WinEvent -LogName Security -FilterXPath $xpath -MaxEvents $MaxEventsPerRun -ErrorAction SilentlyContinue |
                Sort-Object RecordId)
    if ($events.Count -eq 0) { exit 0 }

    $rows = foreach ($e in $events) {
        # pscustomobject with explicit types: Windows PowerShell 5.1's ConvertTo-Json
        # throws "Argument types do not match" on some [ordered]/nullable event values.
        [pscustomobject]@{
            TimeGenerated = [string]$e.TimeCreated.ToUniversalTime().ToString('o')
            EventId       = [int]$e.Id
            RecordId      = [int64]$e.RecordId
            MachineName   = [string]$e.MachineName
            Level         = [string]$e.LevelDisplayName
            Message       = [string]$e.Message
        }
    }

    $tokenBody = @{
        grant_type    = 'client_credentials'
        client_id     = $cfg.AZURE_CLIENT_ID
        client_secret = $cfg.AZURE_CLIENT_SECRET
        scope         = 'https://monitor.azure.com/.default'
    }
    $token = (Invoke-RestMethod -Method Post -Body $tokenBody `
        -Uri "https://login.microsoftonline.com/$($cfg.AZURE_TENANT_ID)/oauth2/v2.0/token").access_token

    $uri = "$($cfg.DCR_ENDPOINT.TrimEnd('/'))/dataCollectionRules/$($cfg.DCR_IMMUTABLE_ID)/streams/$($cfg.DCR_STREAM)?api-version=$ApiVersion"
    $headers = @{ Authorization = "Bearer $token" }

    # Send in batches under 1 MB; advance state only after each batch is accepted (HTTP 204).
    $batch = New-Object System.Collections.Generic.List[object]
    $size = 2; $sent = 0
    $flush = {
        # ToArray(): PS 5.1 ConvertTo-Json throws "Argument types do not match" on a generic List
        $json = ConvertTo-Json -InputObject ([object[]]$batch.ToArray()) -Depth 4 -Compress
        $resp = Invoke-WebRequest -Method Post -Uri $uri -Headers $headers -ContentType 'application/json' `
                    -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) -UseBasicParsing
        if ($resp.StatusCode -ne 204) { throw "upload returned HTTP $($resp.StatusCode)" }
        Set-Content -Path $StateFile -Value $batch[$batch.Count - 1].RecordId
        $script:sent += $batch.Count
        $batch.Clear(); $script:size = 2
    }
    foreach ($r in $rows) {
        $n = (ConvertTo-Json -InputObject $r -Compress).Length + 1
        if ($batch.Count -gt 0 -and ($size + $n) -gt $MaxBatchBytes) { & $flush }
        $batch.Add($r); $size += $n
    }
    if ($batch.Count -gt 0) { & $flush }
    Write-Log "posted $sent events - HTTP 204"
}
catch {
    $detail = "line $($_.InvocationInfo.ScriptLineNumber): " + $_.Exception.Message
    if ($_.ErrorDetails.Message) { $detail += ' ' + $_.ErrorDetails.Message.Substring(0, [Math]::Min(300, $_.ErrorDetails.Message.Length)) }
    Write-Log "FAILED: $detail"
    exit 1
}
