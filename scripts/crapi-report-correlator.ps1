[CmdletBinding()]
param(
    [string]$InputPath = 'D:\suricata\log\crapi-report-token.jsonl',
    [string]$OutputPath = 'D:\projetoIntegrador\logs\crapi-report-correlations.jsonl',
    [string]$ServerIP = '192.168.1.5',
    [int]$ServerPort = 8888,
    [ValidateRange(2,100)][int]$Threshold = 5,
    [ValidateRange(1,3600)][int]$WindowSeconds = 60,
    [switch]$Replay,
    [switch]$FromBeginning
)

# Compatible with Windows PowerShell 5.1. No external packages.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-ObjectValue {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}

function New-CorrelationState {
    param([string]$Destination='192.168.1.5', [int]$Port=8888,
          [int]$Count=5, [int]$Seconds=60)
    return @{
        Destination=$Destination; Port=$Port; Count=$Count; Seconds=$Seconds
        Groups=@{}; Latest=$null; Invalid=0; IgnoredLate=0; Processed=0
    }
}

function ConvertTo-ReportRequest {
    param($Event, $State)
    if ((Get-ObjectValue $Event 'event_kind') -cne 'crapi_report_token') { return $null }
    $hash = [string](Get-ObjectValue $Event 'token_sha256')
    if ($hash -cnotmatch '^[0-9a-f]{64}$') { return $null }
    if ([string](Get-ObjectValue $Event 'dest_port') -ne [string]$State.Port) { return $null }
    $destination = [string](Get-ObjectValue $Event 'dest_ip')
    if ($State.Destination -and $destination -ne $State.Destination) { return $null }
    $source = [string](Get-ObjectValue $Event 'src_ip')
    $parsedAddress = $null
    if (-not [System.Net.IPAddress]::TryParse($source,[ref]$parsedAddress)) { return $null }
    $source = $parsedAddress.ToString()
    if (-not [System.Net.IPAddress]::TryParse($destination,[ref]$parsedAddress)) { return $null }
    $destination = $parsedAddress.ToString()
    $reportID = [string](Get-ObjectValue $Event 'report_id')
    if ($null -eq $reportID -or $reportID -cnotmatch '^[0-9]{1,128}$') { return $null }
    $number = [System.Numerics.BigInteger]::Parse($reportID,[Globalization.CultureInfo]::InvariantCulture)
    $reportID = $number.ToString([Globalization.CultureInfo]::InvariantCulture)
    $rawTime = Get-ObjectValue $Event 'timestamp'
    $timeText = [string]$rawTime
    # EVE uses offsets such as -0300; normalize for both PS 5.1 and PS 7.
    $timeText = $timeText -replace '([+-][0-9]{2})([0-9]{2})$','$1:$2'
    $time = [DateTimeOffset]::MinValue
    if ($rawTime -is [DateTimeOffset]) { $time=$rawTime }
    elseif ($rawTime -is [DateTime]) { $time=[DateTimeOffset]$rawTime }
    elseif (-not [DateTimeOffset]::TryParse($timeText,[Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None,[ref]$time)) { return $null }
    $flow = Get-ObjectValue $Event 'flow_id'
    $tx = Get-ObjectValue $Event 'tx_id'
    $key = $null
    if ($null -ne $flow -and $null -ne $tx) { $key = "$flow|$tx|$reportID" }
    $status = Get-ObjectValue $Event 'status'
    return [pscustomobject]@{
        Time=$time.ToUniversalTime(); ID=$reportID; Number=$number
        Source=$source; Destination=$destination; Port=$State.Port
        Hash=$hash; URL="/workshop/api/mechanic/mechanic_report?report_id=$reportID"; Status=$status; Transaction=$key
    }
}

function Add-ReportRequest {
    param($State, $Event)
    $request = ConvertTo-ReportRequest $Event $State
    if ($null -eq $request) { return $null }
    $State.Processed++
    if ($null -eq $State.Latest -or $request.Time -gt $State.Latest) { $State.Latest=$request.Time }
    $cutoff = $State.Latest.AddSeconds(-$State.Seconds)
    if ($request.Time -lt $cutoff) { $State.IgnoredLate++; return $null }
    # Remove inactive clients to keep memory bounded. All timestamps share this sensor's clock.
    foreach ($oldKey in @($State.Groups.Keys)) {
        if ($State.Groups[$oldKey].Latest -lt $cutoff) { $State.Groups.Remove($oldKey) }
    }
    $groupKey = "$($request.Hash)|$($request.Destination)|$($request.Port)"
    if (-not $State.Groups.ContainsKey($groupKey)) {
        if ($State.Groups.Count -ge 10000) { throw 'State limit reached (10000 clients). Correlation stopped; no silent eviction.' }
        $State.Groups[$groupKey]=@{ Records=@(); Latest=$request.Time; LastAny=$null; LastSequential=$null }
    }
    $group=$State.Groups[$groupKey]
    if ($request.Time -gt $group.Latest) { $group.Latest=$request.Time }
    $groupCutoff=$group.Latest.AddSeconds(-$State.Seconds)
    $group.Records=@($group.Records | Where-Object { $_.Time -ge $groupCutoff })
    if ($null -ne $request.Transaction) {
        foreach ($previous in $group.Records) {
            if ($previous.Transaction -eq $request.Transaction) { return $null }
        }
    }
    if ($group.Records.Count -ge 10000) { throw 'State limit reached (10000 requests/client/window). Correlation stopped.' }
    $group.Records=@(@($group.Records)+@($request) | Sort-Object -Property Time)
    $seen=@{}
    $distinct=New-Object System.Collections.Generic.List[string]
    $run=New-Object System.Collections.Generic.List[string]
    $sequence=@()
    $previousRequest=$null
    foreach ($record in $group.Records) {
        if (-not $seen.ContainsKey($record.ID)) { $seen[$record.ID]=$true; $distinct.Add($record.ID) }
        # Equal timestamps cannot establish order; repeated IDs reset a sequential run.
        if ($null -ne $previousRequest -and $record.Time -gt $previousRequest.Time -and
                $record.Number -eq ($previousRequest.Number+[System.Numerics.BigInteger]::One)) {
            $run.Add($record.ID)
        } else { $run.Clear(); $run.Add($record.ID) }
        if ($run.Count -ge $State.Count) { $sequence=@($run | Select-Object -Last $State.Count) }
        $previousRequest=$record
    }
    $kind=$null
    if ($sequence.Count -ge $State.Count) {
        if ($null -eq $group.LastSequential -or ($group.Latest-$group.LastSequential).TotalSeconds -ge $State.Seconds) {
            $kind='sequential_ids'; $group.LastSequential=$group.Latest
        }
    } elseif ($distinct.Count -ge $State.Count) {
        if ($null -eq $group.LastAny -or ($group.Latest-$group.LastAny).TotalSeconds -ge $State.Seconds) {
            $kind='distinct_ids'
        }
    }
    if ($null -eq $kind) { return $null }
    $group.LastAny=$group.Latest
    $last=$group.Records[-1]
    $proof=@($distinct | Select-Object -First $State.Count)
    $result=[ordered]@{
        timestamp=$group.Latest.ToString('o')
        event_kind='crapi_report_correlation'
        integration='crapi_report_correlator'
        schema_version=2; token_sha256=$request.Hash
        detection=$kind
        src_ip=$request.Source; dest_ip=$request.Destination; dest_port=$request.Port
        window_seconds=$State.Seconds; threshold=$State.Count
        distinct_count=$distinct.Count; request_count=$group.Records.Count
        report_ids=($proof -join ',')
        first_seen=$group.Records[0].Time.ToString('o')
        last_seen=$group.Latest.ToString('o')
        current_report_id=$last.ID
        current_url=$last.URL
    }
    if ($null -ne $last.Status) { $result['current_http_status']=$last.Status }
    if ($kind -eq 'sequential_ids') { $result['sequence_ids']=($sequence -join ',') }
    return [pscustomobject]$result
}

function ConvertFrom-EveLine {
    param([string]$Line, $State)
    try { $event=ConvertFrom-Json -InputObject $Line -ErrorAction Stop }
    catch {
        $State.Invalid++
        if ($State.Invalid -le 5 -or $State.Invalid % 100 -eq 0) {
            Write-Warning "Invalid JSON lines skipped: $($State.Invalid)."
        }
        return $null
    }
    return Add-ReportRequest $State $event
}

function Write-CorrelationEvent {
    param($Alert, [string]$Path)
    if ($null -eq $Alert) { return }
    $encoding=New-Object System.Text.UTF8Encoding($false)
    $stream=New-Object System.IO.FileStream($Path,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
    $writer=New-Object System.IO.StreamWriter($stream,$encoding)
    try {
        $writer.WriteLine(($Alert | ConvertTo-Json -Depth 6 -Compress))
        $writer.Flush()
    } finally { $writer.Dispose() }
}

function Invoke-ReportReplay {
    param([string]$InputFile, [string]$OutputFile, $State)
    foreach ($line in [IO.File]::ReadLines($InputFile)) {
        if ($line.Trim().Length -eq 0) { continue }
        $alert=ConvertFrom-EveLine $line $State
        Write-CorrelationEvent $alert $OutputFile
    }
}

function Watch-ReportLog {
    param([string]$InputFile, [string]$OutputFile, $State, [bool]$ReadBeginning)
    $offset=0L; $initialized=$false; $creation=$null; $pending=''
    $encoding=New-Object System.Text.UTF8Encoding($false,$true)
    $decoder=$encoding.GetDecoder()
    $bytes=New-Object byte[] 1048576
    $chars=New-Object char[] ($encoding.GetMaxCharCount($bytes.Length))
    while ($true) {
        if (-not [IO.File]::Exists($InputFile)) { Start-Sleep -Milliseconds 500; continue }
        $info=Get-Item -LiteralPath $InputFile
        $changed=$initialized -and ($info.CreationTimeUtc.Ticks -ne $creation -or $info.Length -lt $offset)
        if (-not $initialized) {
            if (-not $ReadBeginning) { $offset=$info.Length }
            $initialized=$true; $creation=$info.CreationTimeUtc.Ticks
        } elseif ($changed) {
            $offset=0L; $pending=''; $decoder.Reset(); $creation=$info.CreationTimeUtc.Ticks
            Write-Host 'Input was rotated/truncated; reading new file from start.'
        }
        $share=[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        try { $stream=New-Object System.IO.FileStream($InputFile,[IO.FileMode]::Open,[IO.FileAccess]::Read,$share) }
        catch [IO.FileNotFoundException] { continue }
        try {
            [void]$stream.Seek($offset,[IO.SeekOrigin]::Begin)
            while (($read=$stream.Read($bytes,0,$bytes.Length)) -gt 0) {
                $offset+=$read
                $charCount=$decoder.GetChars($bytes,0,$read,$chars,0,$false)
                $pending+=New-Object string($chars,0,$charCount)
                while (($newline=$pending.IndexOf("`n")) -ge 0) {
                    $line=$pending.Substring(0,$newline).TrimEnd("`r")
                    $pending=$pending.Substring($newline+1)
                    if ($line.Trim().Length -eq 0) { continue }
                    $alert=ConvertFrom-EveLine $line $State
                    Write-CorrelationEvent $alert $OutputFile
                    if ($null -ne $alert) { Write-Host "$($alert.timestamp) $($alert.detection) src=$($alert.src_ip) ids=$($alert.report_ids)" }
                }
                if ($pending.Length -gt 4194304) { throw 'Incomplete JSON line exceeds 4 MiB; stopped to bound memory.' }
            }
        } finally { $stream.Dispose() }
        # Expire inactive clients even when no new reports arrive.
        $expired=[DateTimeOffset]::UtcNow.AddSeconds(-$State.Seconds-30)
        foreach($key in @($State.Groups.Keys)) { if($State.Groups[$key].Latest -lt $expired){$State.Groups.Remove($key)} }
        Start-Sleep -Milliseconds 250
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $InputPath=[IO.Path]::GetFullPath($InputPath)
    $OutputPath=[IO.Path]::GetFullPath($OutputPath)
    if ($InputPath -ieq $OutputPath) { throw 'Input and output must be different files.' }
    if ($Replay -and [IO.File]::Exists($OutputPath)) { throw 'Replay output already exists. Use a new output file to avoid mixing tests.' }
    $digest=[Security.Cryptography.SHA256]::Create()
    try { $lockID=[BitConverter]::ToString($digest.ComputeHash([Text.Encoding]::UTF8.GetBytes($OutputPath.ToLowerInvariant()))).Replace('-','') }
    finally { $digest.Dispose() }
    $mutex=New-Object Threading.Mutex($false,"Local\crapi-reports-$lockID")
    $acquired=$false
    try {
        try { $acquired=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquired=$true }
        if (-not $acquired) { throw 'Another correlator is using this output file.' }
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($OutputPath))
        # Ensure the agent can open an empty UTF-8 file before the first alert.
        if (-not [IO.File]::Exists($OutputPath)) { [IO.File]::WriteAllText($OutputPath,'',(New-Object Text.UTF8Encoding($false))) }
        $state=New-CorrelationState $ServerIP $ServerPort $Threshold $WindowSeconds
        Write-Host "Source: $InputPath"
        Write-Host "Output: $OutputPath"
        if ($Replay) { Invoke-ReportReplay $InputPath $OutputPath $state }
        else { Watch-ReportLog $InputPath $OutputPath $state ([bool]$FromBeginning) }
    } finally {
        if ($acquired) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
