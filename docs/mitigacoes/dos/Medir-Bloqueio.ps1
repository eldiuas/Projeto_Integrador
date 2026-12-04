param(
    [string]$Log = "${env:ProgramFiles(x86)}\ossec-agent\active-response\crapi-dos-response.jsonl",
    [string]$AlertId
)
$ErrorActionPreference = 'Stop'
$row = Get-Content -LiteralPath $Log | ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.status -eq 'installed' -and (!$AlertId -or $_.alert_id -eq $AlertId) } |
    Select-Object -Last 1
if (!$row) { throw 'Nenhuma instalação de regra encontrada para essa seleção.' }
$installed = [DateTimeOffset]::Parse($row.rule_added_utc)
$start = [DateTimeOffset]::Parse($row.handler_start_utc)
$ports = $row.ports -split ','
$filter = @{LogName='Security'; Id=5157,5152; StartTime=$start.LocalDateTime; EndTime=$installed.AddSeconds(600).LocalDateTime}
$drop = $null
try {
    $drop = Get-WinEvent -FilterHashtable $filter -Oldest | Where-Object {
        $fields = @{}
        foreach ($f in ([xml]$_.ToXml()).Event.EventData.Data) { $fields[$f.Name] = $f.'#text' }
        $fields.SourceAddress -eq $row.src_ip -and $fields.DestAddress -eq '192.168.1.5' -and
            $fields.DestPort -in $ports -and $fields.Protocol -eq '6'
    } | Select-Object -First 1
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
}
[pscustomobject]@{
    Alerta = $row.alert_id
    Origem = $row.src_ip
    AlertaAteRegraMs = $row.alert_to_rule_ms
    InicioDoExecutavelAteRegraMs = $row.handler_ms
    RegraInstaladaUTC = $row.rule_added_utc
    PrimeiroDescarteObservadoUTC = if ($drop) { $drop.TimeCreated.ToUniversalTime().ToString('o') }
    AlertaAteDescarteMs = if ($drop) {
        [math]::Round(($drop.TimeCreated.ToUniversalTime() - [DateTimeOffset]::Parse($row.alert_utc).UtcDateTime).TotalMilliseconds, 1)
    }
    RegistroSecurity = if ($drop) { $drop.RecordId }
}
