#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
$conf = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\ossec.conf'
$log = 'D:\suricata\log\crapi-vehicle-token.jsonl'
$original = [IO.File]::ReadAllText($conf)
[xml]$xml = $original
$existing = @($xml.SelectNodes('//localfile') | Where-Object { $_.location -eq $log })
if ($existing.Count -eq 0) {
    $anchor = '(?s)(<localfile>\s*<log_format>json</log_format>\s*<location>D:\\suricata\\log\\eve\.json</location>\s*</localfile>)'
    if ([regex]::Matches($original,$anchor).Count -ne 1) { throw 'Bloco EVE inesperado. Confira ossec.conf.' }
    $nl = if ($original.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = '', '', '  <localfile>', '    <log_format>json</log_format>', "    <location>$log</location>", '  </localfile>'
    $updated = [regex]::Replace($original,$anchor,('$1' + ($lines -join $nl)))
    [xml]$check = $updated
    if (@($check.SelectNodes('//localfile') | Where-Object { $_.location -eq $log -and $_.log_format -eq 'json' }).Count -ne 1) { throw 'Falha na validacao do XML.' }
    if (!$PSCmdlet.ShouldProcess($conf,'Adicionar coleta e reiniciar WazuhSvc')) { return }
    $stage = "$conf.$([guid]::NewGuid()).tmp"
    $backup = "$conf.$(Get-Date -Format yyyyMMdd-HHmmss).bak"
    try {
        [IO.File]::WriteAllText($stage,$updated,[Text.UTF8Encoding]::new($false))
        [IO.File]::Replace($stage,$conf,$backup)
    } finally { if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage } }
    Write-Output "Backup: $backup"
} elseif ($existing.Count -ne 1 -or $existing[0].log_format -ne 'json') {
    throw 'Entrada existente duplicada ou com formato diferente de json.'
} elseif (!$PSCmdlet.ShouldProcess('WazuhSvc','Recarregar coleta existente')) { return }
Restart-Service -Name WazuhSvc -ErrorAction Stop
(Get-Service WazuhSvc).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
Write-Output "Agente em execucao. Fonte configurada: $log"
