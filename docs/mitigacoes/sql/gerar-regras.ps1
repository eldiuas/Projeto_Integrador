[CmdletBinding()]
param(
    [string]$XmlPath = (Join-Path $PSScriptRoot '..\..\caderno-de-testes\regras\coupon-observation\couponObservation.xml'),
    [string]$OutputPath = (Join-Path $PSScriptRoot 'openresty\coupon-rules.lua')
)

$ErrorActionPreference = 'Stop'
$xml = [xml][IO.File]::ReadAllText((Resolve-Path -LiteralPath $XmlPath).Path)
$routes = [ordered]@{
    '/workshop/api/shop/apply_coupon' = @(100131, 100132, 100133)
    '/community/api/v2/coupon/validate-coupon' = @(100134, 100135, 100136)
}

$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add('-- Gerado por gerar-regras.ps1 a partir de couponObservation.xml.')
$lines.Add('return {')
foreach ($route in $routes.Keys) {
    $lines.Add(('    ["{0}"] = {{' -f $route))
    $parent = 100130
    foreach ($id in $routes[$route]) {
        $rule = $xml.SelectSingleNode("/group/rule[@id='$id']")
        if (!$rule -or [string]$rule.if_sid -ne [string]$parent) {
            throw "Regra $id ausente ou fora da cadeia esperada."
        }
        if ($parent -eq 100130) {
            $url = $rule.SelectSingleNode('field[@name="http.url"]')
            $method = $rule.SelectSingleNode('field[@name="http.http_method"]')
            $expectedUrl = '^' + $route + '(?:\?[^#]*)?$'
            if (!$url -or $url.InnerText -cne $expectedUrl -or !$method -or $method.InnerText -cne '^POST$') {
                throw "O método ou caminho da regra $id mudou."
            }
        }
        $field = $rule.SelectSingleNode('field[@name="http.http_request_body_printable"]')
        if (!$field -or $field.type -ne 'pcre2' -or !$field.InnerText) {
            throw "Expressão PCRE2 ausente da regra $id."
        }
        $pattern = $field.InnerText
        $delimiter = '='
        while ($pattern.Contains(']' + $delimiter + ']')) {
            $delimiter += '='
        }
        $lines.Add(('        {{ id = {0}, pattern = [{1}[{2}]{1}] }},' -f $id, $delimiter, $pattern))
        $parent = $id
    }
    $lines.Add('    },')
}
$lines.Add('}')
[IO.File]::WriteAllLines($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath), $lines, [Text.UTF8Encoding]::new($false))
