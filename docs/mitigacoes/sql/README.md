# Bloqueio de SQLi e NoSQLi nos endpoints de cupons

O OpenResty avalia o corpo dos POSTs das duas rotas antes de encaminhá-los ao serviço correspondente. A partir da primeira categoria de indício, o proxy responde HTTP 403 e registra no log o ID mais específico que correspondeu ao corpo. A ação vale para aquela requisição.

| Rota | Categorias e IDs de referência |
| --- | --- |
| `POST /workshop/api/shop/apply_coupon` | SQLi. Uma categoria usa `100131`, duas usam `100132` e três ou mais usam `100133`. |
| `POST /community/api/v2/coupon/validate-coupon` | NoSQLi. Uma categoria usa `100134`, duas usam `100135` e três ou mais usam `100136`. |

O PowerShell extrai as expressões PCRE2 do XML e gera a tabela usada pelo Lua. As regras de observação e classificação do Wazuh continuam recebendo a telemetria do Suricata. O proxy aplica o bloqueio durante a requisição, enquanto o Wazuh pode registrar o alerta após a captura. As mesmas expressões são avaliadas sobre entradas de cada etapa. O proxy lê o corpo que seria encaminhado ao serviço. Os alertas do Wazuh usam o corpo imprimível registrado pelo Suricata. [XML de referência](../../caderno-de-testes/regras/coupon-observation/couponObservation.xml) · [Gerador das expressões](gerar-regras.ps1) · [Filtro Lua](openresty/coupon-access.lua)

## Ativação no crapi-web

O Compose já usado para BOLA monta também o filtro de cupons. Com o Docker Desktop ativo e os serviços do crAPI em execução, rode no PowerShell:

```powershell
Set-Location 'C:\Users\rafiu\crAPI-main\deploy\docker'
$env:CRAPI_BOLA_ASSETS = 'D:/projetoIntegrador/docs/mitigacoes/bola/openresty'
docker compose -f docker-compose.yml -f 'D:\projetoIntegrador\docs\mitigacoes\bola\compose.bola.yaml' config --quiet
docker compose -f docker-compose.yml -f 'D:\projetoIntegrador\docs\mitigacoes\bola\compose.bola.yaml' up -d --no-deps --force-recreate crapi-web
docker exec crapi-web openresty -t
```

O reinício recria apenas o proxy com os volumes e os templates atualizados. Para confirmar os arquivos montados e as entradas do filtro no OpenResty:

```powershell
docker exec crapi-web sh -c 'test -r /opt/crapi-coupon/coupon-access.lua && test -r /opt/crapi-coupon/coupon-rules.lua && grep -n coupon-access.lua /etc/nginx/conf.d/default.conf'
docker logs crapi-web 2>&1 | Select-String 'crapi_coupon_block'
```

O marcador `crapi_coupon_block` e o HTTP 403 sustentam a evidência de bloqueio na mesma rodada. O marcador inclui o ID da regra e a rota, com o corpo da requisição omitido. Para comprovar o efeito, registre o resultado de cada rota e uma operação legítima que tenha sido encaminhada.

## Validação no laboratório em 28/11/2026

O OpenResty devolveu HTTP 403 nas duas rotas protegidas. O Suricata registrou a requisição e a resposta, e o Wazuh exibiu os dois eventos do agente 001. A página de erro capturada no EVE identifica o servidor como OpenResty 1.27.1.2. Todos os horários abaixo estão em UTC−03. [Metadados das duas respostas do OpenResty](evidencias/2026-11-28-openresty-respostas.jsonl)

| Cenário | Resposta capturada no EVE | Registro no Wazuh | Flow ID | SID do Suricata | Intervalo EVE → Wazuh |
| --- | --- | --- | --- | --- | --- |
| NoSQL Injection, validação de cupom | 14:56:47.424523 · HTTP 403 | 14:56:49.261 | 2057460252873971 | 1000010 | 1,836 s |
| SQL Injection, aplicação de cupom | 15:00:40.353100 · HTTP 403 | 15:00:41.365 · regra 100133, nível 15 | 53071929093152 | 1000011 | 1,012 s |

Os intervalos comparam o horário do evento capturado com o horário exibido no Wazuh. O 403 já consta no evento de origem. O campo data.alert.action registra a atuação do IDS em modo passivo. A decisão de recusar a requisição aparece em data.http.status e na página de resposta do proxy.

### NoSQL Injection

A requisição à rota /community/api/v2/coupon/validate-coupon saiu da porta de origem 38352 e aparece com tx_id 0 no Suricata e no Wazuh. A captura mostra o SID de observação 1000010. O campo rule.id da classificação do Manager ficou fora das imagens dessa rodada. [Suricata](../../evidencias/injecao-cupons/2026-11-28-nosql-suricata.png) · [Evento no Wazuh](../../evidencias/injecao-cupons/2026-11-28-nosql-wazuh-evento.png) · [Resposta HTTP no Wazuh](../../evidencias/injecao-cupons/2026-11-28-nosql-wazuh-http403.png) · [Metadados do EVE](evidencias/2026-11-28-nosql-fluxo.jsonl)

### SQL Injection

A requisição à rota /workshop/api/shop/apply_coupon saiu da porta de origem 33186 e aparece com tx_id 0 nas duas fontes. O Wazuh classificou a transação bloqueada como SQL Injection Critical, regra 100133, nível 15. O documento de alerta tem ID 1795888841.879034. [Suricata](../../evidencias/injecao-cupons/2026-11-28-sql-suricata.png) · [Evento no Wazuh](../../evidencias/injecao-cupons/2026-11-28-sql-wazuh-evento.png) · [Resposta HTTP no Wazuh](../../evidencias/injecao-cupons/2026-11-28-sql-wazuh-http403.png) · [Regra 100133 no Wazuh](../../evidencias/injecao-cupons/2026-11-28-sql-wazuh-100133.png) · [Metadados do EVE](evidencias/2026-11-28-sql-fluxo.jsonl)

### Uso regular durante a validação

Às 14:58:56.237752, a validação de um cupom retornou HTTP 200 com a resposta da aplicação. Na mesma conexão, às 14:58:56.580776, a aplicação recebeu a tentativa de aplicar o cupom e retornou HTTP 400 com a mensagem de que ele já havia sido utilizado. Isso registra uma validação bem-sucedida e uma decisão de negócio após o encaminhamento. [Metadados do uso regular](evidencias/2026-11-28-cupons-uso-regular.jsonl)

## Atualizar as expressões

Se o XML de detecção mudar, regenere o arquivo Lua versionado e recrie o proxy. A partir da raiz do Projeto Integrador:

```powershell
& '.\docs\mitigacoes\sql\gerar-regras.ps1'
```

Na preparação, as seis expressões reproduziram a classificação esperada nos 83 cenários locais comparáveis ao tráfego da porta 8888. A validação de classificação foi executada com PCRE2 sobre o conjunto sintético já existente. As rodadas acima registram a validação ao vivo das duas rotas. [Resultados de referência](../../caderno-de-testes/regras/coupon-observation/injection-test-results.json) · [Fase de acesso do OpenResty](https://github.com/openresty/lua-nginx-module#access_by_lua_file)
