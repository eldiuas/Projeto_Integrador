# Coleta: do evento de rede ao alerta

[Apresentação](../../README.md) · [Arquitetura](ARQUITETURA.md) · [Inicialização](INICIALIZACAO.md)

Este documento consolida o desenho utilizado nas fichas de teste e os arquivos necessários. Ele não substitui a conferência dos serviços e das regras carregadas no Manager.

## 1. Três entradas no agente

O agente Wazuh instalado no Windows lê EVE e os JSONL de relatórios e veículos. Os blocos ficam dentro de `<ossec_config>`.

```xml
<localfile>
  <log_format>json</log_format>
  <location>D:\suricata\log\eve.json</location>
</localfile>

<localfile>
  <log_format>json</log_format>
  <location>D:\projetoIntegrador\logs\crapi-report-correlations.jsonl</location>
</localfile>

<localfile>
  <log_format>json</log_format>
  <location>D:\suricata\log\crapi-vehicle-token.jsonl</location>
</localfile>
```

Após alterar o arquivo, reinicie o agente. O script deve ter criado sua saída antes da leitura. Não é necessário usar o correlator para a detecção de DoS ou de injeção. O [guia de inicialização](INICIALIZACAO.md) contém a ordem e os comandos.

O recorte de coleta do projeto prioriza esses arquivos. A alteração dos blocos `localfile` não equivale a desativar os módulos próprios do agente, como FIM, SCA e inventário. Não foi implementada uma coleta adicional de logs internos do crAPI para identificar o proprietário dos objetos.

## 2. EVE e corpos dos cupons

As regras de DoS usam os eventos HTTP do EVE. A detecção final de veículos usa a saída JSONL do Lua, com hash do token e UUID. Os eventos de fluxo descrevem a conexão.

Para cupons, o arquivo [crapi-coupon-observation.rules](../caderno-de-testes/regras/coupon-observation/crapi-coupon-observation.rules) contém duas assinaturas de observação:

| SID | POST observado | Finalidade |
| --- | --- | --- |
| 1000010 | `/community/api/v2/coupon/validate-coupon` | Levar o body da validação à análise NoSQL |
| 1000011 | `/workshop/api/shop/apply_coupon` | Levar o body da aplicação à análise SQL |

Elas selecionam requisições com corpo não vazio para o destino definido em `$HOME_NET`, na porta 8888. Disparam também para um cupom legítimo: o SID, sozinho, não significa ataque.

No `suricata.yaml`, a opção `http-body-printable: yes` foi habilitada no item `alert` da saída `eve-log`. O arquivo de assinaturas foi acrescentado à lista `rule-files`, preservando as entradas existentes. A opção de body vale para alertas HTTP em geral; o recorte dos cupons é feito pelas assinaturas. O campo usado na regra Wazuh é `http.http_request_body_printable`, exibido como `data.http.http_request_body_printable` no dashboard. A exportação está sujeita aos limites de captura/inspeção. [Referência EVE](https://docs.suricata.io/en/suricata-8.0.7/output/eve/eve-json-output.html).

## 3. Classificação no Wazuh

| Caminho | Regra de entrada | Classificação do projeto |
| --- | --- | --- |
| EVE HTTP | 86602 | DoS 100120–100123. A versão histórica dos veículos usava 100100–100101. |
| JSONL do Lua | Decoder JSON e 100102 | BOLA em veículos 100103 |
| JSONL do correlator | Decoder JSON e 100110 | Relatórios 100111–100112 |
| EVE alert dos SIDs de observação | 86601 e 100130 | SQL 100131–100133; NoSQL 100134–100136 |

A `100130` usa nível 0 para que a observação normal não seja tratada como ameaça. As filhas classificam os padrões suspeitos na mesma requisição. A supressão se limita aos SIDs de observação, sem silenciar todos os alertas Suricata.

**Coletar não significa aparecer no índice de alertas.** Uma observação sem indícios pode ser confirmada no EVE. Para consultar eventos que não geram alertas no dashboard, seria necessário configurar arquivamento e indexação de archives; isso não está documentado como implantado neste projeto. [Arquivamento no Wazuh](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html).

## 4. Conferência em três pontos

1. No Windows, confirme a requisição no EVE, incluindo método, URL, horário e body quando aplicável.
2. Confira a conexão do agente e a leitura do arquivo em `ossec.log`.
3. No Manager, confira a regra esperada e compare o evento de origem. O ensaio com filtro ativo registrou 403 no EVE para as duas rotas de cupons e a 100133 para o caso SQL. [Evidências dos cupons](../mitigacoes/sql/README.md)

```powershell
Get-Content -Path "D:\suricata\log\eve.json" -Tail 50 -Wait
```

Os artefatos e seu estado estão no [catálogo de regras](../caderno-de-testes/regras/README.md). Preserve horários, `flow_id` e `tx_id` disponíveis ao comparar o mesmo evento. Um status HTTP 400 não exclui exploração, como demonstra a ficha de teste de SQL Injection.

## 5. Painel operacional e consultas salvas no Wazuh

A visão operacional do projeto usa o **dashboard nativo do Threat Hunting** no Wazuh. A configuração do projeto consiste em **cinco consultas salvas (Saved Queries)** que selecionam os alertas do crAPI por ID de regra. A consulta de BOLA inclui os casos de veículos e de relatórios de mecânicos.

Na aba **Dashboard** do Threat Hunting, selecione uma consulta no menu **Saved Queries** e ajuste o período. O painel atualiza os totais e o gráfico de evolução dos alertas. A aba **Events** permite conferir os alertas individuais. As expressões abaixo também podem ser copiadas para a barra DQL de **Discover** com o índice `wazuh-alerts-*`. [Sintaxe de busca do OpenSearch Dashboards](https://docs.opensearch.org/latest/dashboards/dql/)

| Consulta salva | Expressão DQL | Alertas exibidos |
| --- | --- | --- |
| crAPI — Todos os cenários | `rule.id: ("100103" OR "100111" OR "100112" OR "100121" OR "100122" OR "100123" OR "100131" OR "100132" OR "100133" OR "100134" OR "100135" OR "100136")` | Visão geral das cinco operações monitoradas |
| crAPI — BOLA | `rule.id: ("100103" OR "100111" OR "100112")` | Localização de veículos por credencial (100103), IDs distintos de relatórios (100111) e sequência de IDs (100112) |
| crAPI — DoS | `rule.id: ("100121" OR "100122" OR "100123")` | Alertas de contato com o mecânico nos limiares de 10, 20 e 40 requisições |
| crAPI — NoSQL Injection | `rule.id: ("100134" OR "100135" OR "100136")` | Classificações de NoSQL Injection na validação de cupom |
| crAPI — SQL Injection | `rule.id: ("100131" OR "100132" OR "100133")` | Classificações de SQL Injection na aplicação de cupom |

Para conferir uma regra isolada, use `rule.id: "100112"` para a enumeração sequencial ou `rule.id: "100123"` para o limiar que aciona a contenção de DoS. O campo `rule.id` identifica a regra do Wazuh. As assinaturas do Suricata têm seus próprios IDs no campo `data.alert.signature_id`. [Catálogo de regras](../caderno-de-testes/regras/README.md)

### Evidências do painel

Na captura da visão geral, com o período ajustado para **Last 1 month**, o painel mostra **333 alertas** das regras selecionadas. Desses, **219 têm nível 12 ou superior**. Os cartões contabilizam alertas indexados para o filtro e o período selecionados. A instalação de bloqueios e as respostas HTTP são verificadas nos registros de cada ensaio. [Captura do painel operacional](../evidencias/wazuh/threat-hunting-todos-os-cenarios.png) · [Captura das cinco consultas salvas](../evidencias/wazuh/threat-hunting-consultas-salvas.png)
