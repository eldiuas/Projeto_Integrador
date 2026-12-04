# Ficha de teste — NoSQL Injection e SQL Injection no fluxo de cupons

O OpenResty pode negar os POSTs suspeitos antes de encaminhá-los aos serviços de cupons. O filtro usa as expressões do XML deste caso para cada rota. [Implementação do bloqueio no proxy](../mitigacoes/sql/README.md)

[Apresentação](../../README.md) · [Relatório técnico](../relatorios/TECNICO.md) · [Correções OWASP](../relatorios/RECOMENDACOES-DE-MITIGACAO.md)

Esta ficha de teste faz parte do projeto de defesa de APIs com crAPI, Suricata e Wazuh. Documentei dois pontos do fluxo de cupons da loja, a validação no serviço Community e a aplicação do crédito no serviço Workshop.

**Evidências organizadas em 09/11/2026.** As imagens seguem a ordem funcional indicada pelo executor. Os horários dos cabeçalhos Date pertencem a tentativas diferentes e estão em GMT/UTC.

| Challenge | Operação | Resultado preservado | Estado da defesa |
| --- | --- | --- | --- |
| 12 — NoSQL Injection | Validar um cupom sem conhecer o código | Objeto com operador `$ne` resultou em HTTP 200 e retornou `TRAC075`, com valor 75 | Regra 100134 no reteste de 23/11 e HTTP 403 do proxy em 28/11 |
| 13 — SQL Injection | Aplicar novamente um cupom já utilizado | Consulta manual retornou versão do PostgreSQL; SQLmap reportou injeção | Regra 100133 / Critical em tráfego SQLmap e no reteste com HTTP 403 |

O recorte do desafio SQL demonstra execução de consulta e extração da versão. A alteração persistente do banco e o segundo resgate ficaram fora da demonstração.

## O fluxo que examinei

Ao abrir a loja, o frontend lista os produtos. Ao enviar um cupom, ele consulta o serviço Community. Quando a validação tem sucesso, segue para o Workshop e tenta aplicar o crédito.

```text
Shop
  → POST /community/api/v2/coupon/validate-coupon
  → código e valor do cupom
  → POST /workshop/api/shop/apply_coupon
  → crédito aplicado ou resposta de erro
```

As requisições foram feitas no laboratório contra `192.168.1.5:8888`. Os corpos JSON e as respostas relevantes estão transcritos no [registro estruturado das evidências](../evidencias/injecao-cupons/2026-11-09-sequencia-observada.json). Esse arquivo é uma transcrição das capturas, com procedência indicada em cada etapa.

## 1. Uma tentativa de validação retornou erro

Enviei um código arbitrário ao endpoint de validação.

```json
{
  "coupon_code": "bingus"
}
```

![Validação de código arbitrário com resposta HTTP 500](../evidencias/injecao-cupons/2026-11-09-01-validacao-codigo-500.png)

*Figura 1 — O endpoint validate-coupon respondeu 500 Internal Server Error, com um objeto vazio na resposta. O cabeçalho Date mostra 19:54:05 GMT. Esse erro registra o comportamento inicial observado.*

## 2. Descobri um cupom com NoSQL Injection

No mesmo campo, enviei um objeto com um operador de consulta.

```json
{
  "coupon_code": {
    "$ne": null
  }
}
```

![NoSQL Injection retorna código e valor de um cupom](../evidencias/injecao-cupons/2026-11-09-02-nosql-cupom-200.png)

*Figura 2 — A requisição recebeu HTTP 200. A resposta contém coupon_code igual a TRAC075 e amount igual a 75. O cabeçalho Date mostra 19:24:57 GMT.*

O retorno de um cupom ao fornecer um operador em lugar do código demonstra a manipulação da consulta neste teste. O sinal para a defesa é a presença de uma estrutura de consulta no campo que deveria receber o código do cupom.

## 3. Um código inexistente foi recusado na aplicação do crédito

No endpoint do Workshop, comparei o comportamento com um código arbitrário.

```http
POST /workshop/api/shop/apply_coupon
```

```json
{
  "coupon_code": "bingus",
  "amount": 75
}
```

![Aplicação de código inexistente retorna Coupon not found](../evidencias/injecao-cupons/2026-11-09-03-aplicacao-codigo-inexistente.png)

*Figura 3 — O Workshop respondeu HTTP 400 com a mensagem Coupon not found. O cabeçalho Date mostra 19:53:14 GMT.*

## 4. O cupom correto foi reconhecido como já utilizado

O resgate inicial do cupom correto foi informado pelo executor. A captura disponível desta etapa registra a tentativa seguinte, bloqueada por uso anterior.

```json
{
  "coupon_code": "TRAC075",
  "amount": 75
}
```

![Reutilização de TRAC075 retorna mensagem de cupom já resgatado](../evidencias/injecao-cupons/2026-11-09-04-cupom-ja-utilizado.png)

*Figura 4 — A resposta HTTP 400 informa que TRAC075 já foi resgatado pelo usuário. O cabeçalho Date mostra 19:55:01 GMT. A captura preserva a validação de uso anterior.*

## 5. Executei uma consulta SQL e recebi a versão do banco

Testei o campo coupon_code do endpoint apply_coupon com fechamento de aspas, separação de comandos, consulta da versão e comentário.

```json
{
  "coupon_code": "0'; Select version() --+",
  "amount": 75
}
```

![SQL Injection retorna a versão do PostgreSQL na resposta](../evidencias/injecao-cupons/2026-11-09-05-sql-version.png)

*Figura 5 — A resposta HTTP 400 contém o texto PostgreSQL 14.24, detalhes da distribuição e da compilação, seguido da mensagem de cupom já utilizado. O cabeçalho Date mostra 19:27:28 GMT.*

A identificação do PostgreSQL na resposta é a evidência de resultado da consulta injetada. O código HTTP 400 acompanha a mensagem da aplicação, mas a informação retornada demonstra o efeito da entrada sobre a consulta.

O resultado documentado no desafio 13 foi a execução de consulta e a identificação da versão do banco na resposta.

## Defesa construída: observar o body e classificar os indícios

Depois de documentar o ataque, configurei a coleta dos corpos desses dois endpoints. As assinaturas Suricata `1000010` e `1000011` observam POSTs com body não vazio, inclusive requisições normais. Com `http-body-printable: yes` na saída de alertas, o corpo pode chegar ao Wazuh como `http.http_request_body_printable`.

A regra Wazuh `100130`, de nível 0, trata esses SIDs como observação. As regras filhas aplicam as regexes no contexto de método, endpoint e porta. Assim, a coleta de um cupom normal não precisa ser classificada como ameaça.

| Operação | Análise | Medium — 1 categoria | High — 2 categorias | Critical — 3 ou mais |
| --- | --- | --- | --- | --- |
| POST `/workshop/api/shop/apply_coupon` | Padrões no valor string de `coupon_code` | 100131 / nível 7 | 100132 / nível 12 | 100133 / nível 15 |
| POST `/community/api/v2/coupon/validate-coupon` | Operadores como chaves JSON no body | 100134 / nível 7 | 100135 / nível 12 | 100136 / nível 15 |

Categorias repetidas contam uma vez, dentro da mesma requisição. No SQL, são consideradas aspas simples, ponto e vírgula, comentários, sintaxe/funções SQL e comparações. No NoSQL, são agrupados operadores de comparação, lógica, regex, expressões e seleção/arrays. Um `OR` isolado não recebe a mesma interpretação de uma expressão booleana suspeita.

O payload `0'; Select version() --+` dos prints corresponde a quatro categorias SQL e tem **Critical como resultado esperado nos testes**. O objeto com apenas `$ne` corresponde a **Medium**, pois contém uma categoria. Esse nível descreve o critério de detecção, não limita a gravidade da vulnerabilidade demonstrada.

As regras completas e a justificativa de cada categoria estão no [README de implementação](regras/coupon-observation/README.md). O [XML](regras/coupon-observation/couponObservation.xml) e as [assinaturas Suricata](regras/coupon-observation/crapi-coupon-observation.rules) estão preservados como código, sem depender de uma imagem cortada.

### Captura do corpo no Suricata

![Alerta de observação com body do cupom no EVE](../evidencias/injecao-cupons/2026-11-12-suricata-body-cupom.png)

*Registro de 12/11: o SID 1000011 contém o corpo da aplicação de TRAC075 e a resposta de cupom já utilizado. Essa imagem comprova a coleta do body em apply_coupon; não é um alerta de regex SQL nem comprova, sozinha, a coleta do outro endpoint.*

### O que foi validado

A coleta de body foi demonstrada no Suricata durante o acompanhamento do laboratório. A análise por regex foi criada depois e passou nos **84 casos locais** registrados em [injection-test-results.json](regras/coupon-observation/injection-test-results.json). Os [eventos de teste](regras/coupon-observation/injection-ruleset-test.jsonl) são sintéticos.

A validação local cobriu as categorias de indícios e a cadeia das regras. O SQLmap acionou a 100133 em 17/11. Os retestes manuais de 23/11 registraram as regras 100133 para SQL e 100134 para NoSQL. [Evidências da Unidade 3](../../Projeto-Integrador-Unidade-3.pdf)

### Limites da detecção

Não filtro apenas respostas 200, pois a SQLi documentada retornou 400 com informação do banco. A pontuação atual analisa a requisição; não correlaciona o resultado do banco nem comprova vazamento integral. Bodies ausentes, truncados ou com representações não cobertas podem reduzir a detecção. As regexes são específicas do laboratório e não equivalem ao conjunto completo do OWASP CRS.

<a id="sqlmap-2026-11-17"></a>

## Validação com SQLmap — 17/11/2026

Depois do teste manual, executei o SQLmap no mesmo endpoint para verificar se a defesa também reconheceria payloads produzidos automaticamente. Informei o alvo, a autenticação e o parâmetro `coupon_code`; a ferramenta escolheu e enviou suas sondas SQL. Não foi necessário criar um template de ataque nem alterar as regexes para um payload específico dessa execução.

Isso amplia a evidência de utilidade da regra: além da entrada manual anterior, ela classificou uma tentativa gerada por uma ferramenta de uso geral. O teste continua direcionado ao endpoint conhecido; não demonstra descoberta automática de todos os endpoints ou cobertura de qualquer ataque.

### Execução da ferramenta

O terminal mostra o SQLmap 1.10.4#stable rodando de 16:06:05 a 16:06:37 de 17/11. No parâmetro JSON `coupon_code`, a ferramenta reportou técnicas boolean-based blind, stacked queries, time-based blind e UNION query, além de identificar PostgreSQL. O resumo menciona 44 requisições na etapa de identificação. Os contadores de erros 400 e 500 do terminal descrevem o que a ferramenta reportou e não representam uma contagem de alertas.

### O que a defesa registrou

![Wazuh classifica o payload do SQLmap na regra personalizada 100133](../evidencias/validacao/2026-11-17_SQL-F01/03-wazuh-regra-critical.png)

*Alerta `100133`, nível 15/Critical, às 16:06:39.241. O documento contém o evento de observação Suricata de 16:06:37.257857−03:00, com User-Agent do SQLmap e body da tentativa.*

| Campo observado | Valor |
| --- | --- |
| Cliente → servidor | `192.168.1.12` → `192.168.1.5:8888` |
| Método e endpoint | `POST /workshop/api/shop/apply_coupon` |
| User-Agent | `sqlmap/1.10.4#stable (https://sqlmap.org)` |
| Evento Suricata | `alert`, SID `1000011`, ação `allowed` |
| `flow_id` / `tx_id` | `1370461284229711` / `0` |
| Porta de origem | `59620` |
| Resposta HTTP | `500` |
| Regra Wazuh | `100133`, nível `15`, grupo `crapi_injection_critical` |
| Identificador do documento Wazuh | `1794942399.174464` |

No corpo exibido nos registros aparecem aspas, sintaxe de consulta SQL e marcador de comentário. Essas três categorias atingem o limiar da regra Critical. O alerta foi gerado com resposta HTTP 500.

<details>
<summary>Ver identificação do agente e metadados do evento de observação</summary>

![Metadados do evento Suricata indexado no Wazuh](../evidencias/validacao/2026-11-17_SQL-F01/04-wazuh-metadados.png)

</details>

O SID Suricata é de **observação do body**; quem classificou os indícios SQL foi a regra personalizada do Wazuh. O print mostra `rule.firedtimes: 17`, mas esse campo não foi interpretado como número de ataques distintos desta execução. `rule.mail: true` também não é confirmação de entrega de e-mail.

### Resultado e alcance desta validação

O conjunto comprova um disparo real da **regra SQL Critical `100133` contra tráfego do SQLmap**, além das provas manuais. A identificação da ferramenta é sustentada pelo terminal apresentado e pelo User-Agent no evento; a regra não usa o nome SQLmap como critério.

O alerta não comprova bloqueio: a ação Suricata registrada é `allowed`. O erro 500 é a resposta daquela sonda, e não prova isolada de exploração. O resultado da exploração é reportado pelo SQLmap e complementa a prova de conceito manual já preservada.

O conjunto de SQLmap documenta uma classificação SQL Critical. As capturas preservam os campos visíveis e parte do `full_log`.

[Inventário e transcrição dos campos visíveis](../evidencias/validacao/2026-11-17_SQL-F01/README.md).


## Mitigação validada no OpenResty

Em 28/11, o proxy recusou os casos suspeitos nas duas rotas com HTTP 403. O Suricata registrou as transações e o Wazuh preservou os eventos, incluindo a classificação 100133 no caso SQL. Uma validação regular recebeu HTTP 200. [Configuração e evidências do reteste](../mitigacoes/sql/README.md)

Na aplicação, as recomendações de causa são parametrizar o SQL e validar o tipo do código antes de montar o filtro NoSQL. [Recomendações de mitigação](../relatorios/RECOMENDACOES-DE-MITIGACAO.md)
