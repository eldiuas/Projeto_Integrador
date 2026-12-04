# Cupons: SQLi e NoSQLi no Wazuh

Atualizado em 17/11/2026. A coleta usa os SIDs Suricata 1000010/1000011 e o campo `http.http_request_body_printable`. A análise é feita em XML nativo do Wazuh. Nenhum correlator ou script adicional precisa ficar rodando.

## Aplicar no Manager

Substituir TODO o conteúdo do arquivo `crapi_SQLi.xml` existente no painel pelo conteúdo de [couponObservation.xml](couponObservation.xml). A regra 100130 já está incluída, agora com nível 0. Não instalar duas cópias dela. Conferir no Manager se os IDs 100131–100136 estão livres; não houve colisões nas cópias locais. Salvar e reiniciar o Wazuh Manager.

Destino no servidor: `/var/ossec/etc/rules/crapi_SQLi.xml`. O arquivo não foi instalado automaticamente na AWS. O executor apresentou em 17/11 um alerta real da regra 100133, confirmando essa classificação no Manager utilizado. O agente e o Suricata não precisam mudar nesta etapa.

## Classificação por requisição

Cada categoria distinta vale um indício. Repetições da mesma categoria não somam. Os limiares são uma decisão do laboratório, não uma escala prescrita pela OWASP.

| Indícios | SQLi | NoSQLi | Nível |
| --- | --- | --- | --- |
| Nenhum | 100130 | 100130 | 0 |
| 1 — Medium | 100131 | 100134 | 7 |
| 2 — High | 100132 | 100135 | 12 |
| 3 ou mais — Critical | 100133 | 100136 | 15 |

High é filha de Medium e Critical é filha de High. A classificação sobe na mesma requisição usando `if_sid`, sem frequência temporal. As regexes usam subrotinas PCRE2 para testar combinações de categorias distintas.

### SQLi: POST /workshop/api/shop/apply_coupon

A busca é limitada ao valor string de `coupon_code` no body:

1. Aspa simples, incluindo a representação JSON literal `\u0027`.
2. Ponto e vírgula, incluindo `\u003b`.
3. Comentário SQL: `--`, `/*`, `*/`.
4. Sintaxe SQL ou função de banco: SELECT, UNION SELECT, INSERT INTO, UPDATE ... SET, DELETE FROM, DROP TABLE/DATABASE, version(), pg_sleep(), sleep(), benchmark(), current_database(), database(), user(). Palavras e funções desta categoria contam juntas como um indício.
5. Comparação numérica, como `1=1`, ou OR/AND com comparação entre strings. OR sozinho e a palavra PROMO-ORIGINAL não contam. A comparação não precisa ser verdadeira para indicar uma sonda.

O payload do print `0'; Select version() --+` tem quatro categorias e corresponde a **100133 / Critical**. Sete aspas simples sem outro padrão continuam sendo **Medium**.

### NoSQLi: POST /community/api/v2/coupon/validate-coupon

A busca identifica operadores como chaves JSON no body:

1. Comparação: `$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`.
2. Lógica: `$or`, `$and`, `$nor`, `$not`.
3. Expressão regular: `$regex`.
4. Expressões/JavaScript: `$where`, `$expr`, `$function`, `$accumulator`.
5. Seleção/arrays: `$in`, `$nin`, `$exists`, `$type`, `$all`, `$elemMatch`, `$size`, `$mod`.

Operadores no objeto coupon_code ou em outras posições do body podem indicar manipulação da consulta neste endpoint. O valor string simples "$ne" não corresponde a uma chave de operador.

O payload do print `{"coupon_code":{"$ne":null}}` corresponde a **100134 / Medium**. `$ne` mais `$gt` continuam na mesma categoria. `$ne` mais `$regex` são High; acrescentar `$or` resulta em Critical.

## Testes

- XML parseado e regexes extraídas do próprio XML, compiladas e executadas com PCRE2 10.48.
- 84 casos locais aprovados: todas as combinações das categorias SQL/NoSQL, os payloads dos prints, cupons normais, repetições, escopo de método/URL/porta, escape de aspas e JSON multilinha.
- [Resultados e IDs esperados](injection-test-results.json).
- [Eventos sintéticos para Ruleset Test](injection-ruleset-test.jsonl): um evento por linha, na ordem dos resultados. Não são evidências de ataques reais.
- O teste local cobre as condições PCRE2 e a cadeia de regras. O SQLmap acionou a 100133 em 17/11. As regras 100133 e 100134 foram registradas nos retestes manuais de 23/11. [Relatório da Unidade 3](../../../../Projeto-Integrador-Unidade-3.pdf) · [Validação com filtro ativo](../../../mitigacoes/sql/README.md)

No Discover, filtrar `rule.groups: crapi_injection`. O body aparece como `data.http.http_request_body_printable`. Dentro do XML, o nome não leva `data.`.

## Limites

Critical representa a combinação de indícios escolhida, não comprovação de exploração ou vazamento do banco. Não filtramos por status HTTP: a SQLi do print retornou 400 com a versão do PostgreSQL.

Estas regexes foram escritas para o laboratório, com referência nas categorias OWASP; não importam o CRS nem suas normalizações. Não são um parser JSON/SQL e não cobrem todas as codificações, Unicode, comentários intercalados ou outras evasões. Bodies incompletos ou maiores que os limites de captura podem reduzir a detecção. O body de resposta não entra nesta pontuação.

## Referências

- [OWASP WSTG — SQL Injection](https://wstg.owasp.org/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection/).
- [OWASP CRS — família SQLi 942](https://github.com/coreruleset/coreruleset/blob/v4.20.0/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf).
- [OWASP — NoSQL Security](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html).
- [Wazuh — sintaxe de regras](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html).
