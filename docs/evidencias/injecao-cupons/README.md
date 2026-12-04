# Evidências — NoSQL Injection e SQL Injection em cupons

**SQL Injection · 28/11/2026.** A aplicação de cupom recebeu HTTP 403. O Manager classificou a mesma transação pela regra 100133, nível 15 (Critical). [Evento](2026-11-28-sql-wazuh-evento.png) · [Alerta 100133](2026-11-28-sql-wazuh-100133.png) · [Resposta HTTP](2026-11-28-sql-wazuh-http403.png)

**NoSQL Injection · 28/11/2026.** O painel mostra o evento da validação de cupom com a assinatura Suricata 1000010 e o HTTP 403 do proxy. O campo de classificação do Manager (rule.id) ficou fora das capturas disponíveis. [Evento no Wazuh](2026-11-28-nosql-wazuh-evento.png) · [Resposta HTTP](2026-11-28-nosql-wazuh-http403.png)


As cinco imagens originais acompanham a [ficha de teste de injeção em cupons](../../caderno-de-testes/INJECAO-CUPONS.md). A ordem dos nomes corresponde à sequência funcional fornecida pelo executor.

| Etapa | Arquivo | Observação |
| --- | --- | --- |
| 1 | [Validação de código arbitrário](2026-11-09-01-validacao-codigo-500.png) | validate-coupon, HTTP 500 |
| 2 | [Operador NoSQL](2026-11-09-02-nosql-cupom-200.png) | `$ne: null` no campo coupon_code, HTTP 200 e retorno de TRAC075 |
| 3 | [Código inexistente na aplicação](2026-11-09-03-aplicacao-codigo-inexistente.png) | apply_coupon, HTTP 400 e Coupon not found |
| 4 | [Cupom já utilizado](2026-11-09-04-cupom-ja-utilizado.png) | apply_coupon, HTTP 400 e bloqueio de novo resgate |
| 5 | [Consulta SQL](2026-11-09-05-sql-version.png) | apply_coupon, HTTP 400 com identificação do PostgreSQL 14.24 |

As capturas foram copiadas sem edição. O [registro estruturado](2026-11-09-sequencia-observada.json) transcreve os endpoints, os corpos das requisições e os resultados legíveis. Ele descreve a origem dos dados e as limitações de cada etapa.

Os cabeçalhos Date mostram horários GMT/UTC de tentativas distintas. A primeira aplicação bem-sucedida consta do relato do executor. As capturas demonstram a resposta de cupom já utilizado e a identificação da versão do banco.

As assinaturas de observação coletaram o corpo para as regras Wazuh. Em 23/11, os retestes manuais registraram a 100134 e a 100133. A rodada de 28/11 documenta a recusa do proxy. [Validação da contenção](../../mitigacoes/sql/README.md)


## Evidência posterior de coleta

[Print do Suricata em 12/11](2026-11-12-suricata-body-cupom.png): alerta de observação 1000011 com body de apply_coupon. Demonstra transporte do corpo; não é validação das classificações SQL/NoSQL no Wazuh.


## Validação automatizada posterior

[SQL-F01 — SQLmap em 17/11](../validacao/2026-11-17_SQL-F01/README.md): as capturas do Wazuh e a síntese do terminal documentam a execução e a regra personalizada 100133 / Critical. Não há nova evidência automatizada de NoSQL.
