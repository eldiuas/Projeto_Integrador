# Catálogo de regras e análise auxiliar

[Caderno de testes](../README.md) · [Relatório técnico](../../relatorios/TECNICO.md) · [Coleta](../../laboratorio/COLETA.md)

| Caso | Artefato | Papel | Estado documentado |
| --- | --- | --- | --- |
| Veículos | [XML do Manager](vehicle-token/vehicle-token-rules.xml) · [Lua de coleta](vehicle-token/vehicle-token.lua) | Wazuh 100102–100103 sobre o JSONL com hash e UUID | Alerta e contenção por credencial demonstrados em 28/11 |
| Relatórios | [mechanicReportsDetection.xml](mechanicReportsDetection.xml) | Wazuh 100110–100112 interpreta o evento derivado | Sequência validada em tráfego real |
| Relatórios | [crapi-report-correlator.ps1](../../../scripts/crapi-report-correlator.ps1) | Extrai IDs e mantém a janela de contagem | Necessário durante a captura de novos testes de relatórios |
| DoS | [contactMechanicDos.xml](contactMechanicDos.xml) | Wazuh 100120–100123 sobre HTTP do EVE | Versão correspondente aos prints; Low pode repetir após Medium |
| Cupons | [crapi-coupon-observation.rules](coupon-observation/crapi-coupon-observation.rules) | SIDs 1000010/1000011 exportam bodies de observação | Coleta preparada; SID isolado não indica ameaça |
| Cupons | [couponObservation.xml](coupon-observation/couponObservation.xml) | Wazuh 100130–100136, observação e classificação | Testes locais das categorias, alertas 100133 e 100134 nos retestes manuais e evidências com o filtro ativo |

A correlação atual agrupa consultas pelo hash do token, destino e porta. Na janela de 60 segundos, cinco IDs distintos geram o alerta 100111 (nível 7, Medium). Cinco IDs consecutivos em incrementos de um geram o alerta 100112 (nível 12, High). Duas credenciais no mesmo IP ficam em grupos separados, e a sequência ordenada recebe maior prioridade de investigação. O alerta de 17/11 registra o nível 7 da regra 100112. A Unidade 3 documenta o nível 8 em 23/11.

Os arquivos XML devem ser instalados no Wazuh Manager sem duplicar IDs. As assinaturas `.rules` pertencem ao Suricata e são carregadas pelo YAML. As etapas específicas de cupons estão no [README das regras](coupon-observation/README.md).

## Testes disponíveis

- [Eventos sintéticos de injeção](coupon-observation/injection-ruleset-test.jsonl) e [resultados esperados/verificados localmente](coupon-observation/injection-test-results.json).
- [Procedimento e limites dos testes PCRE2](coupon-observation/README.md).
- [Evidências reais de cada ficha de teste](../../evidencias/README.md).

Dados sintéticos não são registros de exploração. A existência do XML no repositório também não comprova que a mesma versão esteja carregada na AWS.
