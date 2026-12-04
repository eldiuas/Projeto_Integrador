# SQL-F01 — SQLmap e alerta SQL Critical

[ficha de teste e interpretação](../../../caderno-de-testes/INJECAO-CUPONS.md#sqlmap-2026-11-17) · [Índice de validação](../README.md)

**Data observada: 17/11/2026.** Duas capturas do Wazuh e uma síntese do terminal e do body fornecidos pelo executor. O terminal apresenta execução do SQLmap de 16:06:05 a 16:06:37; o evento de origem está em 16:06:37.257857−03:00 e o alerta aparece às 16:06:39.241 no dashboard.

| Arquivo | Conteúdo |
| --- | --- |
| [03 — alerta](03-wazuh-regra-critical.png) | Regra 100133, nível 15, origem e horários |
| [04 — metadados](04-wazuh-metadados.png) | Agente, destino e SID de observação |

Os [campos transcritos](campos-visiveis.json) representam a parte visível do documento Wazuh, que inclui o evento Suricata e um trecho do `full_log`.

O conjunto demonstra a classificação personalizada SQL Critical em tráfego automatizado. Não estende a validação a NoSQL ou às outras faixas SQL. O contador `firedtimes` não foi usado como total de detecções da execução.

Os três prints de terminal e body com comandos ou payloads completos ficaram guardados localmente. [Manifesto de origem](manifest.json) · [SHA-256 das imagens incluídas](SHA256SUMS.txt).
