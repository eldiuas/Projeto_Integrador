# FFUF-F01 — enumeração de relatórios e alerta Medium

[ficha de teste e interpretação](../../../caderno-de-testes/BOLA.md#ffuf-2026-11-17) · [Índice de validação](../README.md)

**Data dos eventos: 17/11/2026.** Quatro capturas de Suricata e Wazuh e uma síntese do terminal fornecido pelo executor.

| Arquivo | Conteúdo |
| --- | --- |
| [02 — Suricata](02-suricata-relatorios.png) | Consultas com User-Agent ffuf às 16:18 |
| [03 — recorte](03-suricata-recorte.png) | Parte sobreposta do mesmo tráfego |
| [04 — correlação](04-wazuh-correlacao.png) | Janela 16:21:00–16:21:02 e sequência de cinco IDs |
| [05 — alerta](05-wazuh-regra-medium.png) | Regra 100112, nível 7/Medium, às 16:21:05.412 |

**Procedência temporal.** O Suricata registrou tráfego de ffuf às 16:18. A sequência do alerta pertence à janela de 16:21. A atribuição do alerta à ferramenta consta do relato do executor. Todos os horários estão em UTC−03.

Os [campos transcritos](campos-visiveis.json) representam os trechos visíveis das capturas.

O print original do terminal ficou guardado localmente porque exibe o bearer token. A síntese registra o resultado visível da ferramenta.

[Manifesto de origem](manifest.json) · [SHA-256 das imagens](SHA256SUMS.txt).
