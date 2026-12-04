# Evidências — contact mechanic / DoS de aplicação

**Reteste de 26/11/2026.** O Wazuh registrou a regra 100123, nível 12 (High), ao atingir o limiar de 40 POSTs em 60 s. Na rodada da tarde, o agente instalou a regra de firewall 726,6 ms após o alerta. [Evento no Wazuh](2026-11-26-wazuh-evento.png) · [ID e nível da regra disparada](2026-11-26-wazuh-100123.png) · [Tempo de resposta](2026-11-26-tempo-resposta.png)


Esta pasta acompanha a [ficha de teste de DoS](../../caderno-de-testes/DOS.md). As evidências principais correspondem à execução de 09/11/2026, com captura do Suricata e documentos Wazuh associados pelos eventos originais.

## Imagens da execução de 09/11/2026

As quatro imagens novas foram copiadas integralmente dos anexos fornecidos.

| Arquivo | Conteúdo |
| --- | --- |
| [Suricata](2026-11-09-suricata-contact-mechanic.png) | Três eventos HTTP, incluindo o mesmo evento do alerta High às 15:36:11.381009 |
| [Wazuh Medium](2026-11-09-wazuh-medium-100122.png) | Documento 1794249361.362072, regra 100122, nível 7 |
| [Wazuh Low](2026-11-09-wazuh-low-100121.png) | Documento 1794249365.371548, regra 100121, nível 3, firedtimes 3 |
| [Wazuh High](2026-11-09-wazuh-high-100123.png) | Documento 1794249374.379610, regra 100123, nível 12 |

## Registros e associação entre fontes

- [Eventos HTTP da nova execução](2026-11-09-teste-posts-http.jsonl) — 42 linhas integrais do EVE, filtradas entre 15:35:00 inclusive e 15:37:00 exclusive de 09/11/2026, por origem 192.168.1.12, destino 192.168.1.5:8888, método POST e caminho exato /workshop/api/merchant/contact_mechanic.
- [Resumo da contagem](2026-11-09-resumo-http.json) — extremos de captura, duração, contagem de pares flow_id/tx_id únicos e status das respostas.
- [Eventos do print do Suricata](2026-11-09-suricata-print-http.jsonl) — três linhas originais conferidas com os timestamps e os flow_id visíveis na imagem.
- [Dados visíveis do Wazuh](2026-11-09-wazuh-dados-visiveis.json) — transcrição dos campos legíveis das novas capturas, com full_log conferido na linha original do EVE. Metadados de procedência ficam separados dos campos do alerta.
- [HTTP do Medium](2026-11-09-153558-suricata-http.json), [HTTP do Low](2026-11-09-153604-suricata-http.json) e [HTTP do High](2026-11-09-153611-suricata-http.json) — eventos que aparecem nos full_log correspondentes.
- [XML completo da ficha de teste](../../caderno-de-testes/regras/contactMechanicDos.xml) — regras 100120–100123 de correlação HTTP no Wazuh.
- [Integridade dos arquivos](SHA256SUMS.txt) — hashes SHA-256 dos arquivos desta pasta.

O primeiro evento do print do Suricata e o full_log do High têm timestamp 2026-11-09T15:36:11.381009-0300, flow_id 945237156334159 e porta de origem 32830. O horário externo de geração desse alerta é 15:36:14.749, documento 1794249374.379610.

As capturas do Wazuh e os campos legíveis foram preservados. O campo `previous_output` aparece parcialmente no conjunto.

## Registros anteriores

Os arquivos com prefixo 2026-11-05 correspondem à execução anterior e ao reconhecimento do endpoint. Permanecem como histórico. Os resultados e as imagens principais da ficha de teste apontam para o conjunto de 09/11/2026.

Os horários apresentados usam UTC−03:00. As linhas originais mantêm a grafia de origem, inclusive o fuso -0300.
