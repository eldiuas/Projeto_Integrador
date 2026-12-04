# Testes com ferramentas no laboratório

| Ferramenta | Resultado e procedência |
| --- | --- |
| SQLmap | O Wazuh classificou uma sonda de SQLi como Critical pela regra 100133. [Capturas e campos transcritos](../evidencias/validacao/2026-11-17_SQL-F01/README.md) |
| ffuf | O Suricata registrou consultas a relatórios com IDs diferentes. Em 17/11, as capturas do tráfego das 16h18 e do alerta das 16h21 cobrem janelas distintas. A ficha B-03 da Unidade 3 registra uma execução posterior. [Capturas de 17/11](../evidencias/validacao/2026-11-17_FFUF-F01/README.md) · [Unidade 3](../../Projeto-Integrador-Unidade-3.pdf) |
| Nuclei | Durante a varredura, o Wazuh registrou saturação da fila do agente. A ocorrência descreve o comportamento da coleta sob carga. [Unidade 3, p. 10](../../Projeto-Integrador-Unidade-3.pdf) |

O [caderno de testes](../caderno-de-testes/README.md) reúne as requisições manuais e as respostas. O [registro dos controles](CORRECOES-MINIMAS.md) reúne os ensaios com a defesa ativa.
