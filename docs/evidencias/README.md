# Evidências do projeto

[Apresentação](../../README.md) · [Caderno de testes](../caderno-de-testes/README.md) · [Relatório técnico](../relatorios/TECNICO.md)

| Conjunto | Material | Documento que interpreta os resultados |
| --- | --- | --- |
| [Veículos](bola/) | Alerta 100103 por token e HTTP 403 de 28/11, com registros anteriores | [BOLA — veículos](../caderno-de-testes/BOLA.md#bola-veiculos) |
| [Relatórios](bola/relatorios/) | Correlação por token e alerta High 100112 de 03/12, com registros anteriores | [BOLA — relatórios](../caderno-de-testes/BOLA.md#bola-relatorios) |
| [DoS](dos/README.md) | Alerta High 100123 de 26/11 e medição da resposta no firewall | [DoS](../caderno-de-testes/DOS.md) |
| [Cupons](injecao-cupons/README.md) | Eventos Wazuh e respostas 403 de 28/11, incluindo o alerta SQL 100133 | [Injeções](../caderno-de-testes/INJECAO-CUPONS.md) |

## Procedência e leitura

As imagens existentes foram preservadas sem alteração nesta reorganização. JSONs transcritos não são exportações integrais do índice quando a própria procedência informa seleção de campos. O conteúdo cortado de screenshots não foi completado por suposição.

No DoS, a execução principal de 09/11 possui 42 eventos capturados e imagens com timestamps correspondentes. O relato anterior de 44 requisições pertence ao histórico de 05/11. Nos cupons, a ordem das imagens é funcional; os horários das tentativas não formam uma execução contínua.

Os [testes de injeção](../caderno-de-testes/regras/coupon-observation/injection-ruleset-test.jsonl) são sintéticos e ficam junto às regras, separados das evidências reais. O [manifesto SHA-256](dos/SHA256SUMS.txt) registra a integridade do conjunto DoS.

## Retestes com a defesa ativa

As evidências finais reúnem a contenção de DoS, o bloqueio por credencial em veículos e as recusas nas duas rotas de cupons. [DoS](../mitigacoes/dos/README.md) · [BOLA](../mitigacoes/bola/README.md) · [Cupons](../mitigacoes/sql/README.md)

Os registros de SQLmap, ffuf e Nuclei estão reunidos na [ficha de ferramentas](../validacao/TESTES-FERRAMENTAS.md). As capturas com cabeçalhos Authorization são originais de laboratório.
