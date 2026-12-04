# Índice do projeto

| O que você quer consultar? | Onde abrir |
| --- | --- |
| Entender o objetivo e o escopo | [Apresentação principal](../README.md) · [Cobertura dos cinco desafios](PLANO-DETECCAO-CRAPI.md) |
| Acompanhar a execução dos testes e as ferramentas utilizadas | [Caderno de testes](caderno-de-testes/README.md) · [Testes com ferramentas](validacao/TESTES-FERRAMENTAS.md) |
| Ver como o tráfego se transforma em alerta | [Arquitetura](laboratorio/ARQUITETURA.md) · [Coleta e normalização dos logs](laboratorio/COLETA.md) · [Regras de detecção](caderno-de-testes/regras/README.md) |
| Conferir indicadores de ataque, capturas e alertas | [Evidências por cenário](evidencias/README.md) · [Registros das rodadas de validação](evidencias/validacao/README.md) |
| **Ver as mitigações implementadas no laboratório** | [Quadro de controles e resultados](validacao/CORRECOES-MINIMAS.md) · [BOLA em veículos](mitigacoes/bola/README.md) · [DoS](mitigacoes/dos/README.md) · [NoSQL Injection](mitigacoes/sql/README.md#nosql-injection) · [SQL Injection](mitigacoes/sql/README.md#sql-injection) |
| Ver o ajuste de detecção para contas que compartilham um IP | [Evolução da regra de BOLA por credencial](validacao/CORRECOES-MINIMAS.md#ajustes-e-melhorias-de-detecção) |
| Consultar os alertas no painel operacional | [Threat Hunting e consultas salvas](laboratorio/COLETA.md#5-painel-operacional-e-consultas-salvas-no-wazuh) |
| Comparar os resultados antes e depois da defesa | [Painel de indicadores e relatório executivo](relatorios/EXECUTIVO.md#painel-executivo) · [Relatório técnico](relatorios/TECNICO.md) |
| Consultar as mitigações recomendadas para produção | [Recomendações por cenário com referências OWASP e NIST](relatorios/RECOMENDACOES-DE-MITIGACAO.md) |
| Instalar o laboratório pela primeira vez | [Instalação e configuração](laboratorio/INSTALACAO.md) |
| Iniciar o laboratório | [Guia de inicialização](laboratorio/INICIALIZACAO.md) |

## Testes, detecções e resultados por cenário

| Cenário | O que foi testado | Como foi detectado | Resultado documentado |
| --- | --- | --- | --- |
| BOLA em veículos | [Consulta de localização por UUID](caderno-de-testes/BOLA.md#bola-veiculos) | [Correlação por credencial](caderno-de-testes/regras/vehicle-token/vehicle-token-rules.xml) | [Bloqueio do token e linha do tempo](mitigacoes/bola/README.md) |
| BOLA em relatórios de mecânicos | [Enumeração de IDs](caderno-de-testes/BOLA.md#bola-relatorios) | [Correlator de relatórios](../scripts/crapi-report-correlator.ps1) · [Regras Wazuh](caderno-de-testes/regras/mechanicReportsDetection.xml) | [Alerta por token e instalação do bloqueio](mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026) |
| DoS no contato com o mecânico | [Repetição de pedidos de contato](caderno-de-testes/DOS.md) | [Regras de volume](caderno-de-testes/regras/contactMechanicDos.xml) | [Bloqueio por IP e tempo de resposta](mitigacoes/dos/README.md) |
| NoSQL Injection | [Validação de cupom](caderno-de-testes/INJECAO-CUPONS.md) | [Regras de inspeção dos cupons](caderno-de-testes/regras/coupon-observation/README.md) | [HTTP 403 na validação](evidencias/injecao-cupons/2026-11-28-nosql-wazuh-http403.png) |
| SQL Injection | [Aplicação de cupom](caderno-de-testes/INJECAO-CUPONS.md) | [Classificação do corpo da requisição](caderno-de-testes/regras/coupon-observation/couponObservation.xml) | [HTTP 403 na aplicação](evidencias/injecao-cupons/2026-11-28-sql-wazuh-http403.png) · [Alerta 100133](evidencias/injecao-cupons/2026-11-28-sql-wazuh-100133.png) |

## Arquitetura, configurações e validação

| Assunto | Documentos e arquivos |
| --- | --- |
| Ambiente e fluxo dos eventos | [Arquitetura do laboratório](laboratorio/ARQUITETURA.md) · [Coleta e normalização](laboratorio/COLETA.md) |
| Configuração e regras | [Docker, Suricata e agente Wazuh](laboratorio/configuracoes/README.md) · [Catálogo de regras](caderno-de-testes/regras/README.md) |
| Processamento dos IDs de relatórios | [Funcionamento do correlator](../scripts/README.md) · [Evento sequencial preservado](mitigacoes/bola/evidencias/2026-12-03-relatorios-correlacao.jsonl) |
| Validação técnica | [Testes com ferramentas](validacao/TESTES-FERRAMENTAS.md) · [Registros das rodadas de validação](evidencias/validacao/README.md) · [Controles implementados](validacao/CORRECOES-MINIMAS.md) |

## Entregas acadêmicas e histórico

- [Relatório da Unidade 2 em PDF](../Projeto-Integrador-Unidade-2.pdf) · [Relatório da Unidade 3 em PDF](../Projeto-Integrador-Unidade-3.pdf)
- [Plano de detecção registrado até 09/11/2026](historico/PLANO-DETECCAO-ATE-2026-11-09.md) · [Registro de encerramento](../ENCERRAMENTO.txt)
