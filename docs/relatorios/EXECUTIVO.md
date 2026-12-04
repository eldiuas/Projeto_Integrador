# Relatório executivo de segurança das APIs

[Apresentação do projeto](../../README.md) · [Relatório técnico](TECNICO.md)

**Relatório final.** A defesa passou da detecção à contenção em cinco operações do crAPI. O firewall conteve a repetição de pedidos de contato com o mecânico. A restrição por credencial atuou nas consultas a veículos e relatórios. O filtro de cupons recusou os dois casos de injeção documentados.

## Painel executivo

**Período de comparação de 09 a 28/11/2026.** Para DoS, a referência é uma rodada de 09/11, na qual a aplicação aceitou 42 de 42 POSTs em 27,440 s. A comparação usa duas rodadas com a defesa ativa em 26/11. Para cupons, a unidade de análise é a rota, com um caso suspeito representativo por rota antes e depois do filtro.

| Indicador | Antes | Com a defesa ativa | Leitura para decisão |
| --- | --- | --- | --- |
| Rodadas de DoS com instalação automática após o alerta | 0 de 1 | **2 de 2** | A equipe obteve contenção nas duas rodadas, sem intervenção manual. |
| Tempo médio do alerta de DoS à instalação no firewall | Sem instalação automática | **744,7 ms** · duas rodadas | As duas instalações ocorreram em menos de um segundo. O indicador termina quando o firewall confirma a instalação. |
| Bloqueios de DoS com remoção registrada | Inaplicável | **2 de 2** | O agente encerrou os dois bloqueios temporários. O mesmo cliente voltou a acessar a aplicação entre as rodadas. |
| Duração do bloqueio de DoS no firewall | Inaplicável | **600,678 s e 600,745 s** | As duas durações ficaram a menos de um segundo do prazo configurado de dez minutos. |
| Rotas de cupons que recusaram o caso suspeito com HTTP 403 | 0 de 2 | **2 de 2** | Os casos SQL e NoSQL receberam a recusa do proxy e continuaram visíveis no Wazuh. |

O tempo médio usa 762,7 ms de manhã e 726,6 ms à tarde. A duração é a diferença entre instalação e registro da remoção, pareados pelo ID do alerta. A amostra de DoS cobre uma origem e um endpoint. A eficácia contra tráfego distribuído e o ganho de disponibilidade exigem medições adicionais. [Linha de base](../evidencias/dos/README.md) · [Log da manhã](../mitigacoes/dos/evidencias/resposta-manha.jsonl) · [Log da tarde](../mitigacoes/dos/evidencias/resposta.jsonl) · [Critérios de medição do projeto](../mitigacoes/dos/README.md)

Antes do filtro de cupons, a validação retornou um cupom e a aplicação revelou a versão do banco em uma mensagem de erro. Depois, o proxy recusou ambos os casos suspeitos. Na verificação de uso regular, um cupom foi validado com HTTP 200 e a aplicação recebeu uma tentativa de resgate, recusada pela regra de negócio de cupom já utilizado. [Evidências anteriores](../evidencias/injecao-cupons/README.md) · [Respostas do proxy](../mitigacoes/sql/evidencias/2026-11-28-openresty-respostas.jsonl) · [Uso regular](../mitigacoes/sql/evidencias/2026-11-28-cupons-uso-regular.jsonl)

## Impacto e risco residual

**Localização de veículos.** A mesma credencial consultou dois veículos e recebeu HTTP 403 na consulta registrada após a contenção. A mudança de IP para hash do token elimina o falso positivo específico de duas pessoas na mesma rede, cada uma usando um token distinto para consultar seu próprio veículo. O bloqueio se aplica à credencial sinalizada. [Ensaio de BOLA](../mitigacoes/bola/README.md)

**Relatórios de mecânicos.** A sequência de cinco IDs consecutivos da mesma credencial acionou a regra 100112 e o bloqueio temporário do token. No ensaio de 03/12, o agente instalou o bloqueio por token cerca de 1,28 s após o alerta. O ID 6 ainda recebeu HTTP 200 antes da instalação. Depois, uma consulta com ID válido recebeu HTTP 500 e o operador observou a interrupção do acesso. A origem do HTTP 500 ficou sem diagnóstico até o encerramento da entrega. [Ensaio de contenção](../mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026)

## Recomendações de arquitetura e operação

| Prioridade | Decisão e responsável sugerido | Benefício e esforço operacional |
| --- | --- | --- |
| 1 | Desenvolvimento deve verificar a permissão para cada veículo e relatório, parametrizar as consultas SQL e validar o tipo do código de cupom. | Trata as causas na API. Exige mudanças nos serviços e regressão com casos permitidos e recusados. |
| 2 | Manter as contenções como uma camada de proteção da infraestrutura. | Reutiliza firewall, proxy e SIEM existentes. Revisar limiares e manter as regras do proxy alinhadas ao XML faz parte da manutenção. |

A avaliação de esforço é qualitativa. As medidas registradas descrevem o comportamento e o tempo de resposta no laboratório. [Recomendações e critérios de aceitação](RECOMENDACOES-DE-MITIGACAO.md)
