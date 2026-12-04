# Relatório técnico de detecção e mitigação no crAPI

[Apresentação do projeto](../../README.md) · [Painel e relatório executivo](EXECUTIVO.md) · [Recomendações de mitigação](RECOMENDACOES-DE-MITIGACAO.md)

**Consolidação de 28/11/2026.** O laboratório examinou cinco cenários dos desafios 1, 2, 6, 12 e 13. A validação compara o comportamento da operação, os eventos que o sensor produziu, a decisão de defesa e a resposta observada. Os horários deste relatório estão em UTC−03.

## Coleta e interpretação

O cliente Linux acessou o crAPI pelo OpenResty na porta TCP 8888 do host Docker. O Suricata observou a interface de rede. O agente Wazuh no Windows encaminhou ao Manager os eventos HTTP de `eve.json` e os eventos JSONL derivados para veículos e relatórios. A escolha dos campos depende da decisão a tomar. [Arquitetura](../laboratorio/ARQUITETURA.md) · [Guia de coleta](../laboratorio/COLETA.md)

| Fonte | Campos usados | O que permitem verificar |
| --- | --- | --- |
| EVE HTTP e alertas do Suricata | Horário, IPs, porta, método, URL, status, `flow_id` e `tx_id` | Reconstruir uma transação e associar seus eventos HTTP e alerta. Contá-la uma vez, mesmo quando aparece nos dois tipos de evento. |
| Saídas JSONL de veículos e relatórios | Hash da credencial e UUID, ou IPs, porta, janela e IDs de relatórios | Correlacionar mudanças de objeto na credencial ou reconhecer enumeração pela origem. |
| Wazuh e agente Windows | Regra, nível, ID do alerta, ação, horário e expiração ou remoção | Vincular um alerta à instalação de uma contenção e distinguir o horário da decisão do horário da próxima tentativa observada. |

## BOLA em veículos

1. O Lua do Suricata lê o Bearer do cabeçalho `Authorization`, calcula o SHA-256 e extrai o UUID da URL. O JSONL dedicado registra hash, UUID, horário e endereços. O agente envia esses campos ao Manager. [Lua de coleta](../caderno-de-testes/regras/vehicle-token/vehicle-token.lua) · [Coleta do agente](../caderno-de-testes/regras/vehicle-token/agent-localfile.xml)
2. A regra `100102` seleciona o evento. A `100103` identifica a mesma credencial em dois veículos distintos em até 180 s. O Manager aciona a resposta no agente Windows, que registra o hash com validade de 600 s. [Regras de detecção](../caderno-de-testes/regras/vehicle-token/vehicle-token-rules.xml) · [Configuração do Manager](../mitigacoes/bola/manager.xml)
3. Na rota de localização, o OpenResty verifica o hash no volume compartilhado antes de encaminhar ao serviço de identidade. Uma credencial com bloqueio vigente recebe HTTP 403. Um alerta repetido mantém a expiração inicial. [Resposta do agente](../mitigacoes/bola/crapi-bola-block.cs) · [Filtro do proxy](../mitigacoes/bola/openresty/vehicle-access.lua)

**Validação.** Dois UUIDs distintos receberam HTTP 200 às 13:04:34.391 e 13:04:45.633. O agente instalou a contenção às 13:04:48.629. A próxima consulta registrada recebeu HTTP 403 às 13:05:20.297. Os 31,668 s incluem a espera pela consulta. O alerta exibido às 13:05:22.518 corresponde à repetição com bloqueio já ativo. A instância registrou nível 12 para a regra `100103` e a cópia de referência indica nível 3. [Linha do tempo, captura e IDs dos alertas](../mitigacoes/bola/README.md)

A regra por credencial identificou o padrão de BOLA reproduzido no ensaio, em que o mesmo token acessou dois veículos na janela. Duas contas com tokens distintos no mesmo IP ficam em grupos diferentes. Se cada pessoa consultar o próprio veículo, esse par não aciona a regra nem o bloqueio. O hash identifica a credencial utilizada. A autorização de cada consulta é responsabilidade da aplicação.

## Enumeração de relatórios de mecânicos

A correlação atual agrupa consultas pelo hash do token, destino e porta. Na janela de 60 segundos, cinco IDs distintos geram o alerta 100111 (nível 7, Medium). Cinco IDs consecutivos em incrementos de um geram o alerta 100112 (nível 12, High). Duas credenciais no mesmo IP ficam em grupos separados, e a sequência ordenada recebe maior prioridade de investigação. [Correlator](../../scripts/crapi-report-correlator.ps1) · [XML](../caderno-de-testes/regras/mechanicReportsDetection.xml)

A regra 100112 aciona a Active Response e o agente grava um marcador de dez minutos para o hash do token na rota de relatórios. A regra 100111 gera apenas alerta. No ensaio de 03/12, o agente instalou o bloqueio por token cerca de 1,28 s após o alerta. O ID 6 ainda recebeu HTTP 200 antes da instalação. Depois, uma consulta com ID válido recebeu HTTP 500 e o operador observou a interrupção do acesso. A origem do HTTP 500 ficou sem diagnóstico até o encerramento da entrega. [Ensaio e registros](../mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026)

## DoS no contato com o mecânico

Em 09/11, a API aceitou 42 de 42 POSTs em 27,440 s. As regras `100121`, `100122` e `100123` correlacionam 10, 20 e 40 POSTs ao endpoint `/workshop/api/merchant/contact_mechanic`, respectivamente, pela mesma origem e destino em 60 s. O Manager aciona a contenção somente no limiar de 40. O agente instala uma regra de entrada no firewall para o IP de origem na porta TCP 8888. O bloqueio alcança outras rotas nessa porta e expira após aproximadamente dez minutos. [Linha de base](../evidencias/dos/README.md) · [XML de detecção](../caderno-de-testes/regras/contactMechanicDos.xml) · [Active Response](../mitigacoes/dos/manager.xml) · [Código do agente](../mitigacoes/dos/crapi-dos-block.cs)

| Ensaio de 26/11 | Do alerta à instalação | Da instalação ao registro de remoção | Evidência do agente |
| --- | --- | --- | --- |
| Manhã | 762,7 ms | 600,678 s | [Registros da manhã](../mitigacoes/dos/evidencias/resposta-manha.jsonl) |
| Tarde | 726,6 ms | 600,745 s | [Registros da tarde](../mitigacoes/dos/evidencias/resposta.jsonl) |

Na rodada da tarde, o sensor registrou o evento usado pelo alerta às 16:54:40.780861, o Manager alertou às 16:54:42.641 e a instalação terminou às 16:54:43.367613. O último HTTP 200 do recorte ocorreu às 16:54:42.989566, ainda antes da instalação. O primeiro pacote descartado não foi cronometrado. A perda de acesso foi observada no Parrot e o EVE da tarde mostra que o mesmo IP voltou a receber HTTP 200 depois da liberação da manhã. A medição entre hosts depende da sincronização dos relógios. O ensaio cobre DoS de uma origem e não mede esgotamento de recursos ou resistência a DDoS. [Eventos, alerta e validação](../mitigacoes/dos/README.md)

## Injeções nas rotas de cupons

O teste anterior de NoSQLi devolveu um cupom ao receber um objeto em um campo destinado a um código. O teste de SQLi revelou PostgreSQL 14.24 no conteúdo de uma resposta HTTP 400. O vazamento ficou demonstrado pelo conteúdo retornado. O segundo resgate do cupom e a alteração persistente de dados ficaram sem comprovação. [Caderno dos testes](../caderno-de-testes/INJECAO-CUPONS.md)

O Suricata observa os dois POSTs pelas assinaturas `1000010` e `1000011`. O Wazuh analisa o corpo imprimível a partir da regra base `100130`. As filhas contam categorias de indícios no mesmo corpo, com níveis 7, 12 e 15. O filtro Lua do OpenResty usa as expressões geradas do XML e recusa a requisição na primeira categoria identificada, antes do encaminhamento. A recusa vale para a requisição atual e independe de um comando posterior do SIEM. [Classificação do Wazuh](../caderno-de-testes/regras/coupon-observation/couponObservation.xml) · [Gerador](../mitigacoes/sql/gerar-regras.ps1) · [Filtro do proxy](../mitigacoes/sql/openresty/coupon-access.lua)

| Caso em 28/11 | Rota do POST | Evento EVE / Wazuh | Resultado |
| --- | --- | --- | --- |
| NoSQL Injection | `/community/api/v2/coupon/validate-coupon` | 14:56:47.424523 / 14:56:49.261 | HTTP 403 do OpenResty. O SIEM exibiu a assinatura Suricata `1000010`. O ID da regra filha Wazuh ficou fora da captura dessa rodada. |
| SQL Injection | `/workshop/api/shop/apply_coupon` | 15:00:40.353100 / 15:00:41.365 | HTTP 403 do OpenResty. O Wazuh classificou a transação na regra `100133`, nível 15. |

O EVE e o painel identificam as transações por `flow_id`, porta de origem e `tx_id`. O status 403 já aparecia no evento de origem. Os intervalos de 1,836 s e 1,012 s medem do evento ao registro no SIEM. No controle legítimo, a validação recebeu 200 e a aplicação respondeu 400 ao resgate de um cupom já utilizado. [Capturas, metadados e horários](../mitigacoes/sql/README.md)

## Recomendações para a aplicação e a operação

| Responsável sugerido | Ação | Critério de aceitação |
| --- | --- | --- |
| Desenvolvimento da API | Verificar a autorização da conta para cada veículo e relatório. | Uma conta autorizada recebe seu objeto. Uma conta sem permissão recebe recusa desde a primeira consulta. |
| Desenvolvimento dos cupons | Validar tipo e formato do código e usar parâmetros na consulta SQL. | Entradas inválidas são rejeitadas pelo serviço, as respostas de erro omitem detalhes do banco e o fluxo regular de cupom continua funcional. |
| Operação do serviço | Calibrar a janela de DoS com tráfego legítimo e acompanhar uso de recursos, recusas e tempo de recuperação. | Definir limites adequados à carga observada e medir o efeito sobre outros clientes e sobre a disponibilidade. |

O [painel executivo](EXECUTIVO.md#painel-executivo) apresenta as contagens, o período e as fontes de cada medida. As recomendações de arquitetura estão no [plano de segurança](RECOMENDACOES-DE-MITIGACAO.md).
