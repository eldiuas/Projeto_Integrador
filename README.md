# Defesa de APIs no crAPI

O crAPI é uma aplicação da OWASP com falhas intencionais. Escolhi cinco de seus desafios para desenvolver regras que reconhecessem abusos de API e verificar, nos registros do laboratório, quando a defesa conseguia intervir. Os casos cobrem a exposição de localizações e relatórios (BOLA), o excesso de pedidos de contato com o mecânico (DoS) e duas formas de injeção nas operações de cupom.

**Índice** · [Laboratório](#laboratório) · [Detecção por cenário](#detecção-por-cenário) · [Painel operacional](#painel-operacional) · [Resultados](#resultados) · [Recomendações e relatórios](#recomendações-e-relatórios)

**Navegação no repositório** · [Índice por assunto](docs/README.md) · [Mapa das pastas e do que há em cada uma](docs/README.md#mapa-dos-diretórios) · [Testes, regras e resultados por cenário](docs/README.md#testes-detecções-e-resultados-por-cenário)

## Laboratório

Instalei o crAPI em contêineres Linux no Docker Desktop de um host Windows. O cliente de teste, em Parrot OS, acessava a aplicação pelo proxy OpenResty na porta 8888. Na interface de rede do Windows, o Suricata observava o tráfego HTTP. O agente Wazuh instalado nesse mesmo host enviava os registros ao Wazuh Manager em uma instância Linux na AWS EC2. O repositório reúne as configurações, as regras e os filtros usados nesse ambiente. [Guia de instalação](docs/laboratorio/INSTALACAO.md) · [Arquitetura](docs/laboratorio/ARQUITETURA.md)

A cada sessão, a primeira conferência era a conexão do agente com o Manager. Com a captura do Suricata, o correlator de relatórios e os contêineres em execução, uma visita à página inicial pelo Parrot confirmava tanto a resposta do crAPI quanto a presença da transação no `eve.json`. Esse era o ponto de partida para os ensaios. [Guia de inicialização com os comandos](docs/laboratorio/INICIALIZACAO.md)

As consultas manuais no Burp Suite permitiram comparar requisições e respostas. O SQLmap produziu uma sonda classificada pela regra SQL crítica, e o ffuf gerou consultas a relatórios com IDs distintos. Durante a varredura com Nuclei, o Wazuh registrou saturação da fila do agente. [Testes com ferramentas e evidências](docs/validacao/TESTES-FERRAMENTAS.md)

## Detecção por cenário

Uma consulta a um veículo, um contato com o mecânico e a validação de um cupom são operações legítimas. O que caracteriza o abuso muda de uma para outra. Para o contato, o Suricata já registrava no `eve.json` os campos necessários para contar pedidos. Para BOLA, foi preciso relacionar **credencial e objeto**. Para os cupons, a diferença estava **dentro do corpo da requisição**. O agente encaminhava os registros em JSON ao Manager, onde regras XML específicas classificavam cada caso. [Coleta e classificação](docs/laboratorio/COLETA.md) · [Caderno dos cinco desafios](docs/caderno-de-testes/README.md)

### BOLA em veículos e relatórios de mecânicos

[Caderno de testes de BOLA](docs/caderno-de-testes/BOLA.md)

**Localização de veículos · desafio 1.** A API devolveu a localização de dois veículos consultados com a mesma credencial. Um script Lua no Suricata extrai o UUID da URL e calcula o hash SHA-256 do token. A regra `100103` do Wazuh identifica o mesmo hash em consultas a dois UUIDs distintos em até 180 segundos. Após o alerta, o agente registra a restrição por dez minutos e o OpenResty a aplica à credencial na rota de localização. No ensaio, as duas primeiras consultas receberam HTTP 200 e a primeira consulta registrada após a instalação do bloqueio recebeu **HTTP 403**. [Regra de veículos](docs/caderno-de-testes/regras/vehicle-token/vehicle-token-rules.xml) · [Linha do tempo da contenção](docs/mitigacoes/bola/README.md#ensaio-de-28112026)

A escolha do token resolve um falso positivo concreto. Duas pessoas na mesma residência podem consultar seus próprios veículos quase ao mesmo tempo. Agrupar pelo IP juntava essas leituras. Com tokens distintos, cada consulta fica no grupo de sua credencial e esse par, por si só, deixa de disparar o alerta. É um ganho de precisão que decorre da regra. A avaliação desse ajuste é qualitativa. [Ajuste da detecção](docs/validacao/CORRECOES-MINIMAS.md#ajustes-e-melhorias-de-detecção)

**Relatórios de mecânicos · desafio 2.** Aqui, o sinal relevante foi a ordem de leitura. O Lua associa a credencial ao ID do relatório e um correlator em PowerShell acompanha os IDs durante 60 segundos. Cinco IDs distintos geram um alerta para investigação (`100111`). Cinco IDs consecutivos em incrementos de um acionam a contenção do token na rota de relatórios (`100112`). No ensaio, o ID 5 completou a sequência e o ID 6 ainda recebeu HTTP 200. O agente registrou a instalação **1,28 s após o alerta**. A consulta seguinte, ao ID 7, recebeu **HTTP 500**. O registro do agente confirma a instalação. A causa do 500 permaneceu indeterminada. [Lógica do correlator](scripts/README.md) · [Eventos do ensaio de relatórios](docs/mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026)

### DoS no contato com o mecânico

[Caderno de testes de DoS](docs/caderno-de-testes/DOS.md)

**Desafio 6.** Antes da contenção, a API aceitou **42 pedidos de contato em 27,440 s** de uma única origem. Cada POST tinha formato válido. Para detectar o abuso, o Wazuh conta pedidos da mesma origem para o mesmo destino e rota em uma janela de 60 segundos. As regras `100121`, `100122` e `100123` sinalizam os limiares de 10, 20 e 40 pedidos. Ao atingir 40, o Manager aciona o agente Wazuh, que bloqueia o IP de origem na porta do crAPI pelo firewall do Windows por dez minutos. O agente registrou a instalação e a remoção nas duas rodadas com a defesa ativa. [Regras de volume](docs/caderno-de-testes/regras/contactMechanicDos.xml) · [Medições e registros do firewall](docs/mitigacoes/dos/README.md)

### NoSQL Injection e SQL Injection nos cupons

[Caderno de testes de injeções nos cupons](docs/caderno-de-testes/INJECAO-CUPONS.md)

As duas operações são POSTs de cupom, mas chegam a serviços diferentes. Configurei as assinaturas de observação 1000010 (validação) e 1000011 (aplicação) no Suricata para registrar o corpo HTTP nas rotas de interesse. O Wazuh classifica os indícios conforme a rota. Em paralelo, o OpenResty aplica o filtro correspondente antes de encaminhar a requisição ao serviço. Assim, o cliente pode receber a recusa e a mesma transação continuar visível para investigação. [Assinaturas e regras de classificação](docs/caderno-de-testes/regras/coupon-observation/README.md)

| Operação | O que revelou a falha | O que mudou com o filtro |
| --- | --- | --- |
| **Validar cupom · NoSQL Injection · desafio 12** | A aplicação aceitou um objeto no campo reservado ao código e devolveu um cupom e seu valor. O indício está no uso de operadores como chaves do JSON. | A entrada suspeita recebeu **403** e uma validação regular recebeu **200**. As regras `100134` a `100136` classificam os indícios NoSQL. [Evidências da validação](docs/mitigacoes/sql/README.md#nosql-injection) |
| **Aplicar cupom · SQL Injection · desafio 13** | Uma resposta HTTP 400 revelou a versão do PostgreSQL. O conteúdo da resposta expôs o impacto que o código de erro sozinho ocultava. | O filtro recusou a requisição com **403**. Delimitadores, comentários e sintaxe SQL compõem as categorias das regras `100131` a `100133`. O reteste gerou a `100133`, nível 15. [Evidências da aplicação](docs/mitigacoes/sql/README.md#sql-injection) |

## Painel operacional

No **Threat Hunting**, usei o dashboard nativo do Wazuh e configurei **cinco consultas salvas** por ID de regra. Uma reúne todos os cenários. As outras isolam BOLA, DoS, NoSQL Injection e SQL Injection. Isso permite acompanhar a evolução dos alertas do crAPI sem misturá-los às demais regras do ambiente. Na captura de um mês, a consulta geral reuniu **333 alertas**, dos quais **219 de nível 12 ou superior**. Para verificar uma contenção, o alerta é cruzado com o registro do agente ou com a resposta HTTP daquela transação. [Consultas DQL e capturas do painel](docs/laboratorio/COLETA.md#5-painel-operacional-e-consultas-salvas-no-wazuh)

## Resultados

Nos dois casos de BOLA, a defesa precisou observar mais de uma consulta para reconhecer o abuso. A sequência das respostas mostra em que momento a restrição por token passou a valer.

| Cenário | O que a API permitiu | O que mudou com a defesa |
| --- | --- | --- |
| [BOLA na localização de veículos](docs/mitigacoes/bola/README.md#ensaio-de-28112026) | A mesma credencial consultou dois veículos diferentes e recebeu HTTP 200 nas duas leituras. | O agente instalou a restrição por token. Na primeira consulta registrada depois da instalação, o OpenResty devolveu **HTTP 403**. |
| [BOLA nos relatórios de mecânicos](docs/mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026) | A mesma credencial leu os relatórios de 1 a 5 em **7,6 segundos**. | O ID 5 acionou o alerta. O ID 6 ainda recebeu HTTP 200. O agente confirmou a instalação do bloqueio **1,28 s após o alerta**. A consulta ao ID 7 retornou **HTTP 500**. A causa desse código permaneceu indeterminada. |
| [DoS no contato com o mecânico](docs/mitigacoes/dos/README.md) | A API aceitou **42 de 42 pedidos** da mesma origem em 27,44 s. | Ao atingir 40 pedidos em um minuto, a regra acionou o firewall. Nas **duas rodadas**, o agente instalou o bloqueio do IP em **744,7 ms em média após o alerta** e o removeu após cerca de dez minutos. |
| [NoSQL Injection na validação de cupom](docs/mitigacoes/sql/README.md) | A aplicação recebeu um objeto no campo do código e devolveu um cupom e seu valor. | O OpenResty recusou a entrada suspeita com **HTTP 403** antes de encaminhá-la. Uma validação com código legítimo recebeu **HTTP 200**. |
| [SQL Injection na aplicação de cupom](docs/mitigacoes/sql/README.md) | Uma resposta HTTP 400 expôs a versão do PostgreSQL no corpo da mensagem de erro. | O OpenResty recusou o pedido com **HTTP 403** antes que ele chegasse ao serviço. O Wazuh registrou a mesma tentativa na **regra 100133, nível 15**. |

Agrupar as consultas de BOLA pelo token também resolveu um falso positivo específico. Duas pessoas na mesma rede, cada uma consultando o próprio veículo com sua credencial, deixaram de ser agrupadas apenas por compartilharem o IP.

[Painel executivo com os cinco indicadores](docs/relatorios/EXECUTIVO.md#painel-executivo) · [Índice das evidências por cenário](docs/evidencias/README.md)

## Recomendações e relatórios

Os ensaios mostram onde cada controle ganha tempo para a defesa. O firewall contém a repetição de pedidos, e o proxy recusa as entradas de cupom identificadas durante a própria requisição. Em BOLA, pode haver exposição antes que exista uma sequência para correlacionar. Por isso, a prioridade em produção é a API verificar, **já na primeira leitura**, se aquela identidade tem permissão sobre o veículo ou relatório.

Para os cupons, as recomendações são parametrizar as consultas SQL e fazer o serviço NoSQL aceitar um código textual e construir o filtro no servidor. Para o contato com o mecânico, cotas por operação e limites de concorrência protegem a capacidade de atendimento. O documento de recomendações relaciona essas medidas às referências da OWASP e do NIST e define critérios para verificar cada controle. [Recomendações por cenário](docs/relatorios/RECOMENDACOES-DE-MITIGACAO.md)

O laboratório reutilizou o firewall e o proxy para automatizar a contenção. O tempo até instalar o bloqueio foi medido nos ensaios de DoS. A avaliação de esforço é qualitativa.

- [Atividade processual da Unidade 4 (PDF)](Projeto-Integrador-Unidade-4.pdf) — resultados, evidências e recomendações.
- [Relatório técnico](docs/relatorios/TECNICO.md) — arquitetura, justificativa das regras, evidências e limites dos controles.
- [Relatório executivo](docs/relatorios/EXECUTIVO.md) — resultados antes e depois da defesa, impacto, esforço e prioridades de investimento.
