# Plano de detecção — crAPI, Suricata e Wazuh — histórico

> Registro histórico da configuração e dos ensaios de 09/11. A configuração final está no [quadro de cobertura](../PLANO-DETECCAO-CRAPI.md) e no [relatório técnico](../relatorios/TECNICO.md).

**Estado em 09/11.** Havia alertas reais da correlação de veículos por IP, da sequência de relatórios e do volume de pedidos de contato com o mecânico.

**Atualizado em:** 09/11/2026.

**Relatos com imagens:** [PoC de BOLA](../caderno-de-testes/BOLA.md), [PoC de DoS](../caderno-de-testes/DOS.md) e [PoC de NoSQL/SQL Injection em cupons](../caderno-de-testes/INJECAO-CUPONS.md). Este plano mantém os detalhes técnicos e a cobertura dos demais casos.

## Objetivo

Documentar os casos de detecção de cinco grupos de vulnerabilidades do crAPI, relacionando três fontes de análise:

1. **Suricata:** selecionar ou criar assinaturas para identificar padrões observáveis no tráfego.
2. **Servidor crAPI:** coletar logs dos serviços e, quando necessário, do banco, para acrescentar contexto e resultados das operações.
3. **Wazuh:** interpretar os eventos, correlacionar evidências quando necessário e atribuir níveis por meio de regras personalizadas.

As regras devem distinguir tentativa suspeita, comportamento observado e exploração com evidências de sucesso. Um alerta isolado não confirma exploração.

## Escopo

| Grupo | Challenges | Status |
| --- | --- | --- |
| BOLA — autorização em nível de objeto | 1 e 2 | Alertas de troca de veículo por IP e de sequência de relatórios |
| Exposição excessiva de dados | 4 e 5 | Fora do escopo entregue |
| DoS de aplicação | 6 | 42 POSTs com HTTP 200, com alertas Low, Medium e High |
| NoSQL Injection | 12 | Retorno de cupom documentado |
| SQL Injection | 13 | Extração da versão documentada |

Referência: [challenges oficiais do crAPI](https://github.com/OWASP/crAPI/blob/develop/docs/challenges.md).

## 1. BOLA — autorização em nível de objeto

**Cenário:** acesso a dados de veículos ou relatórios pertencentes a outros usuários (challenges 1 e 2).

**Estado em 04/11/2026.** O challenge 1 produziu alerta por IP no Ruleset Test e no fluxo real. O challenge 2 foi validado pela sequência de relatórios e pela regra 100112.

### Abordagem adotada

Detectar um mesmo IP consultando a localização de dois veículos com UUIDs diferentes em uma janela de 60 segundos, no mesmo destino. O alerta representa **possível BOLA ou enumeração de veículos**, com nível 3 (baixa severidade).

O IP não identifica uma conta autenticada. A regra não verifica a propriedade do veículo nem confirma uma falha de autorização. A comprovação do BOLA no relatório deve incluir separadamente a conta utilizada, o veículo pertencente a outra conta de teste e os dados recebidos indevidamente.

### Suricata

- Versão observada no laboratório: **8.0.7**, executada no Windows.
- Interface do servidor: `192.168.1.5`; cliente Linux observado: `192.168.1.11`.
- Captura TCP do servidor na porta `8888`, com visibilidade de requisições e respostas HTTP.
- Fonte enviada ao agente: `D:\suricata\log\eve.json`.
- Evento utilizado pela correlação: `event_type: http`.
- Campos necessários: `src_ip`, `dest_ip`, `dest_port`, `http.http_method` e `http.url`. O `timestamp` documenta o horário da captura.
- Endpoint: `GET /identity/api/v2/vehicle/{UUID}/location`.
- Não é necessário um alerta de assinatura do Suricata para esta correlação. A regra consome os registros HTTP normais.

Existe também uma assinatura local de volume, SID `1000001`, para dez consultas em 60 segundos por IP. Ela é um sinal separado e não participa da regra Wazuh `100101`; não conta veículos distintos.

### Servidor crAPI

Os logs de acesso examinados registram a URL e o status HTTP, mas não associam a consulta ao usuário autenticado e ao proprietário do veículo. Portanto, esta implementação usa somente os eventos HTTP do Suricata como entrada para a correlação.

Não foi adicionado um logger ao código do crAPI. O retorno HTTP 200 foi observado nos testes, mas não demonstra, isoladamente, que o usuário estava sem autorização.

### Wazuh

Arquivo personalizado no Manager: `/var/ossec/etc/rules/bolaDetection.xml`, exibido no painel em `etc/rules`.

| Regra | Função | Nível |
| --- | --- | --- |
| 86600 | Regra padrão que reconhece mensagens do Suricata | 0 |
| 86602 | Regra padrão que seleciona eventos HTTP | 0 |
| 100100 | Seleciona GETs de localização na porta de destino 8888 | 1 |
| 100101 | Correlaciona duas ocorrências com mesmo IP de origem, mesmo IP de destino e URLs diferentes em 60 segundos | 3 |

A regra `100100` usa `if_sid: 86602` e aceita somente o caminho completo com UUID minúsculo, sem parâmetros de consulta. Nesse formato estrito, a parte variável da URL é o UUID.

A regra `100101` usa `if_sid: 100100`, `if_matched_sid: 100100`, `frequency="2"`, `timeframe="60"`, `same_field: src_ip`, `same_field: dest_ip` e `different_field: http.url`.

Não há exigência de status HTTP 200 na regra atual, embora as respostas dos testes tenham esse status. O nível 1 da regra de apoio fica abaixo do limiar padrão de gravação de alertas; isso não impede sua utilização na correlação.

A janela é aplicada pelo motor de correlação durante o processamento dos eventos. O teste em lote valida a seleção e a correlação na sessão, sem comprovar sozinho os limites temporais usando os timestamps históricos contidos no JSON.

### PoC de detecção e evidências

Fluxo validado:

```text
Cliente Linux (192.168.1.11)
  → crAPI no Windows (192.168.1.5:8888)
  → captura Suricata / evento HTTP no eve.json
  → agente Wazuh no Windows
  → Wazuh Manager / regra 100101
  → alerta de nível 3 no índice wazuh-alerts-*
```

#### 1. Validação no Ruleset Test

Foram enviados, na mesma sessão, dois eventos HTTP reais, um por linha:

| Horário de captura em 04/11/2026 (UTC−03:00) | Veículo consultado | IP de origem | Status |
| --- | --- | --- | --- |
| 11:36:41.246328 | `a56b7bd3-7ff5-4697-baf1-82403022680a` | `192.168.1.11` | 200 |
| 11:36:45.274293 | `911855de-e9e8-4a22-a302-d8cbdf9a0e5d` | `192.168.1.11` | 200 |

Resultado fornecido pelo Ruleset Test:

- Primeiro evento: `100100`, nível 1.
- Segundo evento: `100101`, nível 3, `frequency: 2`, mensagem `Alert to be generated`.

Essa execução confirmou a decodificação JSON e a correspondência das regras. O teste não gera documentos no índice de alertas.

#### 2. Validação no processamento real

Depois do reinício do Manager e de novas consultas, o alerta apareceu no painel:

| Evidência | Primeiro disparo observado | Repetição do teste |
| --- | --- | --- |
| Data | 04/11/2026 | 04/11/2026 |
| Horário exibido do alerta (UTC−03:00) | 11:46:40.673 | 11:55:13.480 |
| Horário do evento Suricata (UTC−03:00) | 11:46:39.435538 | 11:55:11.788035 |
| Regra / nível | 100101 / 3 | 100101 / 3 |
| Origem / destino | 192.168.1.11 → 192.168.1.5:8888 | 192.168.1.11 → 192.168.1.5:8888 |
| Evento / resposta | HTTP / 200 | HTTP / 200 |
| Veículo do evento que completou a correlação | `a56b7bd3-7ff5-4697-baf1-82403022680a` | `a56b7bd3-7ff5-4697-baf1-82403022680a` |
| ID do documento | `1793803600.6467205` | `1793804113.6475714` |

Descrição registrada:

> crAPI: possível BOLA ou enumeração de veículos. IP 192.168.1.11 consultou localizações de veículos diferentes em 60 segundos. Consulta atual: /identity/api/v2/vehicle/a56b7bd3-7ff5-4697-baf1-82403022680a/location

Índice: `wazuh-alerts-4.x-2026.11.04`. Agente: `001`. Origem do arquivo: `D:\suricata\log\eve.json`.

O segundo alerta apresenta `rule.firedtimes: 2`. Esse campo é o contador de disparos da regra, não uma contagem de veículos nem prova de duas invasões. O `full_log` anexado ao alerta descreve o evento atual que completou a correlação, não contém necessariamente o par inteiro de requisições.

Arquivos preservados para consulta:

- [Evento HTTP original que completou a correlação às 11:55](../evidencias/bola/2026-11-04-115511-suricata-http.json).
- [Trecho estruturado do alerta 100101 às 11:55](../evidencias/bola/2026-11-04-115513-wazuh-100101.json). Contém uma seleção dos campos fornecidos, sem o bloco duplicado da interface; não é uma exportação integral do índice.
- [Captura do terminal Suricata](../evidencias/bola/2026-11-04-suricata-dois-veiculos.png).

#### 3. Interpretação da captura do Suricata

![Eventos do Suricata relacionados aos dois veículos](../evidencias/bola/2026-11-04-suricata-dois-veiculos.png)

A captura mostra eventos de assinatura `2221036`, com mensagem `SURICATA HTTP Response excessive header repetition`, associados aos dois UUIDs. Eles documentam uma anomalia de cabeçalhos observada nas transações, e não constituem a detecção de BOLA.

O fluxo `2084464668232963` aparece tanto no evento HTTP preservado quanto no alerta de assinatura relativo ao segundo veículo. Nos alertas de resposta, `src_ip` pode ser o servidor e `dest_ip` o cliente; a regra personalizada trabalha com os eventos `http`, nos quais os campos utilizados representam o cliente e o servidor.

A evidência do disparo da correlação é o documento Wazuh com `rule.id: 100101`.

### Cobertura registrada na época

O alerta 100101 relacionou dois UUIDs diferentes consultados pela mesma origem em 60 segundos. A versão final substituiu essa associação pela correlação por credencial. [Ensaio final](../mitigacoes/bola/README.md)

### Limitações e cobertura

- Detecta um comportamento suspeito; não conhece a relação usuário–proprietário.
- Um único acesso indevido ou consultas suficientemente espaçadas podem não disparar.
- IP compartilhado, múltiplas contas ou acesso legítimo a vários veículos podem gerar falso positivo.
- O caminho aceito é estrito; parâmetros, UUIDs em maiúsculas ou outra representação exigem normalização ou revisão da regra.
- A captura depende da visibilidade do HTTP na interface monitorada. O teste foi feito pela LAN.
- Os logs existentes da aplicação não foram usados para confirmar identidade nesta correlação.
- A documentação de prova de exploração entre contas e os controles negativos devem complementar esta validação.
- A sequência de cinco IDs em incrementos de um acionou a regra 100112.

### Atualização do challenge 2 — relatórios de mecânicos

O caso está documentado com capturas e evidência textual no [caso de relatórios da PoC de BOLA](../caderno-de-testes/BOLA.md#bola-relatorios).

- Entrada: eventos HTTP do Suricata para `/workshop/api/mechanic/mechanic_report?report_id=...`.
- Processamento: correlator PowerShell externo agrupa por origem/destino e conta IDs distintos ou sequência incremental dentro de 60 segundos.
- Coleta adicional no agente Windows: `D:\projetoIntegrador\logs\crapi-report-correlations.jsonl`, formato JSON.
- Regras: `100110` reconhece o evento derivado; `100111` identifica cinco IDs distintos (nível 3); `100112` identifica cinco IDs em incrementos de +1 (nível 5).
- Resultado real confirmado: `100112`, sequência `1,2,3,4,5`, cinco requisições e cinco IDs distintos em aproximadamente 40,86 segundos.
- Origem/destino: `192.168.1.11 → 192.168.1.5:8888`.
- Capturas inicial/final: 17:50:36.596679 e 17:51:17.454692 de 04/11/2026 (UTC−03:00).
- Alerta no Wazuh: 17:51:18.235, documento `1793825478.6487017`.
- Evidência: [evento do correlator](../evidencias/bola/relatorios/2026-11-04-175117-correlator-sequential.json) e [trecho do alerta](../evidencias/bola/relatorios/2026-11-04-175118-wazuh-100112.json).
- A captura adicional do Suricata mostra `flow`, não os IDs dos relatórios. O status 200 no evento derivado refere-se à última consulta.
- Dependência operacional: o correlator precisa estar rodando para produzir os eventos consumidos pelas regras novas.

## 2. Exposição excessiva de dados

Os desafios 4 e 5 fizeram parte do levantamento inicial. A entrega consolidada cobre os desafios 1, 2, 6, 12 e 13.

## 3. Ausência de limitação de requisições / DoS de aplicação

**Cenário:** abuso da função contact mechanic (challenge 6). A [PoC de DoS](../caderno-de-testes/DOS.md) reúne o relato, o XML completo e as imagens dos alertas.

**Teste de 09/11/2026.** A nova execução reúne capturas do Suricata e do Wazuh correspondentes. O EVE contém 42 POSTs entre 15:35:45.068874 e 15:36:12.508082 (UTC−03:00), em aproximadamente 27,440 segundos, todos com HTTP 200.

### Suricata

- Fonte consumida pelo Wazuh nesta versão da detecção — eventos HTTP de D:\suricata\log\eve.json.
- Operação monitorada — POST /workshop/api/merchant/contact_mechanic.
- Origem e destino do teste — 192.168.1.12 → 192.168.1.5:8888.
- Campos usados — http.http_method, http.url, src_ip, dest_ip e dest_port.
- Evidências preservadas — [42 eventos HTTP originais](../evidencias/dos/2026-11-09-teste-posts-http.jsonl), [resumo calculado](../evidencias/dos/2026-11-09-resumo-http.json) e captura do Suricata da mesma execução.

### Servidor crAPI

- Os 42 eventos HTTP preservados contêm status 200.
- A captura da época documenta volume e códigos de resposta.

### Wazuh

- Regra padrão 86602 como ponto de seleção dos eventos HTTP.
- Regra 100120, nível 1, seleciona POSTs ao endpoint na porta 8888.
- Regras 100121/100122/100123 com frequências 10/20/40 em 60 segundos, níveis 3/7/12 e agrupamento pelo mesmo src_ip e dest_ip.
- Histórico compartilhado pelo grupo crapi_contact_mechanic_post.
- [XML documentado](../caderno-de-testes/regras/contactMechanicDos.xml) corresponde à versão apresentada nos prints.
- Documentos reais visíveis — Medium às 15:36:01.023, Low às 15:36:05.346 e High às 15:36:14.749.
- O Low registra firedtimes igual a 3 e um disparo posterior ao Medium. A versão documentada mantém esse comportamento observado.
- O [conjunto de capturas](../evidencias/dos/README.md) mostra parte do campo `previous_output`.
- O fluxo de DoS documentado usa a correlação do Manager sobre o EVE HTTP.
- O evento High coincide entre print do Suricata e full_log do Wazuh pelo timestamp 15:36:11.381009, flow_id 945237156334159 e porta de origem 32830.

### Cobertura da rodada

Os limiares de laboratório reconheceram o volume de chamadas. O bloqueio por IP foi demonstrado em uma rodada posterior. [Contenção em 26/11](../mitigacoes/dos/README.md)

## 4 e 5. Injeções no fluxo de cupons

Em 09/11, os ensaios registraram o retorno de um cupom no caso NoSQL e da versão do PostgreSQL no caso SQL. As regras de observação, a classificação e os retestes com bloqueio estão nas [evidências de cupons](../mitigacoes/sql/README.md). [Registros da execução inicial](../evidencias/injecao-cupons/README.md)

Este documento deve ser atualizado à medida que assinaturas, coleta de logs e regras do Wazuh forem implementadas.
