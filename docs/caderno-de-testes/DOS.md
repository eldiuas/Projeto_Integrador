# Ficha de teste — Detecção de excesso de requisições ao contact mechanic

[Apresentação](../../README.md) · [Relatório técnico](../relatorios/TECNICO.md) · [Correções OWASP](../relatorios/RECOMENDACOES-DE-MITIGACAO.md)

Esta é uma das fichas de teste do projeto de defesa de APIs com crAPI, Suricata e Wazuh. Neste caso, documentei o challenge 6, relacionado ao abuso da função de contato com o mecânico, e desenvolvi uma detecção de volume de requisições com três níveis de severidade.

**Teste documentado e evidências atualizadas em 09/11/2026.** Os horários apresentados usam UTC−03:00.

| Item | Registro |
| --- | --- |
| Challenge | 6 — abuso da função contact mechanic / DoS de aplicação |
| Operação monitorada | `POST /workshop/api/merchant/contact_mechanic` |
| Cliente Linux | `192.168.1.12` |
| crAPI no Windows | `192.168.1.5:8888` |
| Tráfego registrado no teste | 42 POSTs capturados em aproximadamente 27,440 segundos |
| Resultado observado | Alertas Low, Medium e High no Wazuh |
| Cobertura demonstrada | Detecção de volume de chamadas ao endpoint |

A configuração compartilhada está na [documentação do laboratório](../laboratorio/ARQUITETURA.md). Os eventos da linha de base registram HTTP 200 durante o teste.

## O teste que executei

Examinei a chamada enviada pela função de contato com o mecânico e identifiquei o endpoint responsável pela operação. A requisição podia ser reenviada com o mesmo payload em uma ferramenta de repetição, como o Caido.

```http
POST /workshop/api/merchant/contact_mechanic
```

Repeti o teste para registrar o Suricata e o Wazuh na mesma execução. O EVE contém **42 POSTs capturados** do mesmo cliente para o mesmo servidor, entre **15:35:45.068874 e 15:36:12.508082**, em 09/11/2026. Todos retornaram HTTP 200.

O intervalo foi de aproximadamente **27,440 segundos**, dentro da janela de um minuto. Os horários e a contagem estão no [resumo dos registros](../evidencias/dos/2026-11-09-resumo-http.json), e as [42 linhas HTTP originais](../evidencias/dos/2026-11-09-teste-posts-http.jsonl) foram preservadas.

A captura do Suricata e o full_log do alerta High compartilham exatamente o evento das **15:36:11.381009**, o flow_id **945237156334159** e a porta de origem **32830**. Os três eventos associados aos alertas foram conferidos no arquivo EVE.

Esta execução é a referência das imagens e dos resultados apresentados abaixo.

## Como pensei a detecção

A ação de contatar o mecânico gera trabalho na aplicação. Escolhi observar o aumento rápido de chamadas a essa operação, contando apenas os POSTs enviados ao caminho esperado e à porta 8888.

Agrupei as ocorrências pelo mesmo IP de origem e pelo mesmo IP de destino. Assim, a contagem de um cliente fica separada da contagem de outro cliente. Os valores abaixo são parâmetros experimentais do laboratório, sujeitos a ajuste após medir o uso legítimo e o custo de processamento da operação.

| Regra Wazuh | Condição configurada | Nível | Faixa no painel |
| --- | --- | --- | --- |
| `100120` | Seleciona os POSTs do endpoint na porta 8888 | 1 | Apoio à correlação |
| `100121` | Frequência de 10 ocorrências em 60 segundos | 3 | Low |
| `100122` | Frequência de 20 ocorrências em 60 segundos | 7 | Medium |
| `100123` | Frequência de 40 ocorrências em 60 segundos | 12 | High |

Os níveis indicam a prioridade da investigação por volume. A confirmação de degradação depende de medir latência, erros, timeouts e recursos do servidor do crAPI.

## Como os dados chegaram ao Wazuh

```mermaid
flowchart LR
    A["Cliente Linux<br/>POSTs repetidos"] --> B["crAPI no Windows<br/>porta 8888"]
    B --> C["Suricata<br/>eventos HTTP no eve.json"]
    C --> D["Agente Wazuh no Windows<br/>coleta JSON"]
    D --> E["Wazuh Manager na AWS<br/>regras 100120–100123"]
```

Nesta versão, as regras do Wazuh consomem diretamente os eventos `http` do EVE. O agente coleta `D:\suricata\log\eve.json` e encaminha os eventos ao Manager. O decoder JSON disponibiliza os campos usados na seleção e na correlação. O processamento de DoS é feito pelo motor de regras do Wazuh.

## O que apareceu no Suricata

![Eventos HTTP de contact mechanic capturados pelo Suricata na mesma execução dos alertas](../evidencias/dos/2026-11-09-suricata-contact-mechanic.png)

*Figura 1 — Eventos HTTP de 09/11/2026 às 15:36:11.381009, 15:36:11.996078 e 15:36:12.508082. O primeiro é o mesmo evento presente no full_log do alerta High do Wazuh, com flow_id 945237156334159, origem 192.168.1.12:32830 e destino 192.168.1.5:8888.*

Os [três eventos completos do print](../evidencias/dos/2026-11-09-suricata-print-http.jsonl) e o [evento que completou a correlação High](../evidencias/dos/2026-11-09-153611-suricata-http.json) foram preservados. Nos eventos HTTP utilizados, src_ip representa o cliente e dest_ip representa o servidor.

## A versão XML utilizada nesta ficha de teste

O XML completo das regras de DoS está abaixo e no arquivo [contactMechanicDos.xml](regras/contactMechanicDos.xml). A regra `100120` depende da regra padrão `86602`, que seleciona os registros HTTP do Suricata. As três regras seguintes consultam o histórico do grupo `crapi_contact_mechanic_post`.

```xml
<group name="ids,suricata,crapi,crapi_dos,crapi_contact_mechanic_post,">

  <!-- Mantem os POSTs no historico de correlacao. -->
  <rule id="100120" level="1">
    <if_sid>86602</if_sid>
    <field name="http.http_method" type="pcre2">^POST$</field>
    <field name="http.url" type="pcre2">^/workshop/api/merchant/contact_mechanic(?:\?[^#]*)?$</field>
    <field name="dest_port" type="pcre2">^8888$</field>
    <description>crAPI: POST no endpoint contact_mechanic.</description>
  </rule>

  <!-- Carregar na ordem Low, Medium, High para incluir os niveis anteriores no historico. -->
  <rule id="100121" level="3" frequency="10" timeframe="60">
    <if_sid>100120</if_sid>
    <if_matched_group>crapi_contact_mechanic_post</if_matched_group>
    <same_field>src_ip</same_field>
    <same_field>dest_ip</same_field>
    <description>crAPI: possivel DoS Low. Pelo menos 10 POSTs para contact_mechanic em 60 segundos, de $(src_ip) para $(dest_ip).</description>
    <group>crapi_dos_low,</group>
  </rule>

  <rule id="100122" level="7" frequency="20" timeframe="60">
    <if_sid>100120</if_sid>
    <if_matched_group>crapi_contact_mechanic_post</if_matched_group>
    <same_field>src_ip</same_field>
    <same_field>dest_ip</same_field>
    <description>crAPI: possivel DoS Medium. Pelo menos 20 POSTs para contact_mechanic em 60 segundos, de $(src_ip) para $(dest_ip).</description>
    <group>crapi_dos_medium,</group>
  </rule>

  <rule id="100123" level="12" frequency="40" timeframe="60">
    <if_sid>100120</if_sid>
    <if_matched_group>crapi_contact_mechanic_post</if_matched_group>
    <same_field>src_ip</same_field>
    <same_field>dest_ip</same_field>
    <description>crAPI: possivel DoS High. Pelo menos 40 POSTs para contact_mechanic em 60 segundos, de $(src_ip) para $(dest_ip).</description>
    <group>crapi_dos_high,</group>
  </rule>

</group>
```

## Os alertas que apareceram no Wazuh

As três capturas abaixo mostram documentos reais do painel da execução de 09/11/2026. Cada `full_log` identifica a requisição que completou a condição daquela regra. O campo `previous_output` mostra parte das ocorrências usadas na correlação.

| Captura | Regra | Nível | Frequência | Horário do evento HTTP | Horário do alerta | ID do documento |
| --- | --- | --- | --- | --- | --- | --- |
| Medium | 100122 | 7 | 20 | 15:35:58.683539 | 15:36:01.023 | 1794249361.362072 |
| Low, firedtimes 3 | 100121 | 3 | 10 | 15:36:04.110413 | 15:36:05.346 | 1794249365.371548 |
| High | 100123 | 12 | 40 | 15:36:11.381009 | 15:36:14.749 | 1794249374.379610 |

A ordem acima acompanha os horários dos documentos fornecidos. A captura de Low registra rule.firedtimes igual a 3 e um disparo posterior ao Medium. Esse campo é o contador de disparos da regra e pode acumular outras ocorrências da sessão de processamento.

O timestamp do evento HTTP e o horário de geração do alerta têm funções diferentes. No caso High, o evento original é das 15:36:11.381009 e o alerta foi registrado às 15:36:14.749. A associação é feita pelos mesmos dados de full_log, timestamp original e flow_id.

### Medium — regra 100122

![Alerta Medium de DoS no Wazuh, regra 100122 e nível 7](../evidencias/dos/2026-11-09-wazuh-medium-100122.png)

*Figura 2 — O Wazuh registrou a regra 100122, nível 7 e frequência 20. O full_log contém um POST do cliente 192.168.1.12 para 192.168.1.5:8888 com resposta 200. O documento mostra firedtimes igual a 1.*

> crAPI: possivel DoS Medium. Pelo menos 20 POSTs para contact_mechanic em 60 segundos, de 192.168.1.12 para 192.168.1.5.

### Low — regra 100121

![Alerta Low de DoS no Wazuh, regra 100121 e nível 3](../evidencias/dos/2026-11-09-wazuh-low-100121.png)

*Figura 3 — A regra 100121 aparece com nível 3, frequência 10 e firedtimes igual a 3. O horário do evento e o documento do painel comprovam um disparo de Low depois do Medium nesta execução.*

> crAPI: possivel DoS Low. Pelo menos 10 POSTs para contact_mechanic em 60 segundos, de 192.168.1.12 para 192.168.1.5.

### High — regra 100123

![Alerta High de DoS no Wazuh, regra 100123 e nível 12](../evidencias/dos/2026-11-09-wazuh-high-100123.png)

*Figura 4 — A regra 100123 disparou com nível 12, frequência 40 e firedtimes igual a 1. A captura também mostra rule.mail igual a true. Esse campo registra a sinalização do alerta para e-mail; a entrega da mensagem requer uma evidência própria.*

> crAPI: possivel DoS High. Pelo menos 40 POSTs para contact_mechanic em 60 segundos, de 192.168.1.12 para 192.168.1.5.

### Dados preservados e consulta dos alertas

Os [dados visíveis dos três documentos Wazuh](../evidencias/dos/2026-11-09-wazuh-dados-visiveis.json) preservam os campos legíveis das capturas, incluindo IDs, descrições, níveis, frequências, grupos, horários, flags de e-mail e os `full_log` completos. Os eventos correspondentes também estão disponíveis individualmente nos arquivos de evidência.

As capturas originais preservam os campos legíveis. O campo `previous_output` aparece parcialmente no conjunto.

Para localizar este caso no painel, utilizei os identificadores das regras ou o grupo do cenário.

```text
rule.id: ("100121" OR "100122" OR "100123")
```

```text
rule.groups: "crapi_dos"
```

O inventário dos arquivos, a origem de cada evidência e o resumo de contagem estão no [diretório de evidências de DoS](../evidencias/dos/README.md).

## Resultado observado e limites

O teste confirmou o fluxo de eventos HTTP do Suricata até as regras personalizadas do Wazuh. A execução com 42 POSTs capturados produziu registros Low, Medium e High. Os prints preservam o retorno de Low depois do Medium, que permanece uma característica desta versão XML.

Os campos de interesse para investigação são o método e o endpoint, o par de IPs, a porta de destino, a concentração de requisições, os horários e os retornos HTTP. Esses indicadores orientam a análise de possível abuso da operação.

A linha de base mede volume de chamadas e classificação pelo SIEM. Os 42 eventos vieram de uma única origem e receberam HTTP 200.

## Mitigação validada

Em 26/11/2026, o alerta 100123 acionou o firewall do Windows para o IP de origem na porta TCP 8888. O agente registrou instalação em menos de um segundo após o alerta e remoção após aproximadamente 600 segundos nas duas rodadas. O Parrot voltou a receber HTTP 200 após a remoção da manhã. [Código, configuração e medições](../mitigacoes/dos/README.md)
