# Ficha de teste — Detecção de comportamentos associados a BOLA

## Ajuste de coleta para BOLA em veículos

A resposta automática da regra 100103 bloqueia a credencial por 600 segundos no OpenResty. A rodada de 28/11/2026 confirmou a instalação e o HTTP 403, com o prazo original preservado após novo alerta. [Guia e evidências da contenção](../mitigacoes/bola/README.md#ensaio-de-28112026)

O Suricata lê o cabeçalho Authorization nas consultas GET de localização de veículo para 192.168.1.5:8888. O Lua calcula o SHA-256 da credencial e extrai o UUID da URL. A saída dedicada contém apenas tipo do evento, horário, hash da credencial, UUID, IPs e porta de destino. O token Bearer original e o corpo da requisição ficam fora desse registro. O Wazuh usa o hash para agrupar consultas pela mesma credencial. O IP serve de contexto.

O agente Wazuh lê o JSONL de veículos junto ao EVE. No Manager, a regra 100102 seleciona a consulta e a 100103 exige a mesma credencial em dois UUIDs distintos em até 180 segundos. Se duas pessoas na mesma rede consultarem seus próprios veículos com tokens diferentes, cada consulta fica em um grupo diferente. O par não gera o alerta nem o bloqueio. Esse ajuste permitiu atribuir o padrão de BOLA do ensaio à credencial que consultou os dois objetos. [Coleta do agente](regras/vehicle-token/agent-localfile.xml) · [XML do Manager](regras/vehicle-token/vehicle-token-rules.xml)

**Aplicação no Windows.** A gravação direta em Program Files exigiu elevação administrativa. No PowerShell como administrador, execute a linha abaixo para inserir a entrada, manter um backup e reiniciar o agente. O script verifica o XML e evita duplicar a fonte.

```powershell
& 'D:\projetoIntegrador\docs\caderno-de-testes\regras\vehicle-token\habilitar-coleta.ps1'
```


[Apresentação](../../README.md) · [Relatório técnico](../relatorios/TECNICO.md) · [Correções OWASP](../relatorios/RECOMENDACOES-DE-MITIGACAO.md)

Esta é uma das fichas de teste do projeto de defesa de APIs com crAPI, Suricata e Wazuh. Aqui documento dois casos de BOLA, o raciocínio usado para desenvolver suas detecções e as evidências obtidas durante os testes.

A configuração do laboratório é compartilhada com as demais fichas de teste e está nos [documentos de ambiente e coleta](../laboratorio/ARQUITETURA.md). Este relato se concentra no que executei para estes dois casos.

**Testes documentados:** novembro de 2026.

| Caso desta ficha de teste | Referência no crAPI | Resultado de detecção |
| --- | --- | --- |
| [Localização de veículos](#bola-veiculos) | Challenge 1 | Alerta 100101 por IP na primeira versão. A versão final disparou a 100103 por credencial e conteve a consulta seguinte |
| [Relatórios de mecânicos](#bola-relatorios) | Challenge 2 | Alerta 100112 gerado para uma sequência de cinco IDs |


## Contexto dos testes

Usei o notebook Linux para fazer as consultas ao crAPI em `192.168.1.5:8888`. O Suricata observou o tráfego no Windows e o agente encaminhou os registros ao Wazuh na AWS. No caso dos relatórios, acrescentei um correlator PowerShell à defesa para analisar os IDs.

As capturas abaixo são evidências de etapas e execuções específicas desta ficha de teste. As respectivas legendas indicam o que cada imagem demonstra.

<a id="bola-veiculos"></a>

## 1. BOLA — localização de veículos

### O teste que executei

Com uma conta de teste autenticada, usei a consulta de localização do dashboard e examinei a requisição pelo navegador. O veículo era identificado por um UUID no caminho:

```http
GET /identity/api/v2/vehicle/{UUID}/location
```

A partir dessa requisição, testei a consulta a outro veículo alterando o UUID. O crAPI retornou HTTP 200 com os dados de localização.

No ensaio final, o hash de uma única credencial relacionou as duas consultas. A condição da regra fica documentada no [ajuste de coleta](#ajuste-de-coleta-para-bola-em-veículos).

### Como pensei a detecção

Minha primeira ideia era comparar o usuário autenticado com o proprietário do veículo. Porém, os logs de acesso examinados não traziam essa associação. Eles mostravam a consulta, mas não forneciam a identidade necessária para concluir se o acesso era permitido.

Por isso, escolhi um sinal comportamental:

> O mesmo IP consultou a localização de dois veículos diferentes, no mesmo servidor, em uma janela de 60 segundos.

Essa escolha permite detectar uma mudança rápida de objeto consultado. Usei **baixa severidade**, porque o padrão também pode acontecer em situações legítimas, como múltiplas contas ou pessoas compartilhando um IP.

Embora a interface observada incentive o uso inicial de um veículo, o backend permite múltiplos veículos por usuário. Portanto, a regra não se baseia em uma garantia de “um carro por conta”.

### O que apareceu no Suricata

Fiz as consultas pelo Linux e conferi o arquivo `eve.json`. Os registros HTTP continham o IP do cliente, a URL com o UUID e o status da resposta.

![Captura do Suricata com consultas a dois veículos diferentes](../evidencias/bola/2026-11-04-suricata-consultas-http.png)

*Figura 1 — Na captura das 11:31, o cliente 192.168.1.11 consultou dois UUIDs diferentes com cerca de seis segundos de intervalo. Os dois eventos HTTP mostram resposta 200.*

| Consulta | Horário da captura | Veículo |
| --- | --- | --- |
| Primeira | 11:31:22 | `911855de-e9e8-4a22-a302-d8cbdf9a0e5d` |
| Segunda | 11:31:28 | `a56b7bd3-7ff5-4697-baf1-82403022680a` |

Com isso, confirmei que os dados necessários estavam disponíveis. Para esta detecção, utilizei os registros normais de HTTP; não precisei que uma assinatura de ataque do Suricata disparasse primeiro.

### A regra que desenvolvi

Organizei a lógica em duas regras no arquivo `bolaDetection.xml`:

| Regra | O que faz |
| --- | --- |
| **100100** | Identifica uma consulta GET ao endpoint de localização na porta 8888. |
| **100101** | Correlaciona duas dessas consultas com o mesmo IP de origem e destino, mas URLs de veículos diferentes, dentro de 60 segundos. |

![Regras personalizadas de BOLA cadastradas no Wazuh](../evidencias/bola/2026-11-04-wazuh-regras-bola.png)

*Figura 2 — Regras cadastradas no Manager. A 100100 é uma regra de apoio, de nível 1; a 100101 gera o alerta de nível 3. A listagem demonstra o cadastro; os testes seguintes demonstram o funcionamento.*

Para esta ficha de teste, as regras aproveitam o reconhecimento de eventos HTTP que já existe no Wazuh. A regra de apoio usa a `86602`, e a correlação compara as ocorrências selecionadas.

No formato de URL aceito pela regra, apenas o UUID varia. Assim, comparar URLs diferentes permite identificar a troca de veículo. Esta versão aceita somente o caminho esperado, com UUID minúsculo e sem parâmetros extras.

### Validação no teste de regras

No **Ruleset Test**, inseri dois eventos HTTP reais na mesma sessão, um por linha. Os eventos eram das 11:36:41 e 11:36:45, com o mesmo IP e veículos diferentes.

O resultado foi:

```text
Primeiro evento
  Regra: 100100
  Nível: 1

Segundo evento
  Regra: 100101
  Nível: 3
  Frequency: 2
  Alert to be generated.
```

*Trecho resumido da saída textual do teste enviada durante a validação.*

Esse teste confirmou a interpretação dos campos e a correlação na sessão. Em seguida, reiniciei o Manager para carregar as regras no processamento real e fiz novas consultas pelo notebook Linux.

### O alerta que apareceu no Wazuh

O primeiro disparo observado apareceu às **11:46:40**. Repeti o cenário e obtive outro alerta às **11:55:13**.

No painel, procurei pela regra:

```text
rule.id: "100101"
```

O evento real apresentou:

```text
Regra:       100101
Nível:       3
Origem:      192.168.1.11
Destino:     192.168.1.5:8888
Tipo:        http
Resposta:    200
Horário:     04/11/2026 às 11:55:13.480
```

A descrição registrada foi:

> crAPI: possível BOLA ou enumeração de veículos. IP 192.168.1.11 consultou localizações de veículos diferentes em 60 segundos. Consulta atual: /identity/api/v2/vehicle/a56b7bd3-7ff5-4697-baf1-82403022680a/location

A confirmação está no campo **`rule.id: 100101`** do alerta real. A imagem de regras cadastradas, sozinha, não comprovaria esse resultado.

- [Consultar o trecho estruturado do alerta no Wazuh](../evidencias/bola/2026-11-04-115513-wazuh-100101.json).
- [Consultar o evento HTTP original que completou a correlação](../evidencias/bola/2026-11-04-115511-suricata-http.json).

O arquivo de alerta é uma seleção dos campos fornecidos pelo painel, com o horário normalizado para UTC−03:00. O JSON do Suricata preserva o `full_log` recebido. O evento que aparece no alerta é a consulta que completou a correlação; o par inteiro não aparece necessariamente nesse mesmo documento.

### Como diferenciei o alerta da ficha de teste dos demais registros

Durante o teste, também apareceram muitos alertas padrões do Suricata. Entre eles estava `HTTP Response excessive header repetition`, classificado no Wazuh pela regra `86601`.

![Alertas de cabeçalhos HTTP observados durante as consultas](../evidencias/bola/2026-11-04-suricata-dois-veiculos.png)

*Figura 3 — Captura adicional das transações às 11:55. Esses registros são da assinatura Suricata 2221036, relacionada a cabeçalhos HTTP; não são o alerta de correlação de BOLA.*

Para acompanhar somente as detecções do projeto, utilizei o grupo das regras:

```text
rule.groups: "crapi"
```

Isso deixa a visualização mais clara. O filtro não interrompe a coleta nem remove os outros registros.

### Transição para a detecção por credencial

O Ruleset Test e o alerta 100101 documentam a detecção inicial por IP. A validação de 28/11 registrou a regra por credencial e a recusa pelo proxy. [Ensaio com a regra 100103](../mitigacoes/bola/README.md)


<a id="bola-relatorios"></a>

## 2. BOLA — relatórios de mecânicos

### O cenário e o raciocínio da detecção

No segundo challenge de BOLA, o objeto consultado é um relatório de mecânico. A requisição leva um identificador numérico:

```http
GET /workshop/api/mechanic/mechanic_report?report_id=5
```

Um usuário pode ter vários relatórios e consultar mais de um deles legitimamente. Por isso, escolhi observar uma sequência de consultas que pudesse indicar uma tentativa de descobrir relatórios alterando o ID.

| Critério para a mesma credencial em até 60 segundos | Regra | Resposta |
| --- | --- | --- |
| Cinco IDs distintos | 100111, nível 7 (Medium) | Alerta para investigação |
| Cinco IDs consecutivos com incremento de um | 100112, nível 12 (High) | Alerta e bloqueio temporário do token na rota de relatórios |

No ensaio de 03/12, o agente instalou o bloqueio por token cerca de 1,28 s após o alerta. O ID 6 ainda recebeu HTTP 200 antes da instalação. Depois, uma consulta com ID válido recebeu HTTP 500 e o operador observou a interrupção do acesso. A origem do HTTP 500 ficou sem diagnóstico até o encerramento da entrega. [Ensaio de contenção](../mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026)

### Como implementei a análise dos IDs

Para comparar os números e contar IDs únicos, utilizei um script PowerShell no Windows. O XML de regras do Wazuh não calcula diretamente a sequência `+1`, e `different_field` com frequência maior não garante uma contagem de IDs únicos.

O script lê os eventos Lua do Suricata, que contêm o `report_id` e o hash do token. Ele agrupa as consultas pelo hash, destino e porta. Cinco consultas repetidas ao mesmo relatório não completam a contagem de cinco IDs distintos.

Quando encontra o padrão, grava um evento JSON em um arquivo separado. O agente encaminha esse resultado ao Wazuh, onde as regras classificam o alerta.

```mermaid
flowchart LR
    A["Suricata Lua<br/>hash do token e ID do relatório"] --> B["Correlator PowerShell<br/>IDs distintos e sequência +1"]
    B --> C["Arquivo de correlações<br/>JSON por linha"]
    C --> D["Agente Windows"]
    D --> E["Wazuh Manager<br/>Regras 100110–100112"]
```

O correlator mantém, em execução, as janelas usadas para a análise dos relatórios. A versão final da detecção de veículos usa a saída Lua do Suricata.

### Configuração específica desta detecção

No agente Windows, adicionei o arquivo de saída do correlator à coleta, dentro de `<ossec_config>`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>D:\projetoIntegrador\logs\crapi-report-correlations.jsonl</location>
</localfile>
```

![Bloco de coleta do correlator no agente Windows](../evidencias/bola/relatorios/2026-11-04-agent-coleta-correlator.png)

*Figura 4 — O bloco localfile aponta para os eventos derivados do correlator. A coleta original do eve.json também foi mantida.*

Em seguida, iniciei o script. O terminal mostrou o arquivo de entrada e o de saída:

![Correlator PowerShell em execução no Windows](../evidencias/bola/relatorios/2026-11-04-correlator-em-execucao.png)

*Figura 5 — Captura histórica da inicialização em 04/11. Entrada em D:\suricata\log\eve.json e saída em D:\projetoIntegrador\logs\crapi-report-correlations.jsonl. Essa captura documenta a inicialização do componente; o alerta abaixo comprova o resultado do fluxo real.*

No Manager, a regra `100110` reconhece os eventos produzidos pelo correlator. As regras `100111` e `100112` classificam, respectivamente, a contagem de IDs distintos e a sequência incremental.

### Executei a sequência de consultas

Com o Suricata, o correlator e o agente ativos, fiz as consultas aos IDs:

```text
1 → 2 → 3 → 4 → 5
```

As cinco requisições partiram de `192.168.1.11` para `192.168.1.5:8888`. O evento derivado registrou o primeiro acesso às **17:50:36.596679** e o último às **17:51:17.454692**, em 04/11/2026, UTC−03:00.

O intervalo foi de aproximadamente **40,86 segundos**, dentro da janela de 60 segundos.

![Registros de fluxos TCP HTTP capturados pelo Suricata durante o teste](../evidencias/bola/relatorios/2026-11-04-suricata-fluxos-relatorios.png)

*Figura 6 — O Suricata registrou fluxos HTTP entre o cliente Linux e o servidor. O print mostra eventos flow, com contadores de pacotes e horários de conexão; não exibe os report_id. A evidência da sequência de IDs está no evento derivado e no alerta do Wazuh.*

Alguns fluxos aparecem com `alerted: false`. Esse campo indica que não houve alerta de assinatura do Suricata naquele fluxo; ele não impede a detecção externa a partir dos registros HTTP.

### Confirmei a regra 100112 no Wazuh

O alerta apareceu no índice `wazuh-alerts-4.x-2026.11.04` às **17:51:18.235**.

| Campo registrado | Valor |
| --- | --- |
| Regra | **100112** |
| Nível | **5** |
| Tipo da detecção | `sequential_ids` |
| Origem | `192.168.1.11` |
| Destino | `192.168.1.5:8888` |
| Requisições na janela | **5** |
| IDs distintos | **5** |
| Sequência identificada | **1, 2, 3, 4, 5** |
| Janela configurada | **60 segundos** |
| Intervalo observado | **Aproximadamente 40,86 segundos** |
| Último relatório consultado | `report_id=5` |
| Status da última consulta | **200** |
| Agente | `001`, Windows |
| ID do documento | `1793825478.6487017` |

A descrição original do alerta foi:

> crAPI: possivel enumeracao sequencial de relatorios. IP 192.168.1.11 consultou cinco IDs incrementando +1 em 60 segundos. Sequencia: 1,2,3,4,5.

Trecho dos campos fornecidos pelo painel:

```text
data.detection:       sequential_ids
data.request_count:   5
data.distinct_count:  5
data.sequence_ids:    1,2,3,4,5
data.window_seconds:  60
rule.id:             100112
rule.level:          5
location:            D:\projetoIntegrador\logs\crapi-report-correlations.jsonl
```

Arquivos de evidência:

- [Evento original do correlator, preservado a partir do full_log](../evidencias/bola/relatorios/2026-11-04-175117-correlator-sequential.json).
- [Trecho estruturado do alerta Wazuh 100112](../evidencias/bola/relatorios/2026-11-04-175118-wazuh-100112.json).

O JSON do alerta é uma seleção dos campos enviados nesta validação, sem a duplicação da interface, e não uma exportação integral do índice. O horário externo foi normalizado para UTC−03:00. Os horários internos do correlator estão em UTC: **20:50:36 a 20:51:17**, equivalentes aos **17:50:36 a 17:51:17** apresentados no relato.

O campo `current_http_status: 200` descreve a última consulta. Esse documento sozinho não demonstra o status de todas as cinco respostas nem o proprietário de cada relatório.

### Resultado da enumeração de relatórios

O teste confirmou o fluxo **Suricata → correlator → agente Windows → Wazuh** e o disparo da regra de enumeração sequencial em tráfego real.

A sequência de cinco IDs acionou a regra 100112, nível 5 na rodada de 04/11. A 100111 descreve a condição de IDs distintos. O ensaio documentado confirma a classificação sequencial. A autorização para cada relatório é uma propriedade da aplicação.

<a id="ffuf-2026-11-17"></a>

## 3. Validação automatizada dos relatórios com ffuf — 17/11/2026

Depois da consulta manual, utilizei o ffuf para enumerar `report_id` com uma lista de IDs. A ideia foi avaliar a detecção diante de uma ferramenta de fuzzing pronta, usando seus recursos normais, sem desenvolver um script de ataque ou um template para o crAPI.

O endpoint e o parâmetro foram informados à ferramenta, assim como o token de uma sessão. O caráter genérico está na ferramenta e no mecanismo de enumeração; a execução continua direcionada a uma operação conhecida. A regra observa a sequência de IDs e os IPs, não o nome do programa que gerou o tráfego.

### Execução e respostas

O terminal identifica ffuf v2.1.0-dev com uma thread. Ele mostra 20 entradas concluídas, sem erros, em cerca de 11 segundos. As respostas visíveis para os IDs 1 a 20 têm status 200. O print não traz o horário de início. A síntese foi incluída no lugar do print do terminal, que exibe o token de autenticação.

### Tráfego automatizado visto pelo Suricata

![Suricata registra consultas de relatórios com User-Agent do ffuf](../evidencias/validacao/2026-11-17_FFUF-F01/02-suricata-relatorios.png)

*O recorte mostra consultas a IDs de relatórios, com `Fuzz Faster U Fool v2.1.0-dev`, origem `192.168.1.12` e destino `192.168.1.5:8888`. As linhas completas visíveis vão aproximadamente de 16:18:21.467476 a 16:18:27.919712−03:00; a primeira linha, do ID 6, está cortada.*

<details>
<summary>Ver o segundo recorte do Suricata</summary>

![Recorte sobreposto das consultas aos IDs 12 a 20](../evidencias/validacao/2026-11-17_FFUF-F01/03-suricata-recorte.png)

*Este segundo print repete parte dos mesmos eventos; não deve ser somado como um novo conjunto de requisições. Nos eventos legíveis, o fluxo é `508891641991958`, com porta de origem `34938` e `tx_id` variando entre as consultas.*

</details>

### Alerta de sequência no Wazuh e ajuste para Medium

![Wazuh registra cinco IDs sequenciais de relatórios](../evidencias/validacao/2026-11-17_FFUF-F01/04-wazuh-correlacao.png)

![Regra 100112 com nível 7 Medium e sequência 1 a 5](../evidencias/validacao/2026-11-17_FFUF-F01/05-wazuh-regra-medium.png)

| Campo observado | Valor |
| --- | --- |
| Cliente → servidor | `192.168.1.12` → `192.168.1.5:8888` |
| Detecção | `sequential_ids` |
| IDs / quantidade distinta / requisições | `1,2,3,4,5` / `5` / `5` |
| Janela configurada | `60` segundos |
| Primeira consulta | `2026-11-17T19:21:00.3935940+00:00` — 16:21:00.393594 em UTC−03 |
| Última consulta | `2026-11-17T19:21:02.8514040+00:00` — 16:21:02.851404 em UTC−03 |
| Intervalo entre as consultas | Aproximadamente `2,458` segundos |
| Consulta atual | `GET /workshop/api/mechanic/mechanic_report?report_id=5` |
| Status da consulta atual | `200` |
| Alerta Wazuh | `100112`, **nível 7 / Medium**, às `16:21:05.412` |
| Identificador do documento | `1794943265.183688` |

A regra `100112` apareceu com nível 5 em 04/11 e nível 7 em 17/11. A cópia do [XML de referência](regras/mechanicReportsDetection.xml) contém as severidades atuais por credencial. A ficha B-03 registra a configuração então vigente com **nível 8** em 23/11. [Relatório da Unidade 3](../../Projeto-Integrador-Unidade-3.pdf)

**Relação entre as capturas.** O executor atribuiu o alerta ao ffuf. As capturas do Suricata registram 16:18 e o alerta corresponde à janela das 16:21. O conjunto preserva dois momentos distintos. O evento derivado não inclui User-Agent.

### O que esta evidência acrescenta

A validação amplia o caso manual: mostra uma enumeração automatizada por ferramenta pronta e preserva um alerta real do padrão monitorado, agora com prioridade Medium. A associação entre o alerta e o ffuf é informada pelo executor e é compatível com o comportamento, com a lacuna temporal explicitada acima.

O alcance continua sendo **possível enumeração associada a BOLA de relatórios**. Respostas 200 e variação de IDs não comprovam, sozinhas, a propriedade dos objetos. Não há nova validação automatizada de BOLA de veículos neste conjunto, nem demonstração de bloqueio.

[Inventário, transcrição e procedência](../evidencias/validacao/2026-11-17_FFUF-F01/README.md).


## Resultado das duas detecções

Em veículos, a regra por credencial reconheceu o cenário de BOLA no ensaio e acionou o bloqueio temporário. Em relatórios, a sequência por credencial acionou a regra 100112 e instalou a contenção temporária por token. A autorização por objeto é a correção de causa recomendada para ambos os serviços. [Mitigação em veículos](../mitigacoes/bola/README.md) · [Recomendações de mitigação](../relatorios/RECOMENDACOES-DE-MITIGACAO.md)

## Referências e detalhes

- [Plano técnico de detecção](../PLANO-DETECCAO-CRAPI.md).
- [Configuração da coleta](../laboratorio/COLETA.md).
- [Inicialização do laboratório](../laboratorio/INICIALIZACAO.md).
- [Challenges oficiais do crAPI](https://github.com/OWASP/crAPI/blob/develop/docs/challenges.md).

As capturas representam etapas e execuções diferentes, identificadas pelas legendas. Os horários deste relato são apresentados em UTC−03:00.
