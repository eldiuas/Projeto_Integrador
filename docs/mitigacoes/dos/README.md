# Contenção de DoS por volume de requisições

**Resultado de 26/11/2026.** O Parrot perdeu acesso ao crAPI durante o ensaio. O agente Windows registrou a instalação do bloqueio 726,6 ms após o alerta de DoS e registrou a remoção cerca de dez minutos depois. O controle observa a frequência das chamadas no Wazuh e aplica a contenção no firewall do host Docker. O OpenResty continua encaminhando as chamadas enquanto a regra de bloqueio ainda não entrou em vigor.

## Indicadores de desempenho da mitigação (KPIs)

**Objetivo.** Verificar se o alerta de volume resulta em contenção automática, quanto tempo a ação leva e se a regra temporária é retirada. A linha de base é a execução de 09/11/2026, com detecção ativa e 42 de 42 POSTs respondidos com HTTP 200. Em 26/11, duas execuções do mesmo cenário produziram pares de instalação e remoção vinculados ao respectivo alerta. [Linha de base de 09/11](../../caderno-de-testes/DOS.md) · [Registro da manhã](evidencias/resposta-manha.jsonl) · [Registro da tarde](evidencias/resposta.jsonl)

| Indicador e cálculo | Antes · 09/11 | Depois · 26/11 | Leitura operacional |
| --- | --- | --- | --- |
| Cobertura da resposta automática = rodadas com instalação registrada / rodadas com alerta High | 0/1 (0%) | 2/2 (100%) | Nas duas rodadas, o alerta acionou o firewall. |
| Tempo do alerta à instalação = horário da regra instalada − horário do alerta | Sem ação automática | 762,7 ms de manhã e 726,6 ms à tarde. Média de **744,7 ms** | Ambas as instalações ocorreram em menos de um segundo após o alerta. |
| Remoções concluídas = bloqueios com registro de remoção / bloqueios instalados | Inaplicável | 2/2 (100%) | O agente encerrou as duas ações temporárias. |
| Duração registrada = horário do registro de remoção − horário da instalação | Inaplicável | 600,678 s de manhã e 600,745 s à tarde | Nas duas rodadas, a remoção foi registrada a menos de um segundo do prazo configurado de 600 s. |

**Retorno do acesso.** Após o bloqueio das 11h16, o agente registrou a remoção às 11h26min43s. O executor confirmou que voltou a acessar o crAPI pelo mesmo Parrot na rodada das 16h54, sem captura de tela específica da retomada. O EVE corrobora a observação com um HTTP 200 às 16h54min09s, vindo de 192.168.1.12. Isso estabelece que o acesso já havia retornado naquele horário. O instante da primeira resposta bem-sucedida após a liberação permanece indeterminado. [Eventos HTTP da tarde](evidencias/suricata.txt)

**Critério de medição.** Os indicadores foram definidos para este controle segundo a abordagem de seleção de medidas do NIST SP 800-55 Vol. 1. A cobertura e a latência acompanham a contenção de incidentes descrita no NIST CSF 2.0 (RS.MI-01). A unidade de análise é uma rodada com alerta 100123, vinculada pelo ID às ações do agente. A amostra cobre uma origem e um endpoint. Sustenta a conclusão de contenção de DoS por IP no laboratório. A eficácia contra tráfego distribuído (DDoS) exigiria evidência de múltiplas origens. [NIST SP 800-55 Vol. 1](https://csrc.nist.gov/pubs/sp/800/55/v1/final) · [NIST CSF 2.0](https://doi.org/10.6028/NIST.CSWP.29)

## Política e indicadores observados

| Campo | Valor observado |
| --- | --- |
| Origem e destino | Parrot OS 192.168.1.12 → Windows 192.168.1.5, TCP 8888 |
| Operação que alimenta a contagem | POST /workshop/api/merchant/contact_mechanic |
| Indicador comportamental | 40 POSTs da mesma origem para o mesmo destino em 60 s |
| Coleta | Suricata EVE, event_type http, agente Wazuh 001, decoder json |
| Resposta da aplicação | HTTP 200 nos 43 POSTs registrados |
| Contexto do cliente | User-Agent de Chrome 143 em Linux x86_64 |
| Alerta | Regra 100123, nível 12, ID 1795722882.325462 |
| Alcance e duração configurada | Bloqueio de entrada do IP de origem para todas as rotas do site em TCP 8888 por 600 s |

A combinação de origem, destino, operação e volume identifica o comportamento no laboratório. Um POST isolado com HTTP 200 também ocorre no uso legítimo. [Captura do alerta no Wazuh](../../evidencias/dos/2026-11-26-wazuh-evento.png)

![Origem, destino e metadados HTTP no evento do agente 001](../../evidencias/dos/2026-11-26-wazuh-evento.png)

## Como a detecção aciona a defesa

1. **Agente Windows.** O Suricata registra as transações em EVE. O agente lê o JSON e o envia ao Manager na AWS. O trecho do ossec.conf inclui a coleta e a habilitação da resposta ativa. [Configuração do agente](agente.xml)
2. **Manager.** A regra 100120 seleciona os POSTs ao endpoint na porta 8888. As regras 100121, 100122 e 100123 acompanham os limiares de 10, 20 e 40. A associação em ossec.conf usa apenas 100123, executa a ação no agente de origem (local) e define timeout de 600 segundos. [Regras de detecção do projeto](../../caderno-de-testes/regras/contactMechanicDos.xml) · [Configuração de resposta do Manager](manager.xml)
3. **Firewall do Windows.** No comando add, o executável verifica regra, agente, destino e origem, negocia a chave de deduplicação com o Wazuh e cria a regra de entrada com o IP de data.src_ip. No comando delete, remove a regra pelo nome. Cada ação grava o ID do alerta no arquivo active-response/crapi-dos-response.jsonl do agente. [Código C# completo](crapi-dos-block.cs) · [Executável instalado](crapi-dos-block.exe) · [Leitura das métricas](Medir-Bloqueio.ps1)

SHA-256 conferido entre o executável instalado e a cópia do projeto: D5595A4AE5E94B60F8A27CB82633B4E00F099D2F04F94F00E3405B0770481CD8.

![Regra 100123, frequência, nível e ID do alerta](../../evidencias/dos/2026-11-26-wazuh-100123.png)

## Linha do tempo da execução

Horários de São Paulo (UTC−03). O sufixo Z no PowerShell indica UTC. O alerta das 19:54:42.641Z corresponde exatamente às 16:54:42.641 locais. O ID 1795722882.325462 também vincula o alerta às ações de instalação e remoção.

| Horário local | Evidência |
| --- | --- |
| 16:54:09.606496 | Primeiro POST da captura, com HTTP 200. |
| 16:54:40.780861 | Evento EVE usado pelo alerta. Porta de origem 41226. |
| 16:54:42.641 | Alerta 100123 registrado pelo Manager. |
| 16:54:42.989566 | Último POST com HTTP 200 no trecho fornecido. |
| 16:54:43.092215 | Entrada no executável no agente Windows. |
| 16:54:43.367613 | Retorno da API do firewall após instalar a regra. |
| 17:04:44.112562 | O agente registra a remoção da regra. |

O recorte contém 43 transações HTTP e oito resumos de fluxo. Três POSTs receberam HTTP 200 depois do evento que alimentou o alerta e antes da instalação do bloqueio. Os registros posteriores de tipo flow descrevem conexões observadas pelo IDS. [Log do Suricata](evidencias/suricata.txt) · [Alerta integral do Wazuh](evidencias/wazuh.txt)

![Medição do intervalo entre alerta e instalação da regra no Windows](../../evidencias/dos/2026-11-26-tempo-resposta.png)

**Medição.** Do evento EVE ao alerta decorreram aproximadamente 1,860 s. Do alerta à instalação decorreram 726,6 ms, incluindo 273,8 ms dentro do executável. A comparação entre máquinas depende da sincronização dos relógios. Entre a instalação e o registro da remoção decorreram 600,745 s. [Registros installed e removed da mesma rodada](evidencias/resposta.jsonl)

**Limites da validação.** A perda de acesso foi observada no Parrot pelo executor. O material registra a instalação e a remoção no host. A cronometragem termina na instalação e na remoção da regra. O retorno do acesso do Parrot aparece no HTTP 200 da rodada da tarde. Clientes que compartilham o IP de origem também ficam sujeitos ao bloqueio.
