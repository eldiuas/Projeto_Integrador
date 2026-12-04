# Arquitetura e alcance da defesa

[Apresentação](../../README.md) · [Inicialização](INICIALIZACAO.md) · [Coleta](COLETA.md)

O laboratório acompanha a requisição até a classificação no SIEM e a contenção observada em cada caso.

## Caminho observado

```mermaid
flowchart LR
    L[Cliente Linux] -->|HTTP na LAN, porta 8888| C[crAPI no Docker / WSL2]
    S[Suricata no Windows] -. captura na Ethernet .-> C
    S --> E[eve.json]
    S -->|Lua: hash do token e UUID| V[JSONL de veículos]
    V --> A
    E --> A[Agente Wazuh no Windows]
    S -->|Lua com hash do token e ID do relatório| P[Correlator PowerShell]
    P --> J[JSONL de correlações]
    J --> A
    A --> M[Wazuh Manager na AWS]
    M --> I[Indexação e dashboard]
    M -->|Active Response| A
```

| Componente | Papel e referência do ambiente |
| --- | --- |
| Cliente Linux | Origem dos testes; `192.168.1.11` nos casos BOLA e `192.168.1.12` nos casos DoS/cupons |
| Windows e Docker Desktop/WSL2 | Publicação do crAPI em `192.168.1.5:8888`, encaminhada ao frontend na porta 80 |
| Suricata | Captura passiva na interface Ethernet; EVE em `D:\suricata\log\eve.json` |
| Correlator | Análise adicional dos IDs de relatórios; [código versionado](../../scripts/crapi-report-correlator.ps1) |
| Agente Wazuh | Coleta EVE e JSONL do correlator; envia ao Manager |
| EC2 | Hospeda os componentes centrais do Wazuh; o endereço público deve ser conferido ao iniciar |

As referências de implementação registradas são Suricata 8.0.7 e Wazuh 4.9.2. Os endereços são os dos testes preservados; não representam uma exigência para reproduzir o projeto.

## Decisões que afetam a leitura dos resultados

- **Visibilidade HTTP:** o sensor observa a entrada do crAPI pela LAN. A captura atual não cobre automaticamente tráfego entre containers ou todo o tráfego de saída.
- **Identidade.** A regra final de veículos correlaciona o hash da credencial e os UUIDs. O correlator de relatórios agrupa por hash da credencial, destino e porta para reconhecer enumeração.
- **Body:** os registros HTTP comuns dão contexto. Nos cupons, assinaturas de observação geram eventos de alerta com o corpo para posterior análise no Wazuh.
- **Estado:** o correlator precisa permanecer em execução e perde a janela de contagem ao reiniciar. Ele é usado para relatórios, não para DoS ou injeções.
- **Disponibilidade:** os 8 GB da EC2 pertencem à infraestrutura do SIEM. Esse número não define a capacidade do crAPI hospedado no Windows.
- **Ação de segurança.** O firewall conteve DoS por IP. A resposta a BOLA aplica bloqueios por token nas rotas de localização e de relatórios. O OpenResty recusou também entradas suspeitas nas duas rotas de cupons. [Controles e resultados](../validacao/CORRECOES-MINIMAS.md)

O acesso em HTTP é útil para a inspeção deste laboratório. Em uma arquitetura com HTTPS, seria necessário definir um ponto autorizado de inspeção após a terminação TLS ou outra fonte de telemetria. Não se deve presumir que a mesma captura de rede enxergará bodies cifrados.

## Fronteiras e alcance dos controles

| Fronteira | Risco/limitação observado | Encaminhamento |
| --- | --- | --- |
| Cliente → API | IDs e campos JSON controlados pelo cliente chegam a operações sensíveis | Autorizar objetos e validar os dados no servidor |
| API → banco | As respostas dos testes de cupons demonstram manipulação da consulta | Corrigir a construção das consultas e os tipos aceitos |
| Operação repetível | Muitas chamadas de `contact_mechanic` foram aceitas | Definir limites por operação e validar o impacto |
| Sensor → SIEM | Nem todo evento coletado vira alerta indexado | Verificar captura, transporte e classificação como etapas distintas |

O [relatório técnico](../relatorios/TECNICO.md) relaciona os resultados às evidências. O [plano OWASP](../relatorios/RECOMENDACOES-DE-MITIGACAO.md) trata das recomendações de arquitetura.
