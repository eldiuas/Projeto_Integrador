# Contenção de BOLA por credencial

A regra Wazuh `100103` correlaciona duas consultas com o mesmo hash de token e UUIDs de veículos diferentes em 180 segundos. Quando ela dispara no agente Windows `001`, a Active Response registra um bloqueio de 600 segundos para aquele hash. O OpenResty verifica a credencial na rota de localização antes de encaminhar ao serviço Identity. Uma credencial bloqueada recebe HTTP 403. Outros tokens do mesmo IP seguem para a aplicação.

Na regra inicial, duas contas legítimas na mesma rede podiam ser agrupadas pelo IP. Na regra final, duas consultas a UUIDs diferentes só formam um par se usarem a mesma credencial. Isso elimina o falso positivo de duas contas com tokens distintos consultando seus próprios veículos no mesmo IP. No ensaio, o Wazuh identificou o cenário de BOLA pela mesma credencial em dois veículos. Somente o hash dessa credencial entrou na lista de bloqueio.

## Como os componentes se comunicam

1. **Entrada no crAPI.** O Docker publica a porta TCP 8888 do Windows e encaminha as requisições ao OpenResty no contêiner crapi-web. O OpenResty encaminha as chamadas de identidade ao serviço crapi-identity. O Suricata observa esse tráfego em paralelo na interface do Windows.
2. **Lua do Suricata.** O arquivo vehicle-token.lua seleciona transações GET de localização de veículos para 192.168.1.5:8888. Extrai o UUID da URL e lê o Bearer no cabeçalho Authorization. Grava uma linha em D:\suricata\log\crapi-vehicle-token.jsonl com o SHA-256 do token, UUID, horário, IPs e porta. O Bearer original fica fora desse registro. Cada consulta compatível gera um evento para que o Manager possa comparar as consultas. [Configuração Lua do Suricata](../../caderno-de-testes/regras/vehicle-token/suricata-output.yaml) · [Código de coleta](../../caderno-de-testes/regras/vehicle-token/vehicle-token.lua)
3. **Agente e Manager.** O agente 001 lê o JSONL por meio de localfile e envia os eventos ao Manager na AWS pela conexão TCP 1514. A regra 100102 reconhece o evento e seus campos. A 100103 alerta ao observar dois UUIDs distintos associados ao mesmo token_sha256 em 180 segundos. O Manager associa as regras 100103 e 100112 à Active Response crapi-bola-block e manda executá-la no agente de origem. [Coleta do agente](../../caderno-de-testes/regras/vehicle-token/agent-localfile.xml) · [Regras de detecção](../../caderno-de-testes/regras/vehicle-token/vehicle-token-rules.xml) · [Active Response do Manager](manager.xml)
4. **Resposta no Windows.** O crapi-bola-block.exe confere o ID da regra, o agente, a origem do log, o destino e o hash. Cria o arquivo de extensão .block em C:\ProgramData\crapi-bola-response usando o hash como nome. O conteúdo guarda a expiração em milissegundos desde a época Unix. A validade é de 600 segundos a partir da instalação. O programa registra installed com o ID do alerta em active-response\crapi-bola-response.jsonl. Se já houver um bloqueio ativo para aquele hash, registra already_blocked e mantém o prazo original. [Código da resposta](crapi-bola-block.cs)
5. **Lua do OpenResty.** O Compose monta a pasta de bloqueios como /run/crapi-bola em modo somente leitura no crapi-web. A diretiva access_by_lua_file chama vehicle-access.lua antes do encaminhamento. Na rota de localização, esse Lua calcula o mesmo SHA-256 do Bearer e procura o arquivo daquele hash. Se a expiração ainda estiver no futuro, o OpenResty encerra a requisição com HTTP 403. Consultas com outros tokens ou com bloqueio vencido seguem o fluxo normal da aplicação. [Configuração do volume](compose.bola.yaml) · [Código do filtro](openresty/vehicle-access.lua)

A ligação entre a detecção e o proxy é o arquivo de bloqueio compartilhado. O agente escreve a expiração e o OpenResty lê o estado ao receber a próxima consulta. Como o acionamento é posterior ao alerta, consultas anteriores à instalação podem receber HTTP 200. A linha do tempo do ensaio mostra essa transição e vincula as etapas pelo ID do alerta. [Ensaio de 28/11/2026](#ensaio-de-28112026)

## Retenção do estado de bloqueio

A pasta compartilhada C:\ProgramData\crapi-bola-response serve como estado temporário da contenção. Cada arquivo .block guarda a expiração de um hash sinalizado pela regra 100103. O OpenResty deixa de aplicar o bloqueio após 600 segundos. A implementação atual remove arquivos expirados na próxima execução da resposta. Se não houver outro alerta, um arquivo expirado pode permanecer no disco.

Em produção, programar a limpeza dessa pasta a cada 10 minutos. A limpeza deve excluir somente os arquivos cuja expiração já passou, para preservar o prazo completo dos bloqueios ativos. O prazo de bloqueio vale para o estado consultado pelo OpenResty. O JSONL do Suricata e os alertas do Wazuh têm retenção própria.

## 1. Agente Windows

O agente já tem o `localfile` para `D:\suricata\log\crapi-vehicle-token.jsonl`. Com o Suricata e o agente ativos, esse arquivo alimenta a detecção por credencial. Execute os comandos abaixo em PowerShell como administrador, na mesma conta Windows que usa o Docker Desktop. A pasta compartilhada concede gravação ao serviço e aos administradores e leitura à conta do Docker Desktop.

```powershell
New-Item -ItemType Directory -Force 'C:\ProgramData\crapi-bola-response'
$sidDocker = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls.exe 'C:\ProgramData\crapi-bola-response' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${sidDocker}:(OI)(CI)RX"
```

Confirme que o `icacls` terminou com sucesso antes de copiar o executável.

```powershell
Copy-Item -LiteralPath 'D:\projetoIntegrador\docs\mitigacoes\bola\crapi-bola-block.exe' -Destination 'C:\Program Files (x86)\ossec-agent\active-response\bin\crapi-bola-block.exe' -Force -ErrorAction Stop
Get-FileHash -LiteralPath 'D:\projetoIntegrador\docs\mitigacoes\bola\crapi-bola-block.exe','C:\Program Files (x86)\ossec-agent\active-response\bin\crapi-bola-block.exe' -Algorithm SHA256 -ErrorAction Stop
```

Os dois hashes devem coincidir. O programa é compilado em C# para .NET Framework e usa a configuração de Active Response já habilitada no agente. [Código do executável](crapi-bola-block.cs)

## 2. OpenResty como proxy do crAPI

Com o Docker Desktop ativo, aplique o Compose complementar. Ele monta a pasta de estado em modo somente leitura e fornece os templates HTTP e HTTPS com a verificação no bloco `location /identity/`. Os templates foram gerados a partir da cópia local do crAPI. [Compose complementar](compose.bola.yaml) · [Verificação Lua](openresty/vehicle-access.lua)

```powershell
Set-Location 'C:\Users\rafiu\crAPI-main\deploy\docker'
$env:CRAPI_BOLA_ASSETS = 'D:/projetoIntegrador/docs/mitigacoes/bola/openresty'
docker compose -f docker-compose.yml -f 'D:\projetoIntegrador\docs\mitigacoes\bola\compose.bola.yaml' config --quiet
docker compose -f docker-compose.yml -f 'D:\projetoIntegrador\docs\mitigacoes\bola\compose.bola.yaml' up -d --no-deps crapi-web
docker exec crapi-web openresty -t
docker exec crapi-web sh -c 'test -d /run/crapi-bola && test -r /opt/crapi-bola/vehicle-access.lua'
```

Use os dois arquivos Compose nas próximas recriações do `crapi-web`. Se atualizar o crAPI, reaplique a diretiva `access_by_lua_file /opt/crapi-bola/vehicle-access.lua;` a cada localização `/identity/` dos templates da versão usada e valide antes de recriar o contêiner.

## 3. Manager na AWS

Confirme se as regras de detecção `100102` e `100103` já estão em `/var/ossec/etc/rules/`. Caso faltem, instale o XML de detecção do projeto. Preserve um único par dessas regras. [Regras de detecção](../../caderno-de-testes/regras/vehicle-token/vehicle-token-rules.xml)

```bash
sudo grep -R -n -E 'id="10010[23]"' /var/ossec/etc/rules/
sudo cp -a /var/ossec/etc/ossec.conf "/var/ossec/etc/ossec.conf.bak-bola-$(date +%Y%m%d-%H%M%S)"
sudo nano /var/ossec/etc/ossec.conf
```

Insira os dois blocos internos de `manager.xml` no `<ossec_config>` existente, antes de seu fechamento. O Manager aciona o executável no agente de origem pelas regras especificadas. O executável também valida a regra específica de cada rota, o agente `001`, a fonte JSONL e o destino do laboratório. [XML de Active Response](manager.xml)

```bash
sudo /var/ossec/bin/wazuh-analysisd -t && sudo /var/ossec/bin/wazuh-execd -t && sudo systemctl restart wazuh-manager && sudo systemctl is-active wazuh-manager
```

## 4. Evidências da validação

### Ensaio de 28/11/2026

Foi confirmado o bloqueio por credencial na rota de localização. Os eventos vieram de 192.168.1.2 para 192.168.1.5:8888. A saída do Lua confirma a mesma credencial nas consultas aos dois veículos. Todos os horários abaixo estão em Brasília (UTC−03). [Captura do Suricata](../../evidencias/bola/2026-11-28-suricata-http.png) · [Alerta no Wazuh](../../evidencias/bola/2026-11-28-wazuh-100103.png) · [Resposta do agente](evidencias/2026-11-28-resposta-agente.jsonl)

| Horário local | Registro |
| --- | --- |
| 13:04:34.391 | Consulta ao primeiro veículo, HTTP 200. |
| 13:04:45.633 | Consulta a um segundo veículo com a mesma credencial, HTTP 200. As consultas aos dois veículos ficaram separadas por 11,242 s. |
| 13:04:47.925 | Nova consulta ao segundo veículo, HTTP 200. |
| 13:04:48.629 | O agente instalou o bloqueio, vinculado ao alerta 1795881888.858738. |
| 13:05:20.297 | Primeira resposta HTTP 403 observada no recorte. É o horário do evento de origem do alerta exibido no painel. |
| 13:05:22.518 | O Wazuh registrou o alerta 100103 de ID 1795881922.864646, com nível 12 na instância. |
| 13:05:22.730 | O agente registrou already_blocked para o ID do alerta exibido e manteve a expiração original. |
| 13:14:48.629 | Expiração gravada pelo agente. |

O evento com HTTP 403 antecedeu em aproximadamente 2,221 s o alerta que o referenciou no painel. Esse alerta foi gerado quando o token já estava contido pelo alerta anterior. O código deixou o prazo original de dez minutos em vigor. O primeiro 403 observado ocorreu 31,668 s após a instalação, intervalo que inclui a espera até a próxima consulta registrada. O nível 12 se refere à regra instalada na instância durante o ensaio. A cópia de referência no projeto indica nível 3.

### Verificações da validação


- Correlacione o alerta `100103` com `installed` pelo campo `alert_id`. No Windows, leia o registro com o comando abaixo.
- Durante o bloqueio, verifique o HTTP 403 para a credencial sinalizada e o acesso normal de uma segunda credencial no mesmo IP.
- Após 600 segundos, confirme que o proxy voltou a encaminhar a credencial original. Use somente contas e veículos de teste.

```powershell
Get-Content -LiteralPath 'C:\Program Files (x86)\ossec-agent\active-response\crapi-bola-response.jsonl' -Tail 10
```

A implantação pode ser revertida removendo os dois blocos de resposta no Manager, validando e reiniciando o serviço. Para retirar o filtro do proxy, recrie o `crapi-web` somente com o Compose original. A autorização por veículo permanece responsabilidade da aplicação.

## Relatórios de mecânicos

A regra 100112 aciona a contenção de dez minutos por credencial na rota de relatórios. O agente valida a origem do correlator e grava um marcador com prefixo report-. O filtro Workshop verifica esse marcador antes do encaminhamento. A regra 100111 permanece investigativa. A quinta consulta completa a sequência e o filtro está configurado para responder HTTP 403 após a instalação. Veículos e relatórios usam marcadores independentes.

## Ensaio de relatórios em 03/12/2026

| Horário local (UTC−03) | Evidência |
| --- | --- |
| 18:22:27.961 a 18:22:35.561 | A mesma credencial consultou os IDs 1 a 5 em 7,60 s. Os cinco receberam HTTP 200. [Correlação por hash](../../evidencias/bola/relatorios/2026-12-03-relatorios-correlacao.png) |
| 18:22:36.182 | O Wazuh gerou o alerta 100112, nível 12, ID 1796332956.2996813. [Regra e horário](../../evidencias/bola/relatorios/2026-12-03-relatorios-regra.png) |
| 18:22:36.994 | O ID 6 recebeu HTTP 200. Foi a única consulta adicional atendida entre o quinto ID e a instalação registrada. |
| 18:22:37.463 | O agente registrou installed para o mesmo alerta, com expiração prevista dez minutos depois. A diferença entre os horários do Manager e do agente foi de aproximadamente 1,28 s. [Registro do agente](evidencias/2026-12-03-relatorios-agente.jsonl) |
| 18:22:40.390 | A consulta ao ID 7 recebeu HTTP 500. O operador relatou que o acesso deixou de funcionar. [Transações HTTP do Suricata](../../evidencias/bola/relatorios/2026-12-03-relatorios-suricata.png) |

O ensaio confirmou a detecção sequencial e a instalação do bloqueio por token. O operador observou a interrupção do acesso mesmo ao consultar um ID válido, com HTTP 500. A causa desse status ficou sem diagnóstico até o encerramento da entrega. [Evento sequencial do correlator](evidencias/2026-12-03-relatorios-correlacao.jsonl) A regra 100111 para IDs distintos sem sequência permanece apenas investigativa.
