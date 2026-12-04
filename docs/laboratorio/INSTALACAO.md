# Instalação do laboratório

Faça esta instalação uma vez. Ao final, o Windows hospedará o crAPI no Docker e executará o Suricata, o agente Wazuh e o correlator de relatórios. O Wazuh Manager fica em um servidor Linux. No projeto original, esse servidor foi uma **instância EC2 na AWS**. O Parrot OS atua como cliente de teste na rede do laboratório. [Arquitetura do projeto](ARQUITETURA.md)

## 1. Instalar os componentes externos

| Onde | O que preparar |
| --- | --- |
| Windows | Instale Git, Docker Desktop com suporte a contêineres Linux e Suricata para Windows com o driver de captura Npcap. O projeto usou Suricata 8.0.7 com saídas Lua. Abra o Docker Desktop e aguarde o mecanismo iniciar. [Git](https://git-scm.com/downloads/win) · [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) · [Suricata](https://suricata.io/download/) |
| Servidor Linux | Instale os componentes centrais do Wazuh pelo quickstart, incluindo Manager, indexador e painel. Em uma EC2, permita a comunicação do agente em TCP 1514 e o registro em TCP 1515 a partir da rede autorizada. Restrinja o acesso administrativo e ao painel às origens que vão utilizá-los. [Wazuh Quickstart](https://documentation.wazuh.com/current/quickstart.html) |
| Windows | No painel Wazuh, use a opção de implantação de agente Windows, informe o endereço alcançável do Manager e siga o comando gerado. Confirme o estado `Active` e anote o ID atribuído ao agente. [Instalação do agente Windows](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html) |
| Cliente de teste | Use o Parrot OS ou outra máquina na rede isolada com acesso ao IPv4 do Windows. Publique o crAPI somente nessa rede de laboratório. |

## 2. Clonar o projeto e o crAPI

No GitHub do **Projeto Integrador**, copie a URL em **Code → HTTPS**. Em um PowerShell no Windows, abra a pasta onde quer guardar os dois repositórios. Substitua o texto entre aspas pela URL copiada.

```powershell
git clone "COLE-AQUI-A-URL-DO-PROJETO-INTEGRADOR" projetoIntegrador
git clone https://github.com/OWASP/crAPI.git crAPI
$projeto = (Resolve-Path .\projetoIntegrador).Path
$compose = (Resolve-Path .\crAPI\deploy\docker).Path
```

Use essa mesma janela para os próximos comandos de instalação no Windows, com permissão de administrador. O primeiro clone fornece as regras, o correlator e os filtros. O segundo fornece a distribuição do crAPI, incluindo os arquivos auxiliares usados pelo Compose. [Repositório oficial do crAPI](https://github.com/OWASP/crAPI)

## 3. Configurar o Suricata

1. Localize a pasta que contém `suricata.exe` e `suricata.yaml`. Guarde uma cópia do YAML instalado antes de editá-lo. Use a [configuração do projeto](configuracoes/suricata.yaml) como referência para os ajustes abaixo.
2. Defina `HOME_NET` para incluir a rede do host e `default-log-dir` para uma pasta existente com permissão de gravação. Guarde esse caminho para o agente e o correlator. Confira também os caminhos de `default-rule-path`, `classification-file` e `reference-config-file` da sua instalação.
3. Copie as [assinaturas dos veículos](../caderno-de-testes/regras/crapi-bola.rules) e as [assinaturas dos cupons](../caderno-de-testes/regras/coupon-observation/crapi-coupon-observation.rules) para a pasta indicada em `default-rule-path`. Acrescente os dois **nomes de arquivo** à lista `rule-files`, preservando as regras que já estavam habilitadas.
4. Na saída `eve-log`, habilite os tipos `http` e `alert`. Nas opções de `alert`, use `http-body-printable: yes` e preserve os metadados HTTP conforme o YAML do projeto.
5. Dentro de `outputs`, habilite a saída Lua seguindo o [trecho de configuração](../caderno-de-testes/regras/vehicle-token/suricata-output.yaml). Troque `scripts-dir` pelo caminho completo de `docs/caderno-de-testes/regras/vehicle-token` no seu clone. A lista deve incluir **vehicle-token.lua** e **report-token.lua**. Nos dois scripts, ajuste a comparação de destino para o IPv4 do Windows que publicará o crAPI. Para seguir os exemplos do projeto, mantenha a porta HTTP **8888**.

No PowerShell, teste a configuração antes da captura:

```powershell
Set-Location "C:\caminho\para\Suricata"
.\suricata.exe -T -c .\suricata.yaml
```

Confira a mensagem de configuração carregada e investigue avisos de arquivos ou regras ausentes. O teste de configuração antecede a verificação de tráfego do guia de inicialização.

## 4. Configurar a coleta e as respostas no agente Windows

Abra o `ossec.conf` da instalação do agente como administrador e faça uma cópia de segurança. Preserve o endereço do Manager e o vínculo criado no registro. Dentro de `<ossec_config>`, configure uma entrada `<localfile>` por arquivo, com `<log_format>json</log_format>` e o caminho absoluto da sua instalação em `<location>`. Os três blocos estão no [guia de coleta](COLETA.md).

| Arquivo que o agente deve ler | Quem grava |
| --- | --- |
| `eve.json` na pasta de logs do Suricata | Suricata |
| `crapi-vehicle-token.jsonl` na mesma pasta | Lua de veículos |
| `logs\crapi-report-correlations.jsonl` no clone do projeto | Correlator PowerShell. Sua entrada é o arquivo intermediário `crapi-report-token.jsonl` do Suricata. |

Confira se a resposta ativa está habilitada no agente, conforme o [trecho de configuração](../mitigacoes/dos/agente.xml). Crie a pasta de estado `C:\ProgramData\crapi-bola-response` e aplique as permissões indicadas na [instalação da resposta de BOLA](../mitigacoes/bola/README.md#1-agente-windows), usando a conta Windows que executa o Docker Desktop.

**Confira o escopo dos executáveis antes de copiá-los.** Os binários fornecidos verificam o agente `001`, o destino `192.168.1.5` e a porta `8888`. O de BOLA também verifica o caminho absoluto do log de veículos. Se algum desses valores diferir, ajuste os valores correspondentes nos fontes [BOLA](../mitigacoes/bola/crapi-bola-block.cs) e [DoS](../mitigacoes/dos/crapi-dos-block.cs) e compile os binários para sua instalação. O exemplo usa o compilador C# do .NET Framework no Windows e grava diretamente na pasta do agente:

```powershell
$bin = "${env:ProgramFiles(x86)}\ossec-agent\active-response\bin"
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
foreach ($caso in 'bola','dos') {
    $nome = "crapi-$caso-block"
    & $csc /nologo /optimize+ /r:System.Web.Extensions.dll /r:Microsoft.CSharp.dll "/out:$bin\$nome.exe" "$projeto\docs\mitigacoes\$caso\$nome.cs"
    if ($LASTEXITCODE -ne 0) { throw "Falha ao compilar $nome" }
}
Restart-Service WazuhSvc
Get-Service WazuhSvc
```

Se todos os valores coincidirem com os do laboratório original, também é possível copiar os dois executáveis fornecidos para essa mesma pasta e reiniciar o agente.

## 5. Instalar as regras e as respostas no Manager

No painel Wazuh, abra a área de regras personalizadas e carregue os quatro XMLs abaixo. Também é possível copiá-los para `/var/ossec/etc/rules/` no servidor. Use somente uma definição de cada ID. Se estiver atualizando um Manager existente, substitua a definição anterior correspondente.

| Cenário | XML do projeto |
| --- | --- |
| Veículos por credencial | [vehicle-token-rules.xml](../caderno-de-testes/regras/vehicle-token/vehicle-token-rules.xml) |
| Enumeração de relatórios por credencial | [mechanicReportsDetection.xml](../caderno-de-testes/regras/mechanicReportsDetection.xml) |
| DoS no contato com o mecânico | [contactMechanicDos.xml](../caderno-de-testes/regras/contactMechanicDos.xml) |
| Injeções nas rotas de cupons | [couponObservation.xml](../caderno-de-testes/regras/coupon-observation/couponObservation.xml) |

No terminal Linux do Manager, guarde uma cópia do arquivo de configuração e abra-o:

```bash
sudo cp -a /var/ossec/etc/ossec.conf "/var/ossec/etc/ossec.conf.bak-$(date +%Y%m%d-%H%M%S)"
sudo nano /var/ossec/etc/ossec.conf
```

Dentro de um bloco `<ossec_config>` existente, insira os elementos internos `<command>` e `<active-response>` dos dois arquivos de resposta: [BOLA, regras 100103 e 100112](../mitigacoes/bola/manager.xml) e [DoS, regra 100123](../mitigacoes/dos/manager.xml). Copie cada par uma vez. A 100103 aciona o bloqueio por token em veículos e a 100112 na enumeração sequencial de relatórios. O OpenResty aplica também os filtros de cupons.

```bash
sudo /var/ossec/bin/wazuh-analysisd -t &&
sudo /var/ossec/bin/wazuh-execd -t &&
sudo systemctl restart wazuh-manager &&
sudo systemctl is-active wazuh-manager
```

O resultado esperado é `active`. Confirme também que o agente Windows voltou a aparecer como `Active` no painel.

## 6. Criar os contêineres e carregar os filtros do OpenResty

Abra o Docker Desktop. Na janela do PowerShell usada no clone, entre em `deploy\docker` do **crAPI oficial**. Preserve os arquivos auxiliares dessa pasta, especialmente `keys` e a configuração de ambiente da distribuição. Em um clone novo, salve o Compose original e use a cópia do projeto como base:

```powershell
Set-Location $compose
Copy-Item docker-compose.yml docker-compose.original.yml -ErrorAction Stop
Copy-Item "$projeto\docs\laboratorio\configuracoes\docker-compose.yml" .\docker-compose.yml -Force
notepad .\docker-compose.yml
```

Em `crapi-web → ports`, substitua o IP em `192.168.1.5:8888:80` pelo IPv4 da interface de laboratório do Windows. Salve o arquivo. Se o firewall restringir a porta, permita TCP 8888 somente para o cliente ou a sub-rede do laboratório. Mantenha o Docker Desktop com acesso às pastas do projeto e de estado da contenção.

Carregue o Compose complementar na primeira criação. Ele monta os filtros de veículos e cupons, os templates do proxy e a pasta de estado:

```powershell
$env:CRAPI_BOLA_ASSETS = (Join-Path $projeto 'docs\mitigacoes\bola\openresty').Replace('\','/')
$extra = Join-Path $projeto 'docs\mitigacoes\bola\compose.bola.yaml'
docker compose -f docker-compose.yml -f "$extra" config --quiet
if ($LASTEXITCODE -ne 0) { throw 'Confira os caminhos e o arquivo Compose.' }
docker compose -f docker-compose.yml -f "$extra" up -d
docker compose ps
docker exec crapi-web openresty -t
docker exec crapi-web sh -c 'test -r /opt/crapi-bola/vehicle-access.lua && test -d /run/crapi-bola && test -r /opt/crapi-coupon/coupon-access.lua && test -r /opt/crapi-coupon/coupon-rules.lua'
```

Confira se os serviços subiram, se o teste do OpenResty terminou com sucesso e se o último comando retornou código zero (`$LASTEXITCODE` no PowerShell). Na primeira instalação, `up -d` cria os contêineres. Nas próximas sessões, `docker compose start` inicia os contêineres já criados com essas montagens.

## 7. Passar para a inicialização

Com o Manager e o agente conectados, o Suricata configurado e os contêineres criados, siga o [guia de inicialização](INICIALIZACAO.md). Use os mesmos diretórios, IP e porta escolhidos acima. Ao abrir a página inicial pelo cliente de teste, confirme a resposta do crAPI e a transação em `eve.json`. Para verificar a coleta autenticada de relatórios, uma consulta normal a um relatório deve produzir uma linha em `crapi-report-token.jsonl`; o correlator só emite seu evento quando a condição de enumeração é atingida.
