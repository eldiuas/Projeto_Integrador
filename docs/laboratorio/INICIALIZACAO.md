# Guia de inicialização do laboratório

Primeira execução em outra máquina? Comece pelo [guia de instalação](INSTALACAO.md).

Nos comandos, substitua `C:\caminho\para\...` pelo caminho no seu computador. Os exemplos usam o IP e a porta configurados no laboratório (`192.168.1.5:8888`). Se o seu ambiente usa outro endereço, ajuste esses valores.

1. **Ligar o Wazuh na AWS.** Inicie a instância EC2 do Wazuh, aguarde o painel abrir e entre nele.

2. **Conferir o agente do Windows.** No painel do Wazuh, verifique se o agente aparece como `Active`. Se o serviço estiver parado, execute `Start-Service WazuhSvc` no PowerShell como administrador. Se continuar desconectado, confira o IP atual do Manager no `ossec.conf` e a entrada TCP 1514 na AWS para seu IP público atual. Se alterar o arquivo, execute `Restart-Service WazuhSvc` e confirme o estado no painel.

3. **Iniciar o Suricata.** Abra um PowerShell como administrador na máquina Windows. Entre na pasta que contém o executável e deixe a captura rodando.

   ```powershell
   Set-Location "C:\caminho\para\Suricata"
   .\suricata.exe -c .\suricata.yaml -i 192.168.1.5 "tcp and host 192.168.1.5 and port 8888"
   ```

4. **Abrir a visualização dos logs.** Em outro PowerShell, indique onde o Suricata grava o arquivo `eve.json` e acompanhe os novos eventos.

   ```powershell
   Get-Content "C:\caminho\para\logs-do-suricata\eve.json" -Tail 50 -Wait
   ```

5. **Iniciar o correlator de relatórios.** Em um terceiro PowerShell, entre na pasta `scripts` do projeto e execute o correlator. Use no parâmetro `-InputPath` a mesma pasta de logs do passo 4. A saída vai para a pasta `logs` do projeto, monitorada pelo agente Wazuh. Deixe a janela aberta.

   ```powershell
   Set-Location "C:\caminho\para\projetoIntegrador\scripts"
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\crapi-report-correlator.ps1" -InputPath "C:\caminho\para\logs-do-suricata\crapi-report-token.jsonl" -OutputPath "..\logs\crapi-report-correlations.jsonl" -ServerIP 192.168.1.5 -ServerPort 8888
   ```

6. **Abrir o Docker Desktop e iniciar o crAPI.** Aguarde o Docker ficar pronto. Em outro terminal, entre na pasta do crAPI que contém o arquivo Compose, inicie os contêineres existentes e confira o estado.

   ```powershell
   Set-Location "C:\caminho\para\crAPI\deploy\docker"
   docker compose start
   docker compose ps
   ```

7. **Conferir o fluxo pelo Parrot OS.** Abra `http://192.168.1.5:8888/` no navegador. Confirme que o crAPI responde e que a requisição aparece na janela do passo 4. O agente deve continuar `Active` no Wazuh. Uma visita normal pode aparecer apenas no log do Suricata.
