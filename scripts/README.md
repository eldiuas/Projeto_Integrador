# Correlator de relatórios

[Inicialização completa](../docs/laboratorio/INICIALIZACAO.md) · [ficha de teste de relatórios](../docs/caderno-de-testes/BOLA.md#bola-relatorios)

O [crapi-report-correlator.ps1](crapi-report-correlator.ps1) é o código PowerShell utilizado para interpretar os IDs de relatórios. O Suricata extrai o ID e calcula o hash da credencial nas consultas de relatórios.

O correlator lê `crapi-report-token.jsonl` e agrupa os IDs pelo hash do token, destino e porta em uma janela de 60 segundos. Ele precisa permanecer em execução para gravar os eventos que o agente envia ao Manager. A regra `100111` alerta para cinco IDs distintos e a `100112` aciona o bloqueio do token para cinco IDs consecutivos. [Ensaio de contenção](../docs/mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026)

No layout deste laboratório:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "D:\projetoIntegrador\scripts\crapi-report-correlator.ps1" -ServerIP "192.168.1.5"
```

Entrada padrão: `D:\suricata\log\crapi-report-token.jsonl`. Saída padrão: `D:\projetoIntegrador\logs\crapi-report-correlations.jsonl`. Os caminhos e o IP podem ser ajustados pelos parâmetros do script. O arquivo de saída é runtime e está excluído do Git; as evidências selecionadas ficam em `docs/evidencias`.
