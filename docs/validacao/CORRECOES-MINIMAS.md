# Controles implementados e resultados

| Operação | Controle aplicado | Validação |
| --- | --- | --- |
| Localização de veículos | O Lua do Suricata gera um registro com o hash do token e o UUID. A regra 100103 do Manager aciona a restrição da credencial por 600 s. | [HTTP 200 antes da instalação e HTTP 403 durante a contenção](../mitigacoes/bola/README.md) |
| Relatórios de mecânicos | A regra 100112 aciona o bloqueio do token por 600 s quando a mesma credencial consulta cinco IDs consecutivos em 60 s. | [Instalação registrada e HTTP 500 após a contenção](../mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026) |
| Contato com mecânico | A regra 100123 aciona o firewall do Windows para a origem que atingiu 40 pedidos em 60 s. | [Duas instalações e duas remoções automáticas](../mitigacoes/dos/README.md) |
| Validação e aplicação de cupom | O OpenResty inspeciona o corpo antes de encaminhar. O Wazuh classifica o evento do Suricata. | [Duas rotas com HTTP 403 e controle de uso regular](../mitigacoes/sql/README.md) |

## Ajustes e melhorias de detecção

Na primeira versão, a troca de UUID no mesmo IP podia reunir duas contas legítimas. Na versão final, duas contas com tokens distintos ficam em grupos separados. Cada uma pode consultar o próprio veículo na mesma rede sem que o par de consultas gere um alerta. O ensaio identificou o cenário de BOLA pela mesma credencial em dois veículos. [Coleta Lua](../caderno-de-testes/regras/vehicle-token/vehicle-token.lua) · [XML do Manager](../caderno-de-testes/regras/vehicle-token/vehicle-token-rules.xml)
