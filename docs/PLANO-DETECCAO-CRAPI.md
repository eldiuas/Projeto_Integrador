# Cobertura final das detecções

O projeto cobriu os desafios 1, 2, 6, 12 e 13 do crAPI.

| Desafio | Detecção | Resultado documentado |
| --- | --- | --- |
| 1 · Veículos | Mesma credencial, dois UUIDs em 180 s, regra 100103 | [Bloqueio por token e HTTP 403](mitigacoes/bola/README.md) |
| 2 · Relatórios | Cinco IDs distintos ou consecutivos pela mesma credencial em 60 s | [Regra 100112 e bloqueio por token](mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026) |
| 6 · DoS | 10, 20 e 40 POSTs em 60 s, regras 100121 a 100123 | [Contenção por IP e remoção no firewall](mitigacoes/dos/README.md) |
| 12 · Validação de cupom | Categorias de operadores no corpo JSON | [NoSQLi e recusa no proxy](mitigacoes/sql/README.md) |
| 13 · Aplicação de cupom | Categorias de sintaxe SQL no valor do código | [SQLi, regra 100133 e HTTP 403](mitigacoes/sql/README.md) |

O [relatório técnico](relatorios/TECNICO.md) relaciona as regras aos eventos. O [relatório executivo](relatorios/EXECUTIVO.md) apresenta os indicadores e o alcance dos ensaios.
