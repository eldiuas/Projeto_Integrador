# Caderno de testes

| Desafio | Comportamento e resultado |
| --- | --- |
| 1 · BOLA em veículos | A mesma credencial consultou dois veículos. A regra 100103 acionou a contenção e a consulta posterior do ensaio recebeu 403. [Caderno de BOLA](BOLA.md#bola-veiculos) |
| 2 · BOLA em relatórios | Cinco IDs em sequência acionaram a regra 100112. [Caderno de BOLA](BOLA.md#bola-relatorios) |
| 6 · DoS | A linha de base aceitou 42 POSTs. A resposta automática instalou e retirou o bloqueio em duas rodadas. [Caderno de DoS](DOS.md) |
| 12 · NoSQL Injection | A validação devolveu um cupom no teste inicial. A entrada suspeita recebeu 403 no reteste. [Caderno de cupons](INJECAO-CUPONS.md) |
| 13 · SQL Injection | A aplicação revelou a versão do banco no teste inicial. O reteste recebeu 403 e gerou a regra 100133. [Caderno de cupons](INJECAO-CUPONS.md) |

[Apresentação](../../README.md) · [Catálogo de regras](regras/README.md) · [Índice de evidências](../evidencias/README.md)
