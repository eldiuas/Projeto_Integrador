# Playbook curto de resposta a alertas

[Apresentação](../../README.md) · [Caderno de testes](../caderno-de-testes/README.md) · [Correções mínimas](../validacao/CORRECOES-MINIMAS.md)

Este procedimento reúne as ações de investigação e recuperação associadas aos controles do laboratório. A resposta automática foi registrada nos ensaios de DoS e de BOLA em veículos.

## Fluxo de resposta

| Etapa | Ação | Registro esperado |
| --- | --- | --- |
| 1. Triagem | Abrir o alerta, verificar horário/fuso, origem, destino, endpoint, regra e nível; conferir se pertence a um teste conhecido | Identificador do caso e documento Wazuh |
| 2. Confirmação | Comparar com o EVE, a requisição/resposta e os eventos próximos; separar suspeita, exploração observada e uso legítimo | Evidências que sustentam a conclusão |
| 3. Contenção | No laboratório, interromper a geração de tráfego se necessário; selecionar uma medida temporária compatível com o caso e registrar seu alcance | Medida, responsável, duração e como revertê-la |
| 4. Correção e recuperação | Aplicar a correção escolhida e repetir um teste de abuso e outro legítimo | Configuração aplicada e resultados dos testes |
| 5. Encerramento | Registrar o resultado, limitações e ajustes necessários na regra ou no controle | Conclusão e atualização da ficha de teste |

## O que conferir em cada cenário

| Cenário | Confirmação específica | Encaminhamento proposto |
| --- | --- | --- |
| BOLA em veículos — 100103 | Conferir hash da credencial, UUIDs e janela. Vincular o alerta à instalação na saída do agente. | Conferir o HTTP 403 na rota de localização e a expiração configurada. |
| Enumeração de relatórios — 100111/100112 | Conferir a janela e os IDs no correlator. | Investigar a origem e os registros consultados. |
| DoS — 100121/100122/100123 | Conferir volume, janela, método, rota e IPs. | Na 100123, vincular o alerta à instalação e à remoção da regra do firewall. |
| SQL/NoSQL — 100131–100136 | Corpo da requisição, categoria detectada e efeito na resposta, inclusive quando o HTTP for 400 | Preservar a tentativa e tratar a falha de consulta/validação; Critical é classificação de indícios, não prova de vazamento integral |

Os SIDs de observação de cupons e a regra 100130 servem à coleta; sua presença isolada não deve iniciar uma resposta como se houvesse ataque confirmado.

## Registro da resposta automática de DoS

Em 26/11/2026, o alerta 100123 acionou a contenção da origem na porta 8888. O agente registrou a instalação 762,7 ms após o alerta da manhã e 726,6 ms após o da tarde. O firewall removeu as duas regras após cerca de 600 s. O Parrot voltou a receber HTTP 200 após a remoção da manhã. [Logs e linha do tempo](../mitigacoes/dos/README.md)
