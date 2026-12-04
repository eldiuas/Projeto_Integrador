# Mitigações recomendadas para APIs

Estas são recomendações para uma implantação de produção, elaboradas a partir dos cinco desafios do crAPI. Os resultados medidos pertencem às contenções do laboratório. Em cada cenário, a OWASP orienta a escolha técnica e o mapeamento ao NIST SP 800-53 Rev. 5 identifica o objetivo de segurança relacionado. [Controles testados no laboratório](../validacao/CORRECOES-MINIMAS.md) · [Catálogo de controles do NIST](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## BOLA em veículos e relatórios de mecânicos

O laboratório associou dois veículos consultados à mesma credencial e conteve os acessos seguintes. Nos relatórios, cinco IDs consecutivos associados ao mesmo token acionaram a contenção temporária. Para proteger também a **primeira leitura indevida**, o serviço precisa saber quem pode consultar aquele veículo ou relatório. [Ensaio de veículos](../mitigacoes/bola/README.md) · [Contenção nos relatórios](../mitigacoes/bola/README.md#ensaio-de-relatórios-em-03122026)

1. **Autorizar cada leitura por objeto e por ação.** O serviço obtém a identidade da sessão autenticada e verifica seu vínculo com o recurso solicitado. Para localização, isso pode ser propriedade do veículo ou compartilhamento vigente. Para relatórios, pode ser o cliente da ordem de serviço ou o mecânico designado, conforme a política do negócio. Na ausência de permissão explícita, negar antes de devolver dados.
2. **Restringir a consulta aos registros autorizados.** Na camada de dados, buscar o UUID ou o ID dentro do conjunto que aquela identidade pode ler. Aplicar o mesmo escopo a consultas individuais e listagens. Assim, conhecer o número de um relatório dá acesso apenas quando o vínculo também existe.
3. **Detectar regressões de autorização antes da publicação.** Automatizar uma matriz com proprietário, terceiro e acesso delegado ou revogado. Cobrir as duas rotas e impedir a publicação de uma versão que exponha um registro de outra conta. Incluir duas contas no mesmo IP para verificar que cada uma continua acessando seus próprios dados.

**Critério de aceitação sugerido.** Com duas contas e objetos de titularidade conhecida, o proprietário obtém os dados previstos e a primeira consulta sem permissão termina sem revelar localização ou conteúdo do relatório. O resultado independe de um alerta prévio. **Referências** · [OWASP API1 — BOLA](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) · [OWASP — acesso a objetos no escopo do usuário](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) · [OWASP — política e testes de autorização](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) · [NIST — AC-3, aplicação das autorizações, e SA-11, testes de segurança](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## SQL Injection na aplicação de cupom

O filtro do OpenResty recusou a requisição pelo conteúdo e o Wazuh registrou a regra 100133. A resposta anterior à mitigação havia revelado a versão do PostgreSQL. A prioridade em produção é garantir que o código do cupom permaneça um valor durante toda a execução da consulta. [Evidências da rota de aplicação](../mitigacoes/sql/README.md)

1. **Parametrizar as consultas no serviço.** Fixar a instrução SQL e passar o código do cupom e os demais valores em parâmetros vinculados pelo driver. Aplicar a mesma regra a consultas nativas de um ORM e a instruções construídas dentro de procedimentos armazenados.
2. **Validar os campos pelo contrato da operação.** Aceitar código de cupom com o tipo e o tamanho definidos pelo negócio e valor monetário dentro do intervalo permitido. Caso a operação ofereça opções que alterem a estrutura do SQL, mapeá-las para alternativas fixas definidas pelo servidor.
3. **Limitar o alcance da conta do banco.** Conceder ao serviço de aplicação apenas as leituras e atualizações necessárias para aplicar o cupom. Reservar alterações de esquema e administração para outra identidade. Isso limita o impacto de uma falha em outro trecho de consulta.

**Critério de aceitação sugerido.** Em teste de integração direto do serviço, um cupom válido preserva a regra de uso e entradas fora do contrato recebem erro de negócio ou de validação, sem expor detalhes do PostgreSQL. A revisão da chamada ao driver confirma a vinculação dos parâmetros. **Referências** · [OWASP — prevenção de SQL Injection](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) · [NIST — SI-10, validação de entradas, e AC-6, privilégio mínimo](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## NoSQL Injection na validação de cupom

No ensaio, o filtro do OpenResty devolveu HTTP 403 quando o campo de código continha um objeto. Uma validação regular recebeu HTTP 200. O risco específico é o banco interpretar a estrutura enviada pelo cliente como condição de busca. [Evidências da rota de validação](../mitigacoes/sql/README.md)

1. **Exigir um contrato JSON estrito na API.** Declarar `coupon_code` como texto com tamanho limitado. Rejeitar objetos, listas, valores nulos e campos desconhecidos antes de chamar o banco. Isso impede que um documento de consulta entre pelo campo reservado ao código.
2. **Construir o filtro no servidor.** Usar a API do driver com campo e operador de igualdade definidos pelo serviço. Apenas o valor textual validado vem da requisição. Esse desenho mantém sob controle do servidor os critérios usados para selecionar o cupom.
3. **Restringir a credencial de validação.** Conceder leitura somente sobre os dados necessários à consulta de cupons. Se a aplicação também altera ou resgata cupons, atribuir essa operação a uma identidade com permissões próprias. Uma falha no validador passa a ter alcance limitado.

**Critério de aceitação sugerido.** Um código regular encontra somente o cupom correspondente. Um campo com tipo inesperado é recusado antes da chamada ao driver, e a identidade de validação tem a escrita negada pelo banco. **Referências** · [OWASP — segurança de bancos NoSQL](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html) · [NIST — SI-10 e AC-6](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## DoS no contato com o mecânico

No laboratório, 40 POSTs em 60 segundos acionaram o Wazuh e o agente instalou um bloqueio temporário de IP no firewall. O ensaio demonstrou contenção de uma origem. Em produção, a proteção abrange a operação de contato, a capacidade do serviço e o enlace de entrada. [Medições e alcance da contenção](../mitigacoes/dos/README.md)

1. **Aplicar cotas por operação na entrada.** No gateway, limitar o contato por conta autenticada e definir um teto agregado para a rota. Usar o IP como sinal adicional, considerando redes compartilhadas. Dimensionar as cotas a partir do uso legítimo e do custo de cada contato. O excesso individual pode receber HTTP 429 antes de ocupar o serviço.
2. **Limitar o trabalho simultâneo no serviço.** Definir máximo de contatos em processamento, tamanho da fila e tempo de espera por dependências. Com a capacidade esgotada, recusar trabalho adicional de forma controlada. Isso impede que a fila de contatos consuma os recursos necessários às demais operações da API.
3. **Absorver tráfego volumétrico antes da origem.** Para uma API pública, avaliar filtragem anti-DDoS junto ao provedor ou a um serviço de borda com capacidade de absorção. Restringir o acesso direto à origem à borda autorizada. Essa camada protege o enlace quando o volume chega de muitas origens.

**Critério de aceitação sugerido.** Um cliente acima de sua cota recebe limitação enquanto outro, dentro da cota, consegue concluir o contato. Avaliar separadamente a latência dos pedidos legítimos, a ocupação da fila e, para a proteção volumétrica, a capacidade contratada na borda. **Referências** · [OWASP API4 — consumo de recursos](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/) · [OWASP — defesa contra DoS na aplicação e no provedor](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html) · [NIST — SC-5, proteção contra DoS, e SC-6, disponibilidade de recursos](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## Controles complementares de infraestrutura

**WAF e monitoramento.** Um WAF compatível com o OWASP Core Rule Set, como ModSecurity com CRS, pode ampliar a inspeção HTTP na borda. A adoção pode começar em modo de observação para ajustar regras com tráfego legítimo antes do bloqueio. Suricata e Wazuh continuam úteis para relacionar o pedido, a resposta e o alerta. A decisão sobre quem pode ler cada objeto pertence ao serviço que conhece os vínculos de acesso. [Instalação oficial do CRS](https://coreruleset.org/docs/1-getting-started/1-1-crs-installation/) · [Arquitetura observada no laboratório](../laboratorio/ARQUITETURA.md)

**Hardening do host e dos contêineres.** Restringir portas e acessos administrativos, proteger o socket do Docker, executar serviços com privilégios mínimos e definir limites de recursos. Em uma implantação com EC2, restringir também as origens autorizadas a administrar a instância. A verificação sugerida contempla tanto a disponibilidade da API quanto a continuidade da coleta pelo IDS e do envio ao SIEM. [OWASP — Docker Security](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
