# Cópias de configuração do laboratório

- Configuração do Suricata usada na captura. As assinaturas próprias estão no projeto. [suricata.yaml](suricata.yaml) · [Regra de veículos](../../caderno-de-testes/regras/crapi-bola.rules) · [Regras de cupons](../../caderno-de-testes/regras/coupon-observation/crapi-coupon-observation.rules)
- Configuração-base do crAPI com as portas usadas no laboratório. O valor local do chatbot foi substituído por um marcador. O Compose usa os arquivos de chaves da instalação oficial do crAPI. [docker-compose.yml](docker-compose.yml) · [Compose complementar de BOLA](../../mitigacoes/bola/compose.bola.yaml)
- Configuração do agente Windows com os blocos de coleta. O endereço do Manager foi substituído por um marcador. Os ajustes do Manager estão nos respectivos XMLs. [ossec-agent.conf](ossec-agent.conf) · [Resposta de BOLA](../../mitigacoes/bola/manager.xml) · [Resposta de DoS](../../mitigacoes/dos/manager.xml)
