# Capacidade de operação — laboratório

A consola autenticada apresenta capacidade do journal da organização ligada: eventos (100 000), alertas (10 000), histórico de investigações IA bem-sucedidas (2 000 por journal; a investigação conserva também o limite de 50 por alerta). As contagens do overview e do resumo são lidas numa transação SQLite de leitura coerente. O endpoint autenticado GET /api/capacity usa exclusivamente a organização da credencial e devolve JSON com contagens, limites, estado e hora de observação; não devolve conteúdo de eventos, logs, tokens, nomes de equipamentos ou caminhos internos. A interface exporta este resumo apenas por ação explícita do operador.

Ocupação é a fração do limite lógico, arredondada por defeito a pontos base e limitada visualmente a 100%. Acima de 100% indica estado inconsistente ou base fora dos limites, não reinicia contagens. Próximo do limite desde 80%; cheio aos 100%. O total de IA é uma contagem de linhas e comparação com a contagem da cabeça de auditoria, não validação da cadeia criptográfica. Estado parcial ou divergente requer revisão; quando não existem as tabelas, o histórico ainda não foi inicializado.

CLI local:
```text
defender-detector journal-capacity journal.db
defender-detector queue-status fila.db
```
Ambos são leitura. A fila contém lotes e bytes úteis (não ocupação de disco), limites 256 lotes e 16 MiB de payload. O estado da fila não é enviado para a consola porque não é medido pelo collector. Os lotes só são removidos por ACK validado. Um lote grande pode ser recusado antes de 100% se ultrapassar a capacidade restante. O journal recusa novos registos que excedam o limite; não apaga registos para abrir espaço. Uma regra que produza múltiplos alertas pode chegar ao limite antes do próximo evento. A operação é de laboratório: coordenar paragem da recolha e preservação/backup verificado do journal antigo e auditorias antes de configurar um novo journal. Não modificar manualmente contadores ou apagar bases. Rotação e retenção planeadas ainda não estão automatizadas. O resumo não substitui backup e não informa espaço livre no disco. O aviso não implica ataque informático ou quebra de segurança.
