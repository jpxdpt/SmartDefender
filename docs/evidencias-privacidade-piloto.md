# Evidências, privacidade e limites — piloto Defender

## Âmbito e método

Esta nota resulta exclusivamente de leitura estática do código em `src/`. Não foram executados o Defender, testes, recolhas, serviços locais ou modelos. Não é uma avaliação de conformidade, nem prova de segurança operacional. O código descreve sobretudo um laboratório local de observação; não se deve inferir daí adequação a produção.

## O que é recolhido e persistido

- O tipo `Event` (`src/lib.rs`) retém versão, identificador do evento, endpoint, origem, timestamp, tipo e, opcionalmente, métricas de saúde. Os campos são limitados a 256 bytes e rejeitam caracteres de controlo, mas não são anonimizados.
- A normalização Windows (`src/ingest.rs`) conserva metadados de `System` — canal, fornecedor, ID e hora — e declara não conservar `EventData`, `UserData`, linhas de comando ou texto de mensagem. Um XML de entrada tem limite de 256 KiB; cada evento normalizado, 32 KiB.
- A observação de pasta (`src/ingest/files.rs`) emite um sinal genérico por defeito. O perfil experimental explícito acrescenta apenas uma categoria fechada (criação, modificação, renomeação ou remoção). Nenhum perfil abre conteúdo nem inclui caminhos nos eventos. A fila pode preservar eventos e bookmark Windows (`src/spool.rs`); o bookmark é metadado de continuidade, não prova de autenticidade.
- O journal SQLite guarda corpos de eventos, alertas, estado de deteção e metadados/checkpoint (`src/journal.rs`). Alertas incluem endpoint, hora, regra, resumo e referências de evidência. O snapshot do detector também contém eventos vistos e estado de correlação (`src/lib.rs`).
- O contexto compacto para triagem local (`src/investigator.rs`) envia severidade, regra, resumo e grupos de tipo/origem/métricas, sem IDs de endpoint/evento, caminhos ou logs brutos. A API de agente/modelo local pode, contudo, receber evento normalizado/evidência mais ampla; a chamada é HTTP para loopback e o código não comprova o que o serviço local retém.

## Contexto mínimo para rever um alerta

Apresentar cada alerta como **sinal para triagem**, não como conclusão. O contexto mínimo útil ao operador é:

1. ID do alerta e endpoint (ou pseudónimo consistente), timestamp UTC;
2. severidade, ID/versão da regra e resumo;
3. referências aos eventos associados, com tipo, origem e timestamp; fornecer detalhe sob consulta autorizada;
4. estado de recolha/continuidade e capacidade do journal/fila, para distinguir ausência de sinal de falha ou saturação;
5. uma nota explícita: evidência limitada ao que foi normalizado, origem/importação não necessariamente atestada, e nenhuma ação real executada.

O agrupamento de incidentes liga alertas do mesmo endpoint temporalmente próximos (janela de 300 segundos, `src/journal.rs`). O próprio código define-o como conveniência de revisão, não prova de causa comum. Heartbeat é observação de agente, não prova de segurança ou autenticidade. Eventos importados podem ser construídos pelo remetente: a validação de estrutura não atesta a fonte.

## Riscos defensivos e limites observados

| Tema | Evidência estática | Consequência / mitigação para o piloto |
|---|---|---|
| Exposição de dados locais | `src/dashboard.rs`: bind em loopback, mas `/api/overview` e a demonstração de investigação não exigem token; respostas incluem alertas e evidências, e o painel serve dados do journal. | Limitar o piloto a máquina/perfil controlado, proteger a sessão local e não tratar loopback como fronteira de autorização. Não expor a porta por proxy ou encaminhamento. |
| Dados persistentes | `src/journal.rs`, `src/spool.rs`: SQLite guarda eventos, alertas, filas e metadados. Não se observa política automática de expiração/eliminação. | Definir responsável, localização, ACL/backup e prazo de retenção antes da recolha. Eliminação deve considerar DB, cópias e fila; o código não oferece garantia de apagamento seguro. |
| Risco de acumulação | Journal limita-se a 100 000 eventos/10 000 alertas; fila a 256 lotes/16 MiB; ao atingir limites, rejeita novas gravações sem eliminação automática (`src/capacity.rs`, `journal.rs`, `spool.rs`). | Monitorizar capacidade e tratar rejeição/saturação como perda potencial de cobertura. Limites de registos/bytes não equivalem a limite de tamanho do ficheiro SQLite ou de backups. |
| Continuidade e perda | Captura de pasta assinala fila de callback cheia; ingestão e fila impõem limites. Captura Windows estrita falha em erros de recolha, e bookmark é confirmado com o lote enfileirado. | Alertar para falhas, backlog e lacunas; não interpretar “sem alertas” como “sem atividade” sem estado de saúde/continuidade. |
| Segredos e transporte | Tokens são aceites em `Authorization: Bearer`; o collector de laboratório limita-se a loopback, com variante mTLS TLS 1.3. | Nunca incluir tokens em evidência, tickets ou logs operacionais; proteger ficheiros de configuração/chaves e considerar HTTP de loopback apenas no contexto de laboratório. Código não define gestão/rotação de credenciais em produção. |
| Histórico de investigação | Auditoria local tem encadeamento hash e limites de 2 000 execuções/50 por alerta (`src/investigation_history.rs`). O comentário esclarece que isto é verificação de integridade, não log inviolável nem atestação externa. | Não usar a cadeia como prova contra administrador com acesso ao DB. Tratar texto/resultado do modelo como não confiável; exigir validação humana. |
| Limites de inferência | O código valida propostas e limita ações a recomendações; demonstração de contenção é virtual (`src/investigator.rs`). Modelo e serviço são locais, mas o nome do modelo não atesta implementação. | Não automatizar bloqueio, isolamento ou resposta com base neste piloto. Confirmar evidências e impacto independentemente. |

## Retenção e privacidade: decisões necessárias antes do piloto

O repositório não estabelece prazo de retenção nem fluxo completo de eliminação. Antes de recolher dados, acordar por escrito:

- endpoints/canais/pastas incluídos e finalidade; excluir canais e endpoints não necessários, usar identificador aleatório ou atribuído para o endpoint, evitar nome do equipamento/utilizador e manter a tabela de correspondência separada sob acesso restrito;
- duração da captura e prazo de retenção separado para fila, journal, auditoria e backups;
- quem pode ler dados no host, gerir tokens e exportar evidências; não partilhar DB ou dumps sem controlo;
- como encerrar captura, esvaziar ou eliminar a fila, remover DB e tratar cópias, com verificação pelo responsável;
- contacto/responsável e procedimento para incidente de exposição, erro de endpoint ou recolha excessiva.

Os metadados de endpoint, fornecedor/canal, hora e métricas podem identificar ou revelar padrões de utilização mesmo sem conteúdo de eventos. Minimização não é anonimização. A nota não determina base legal, classificação de dados nem obrigações regulamentares; isso depende do contexto do piloto.

## Conclusão operacional

O desenho observado favorece processamento local, metadados normalizados, limites explícitos e ações de observação. Permanecem riscos materiais de acesso local, persistência sem retenção automática, saturação e confiança excessiva em sinais/modelos. Autorizar apenas um piloto de escopo restrito com controlo de acesso à máquina, plano de retenção/eliminação, monitorização de capacidade e revisão humana. Não usar como controlo de produção nem como prova conclusiva de compromisso.
