# Catálogo funcional do Wazuh — cópia local

## O que foi examinado

- Repositório `C:\Users\zeped\Documents\wazuh`, branch `main`, commit
  `80fe1c3d01d3be9af206794b4bfc4534336a0048`, `5.1.0 alpha0`.
- Inventário por módulos a partir da árvore de código, controladores da API,
  configurações e documentação incluída no próprio repositório.
- Não houve execução do Wazuh, auditoria linha a linha, nem comparação com
  uma instalação de produção. O repositório tem 7.613 ficheiros rastreados.
- **Estado do levantamento: amplo, mas não exaustivo.** Após o exame inicial,
  foram consultados também repositórios públicos de dashboard, plugins do
  indexador, alertas, notificações, relatórios e integrações. Os projetos foram
  analisados estaticamente por áreas, não ficheiro a ficheiro; não se pode
  concluir que todas as versões, funcionalidades e regras foram verificadas.
- Este catálogo descreve capacidades, não copia implementação. O nosso produto
  será desenvolvido de raiz, com requisitos e testes próprios.

Legenda de evidência: **C** = presença identificada no código; **D** = descrito
na documentação local; **E** = depende de projeto ou conteúdo externo não
examinado; uma indicação não garante funcionamento em todos os sistemas.
Caminhos de fontes são relativos à pasta `wazuh`.

## 1. Agente e recolha

| ID | Funcionalidade identificada | Evidência / origem |
|---|---|---|
| A01 | Executar agente nos equipamentos monitorizados; a documentação lista Windows, Linux e macOS, com diferenças entre plataformas. | C/D `src/client-agent/`, `docs/ref/getting-started/packages.md` |
| A02 | Recolher eventos dos canais Windows, escolher canais e filtrar os eventos. | C/D `src/logcollector/src/read_win_event_channel.c`, `docs/ref/modules/logcollector/collectors.md` |
| A03 | Ler eventos Windows pela interface antiga como alternativa. | C/D `src/logcollector/src/read_win_el.c` |
| A04 | Guardar posição de recolha e considerar arranque, reconexão e eventos antigos. O comportamento difere consoante a fonte. | C/D `src/logcollector/src/state.c`, `read_win_event_channel.c`, `docs/ref/modules/logcollector/configuration.md` |
| A05 | Recolher ficheiros de texto e JSON, incluindo caminhos com padrões e exclusões. | C/D `src/logcollector/src/read_syslog.c`, `read_json.c`, `config.c` |
| A06 | Recolher journald no Linux e logs unificados no macOS, com filtros próprios. | C/D `src/logcollector/src/read_journald.c`, `read_macos.c` |
| A07 | Recolher formatos específicos de aplicações e agrupar entradas de várias linhas; o código inclui leitores para bases de dados e Snort. A disponibilidade exata depende da configuração e plataforma. | C/D `src/logcollector/src/`, `docs/ref/modules/logcollector/configuration.md` |
| A08 | Acrescentar etiquetas a eventos JSON, transformar saída e selecionar destinos de recolha. | D `docs/ref/modules/logcollector/configuration.md` |
| A09 | Produzir telemetria a partir da saída de comandos configurados, com agendamento e limite de tempo; comandos distribuídos remotamente são desativados por defeito na configuração documentada. Não é uma funcionalidade que tenhamos decidido reproduzir. | C/D `src/logcollector/src/read_command.c`, `src/wazuh_modules/src/wm_command.c`, `docs/ref/modules/command/` |
| A10 | Manter identificação, versão, sistema e grupos do agente, detetar alterações e sincronizar metadados. | C/D `src/wazuh_modules/agent_info/`, `docs/ref/modules/agent_info/` |
| A11 | Recolher e sincronizar inventário com estado local persistente e diferenças entre varrimentos. | C/D `src/wazuh_modules/syscollector/`, `docs/ref/modules/syscollector/` |
| A12 | Inventariar sistema, hardware, software, interfaces e endereços de rede, portas, processos, utilizadores, grupos, serviços e extensões de navegador; atualizações/hotfixes no Windows. | C/D `src/wazuh_modules/syscollector/src/syscollectorTablesDef.hpp`, `docs/ref/modules/syscollector/README.md` |
| A13 | Selecionar categorias de inventário e periodicidade e impor limites de sincronização. | D `docs/ref/modules/syscollector/` |
| A14 | Avaliar configurações de segurança através de políticas e manter resultados e alterações. | C/D `src/wazuh_modules/sca/`, `docs/ref/modules/sca/` |
| A15 | Verificar ficheiros, diretórios, processos, comandos e registo no contexto de políticas, com condições e associações a normas. Suporte varia por sistema. | C/D `src/wazuh_modules/sca/`, `ruleset/sca/`, `docs/ref/modules/sca/README.md` |
| A16 | Identificar algumas anomalias associadas a rootkits. Na cópia 5.x, Windows está limitado à verificação de determinados fluxos NTFS nas pastas indicadas; Linux/macOS/BSD têm outras verificações. | C/D `src/rootcheck/`, `docs/ref/modules/rootcheck/README.md` |

## 2. Integridade de ficheiros e registo

| ID | Funcionalidade identificada | Evidência / origem |
|---|---|---|
| F01 | Monitorizar criação, alteração e remoção em caminhos selecionados, por varrimentos agendados e/ou em tempo real. | C/D `src/syscheckd/src/fim_scan.c`, `run_realtime.c`, `docs/ref/modules/fim/configuration.md` |
| F02 | Comparar metadados como tamanho, proprietário, permissões, datas, atributos e somas de verificação, conforme sistema e configuração. | C/D `src/syscheckd/src/file/`, `docs/ref/modules/fim/configuration.md` |
| F03 | Monitorizar chaves e valores do registo Windows, incluindo seleção de arquitetura de registo. | C/D `src/syscheckd/src/registry/`, `docs/ref/modules/fim/windows-registry-monitoring.md` |
| F04 | Configurar caminhos, exclusões, profundidade, padrões e etiquetas, além de limites para quantidade monitorizada. | C/D `src/syscheckd/src/config.c`, `docs/ref/modules/fim/configuration.md` |
| F05 | Quando disponível e configurado, associar alterações ao utilizador ou processo responsável. | C/D `src/syscheckd/src/whodata/`, `docs/ref/modules/fim/configuration.md` |
| F06 | Opcionalmente apresentar diferenças de conteúdo, com exclusões e limites de tamanho e armazenamento. **O nosso PRD exclui guardar conteúdo por defeito.** | C/D `src/syscheckd/src/fim_diff_changes.c`, `docs/ref/modules/fim/configuration.md` |
| F07 | Persistir estado, sincronizar diferenças com servidor, recuperar inconsistências e limpar dados de caminhos removidos. | C/D `src/syscheckd/src/db/`, `recovery/`, `docs/ref/modules/fim/README.md` |

## 3. Eventos, deteção e contexto

| ID | Funcionalidade identificada | Evidência / origem |
|---|---|---|
| D01 | Receber eventos de agentes e encaminhá-los para processamento. | C/D `src/remoted/`, `docs/ref/architecture.md` |
| D02 | Interpretar diferentes formatos, extrair campos e normalizá-los para um esquema comum. | C/D `src/engine/source/logpar/`, `hlp/`, `schemf/`, `docs/ref/modules/engine/README.md` |
| D03 | Aplicar políticas independentes, filtros antes/depois da interpretação e processamento por integração. | C/D `src/engine/source/router/`, `builder/`, `docs/ref/modules/engine/README.md` |
| D04 | Enriquecer eventos com localização aproximada de IP, indicadores de comprometimento e outras tabelas de referência, quando configurados. | C/D `src/engine/source/geo/`, `iockvdb/`, `kvdbstore/` |
| D05 | Encaminhar documentos para indexador ou ficheiro; existe opção de tratar eventos brutos e não classificados. | C/D `src/engine/source/rawevtindexer/`, `streamlog/`, `docs/ref/modules/engine/README.md` |
| D06 | Atualizar conteúdos e políticas e testar alterações no motor. O conteúdo efetivamente disponível depende também de um serviço externo. | C/D/E `src/engine/source/cmsync/`, `router/`, `docs/ref/modules/engine/README.md` |
| D07 | Correlacionar inventário de software, sistema e atualizações com dados de vulnerabilidades conhecidos. Isto indica exposição potencial, não confirma exploração. | C/D `src/wazuh_modules/vulnerability_scanner/`, `docs/ref/modules/vulnerability-scanner/` |
| D08 | Atualizar e manter dados de vulnerabilidades e produzir resultados/alertas. Depende de uma fonte de dados externa; cobertura depende da atualização e qualidade do inventário. | C/D/E `src/wazuh_modules/vulnerability_scanner/src/databaseFeedManager/`, `docs/ref/modules/vulnerability-scanner/README.md` |
| D09 | Consultar referências MITRE ATT&CK: táticas, técnicas, mitigações, grupos, software e referências. Ter dados de referência não significa detetar todas as técnicas. | C/D `api/api/controllers/mitre_controller.py`, `ruleset/mitre/` |
| D10 | Associar avaliações e relatórios a normas e requisitos de conformidade. O produto ajuda na avaliação; não garante conformidade. | D/E `docs/ref/modules/sca/README.md`, `README.md` |

**Limite importante:** as regras e conteúdos concretos fornecidos externamente
não estão todos nesta cópia. Não é possível listar honestamente cada deteção
ou medir a cobertura a partir desta análise.

## 4. Gestão de equipamentos e operação

| ID | Funcionalidade identificada | Evidência / origem |
|---|---|---|
| G01 | Registar, listar e remover agentes e gerir tokens de registo. | C `api/api/controllers/agent_controller.py`, `src/os_auth/` |
| G02 | Organizar agentes por grupos e consultar ou distribuir configuração por grupo. | C/D `api/api/controllers/agent_controller.py`, `docs/ref/modules/agent-management/` |
| G03 | Consultar resumos por estado e sistema operativo, equipamentos desatualizados e sem grupo. | C `api/api/controllers/agent_controller.py` |
| G04 | Pedir reinício ou reload do agente individualmente ou por grupo, sujeito a permissões e compatibilidade. | C/D `api/api/controllers/agent_controller.py`, `docs/ref/modules/control/` |
| G05 | Pedir atualização remota, verificar assinatura do pacote no agente e consultar versão após reconexão. A documentação desta versão alerta para limitações na confirmação de resultado. | C/D `src/wazuh_modules/task_manager/`, `docs/ref/modules/agent_upgrade/README.md` |
| G06 | Agendar, guardar e distribuir tarefas aos agentes; existem tarefas distintas que o servidor executa e acompanha. | C/D `src/wazuh_modules/task_manager/`, `docs/ref/modules/task_manager/README.md` |
| G07 | Transmitir e sincronizar estado persistente, com recuperação em módulos que usam o protocolo de sincronização. | C/D `src/shared_modules/`, `docs/ref/modules/utils/sync-protocol/` |
| G08 | Gerir utilizadores, sessões, papéis, políticas, regras de atribuição de papéis e revogação de tokens. | C/D `api/api/controllers/security_controller.py`, `docs/ref/modules/rbac/` |
| G09 | Restringir ações administrativas por tipo de recurso, por exemplo equipamento, grupo e nó. | C/D `api/api/spec/spec.yaml`, `docs/ref/modules/rbac/` |
| G10 | Consultar estado, saúde, configuração, logs e estatísticas de nós; reiniciar/recarregar componentes. | C/D `api/api/controllers/cluster_controller.py`, `docs/ref/modules/cluster/` |
| G11 | Operar vários nós do servidor e suportar recuperação e cópias de segurança conforme documentação. | C/D `framework/wazuh/core/cluster/`, `docs/ref/backup-restore.md` |
| G12 | Manter métricas e limites em vários módulos. | C/D `src/shared_modules/metrics/`, `docs/ref/modules/*/metrics.md` |

## 5. Resposta e integrações

| ID | Funcionalidade identificada | Evidência / origem |
|---|---|---|
| R01 | Desencadear uma ação no agente quando um evento satisfaz condições configuradas; a decisão nesta versão envolve componentes externos do indexador. | C/D/E `src/active-response/`, `docs/ref/modules/active-response/` |
| R02 | Bloquear IP no equipamento através de mecanismo dependente do sistema; a execução no Windows usa a firewall conforme documentação. | C/D `src/active-response/src/block-ip-windows.c`, `docs/ref/modules/active-response/executables.md` |
| R03 | Desativar conta local em plataformas suportadas; a documentação desta cópia indica Linux e macOS. | C/D `src/active-response/src/disable-account.c`, `docs/ref/modules/active-response/README.md` |
| R04 | Executar respostas personalizadas instaladas no agente e, em respostas com estado, tratar expiração/reversão e repetição. | C/D `src/os_execd/`, `docs/ref/modules/active-response/` |
| R05 | Registar ações e respetivas mensagens nos logs. Registo de execução não é por si só prova de que a ameaça foi resolvida. | C/D `src/active-response/src/active_responses.c`, `docs/ref/modules/active-response/README.md` |
| I01 | Recolher dados de AWS CloudTrail, CloudWatch Logs, Security Hub, Security Lake e outras fontes AWS configuráveis. | C/D `wodles/aws/`, `docs/ref/modules/integrations/` |
| I02 | Recolher dados de Azure, Microsoft Graph, Office 365 e GCP. | C/D `wodles/azure/`, `wodles/gcloud/`, `src/wazuh_modules/src/`, `docs/ref/modules/integrations/` |
| I03 | Recolher eventos de auditoria de organizações GitHub e eventos do Docker. | C/D `wodles/docker-listener/`, `src/wazuh_modules/src/`, `docs/ref/modules/integrations/` |
| I04 | Ativar o processamento das integrações correspondentes e gerir eventos não classificados. A mera recolha não garante que os eventos sejam classificados ou guardados. | D/E `docs/ref/modules/integrations/README.md` |

**Decisão nossa:** uma funcionalidade existir no Wazuh não obriga a reproduzi-la.
Em especial, agentes de IA não recebem acesso genérico a comandos. A primeira
versão de investigação deverá ser de leitura e qualquer ação futura terá
políticas, validação, autorização e verificação independentes.

## 6. Dashboard, indexador, notificações e IA

Os seguintes repositórios foram consultados no GitHub e descarregados apenas
para análise em `C:\Users\zeped\AppData\Local\Temp\opencode`. Os commits estão
fixados abaixo para evitar confundir capacidades de versões diferentes.
Os dois primeiros identificam a versão `5.1.0 alpha0`; nos restantes não foi
confirmada compatibilidade com esse conjunto nem inclusão em todas as edições.

| Repositório | Commit examinado | Área |
|---|---|---|
| [wazuh-dashboard-plugins](https://github.com/wazuh/wazuh-dashboard-plugins) | `ec9a0765cedb8cf5bfa47ba92ac711dfb2012343` | Aplicação e assistente de IA |
| [wazuh-indexer-plugins](https://github.com/wazuh/wazuh-indexer-plugins) | `947f91010f1d97e27cab13231d858b4b815667ee` | Conteúdo e configuração |
| [wazuh-dashboard-alerting](https://github.com/wazuh/wazuh-dashboard-alerting) | `406b7d222893f23f2070de7310d52da396b5e9c0` | Interface de monitores e alertas |
| [wazuh-indexer-alerting](https://github.com/wazuh/wazuh-indexer-alerting) | `9a8706003436fba269e6f28711556b0afb4470b0` | Execução de alertas |
| [wazuh-indexer-notifications](https://github.com/wazuh/wazuh-indexer-notifications) | `495a7004e2693cdf391776ba4a84475dfda26034` | Notificações |
| [wazuh-dashboard-notifications](https://github.com/wazuh/wazuh-dashboard-notifications) | `ac439cc8be97bf0e88a3bda7175dac43db7749b8` | Interface de notificações |
| [wazuh-indexer-reporting](https://github.com/wazuh/wazuh-indexer-reporting) | `ea99218655ce763923e0b90bed8e1bbcea707b06` | Relatórios |
| [wazuh-indexer-security-analytics](https://github.com/wazuh/wazuh-indexer-security-analytics) | `1cbd9e7cc899bcd3fe933c7dd81833ef03614a0e` | Análise de segurança |
| [wazuh-dashboard-security-analytics](https://github.com/wazuh/wazuh-dashboard-security-analytics) | `b6b9280ec70cd411a871c7561400f894e85261e5` | Interface de análise |
| [integrations](https://github.com/wazuh/integrations) | `9fe30c5581e98dc9de3cc5406242ff6d7932284a` | Integrações comunitárias |
| [wazuh-agent](https://github.com/wazuh/wazuh-agent) | `ca211324af5c88caf77fcd57cab0e98475f8e4ce` | Projeto de agente separado |

| ID | Funcionalidade identificada | Fontes |
|---|---|---|
| U01 | Interface com visão geral, eventos, agentes, integridade, vulnerabilidades e conformidade. | Dashboard plugins `README.md`, `plugins/main/public/components/` |
| U02 | Interface para gestão de agentes, tokens de registo, estado, configuração e segurança. | Dashboard plugins `plugins/main/public/sections.ts`, `components/` |
| U03 | Criar e agendar monitores de dados, definir condições e gerar alertas e ações. | Dashboard alerting `README.md`; indexer alerting `README.md` |
| U04 | Gerir monitores de vários tipos e fluxos, bem como ciclo de vida de alertas, comentários e resultados. | Indexer alerting `README.md` |
| U05 | Configurar notificações para canais como email, Slack, Amazon Chime e webhooks, com permissões. | Indexer notifications `README.md` |
| U06 | Exportar e agendar relatórios a partir de dashboards, pesquisas e visualizações; algumas opções de partilha são descritas como trabalho em curso no README. | Indexer reporting `README.md` |
| U07 | Administrar conteúdo: regras, decodificadores, filtros, integrações, espaços, teste de logs e promoção de conteúdo. | Indexer plugins `plugins/content-manager/openapi.yml` |
| U08 | Consultar e atualizar dados de inteligência de ameaças e subscrições. Cobertura depende do fornecedor e plano. | Indexer plugins `plugins/content-manager/openapi.yml` |
| U09 | Projeto Security Analytics descreve regras personalizáveis, deteção, findings e alertas. A sua disponibilidade no pacote concreto deve ser confirmada. | Indexer security analytics `README.md`; dashboard security analytics `README.md` |
| U10 | O repositório de integrações contém contribuições para fontes, dashboards, inteligência, regras e respostas. São conteúdo comunitário fornecido sem garantia, não funcionalidades nativas automaticamente instaladas. | Integrations `README.md` e `integrations/` |
| U11 | Existe um projeto separado de agente. O seu README diz expressamente que está em desenvolvimento, não é funcional e não é compatível com o servidor oficial; não o confundir com o agente do repositório principal. | Wazuh agent `README.md` |
| U12 | Gerir casos ligados a findings: estado, severidade, prioridade, classificação de partilha, etiquetas, comentários e visualizações. Nesta versão um caso é associado a um finding; não se deve assumir agrupamento automático de vários alertas. | Dashboard plugins `docs/ref/modules/case-management/README.md` |
| U13 | Rever ações de resposta num dashboard e consultar o finding que as originou. O registo mostrado representa a ação emitida, não confirmação de execução no equipamento. | Dashboard plugins `docs/ref/modules/incident-response/README.md` |
| U14 | Preparar regras e decodificadores em espaços de edição e teste antes de os promover para produção. | Dashboard plugins `docs/ref/modules/ruleset-management/README.md` |
| U15 | Definir ações de resposta na interface, configurar alvos, ativar/desativar e ligar a condições. A disponibilidade dos executáveis no equipamento é uma questão separada. | Dashboard plugins `docs/ref/modules/active-response/README.md` |
| U16 | Verificar a existência de canais de notificação configuráveis para Slack, PagerDuty, Jira e Shuffle; dependem do plugin e são inicialmente apresentados como desativados na documentação. | Dashboard plugins `docs/ref/modules/notifications-alerting.md` |

### Assistente de IA já existente no Wazuh

O código do dashboard **já inclui um assistente de IA** na branch analisada.
O seu README descreve chat iniciado por um analista, respostas com tabelas e
35 ferramentas de leitura para alertas, vulnerabilidades, FIM, SCA, inventário,
MITRE e estado dos agentes. Existem também pesquisa limitada por regras de
acesso, escolha de fornecedor, histórico e pseudonimização opcional. O README
afirma que não há ferramentas de alteração nem execução de comandos nesse
assistente. Fontes: `plugins/wazuh-ai-assistant/README.md`,
`plugins/wazuh-ai-assistant/server/tools/catalog/` e
`docs/ref/modules/ai-assistant/README.md` no dashboard plugins.

Isto **não demonstra** que o Wazuh já faça toda a investigação autónoma e
resposta que queremos, mas significa que «ter IA que consulta alertas» não é,
por si só, um diferencial comprovado. A nossa hipótese deve ser comparada com
este assistente, incluindo autonomia por incidente, aprovações, verificações,
custo e experiência, sem assumir vantagem antes de testes.

O plugin descreve envio de pergunta e resumo de resultados ao fornecedor
configurado; o modo de pseudonimização é opcional e desligado por defeito na
documentação examinada. Isto é uma característica documentada dessa versão,
não uma recomendação para o nosso produto.

O repositório comunitário `integrations` apresentou colisões de nomes no
checkout Windows entre `Technitium_DNS` e `technitium_dns`; os ficheiros
afetados não foram considerados exaustivamente. O repositório histórico
`wazuh-ruleset` aparece arquivado no GitHub; não presumir que é o conjunto
ativo da versão 5.1.

## 7. Lacunas de verificação

1. Levantamento exaustivo de cada regra, decodificador e fonte de dados.
2. Todas as páginas, filtros, ações, permissões e relatórios da interface.
3. Todos os detalhes e condições de distribuição dos plugins do indexador.
4. Comportamento real sob carga, falhas, reinício e indisponibilidade de rede.
5. Cobertura por sistema operativo e versão, permissões, configuração e licenças
   de conteúdos externos.
6. Possíveis diferenças entre esta branch alpha e versões estáveis ou comerciais.

Não afirmar equivalência funcional ou cobertura total até estas lacunas serem
fechadas com os projetos em falta e, quando apropriado, testes de execução.
