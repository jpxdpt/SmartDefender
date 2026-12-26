# Inventário inicial do Wazuh para o nosso produto

> Atualização: foram posteriormente consultados repositórios adicionais no
> GitHub, incluindo dashboard, indexador e assistente de IA. Para os resultados
> mais recentes e os commits analisados, consultar
> [catalogo-funcional-wazuh.md](catalogo-funcional-wazuh.md). As limitações
> abaixo referem-se à primeira análise da pasta local.

## Âmbito e limitações

Análise estática de `C:\Users\zeped\Documents\wazuh`, branch `main`,
commit `80fe1c3d01d3be9af206794b4bfc4534336a0048`, identificado em
`VERSION.json` como **5.1.0 alpha0**. É uma versão de desenvolvimento, não
uma descrição garantida de versões estáveis ou de todos os serviços Wazuh.

Foram consultados o README, o índice e várias páginas da documentação incluída,
a estrutura do código, as licenças e o estado do submódulo. **Este inventário é
um levantamento inicial por áreas, não uma verificação exaustiva de cada opção,
regra, plataforma ou comportamento em execução.** Nenhum componente Wazuh foi
executado. O dashboard, o indexador e outros projetos são externos a este
repositório; o submódulo `src/shared_modules/http-request` não está inicializado.
As funcionalidades que dependem deles não foram verificadas no respetivo código.

## Método acordado

O Wazuh serve exclusivamente como **referência para levantar funcionalidades**.
O nosso produto será desenvolvido de raiz, a partir de requisitos funcionais e
testes próprios, sem copiar ou traduzir código, regras ou bases de dados do
Wazuh. Identificar uma funcionalidade não implica compatibilidade automática.

## Funcionalidades identificadas

| Área | O que o Wazuh documenta nesta cópia | Onde consultar | Prioridade proposta |
|---|---|---|---|
| Recolha de eventos | Windows Event Log por EventChannel, com filtros; ficheiros de texto e JSON; journald e logs macOS | `docs/ref/modules/logcollector/collectors.md`, `src/logcollector/` | P0: Windows; restantes depois |
| Motor de eventos | Filtra, interpreta e normaliza eventos, enriquece com contexto como GeoIP e indicadores de comprometimento, e encaminha resultados | `docs/ref/modules/engine/README.md`, `src/engine/` | P0: subconjunto próprio |
| Deteção e regras | Processamento e classificação de eventos; políticas e conteúdo por integração. Nem toda a deteção ocorre no endpoint | `README.md`, `docs/ref/modules/engine/`, `src/engine/ruleset/` | P0: pequeno conjunto testado |
| Integridade de ficheiros (FIM) | Monitoriza ficheiros e diretórios; no Windows também chaves e valores do registo. Mantém estado e sincroniza alterações | `docs/ref/modules/fim/`, `src/syscheckd/` | P1: pastas de teste limitadas |
| Inventário | Recolhe sistema operativo, hardware, software, rede, portas, processos, utilizadores, grupos, serviços, extensões de navegador e atualizações Windows | `docs/ref/modules/syscollector/`, `src/wazuh_modules/syscollector/` | P1: SO, software e atualizações |
| Vulnerabilidades | Relaciona inventário de SO, pacotes e atualizações com uma fonte de CVEs; processamento no servidor | `docs/ref/modules/vulnerability-scanner/`, `src/wazuh_modules/vulnerability_scanner/` | Posterior; exige dados atualizados |
| Configuração de segurança (SCA) | Avalia políticas para ficheiros, diretórios, processos, registo, permissões e outros aspetos; gera resultados e referências a normas | `docs/ref/modules/sca/`, `ruleset/sca/` | Posterior; começar com verificações simples |
| Rootcheck | Procura determinados sinais de rootkits e anomalias do sistema | `docs/ref/modules/rootcheck/`, `src/rootcheck/` | Posterior; investigar suporte por plataforma |
| Gestão de agentes | Registo, grupos, configuração centralizada, estado, reinício/reload e atualização remota | `docs/ref/modules/agent-management/`, `authd/`, `agent_upgrade/`, `task_manager/` | P1: identidade e estado; atualizações depois |
| Comunicação e resiliência | Receção de eventos e sincronização de estado, incluindo persistência local e recuperação para módulos suportados | `docs/ref/modules/remoted/`, `utils/sync-protocol/`, `fim/`, `syscollector/` | P1: fila limitada, confirmação e deduplicação |
| Resposta ativa | Tarefas executadas no agente; bloqueio de IP e outras ações conforme a plataforma; respostas com expiração/reversão e executáveis personalizados | `docs/ref/modules/active-response/`, `src/active-response/` | Posterior: ações tipadas e aprovadas |
| API e permissões | API do servidor, autenticação e controlo de acesso baseado em papéis | `docs/ref/modules/server-api/`, `rbac/`, `api/` | P1: API mínima; gestão antes de piloto |
| Pesquisa e visualização | Indexação, pesquisa e dashboards de eventos, vulnerabilidades, integridade e outros resultados | `README.md`, `docs/ref/architecture.md` | P1: interface mínima; código externo não auditado |
| Conformidade | Mapeamento de verificações e relatórios para normas; ajuda na auditoria, sem garantir conformidade | `README.md`, `docs/ref/modules/sca/` | Posterior |
| Integrações | Fontes AWS, Azure, GCP, Office 365, GitHub, Microsoft Graph e eventos Docker; cada uma exige configuração | `docs/ref/modules/integrations/`, `wodles/` | Posterior, conforme necessidade |
| Cluster e operações | Vários nós, gestão de tarefas, métricas, configuração, cópias de segurança e recuperação | `docs/ref/modules/cluster/`, `task_manager/`, `docs/ref/backup-restore.md` | Posterior; instalação simples primeiro |

### Pormenores adicionais identificados no código

- **Gestão de equipamentos:** a API inclui registo e remoção, listagem,
  grupos, configuração, pedidos de reinício e atualização, consultas de estado
  e gestão de tokens de registo. Fonte: `api/api/controllers/agent_controller.py`.
- **Utilizadores e acesso:** a API inclui gestão de utilizadores, papéis,
  políticas, sessões e revogação de tokens. Fonte:
  `api/api/controllers/security_controller.py`.
- **Referências de ameaças:** a API inclui consultas a táticas, técnicas,
  mitigações, grupos e software no catálogo MITRE. Fonte:
  `api/api/controllers/mitre_controller.py`. Isto não prova que cada técnica
  seja detetada.
- **Eventos Windows:** existem leitores para Event Channel e a API antiga de
  Event Log. Fontes: `src/logcollector/src/read_win_event_channel.c` e
  `read_win_el.c`.
- **Alterações no sistema:** o código de integridade separa varrimentos,
  monitorização em tempo real, ficheiros, registo Windows e recuperação.
  Fonte: `src/syscheckd/src/`. O suporte varia por plataforma.
- **Ações de resposta:** a árvore de executáveis inclui bloqueio de IP para
  diferentes sistemas e desativação de conta. A documentação limita esta
  última a Linux e macOS nesta versão. Fonte: `src/active-response/src/`.
- **Gestão operacional:** a API inclui consultas de saúde, configuração,
  logs e estatísticas dos nós, além de pedidos de reinício e reload.
  Fonte: `api/api/controllers/cluster_controller.py`.

Estas observações são estáticas: a existência de um controlador ou ficheiro
não prova que todos os cenários funcionem sem dependências externas.

**Nota sobre ransomware:** FIM deteta alterações nas áreas configuradas; não
equivale a observar todas as alterações do computador nem a identificar
ransomware com certeza. Inventário, regras, alertas de antivírus e contexto
podem ajudar a investigação, mas requerem testes de cobertura e falsos positivos.

## Decisões arquiteturais para o nosso produto

- Separar a **observação local**, a análise central e o executor de ações.
- Distinguir eventos imediatos do estado persistente; especificar limites,
  confirmação, deduplicação e comportamento quando o armazenamento esgota.
- Medir perdas e reportar fontes indisponíveis ou eventos não classificados.
  A documentação das integrações Wazuh avisa que, em certas configurações,
  eventos não classificados podem ser descartados.
- Manter deteção essencial sem IA ou internet; dependências de feeds externos,
  como CVEs, devem indicar a data e o estado dos dados.
- A IA não recebe consola livre. Ferramentas de leitura e ações são tipadas;
  um motor independente valida permissões, parâmetros, prazo e aprovação.
  Começar apenas com leitura. Comandos limitados não constituem uma sandbox.
- Não pressupor compatibilidade com Wazuh: formatos, protocolos e regras
  compatíveis são decisões separadas que exigem especificação e testes.

## Sequência proposta

1. **Base Windows em observação:** subscrição de um pequeno conjunto de canais
   autorizados, eventos normalizados, replay, regras determinísticas e logs de
   falha. Não há servidor nem resposta automática nesta etapa.
2. **Continuidade:** estado persistente, reinício, limites de recursos e testes
   de perda/deduplicação em VM.
3. **Servidor mínimo:** registo/autenticação de dispositivos, receção confirmada,
   armazenamento com retenção e alertas acessíveis ao técnico.
4. **Contexto para investigação:** inventário mínimo e monitorização de pastas
   de teste, com avaliação de privacidade e falsos positivos.
5. **Incidentes e IA de leitura:** agrupar alertas, consultar evidências por
   ferramentas restritas, recomendar e auditar sem executar ações.
6. **Resposta controlada:** executar apenas operações específicas após
   autorização, verificar resultados e testar recuperação.
7. **Evolução:** vulnerabilidades, SCA, integrações, interface avançada e outras
   funcionalidades conforme os resultados de testes e as necessidades reais.

Cada etapa exige critérios de aceitação próprios. Não se pode afirmar
equivalência ao Wazuh sem inventário detalhado e testes comparativos.

## Licenças

O `LICENSE` e o `README.md` desta cópia indicam: `src/engine/` sob
AGPL-3.0-or-later; certas bibliotecas partilhadas sob
GPL-2.0-only **ou** AGPL-3.0-or-later; restante repositório sob GPLv2, sujeito
a avisos de terceiros e condições específicas. Outros repositórios, regras,
dados e dependências têm de ser verificados individualmente.

Reimplementar um comportamento não é o mesmo que copiar ou traduzir código,
mas uma tradução direta pode ter implicações de obra derivada. Não assumir
que mudar a linguagem elimina obrigações. Antes de reutilizar código ou
distribuir um produto comercial, obter aconselhamento jurídico apropriado.
Até essa decisão, este documento regista capacidades em termos gerais e não
autoriza copiar código, regras ou bases de dados.
