# Defender 0.28 — protótipo de ciberdefesa

**Trabalho de validação em curso:** consultar [relatório Windows e deteção](docs/validacao-deteccao-windows.md), [protocolo VM](docs/windows-vm-validation.md) e [evidências e privacidade](docs/evidencias-privacidade-piloto.md). O perfil contextual de ficheiros é experimental, opt-in e ainda não validado nativamente; as limitações da v0.28 mantêm-se.

Os comandos opt-in `queue-capture-files-context <endpoint> <pasta> <segundos> <fila.db>` e `queue-monitor-files-context <endpoint> <pasta> <segundos> <fila.db>` usam a fila existente e enviam-se pelos comandos de transporte habituais. Para laboratório, iniciar o collector com `examples/files-context-rules.yaml` e journal novo; não misturar regras incompatíveis no mesmo journal. O perfil é um sinal de triagem, **não deteção de ransomware**, e não substitui os comandos legacy.

Incremento construído sobre a versão 0.1 do detector, em modo de observação. O objetivo é transformar telemetria em alertas e preparar a investigação assistida, sem modificar os equipamentos protegidos.

**Não é um EDR de produção.** A receção de eventos Windows foi implementada e verificada por compilação cruzada, mas ainda precisa de validação numa VM Windows. Os testes de execução usam telemetria agregada real de laboratório Linux, alterações benignas em ficheiros temporários e fixtures sintéticos identificados; não incluem malware nem acesso ao computador pessoal. Não existe executor de contenção, instalação de serviço, acesso administrativo livre ou proteção garantida contra ransomware.

## Instalação para desenvolvimento

Requer Rust estável (edição 2024) e Cargo. O journal usa SQLite incluído na compilação; num Windows é necessário o toolchain C/C++ correspondente ao alvo Rust.

```powershell
cargo test --locked
cargo build --locked
```

Para compilar apenas o agente leve, sem base de dados, dashboard nem cliente de IA:

```powershell
cargo build --release --no-default-features --locked
```

## Demonstração segura (só ficheiros sintéticos)

```powershell
cargo run -- replay examples/rules.yaml examples/events.jsonl
cargo run -- replay-store examples/rules.yaml examples/events.jsonl demo.db
cargo run -- alerts demo.db
cargo run -- serve demo.db 8787
```

Abre `http://127.0.0.1:8787` para ver o dashboard local. O exemplo original gera um alerta a partir de três eventos sintéticos. Repetir `replay-store` com o mesmo journal não volta a inserir os eventos ou alertas. O journal é local e transacional; se o lote for inválido é revertido. O journal persiste o snapshot limitado do detector na mesma transação; v0.4 adiciona relógios por endpoint e migra snapshots antigos ao abrir com `replay-store` ou `serve-lab`. Se o snapshot divergir do journal, a ingestão é rejeitada. O output do comando `alerts` permite recuperar alertas já persistidos.

O dashboard normal é apenas de leitura; o modo de revisão de laboratório permite simulação virtual persistente, sem alterar equipamentos, e é limitado a loopback. Não tem autenticação multiutilizador, mTLS ou isolamento entre clientes. Não o exponhas à internet. O servidor só corre quando o comando `serve` é executado.

### API de ingestão em laboratório

`serve-lab <journal.db> <regras> <endpoint> <porta>` ativa, além do dashboard, `POST /api/lab/events`. Exige `DEFENDER_LAB_TOKEN` com 64 caracteres hexadecimais aleatórios, passado por variável de ambiente. Corpo `application/x-ndjson`, máximo 64 KiB e 256 registos por pedido; `Authorization: Bearer <token>`. Apenas aceita o endpoint configurado, rejeita dados inválidos antes de persistir, serializa o processamento e elimina retransmissões no journal. Não imprime nem inclui o token em código. A versão `serve` normal não permite ingestão. O smoke test gera o token apenas em memória.

Este é um servidor experimental limitado a `127.0.0.1`. Não há TLS nem registo de vários endpoints/clientes. A API recupera o checkpoint persistido antes de cada lote, evitando reler toda a história a cada pedido. O journal não foi dimensionado para carga de produção. Para um servidor remoto: mTLS, identidade, controlo de acesso, armazenamento escalável e revisão de segurança são indispensáveis.

### Collector multi-organização (loopback / laboratório)

`serve-collector-lab <pasta-db> <enrolments.json> <regras> <porta>` recebe `POST /v1/events` com JSONL autenticado. Cada organização usa uma base SQLite própria, e cada digest SHA-256 de token está exclusivamente associado a um endpoint dentro da organização. O cliente envia o token aleatório (64 caracteres hex) como Bearer; o ficheiro de configuração guarda apenas o digest SHA-256 dos caracteres ASCII do token, nunca o token bruto. Endpoint recebido tem de coincidir com o registado. Exemplo fictício de estrutura (não utilizar os valores marcadores):

```json
{"organizations":[{"id":"escola-lab","endpoints":[{"id":"LAB-PC-01","token_sha256":"<SHA256 do token aleatório de 64 hex>"}]}]}
```

A pasta tem de existir e ser dedicada ao laboratório. Não há endpoints de leitura administrativa neste collector; `serve <journal.db> <porta>` pode abrir separadamente a base de uma organização para inspeção local. Testes validam dois tenants com o mesmo nome de equipamento, segundo equipamento com relógio atrasado, credenciais inválidas e ausência de dados cruzados. Não publicar o collector: continua limitado a loopback e não tem TLS, registo remoto, controlo administrativo de acesso ou autorização de produção.

### Collector TLS mútuo (laboratório)

`serve-collector-mtls-lab <pasta-db> <enrolments.json> <regras> <porta> <server-cert.pem> <server-key.pem> <ca.pem>` expõe apenas `https://127.0.0.1`. TLS 1.3, autenticação mútua com CA privada de laboratório, sem fallback HTTP. Cada endpoint tem, além do digest do token, `cert_sha256` (SHA-256 do certificado leaf em DER, não do PEM). A impressão digital é verificada a partir do certificado apresentado na sessão TLS, não de um cabeçalho enviado pelo cliente. Configuração mTLS não pode ser carregada no collector HTTP. Não incluir tokens, certificados privados ou chaves no repositório.

`queue-send-mtls-local <fila.db> <porta> <ca.pem> <client-cert.pem> <client-key.pem>` confirma o CA e o nome/IP do servidor, apresenta certificado do cliente e token; não usa raízes públicas, proxies nem redirecionamentos. O ACK do collector inclui SHA-256 do lote recebido, que é comparado com a fila antes de remover o lote. Testes com PKI efémera (sem chaves entregues): sem cert de cliente, CA não confiável, certificado válido mas não vinculado ao token, endpoint diferente, ingestão válida e reenvio idempotente. Todos em loopback.

Este laboratório usa TLS 1.3 clássico (ring), não promete resistência pós-quântica. Rotação/revogação de certificados, CA operacional, RBAC de administração e testes de implantação ainda necessários antes de rede real. Não publicar o serviço na internet.

### Fila de transporte durável

O componente `transport` acrescenta uma fila SQLite local por endpoint, separada do journal do servidor. `queue-add <fila.db> <eventos.jsonl>` valida o lote (até 64 KiB/256 registos), vincula a fila ao endpoint e guarda-o numa transação com digest SHA-256. `queue-status <fila.db>` mostra lotes/eventos pendentes. `queue-send-local <fila.db> <porta>` envia por ordem para o collector em loopback usando `DEFENDER_LAB_TOKEN` e elimina apenas o lote cuja confirmação válida recebeu. Falha de comunicação, token incorreto ou ACK inválido preservam os dados. Repetir após perda do ACK é seguro dentro dos limites de deduplicação do collector; repete o envio em vez de perder o lote.

A fila tem capacidade de 16 MiB e 256 lotes, e no máximo 32 envios numa chamada. Não descarta silenciosamente dados. A recolha pode escrever diretamente na fila (ver captura diretamente para fila); o envio continua explícito e a integração Windows carece de teste de execução numa VM. O transporte suporta HTTP loopback de laboratório ou mTLS loopback na modalidade explícita acima.

### Investigação disparada por um alerta

Copia `alert_id` de `alerts`, mantendo as aspas/escape adequados ao terminal. Em PowerShell, pode ser obtido automaticamente:

```powershell
$id = (cargo run --quiet -- alerts demo.db | ConvertFrom-Json).alert_id
cargo run -- investigate-demo demo.db $id
```

A demonstração devolve uma proposta determinística, explicitamente marcada como não-IA. `investigate-local` faz uma única chamada a um servidor compatível com `/v1/chat/completions` em `127.0.0.1`, porta e modelo definidos pelo operador. Não requer LLM em cada computador, não comunica com hosts remotos e nunca executa ações:

```powershell
cargo run -- investigate-local demo.db $id nome-do-modelo 8081
```

`investigate-agent-local <journal.db> <alert_id> <modelo> <porta>` ativa investigação em múltiplas etapas por ferramentas de leitura: `read_evidence` e `read_related_alerts`, sem argumentos. O host limita a duas chamadas de ferramenta e quatro pedidos de modelo, verifica IDs e scope relativo ao alerta/incidente, rejeita ferramentas desconhecidas e exige consulta de evidências antes de aceitar uma proposta. As chamadas são auditadas no output.

Este comando pressupõe um modelo local em funcionamento e autorização para lhe disponibilizar os metadados. O modelo recebe apenas o alerta e até 16 eventos normalizados daquele endpoint. A aplicação valida a identidade do alerta, endpoint, referências de evidência e uma lista fechada de ações. O resultado distingue recomendações de pedidos de aprovação. Não existe execução de shell nem ação de contenção real. O dashboard permite investigar evidências e, para alertas altos ou críticos, autorizar uma simulação virtual: um estado em memória muda de conectado para isolado e é verificado. Nenhuma operação real no sistema é efetuada. Os testes automatizados dos adaptadores iniciais usam uma API simulada; o modo estruturado separado foi ensaiado com um modelo real (ver abaixo).

### Workflow virtual auditado (laboratório)

`serve-review-lab <journal.db> <porta>` ativa o modo de revisão persistente, **apenas para simulações**, com `DEFENDER_OPERATOR_TOKEN` aleatório de 64 caracteres hex. Na investigação de um alerta alto/crítico, introduz o token local em campo mascarado e cria ou retoma um plano virtual. O estado progride `requested → approved → verified → rolled_back` exclusivamente mediante autorização e revisão esperada. A aprovação, simulação, verificação do estado virtual e rollback são persistidos numa transação com histórico de transições; o operador é uma identidade de laboratório, não uma conta de produção. Nenhuma operação real no sistema é efetuada. O modo `serve` normal não ativa os endpoints mutáveis. A cadeia hash local deteta inconsistências, mas não é inviolável contra alguém que altere toda a base e recalcule hashes; ancoragem/assinatura externa e RBAC real são necessários para produção.

## Observação de ficheiros (Linux validado, Windows por validar)

O watcher utiliza notificações do sistema operativo, apenas numa pasta escolhida explicitamente e sem recursão. Não lê conteúdos nem guarda caminhos; conta notificações de criação, alteração de dados/nome e remoção, que não correspondem necessariamente a ficheiros distintos.

- `watch-files <regras> <endpoint> <pasta> <segundos>`: deteta atividade intensa e emite alertas enquanto observa a pasta.
- `capture-files <endpoint> <pasta> <segundos>`: emite eventos normalizados que podem ser guardados num ficheiro JSONL e importados com `replay-store examples/files-rules.yaml <eventos.jsonl> <journal.db>`.

Usar apenas pastas de laboratório autorizadas e uma duração de 1–3600 s. Uma fila cheia ou sinal de perda de eventos causa erro explícito. Não é uma monitorização completa de integridade nem deteta necessariamente ransomware; cópias normais também podem gerar o sinal. O smoke test cria seis ficheiros de texto inofensivos numa pasta temporária e verifica um alerta.

## Recolha Windows (experimental, não correr no PC principal para validar)

Normalizar um XML exportado de um evento individual:

```powershell
cargo run --no-default-features -- normalize-xml LAB examples/windows-event.xml
```

O módulo nativo Windows usa `EvtSubscribe` para eventos futuros de um canal explicitamente escolhido e com tempo limitado (1–3600 s). As duas modalidades são:

- `capture <endpoint> <canal> <segundos>`: imprime JSONL normalizado;
- `watch <regras> <endpoint> <canal> <segundos>`: aplica regras e imprime alertas JSONL.

Em ambos os casos é uma aplicação de consola em modo leitura, não um serviço Windows. Não altera configurações ou permissões do sistema. O canal Security pode exigir permissões de leitura e políticas de auditoria existentes. Não ativar recolha em equipamentos ou contas de terceiros sem autorização. Testar primeiro numa VM Windows dedicada usando apenas eventos benignos. Não usar malware. Nestes dois modos não há bookmark persistente ou captura de eventos durante downtime; o modo opt-in queue-capture-resume é descrito abaixo. Uma falha de aquisição termina com erro explícito.

### Contrato e regras

- Eventos JSON Lines, ordenados por `timestamp_utc` dentro de cada endpoint; endpoints distintos podem apresentar relógios diferentes. Cada evento tem versão de schema 1, ID estável, endpoint, origem, timestamp UTC e tipo. Eventos novos fora de ordem no mesmo endpoint são rejeitados; retransmissões idênticas recentes são ignoradas e IDs recentes com conteúdo diferente são rejeitados.
- Regras YAML de formato próprio (não Sigma). `event_type` é o sinal principal. `required_event_types` (opcional) adiciona sinais obrigatórios; todos devem estar presentes dentro da janela, com contagem total >= `threshold`. `source` (opcional) restringe exatamente a origem. Cada regra mantém estado independente por endpoint. A janela é inclusiva; após alerta limpa a janela; cooldown preserva eventos ainda na janela.
- Os alertas do mesmo endpoint separados por até 300 segundos são agrupados para revisão; não provam uma origem de ataque comum. `examples/windows-rules.yaml` demonstra falhas de logon repetidas e integração com alertas do Microsoft Defender Antivirus. São sinais de investigação, não prova de infeção nem cobertura de ameaças. Fontes: [eventos 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) e [Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).
- A normalização Windows só retém metadados do nó System; não guarda UserData, EventData, conteúdos de ficheiros, nomes de utilizadores, comandos ou mensagens. O ID combina canal, RecordID e timestamp. O identificador do endpoint tem de ser definido e gerido pela instalação.
- Limites explícitos: 128 regras, 256 endpoints conhecidos, 20 000 IDs recentes, 512 estados, 2 048 eventos por janela e 16 384 eventos agregados por defeito. Exceder um limite é falha explícita, não perda silenciosa de deteções. A deduplicação em memória expira por endpoint quando chega novo evento desse endpoint, após a janela/cooldown máximos; a persistência via `replay-store` deduplica dentro do journal local, inclusive após reinícios. O journal aceita até 100 000 eventos e 10 000 alertas; o lote de alertas emitidos tem limite de 16 MiB. Não há rotação automática: exportar e iniciar outro journal quando cheio. Não é uma fila de produção; a retoma Windows exige a fila dedicada do modo queue-capture-resume (experimental).

## Testes e próximos passos

```powershell
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked
python scripts/smoke_test.py
cargo run --release --no-default-features --example benchmark --locked
```

O smoke test corre apenas em diretórios temporários, com ficheiros sintéticos, um journal descartável, um dashboard em loopback, um servidor HTTP simulado e uma observação real de uma pasta temporária com ficheiros inofensivos. Não usa API externa nem serviços reais de segurança. Ver `docs/revisao-v0.2.md` para resultados concretos e limitações.

Próximos gates: validação Windows VM (Event Log, consumo em repouso, falhas, reconexão e bookmarks), múltiplos canais e eventos atrasados, persistência de fila de recolha, corpus benigno representativo, integração de servidor central com autenticação e autorização, investigação multi-etapa e execução de resposta controlada apenas em laboratório. Nunca aplicar contenção automática em produção nesta fase.

## Avaliação de regras com corpus sintético

`cargo run --locked -- evaluate-corpus examples/corpus-rules.yaml examples/evaluation-corpus.json` compara os alertas esperados com os observados em nove cenários de teste isolados. Inclui um caso de atividade legítima intensa que desencadeia um falso positivo conhecido. A percentagem de correspondência neste corpus não é uma estimativa de cobertura de ameaças reais, nem uma garantia de segurança. Consultar `docs/corpus-results-v0.8.json`.

## Verificação criptográfica de regras

Em qualquer comando que carrega regras YAML, definir `DEFENDER_RULE_VERIFY_KEY` com o caminho de um ficheiro contendo a chave pública Ed25519 em 64 caracteres hexadecimais. O carregador exige o ficheiro `<regras.yaml>.sig` com a assinatura de 128 caracteres hexadecimais. A assinatura deve ser calculada sobre os bytes exatos do ficheiro precedidos por `defender-rules-v1` e um byte nulo. Verifica a assinatura estritamente antes de interpretar YAML e recusa ficheiros ausentes, alterados ou assinados por outra chave. A chave pública deve ser provisionada fora do pacote de regras e protegida contra alteração. A chave privada deve permanecer no sistema de assinatura externo, nunca no agente.

Sem essa variável, os exemplos de laboratório continuam a poder usar regras sem assinatura. Isso não constitui autenticação. A funcionalidade não implementa ainda revogação/rotação de chaves, proteção de downgrade de regras fora de um journal existente, nem proteção pós-quântica. Os testes usam exclusivamente chaves de teste geradas localmente; nunca utilizar essas chaves fora dos testes.

### Captura diretamente para fila

No laboratório, `queue-capture-files <endpoint> <pasta> <segundos> <fila.db>` observa apenas a pasta indicada e guarda eventos normalizados na fila, sem ficheiro JSONL intermédio. A fila deve ficar fora da pasta observada. Os lotes são gravados quando atingem 64 eventos, 64 KiB, ou após cerca de 250 ms, incluindo períodos sem novos eventos; no final, descarrega o lote pendente. Um erro da fonte mantém o prefixo já recolhido e assinala captura incompleta. Uma falha de escrita interrompe a captura explicitamente, sem prometer persistência do lote que falhou. Uma paragem abrupta pode perder o lote ainda em memória. A fila não envia automaticamente; usar os comandos de envio já existentes depois da recolha. O equivalente Windows `queue-capture <endpoint> <canal> <segundos> <fila.db>` requer validação numa VM Windows, nunca no computador pessoal durante desenvolvimento.

## Painel autenticado de operadores (laboratório multi-organização)

`serve-operators-lab <pasta-db> <operators.json> <porta>` disponibiliza uma consola separada em loopback. Cada organização deve possuir previamente o seu journal `<organização>.db` na pasta dedicada (alimentado pelo collector). O ficheiro de operadores contém apenas identificadores, função e SHA-256 do token de 64 caracteres hexadecimais aleatórios; não contém tokens brutos. Exemplo de estrutura com valores ilustrativos, que devem ser substituídos por digests reais:

```json
{"operators":[{"id":"analista-a","organization":"escola-a","role":"analyst","token_sha256":"<SHA256 do token aleatório>"}]}
```

Funções: `viewer` consulta; `analyst` consulta e cria planos virtuais; `approver` consulta e aprova planos; `responder` consulta, simula/verifica e repõe o estado virtual depois de aprovação. A API autentica cada pedido, associa o token a uma organização e função fixas e regista no audit o ID real da credencial que efetuou a transição. Não aceita IDs de organização nem caminhos de base de dados enviados pelo cliente. Configuração inválida, credenciais reutilizadas e aliases de ficheiros de organização em Unix são rejeitados. A UI mantém o token apenas em memória, limpa dados ao terminar sessão e não guarda credenciais em localStorage/sessionStorage.

Abra `http://127.0.0.1:<porta>` e introduza um token de teste provisionado. O fluxo exige diferentes credenciais por função. Esta consola não disponibiliza a simulação antiga sem autenticação. **Não exponhas à rede nem uses simultaneamente o modo legado `serve`/`serve-review-lab` sobre journals com dados sensíveis**: existe apenas autenticação local por token, sem gestão de utilizadores, expiração/revogação online, SSO, TLS nesta consola, autorização ao nível do endpoint, nem auditoria ancorada externamente. O utilizador local com acesso aos ficheiros/configuração tem de ser confiável. O código de todas as respostas permanece exclusivamente virtual.

### Envio supervisionado e captura em paralelo

`queue-run-local <fila.db> <porta> <segundos>` ou `queue-run-mtls-local <fila.db> <porta> <segundos> <ca> <cert> <key>` mantêm um ciclo de envio finito, de 1 a 3600 segundos, em paralelo com a captura. Continuam a observar a fila enquanto não há eventos, e voltam a tentar em caso de falha de ligação, resposta incompleta, HTTP 429 ou 5xx, com espera exponencial de 250 ms até 8 s. Uma resposta HTTP 4xx permanente ou ACK inválido interrompe o comando sem remover o lote. Falhas TLS na ligação mantêm os lotes, mas podem voltar a ser tentadas durante a janela configurada; a validação do certificado nunca é desativada. Uma chamada em curso pode terminar até cerca de 2 s depois do prazo. O JSON final inclui tentativas, falhas temporárias, eventos confirmados e quantidade pendente; terminar a janela não significa que a fila esteja vazia.

O envio lê o próximo lote confirmado pela SQLite e liberta o acesso à base antes da comunicação. A captura pode continuar a acrescentar lotes sem esperar pelo ACK. A remoção é condicionada pelo número de sequência e digest verificado. Dois emissores concorrentes podem repetir o mesmo lote; o collector deduplica pelo identificador/conteúdo e a remoção local só conta uma vez. Não se promete entrega exatamente uma vez em condições arbitrárias. Não é um serviço instalado automaticamente, nem tem destinos de rede arbitrários: apenas o laboratório loopback explicitamente configurado.

## Demonstração ao vivo, sem replay sintético

Depois de `cargo build --locked`, executa `python3 scripts/live_demo.py --auto-burst --duration 120`. Abre o endereço local do painel apresentado no terminal e entra com o token temporário de analista. O script inicia collector, fila, captura real de uma pasta temporária e emissão de heartbeat do agente; após 15 segundos cria 12 ficheiros de texto inofensivos nessa pasta para demonstrar a deteção. Também é possível retirar `--auto-burst` e iniciar a atividade com Enter. O painel atualiza automaticamente a cada 2 segundos e mostra os eventos efetivamente recebidos e a última atividade dos agentes. Não reproduz ficheiros de mock; a regra de laboratório é configurada como prioridade alta para permitir praticar o fluxo virtual, **não prova que houve um ataque**. Os tokens e ficheiros temporários são descartados ao fechar o laboratório. Não há rede externa, malware, dados pessoais ou contenção real.

`queue-monitor-files <endpoint> <pasta> <segundos> <fila.db>` é a variante da captura que emite um heartbeat de 2 em 2 segundos enquanto o watcher funciona. A consola autenticada classifica o heartbeat recebido há até 8 segundos como recente, mostra quando está desatualizado ou ausente e assinala relógio divergente. Isto não é prova de que o endpoint está seguro, nem distingue ausência de rede de agente parado. O gráfico representa apenas os eventos efetivamente persistidos dos últimos 60 segundos, limitado aos 50 mais recentes. A investigação determinística do painel está sempre disponível; o modo opt-in estruturado de IA local mantém a resposta virtual separada.

### Saúde real do agente (CPU e RAM)

O heartbeat de `queue-monitor-files` pode incluir uma amostra de utilização agregada de CPU e memória do sistema operativo. Linux usa contadores de `/proc/stat` e `MemTotal`/`MemAvailable` em `/proc/meminfo`; Windows usa GetSystemTimes e GlobalMemoryStatusEx (compilação cruzada verificada, execução Windows por validar). O primeiro intervalo CPU ou uma reinicialização dos contadores não gera valor artificial: apresenta indisponível. Dados ausentes não são substituídos por zero. Em contentores a amostra representa o que o SO torna visível, não necessariamente a quota do contentor. O painel mostra CPU/RAM reais da última amostra e identifica amostras desatualizadas; não são indicadores conclusivos de invasão. Não se recolhem nomes de processos, comandos, utilizadores, IPs, caminhos ou identificadores de hardware. Eventos antigos sem o campo opcional mantêm a representação anterior. As métricas só são aceites numa mensagem de heartbeat do agente e são validadas com limites de tipo/intervalo.

### Regras de pressão de recursos e criação de tarefas

Em Linux, o heartbeat inclui também a taxa agregada de criação de processos e threads, calculada a partir da diferença do contador cumulativo `processes` do kernel em `/proc/stat` e do tempo monotónico entre leituras. Não identifica processos individuais, nem atribui a atividade a um utilizador. Em Windows a métrica fica indisponível até existir uma fonte equivalente validada. A primeira amostra, contadores que regressam, intervalos inválidos ou métricas ausentes não produzem um valor inventado. Referência: [Linux kernel, /proc/stat](https://docs.kernel.org/filesystems/proc.html).

Uma regra pode usar agora `metric_filter: {metric: task_creations_per_second, at_least: 40}` (ou `cpu_basis_points` / `memory_used_basis_points`), exclusivamente para heartbeats de defender.agent. `threshold` continua a significar quantas amostras correspondentes são necessárias na janela. Dados inexistentes não correspondem à condição; filtros inválidos ou fora desse tipo/source são rejeitados. As regras opcionais em `examples/resource-rules.yaml` são exemplos de pressão operacional, não assinaturas de malware. O operador deve calibrá-las ao equipamento e à atividade legítima. O modo `python3 scripts/live_demo.py --resource-signals --auto-burst --duration 120` permite ativar as regras de exemplo além do alerta de ficheiros; o modo normal mantém apenas o cenário benigno de ficheiros. A investigação do alerta mostra os valores reais utilizados como evidências. Nunca se classifica pressão de recursos como invasão confirmada.

### Interface de operações

O painel de operadores inclui navegação por secção, telemetria ao vivo, faixa de indicadores, histograma de eventos reais por categoria e tabela de alertas. O estilo segue a revisão /unslop documentada em `docs/design-defender.md` (Damir Sokolovsky, CC BY 4.0). Dados da organização, função e permissões mantêm-se isolados. A leitura da interface não autoriza qualquer ação sobre o sistema operativo.

### Política Windows de observação alargada (opt-in)

`examples/windows-observation-rules.yaml` contém dez regras de investigação (os dois exemplos anteriores mais oito sinais). Não altera `windows-rules.yaml` nem a configuração do Windows. Começar com um journal de laboratório novo ao trocar o conjunto de regras. A matriz de cobertura, políticas necessárias, fontes Microsoft e limitações encontram-se em [docs/windows-observation.md](docs/windows-observation.md). O tipo numérico genérico permanece estável, e a classificação de logon exige canal e fornecedor exatos. O XML importado não constitui uma prova de autenticidade do fornecedor; a subscrição nativa valida adicionalmente o canal retornado. Testes de fixtures não substituem a execução de Event Log numa VM Windows.

### Continuidade Windows com bookmark (experimental, opt-in)

`queue-capture-resume <endpoint> <canal> <segundos> <fila.db>` usa uma fila SQLite **dedicada a um único canal e endpoint**, inicialmente nova. Na primeira execução lê os registos mais antigos ainda retidos no canal (mais eventos em tempo real), por uma duração finita. Nas seguintes, retoma depois do último bookmark gravado. O lote de eventos e o cursor são confirmados na mesma transação; falha de escrita, fila cheia, cursor desatualizado ou concorrência não permitem avançar o bookmark. A entrega por ACK não o altera; `queue-status` mostra canal e último RecordID, sem XML. Uma fila genérica existente ou de outro canal não pode ser reaproveitada. O modo antigo `queue-capture` continua a observar apenas eventos futuros.

O modo requer permissões de leitura e ainda não foi executado no Windows nativo. Uma falha de continuidade, incluindo bookmark removido ou log sobreposto, termina explicitamente; não reinicia silenciosamente. A primeira captura só pode observar eventos ainda retidos; o perfil não recupera eventos eliminados antes do primeiro cursor. Se o relógio do endpoint recuar, a ordenação temporal atual rejeita o lote. Não combinar os journals de vários canais sem um mecanismo validado de ordenação. Não executar no PC principal como teste; usar uma VM Windows autorizada. Ver [docs/windows-bookmarks.md](docs/windows-bookmarks.md).

### Investigação opcional com modelo local real (CLI)

`investigate-local-structured <journal.db> <alert_id> <modelo> <porta>` chama um servidor local compatível com JSON schema (loopback, sem proxies/redirecionamentos). O modelo escolhe de entre quatro observações limitadas, referências numéricas a evidências e duas recomendações não executáveis; o host associa essas referências ao alerta e valida o tipo e o âmbito. Não recebe IDs dos endpoints, comandos, caminhos ou dados brutos. Não existe fallback silencioso para a demo determinística. O modo opt-in no painel de operadores é descrito abaixo. Ver [execução e ensaio real](docs/local-model.md). Os outros modos de investigação e a resposta virtual permanecem separados.

### IA local no painel autenticado (opt-in)

O modo normal `serve-operators-lab` não chama qualquer modelo. O modo explícito `serve-operators-ai-lab <pasta-db> <operators.json> <porta> <modelo> <porta-modelo>` disponibiliza investigação estruturada apenas ao analista. O servidor de modelo local deve estar previamente em execução, acessível em 127.0.0.1. O utilizador clica em **Analisar com IA local** no alerta; a recolha, atualização do dashboard e plano de resposta virtual continuam independentes. Modelo e porta são fixados no arranque; o pedido do browser contém apenas o identificador do alerta, vinculado à organização autenticada. Uma única inferência de cada vez evita ocupar a recolha; indisponibilidade, resposta inválida e ocupação são assinaladas sem fallback. Não existe resposta real automática. Para reprodução e arranque laboratorial, ver [docs/local-model.md](docs/local-model.md).

### Binário e pacote de laboratório

`defender-detector --version` devolve a versão, sistema/arquitetura, features do build e modo de execução. Os pacotes privados de laboratório Linux/Windows são preparados por `scripts/package_release.py`, com manifesto SHA256, código de arranque e avisos de dependências. Ver [docs/distribution.md](docs/distribution.md). O pacote Windows cross-compiled não constitui validação de execução no Windows; usar VM de teste dedicada. Não instala serviços nem altera a máquina, e a demonstração só usa uma pasta temporária. A IA requer servidor local preparado separadamente.

### Histórico auditado de investigações IA

As avaliações estruturadas concluídas pelo analista no painel (não a CLI isolada) só são apresentadas como novas depois de o journal da organização persistir o resultado validado, ator, hora, versão do esquema, modelo, evidências e recomendação. O histórico é read-only para todos os papéis autorizados da mesma organização; não permite pedir nova inferência a partir de outro papel. Existe uma cadeia local SHA-256 com cabeça/contagem gravada atomicamente e verificada em cada consulta/escrita, para detetar alteração e truncagem simples. Não constitui prova contra um atacante capaz de reescrever toda a base e recalcular a cadeia. Limites: 2 000 avaliações por organização/journal, 50 por alerta, 20 recentes na interface. Sem eliminação automática; não se perde silenciosamente histórico para aceitar novas avaliações. Falhas de modelo, integridade ou persistência são erros explícitos; não há fallback nem plano de resposta criado pela IA.

### Demonstração nativa de um único executável (sem Python)

`defender-detector demo-lab 180` cria apenas o seu laboratório temporário, arranca collector/painel/captura/envio como subprocessos fixos do próprio binário, com portas loopback reservadas pelo SO e tokens efémeros gerados por CSPRNG. Mostra o endereço local e quatro perfis, gera 12 ficheiros inofensivos na pasta de teste após 15 s e encerra ao fim da duração (30–600 segundos) ou Ctrl+C. Não instala serviços nem altera o SO. A versão com IA usa `defender-detector demo-lab 180 <alias-modelo> <porta-modelo>`, com um servidor de inferência local já iniciado separadamente, sem downloads. O modo recusa arrancar se houver uma política externa de assinatura de regras configurada, não a desativa. O launcher Python continua disponível para desenvolvimento. Windows: utilizar apenas VM dedicada até existir validação nativa.

Guia de início rápido: [laboratório privado](docs/quickstart-lab.md).

### Política de regras versionada (opcional, offline)

Além das assinaturas legadas de regras, a v0.24 permite fixar uma versão de política numa base SQLite dedicada a um âmbito. Consulte [política assinada](docs/signed-policy.md) para provisionamento, formato e limites. A aceitação é explícita; o arranque nunca atualiza a versão e recusa políticas diferentes da aceite. Não é uma proteção contra a substituição integral do estado local.

### Capacidade do journal (v0.25)

Os operadores veem os limites reais de registos do respetivo journal, com aviso aos 80% e limite aos 100%, contagem de histórico IA (não validação criptográfica) e exportação JSON do resumo da sua organização. Não representa espaço livre em disco, segurança do equipamento nem tamanho das filas dos agentes. `journal-capacity <journal.db>` e `queue-status <fila.db>` fornecem os limites locais sem alterar as bases. Não há retenção destrutiva automática. Ver [operação e capacidade](docs/capacity.md).

### Investigação IA com contexto compacto (v0.26)
O perfil estruturado agrupa somente metadados idênticos, preservando todas as referências e medições distintas. O painel indica o tamanho do contexto e a diferença face ao formato sem agrupamento; a decisão continua validada e exclusivamente de leitura. Ver [modelo local](docs/local-model.md).
 
### Prontidão do demonstrador e medição real (v0.28)
 
Ver [avaliação de prontidão](docs/readiness-lab.md) para capacidades demonstradas, limites e condições de um piloto. O [benchmark live](docs/benchmark-live-lab.md) separa a medição de processos reais do exemplo sintético do motor. Para reproduzir numa VM Linux dedicada, usar `cargo build --release --locked` e `DEFENDER_BIN=./target/release/defender-detector python3 scripts/benchmark_live_lab.py --output resultados-lab.json`. Sem browser/IA durante a medição; só laboratório benigno, não testes de malware.
