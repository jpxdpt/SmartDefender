# Investigação estruturada local — v0.19

Modo experimental, com decisão de triagem limitada. A recolha e deteção continuam determinísticas e independentes do modelo. Ao investigar um alerta selecionado, são lidos até 16 eventos associados. O pedido exclui IDs do alerta/endpoint/evento e contém apenas resumo e severidade da regra, tipos/origens e métricas agregadas. O modelo seleciona categoria de observação, 1–4 referências numéricas e uma recomendação de revisão/notificação. O host valida a pertença das evidências, referências distintas, correspondência do tipo de evento, campo de saída e término completo, e associa os IDs reais internamente. A frase explicativa em português é construída pelo host com base na categoria escolhida, não uma afirmação livre do modelo. As recomendações nunca desencadeiam comunicação ou alteração de estado. Todos os resultados são para revisão, nunca provas de malware.

O adaptador usa exclusivamente a interface HTTP loopback explicitamente configurada, não segue redirecionamentos nem usa proxy, limita resposta, contexto, duração e tokens. O modelo devolvido deve coincidir com o alias configurado. A identidade declarada pelo servidor não é atestação criptográfica; proteger o ambiente local. Falha de comunicação ou resposta inválida causa erro explícito, não um resultado determinístico disfarçado.

## Reprodução (Linux x86_64, CPU)

A aquisição é opcional e explicitamente iniciada; nenhum peso ou executável de terceiros vem no ZIP. O runtime é uma build de desenvolvimento de laboratório, não uma avaliação de segurança comercial.

```bash
cargo build --locked
python3 scripts/prepare_local_model.py --destination ../defender-model-lab
python3 scripts/local_model_test.py --runtime ../defender-model-lab/runtime/llama-b13681/llama-server --weights ../defender-model-lab/qwen.gguf
```

O script de teste inicia o servidor ligado a 127.0.0.1, offline, zero GPU, com quatro threads, 4096 tokens de contexto e um slot. A captura real é feita numa pasta temporária com ficheiros benignos e via kernel Linux; o teste obtém o alerta do journal real, chama o modelo através do binário Defender, confirma as evidências devolvidas e verifica que o número de alertas não se alterou e que não foram realizadas operações. A medição inclui inferência e transporte local, não instalação/arranque do modelo. O teste termina os processos e não usa dados pessoais.

Artefactos fixados: [Qwen2.5-0.5B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF), Apache-2.0, revisão 9217f5db79a29953eb74d5343926648285ec7e67; Q4_K_M, 491400032 bytes, SHA256 74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db. [llama.cpp b13681](https://github.com/ggml-org/llama.cpp/releases/tag/b13681), runtime CPU Linux x64, 24819567 bytes, SHA256 1d016eb3f2836426cbc9460136f80ae291d3780bd240757db7f193b89773ed47. [API do servidor](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md), campo response_format. Metadados e checksums verificados; runtime/weights separados do código. Não usar os resultados para estimar taxas de deteção em produção.

## Resultado observado em 24/12/2026

Na primeira tentativa do cenário de métricas, o modelo pequeno escolheu uma categoria sem suporte e a validação do host rejeitou a resposta; não houve resultado inventado nem fallback. O schema passou a permitir apenas categorias compatíveis com o conjunto de evidências (mais a opção inconclusiva), e o número máximo de referências passou a respeitar o número de eventos disponíveis. O host continua a verificar a escolha individual, mesmo quando o servidor ignora o schema.

No ensaio final, o mesmo processo de inferência CPU produziu:
- Alterações benignas de ficheiros reais: `file_activity`, referências 1–4, `review_evidence`; 3677 ms.
- Medição agregada real de criação de tarefas Linux, limiar propositadamente baixo de laboratório: `resource_measurements`, referência 1, `review_evidence`; 2125 ms.

O modelo retornou efetivamente estes valores; o host validou e vinculou as referências e construiu as frases explicativas. Foram zero operações reais, sem alteração do número de alertas. São dois cenários de integração, não avaliação de precisão, generalização, ataques reais ou capacidade de resposta autónoma. Os tempos dependem do hardware, quantidade de dados e carga. A aquisição via curl dos dois artefactos públicos e a verificação de SHA foram reais; o script de preparação foi também ensaiado com os arquivos já verificados, incluindo extração e versão do binário.

## Painel de operadores — v0.20

O arranque explícito do painel com IA fixa um alias e porta loopback no servidor. Em laboratório, depois de preparar os artefactos, executar o servidor do modelo em terminal dedicado:

```bash
../defender-model-lab/runtime/llama-b13681/llama-server -m ../defender-model-lab/qwen.gguf --alias qwen2.5-0.5b-instruct-q4_k_m --host 127.0.0.1 --port 8081 --offline --no-webui -ngl 0 -c 4096 -t 4 -tb 4 -np 1
```

Num segundo terminal, com o binário Defender já compilado:

```bash
python3 scripts/live_demo.py --duration 180 --auto-burst --local-model qwen2.5-0.5b-instruct-q4_k_m 8081
```

Abrir o endereço local mostrado pelo script; usar exclusivamente o token efémero de analista. Após o alerta gerado por alterações benignas, clicar em Investigar e Analisar com IA local. A interface tem secções distintas para avaliação determinística, resposta do modelo validada e plano virtual. O modelo nunca é acionado automaticamente pelo refresh, nem por consulta de outro perfil. Não partilhar tokens. Se o servidor do modelo estiver offline, a interface apresenta erro explícito e mantém a avaliação determinística separada, sem a apresentar como IA.

O backend verifica a credencial e papel de analista antes de aceitar o pedido; o JSON admite apenas alert_id, sem organização, destino ou parâmetros de modelo. A consulta é read-only e scoped à própria organização. O journal é fechado antes de iniciar inferência; uma gate separada de capacidade 1, mantida na tarefa bloqueante mesmo após cancelamento da requisição, impede inferências concorrentes. A capacidade de consulta/refresh continua independente. Na v0.20 o resultado era efémero; a v0.22 acrescenta histórico persistente (ver abaixo). Não há execução de recomendações. A resposta virtual mantém a aprovação/resposta humana e auditoria preexistentes. Quem opera o servidor tem de proteger o ambiente e autorizar o uso local dos dados. Não é uma configuração de produção multi-utilizador.

Teste real (com browser instalado, variável DEFENDER_BROWSER_EXECUTABLE opcional):

```bash
python3 scripts/local_model_panel_test.py --runtime ../defender-model-lab/runtime/llama-b13681/llama-server --weights ../defender-model-lab/qwen.gguf
```

O teste de políticas `scripts/operator_ai_policy_test.py` usa fixtures e servidor local simulado, expressamente separado da prova de inferência real.

Ensaio do painel em 24/12: a UI de analista iniciou uma inferência real Qwen CPU num alerta de um watcher Linux real; a categoria file_activity e quatro evidências foram validadas e realçadas, recomendação review_evidence, 7069 ms observados, zero operações reais, sem criação de plano. O browser confirmou ausência de chamadas automáticas, ocultação do botão para viewer, limpeza ao terminar sessão e layout móvel. Com o modelo offline, o botão apresenta falha explícita. O ensaio de política separado confirmou papéis, organização, gate concorrente, campos extra rejeitados e consulta de métricas ainda disponível enquanto a inferência estava ocupada. A preparação com downloads públicos fixados também foi executada do início ao fim e ambos os hashes corresponderam.

## Histórico persistente no painel — v0.22

A investigação estruturada do painel é agora registada no journal da organização antes de ser devolvida como resultado novo. O registo inclui sequência, ator autenticado, organização, hora UTC, alerta, alias local, seleção, referências de evidência, recomendação e tempo. A avaliação é revalidada contra o alerta e os eventos persistidos na transação; sem prompt bruto, texto arbitrário do modelo, credenciais ou ações reais. A cadeia SHA-256 é separada da auditoria de resposta virtual, com um marcador de cabeça e contagem atualizados atomicamente. Antes de iniciar inferência verifica-se a capacidade/integridade; se o commit falhar, o painel não apresenta a resposta como válida. O teste força rollback ao método de atualização da cabeça do histórico. Apenas êxitos são registados neste incremento; erros são mostrados, não simulados como investigação concluída.

GET /api/incident-ai-history é read-only para papéis autenticados da própria organização, limitado ao alerta selecionado. O painel distingue resultados anteriores dos acabados de obter e mostra ator/hora/modelo. A consulta não desencadeia inferência. O limite é 2 000 registos por organização (máx. 50 por alerta, 20 devolvidos por consulta, máx. 16 KiB por entrada), sem eliminação automática. Ao atingir capacidade, preservar e exportar o journal e preparar rotação autorizada; não apagar para voltar a investigar. Um resultado inválido ou história inconsistente falha explicitamente.

A cadeia deteta alterações ao registo, falta de sequência e truncagem quando a cabeça persiste. Não é uma assinatura nem ancoragem externa: um agente com controlo inteiro da base de dados pode remover as tabelas ou recalcular a cadeia e a cabeça. Proteger o armazenamento e estabelecer âncoras fora do endpoint antes de produção. A identidade do servidor de modelo local permanece dependente da configuração do operador; não é atestada.

Ensaio real de v0.22: o modelo Qwen CPU devolveu a categoria file_activity e quatro referências de um alerta benigno real do watcher; após commit auditado, o browser mostrou o registo 1 do demo-analyst e o histórico verificado com hora e modelo. Um viewer, após logout/relogin, viu o mesmo histórico mas não tinha capacidade de nova inferência. O tempo observado foi 20,085 s neste ensaio, variável com a carga; a deteção e a atualização da telemetria não dependem da inferência. Nenhuma operação real. Dois ajustes ao teste de browser foram necessários por a nova rota de histórico partilhar prefixo com a de inferência e a descrição aparecer em ambas as secções; os seletores foram tornados específicos. Não ocorreu inferência automática nem mascaramento de falha. O ensaio de política separado confirmou que, se a cabeça do histórico não puder ser atualizada, o resultado não é devolvido; história alterada é rejeitada e outro tenant não a pode ler.

Para a versão nativa v0.23+, depois de iniciar separadamente o servidor local com os artefactos verificados, a demonstração pode ser aberta sem Python: `defender-detector demo-lab 180 qwen2.5-0.5b-instruct-q4_k_m 8081`. Não há aquisição automática de modelo, inferência automática nem resposta real. Abre o endereço loopback indicado e utiliza o token de analista efémero.

## Contexto agrupado (v0.26)
Antes da inferência estruturada, o host agrupa referências que têm **exatamente** o mesmo tipo, origem e estrutura de métricas (se existir). Cada referência continua numerada individualmente na ordem original 1..16; grupos não são IDs alternativos. Métricas diferentes não são agregadas nem descartadas; nomes de equipamentos, IDs de eventos, timestamps e conteúdo de ficheiros continuam fora do prompt, como no perfil v0.25. A validação após resposta continua a comparar as referências com o alerta e o journal próprios. A compressão não é anonimização completa: texto da regra continua a ser tratado como não confiável.

O resultado e o histórico podem conter o formato, número de referências/grupos e tamanho em bytes do contexto enviado e do mesmo contexto sem agrupar. O host calcula estes números, revalida-os antes do commit, e aceita registos antigos sem a secção. Não são tokens nem medição do custo; o tamanho inclui apenas o JSON de evidências e resumo, não o sistema/schema. Com medições todas distintas o formato agrupado pode até aumentar ligeiramente o JSON. Não se promete ganho de latência. O script opt-in benchmark_compact_context.py compara ambas as mensagens na mesma instância local Qwen CPU, com um alerta benigno real do laboratório, e reporta tokens que o servidor declara e tempo medido. Não transmite os prompts para fora do localhost nem guarda o texto.

Em máquinas CPU lentas, a investigação estruturada manual tem limite de 120 s; a deteção não espera pelo modelo. Não existe fallback em caso de timeout.
