# Validação Windows e deteção — trabalho sobre v0.28

## Estado e fronteira do ensaio

**Não validado nativamente em VM; não pronto para piloto operacional ou produção.** A consulta `Get-VM` encontrou o comando Hyper-V mas devolveu erro de permissões; a existência de uma VM dedicada com snapshot não foi confirmada. Nenhuma recolha operacional, teste de segurança, serviço ou atividade de ficheiros foi executada no anfitrião para esta alteração. O switch dos scripts é uma confirmação do operador, não prova virtualização.

Antes do pedido de restringir o anfitrião a desenvolvimento/verificação estática, executou-se `cargo test --locked` em Windows sobre a v0.28: **82 testes passaram**. Esse resultado inclui testes que usam recursos locais e não é uma validação da subscrição nativa de Event Log. Não foi repetido depois da restrição. A baseline de `cargo fmt --check` falhou (6 711 linhas de diff) e `cargo clippy --offline --locked --all-targets -- -D warnings` passou. Rust `1.100.0`, Cargo `1.100.0`, alvo instalado `x86_64-pc-windows-msvc`.

Após alterações, verificações estáticas no anfitrião: `cargo fmt --check`, `cargo clippy --offline --locked --all-targets -- -D warnings` e o mesmo Clippy com `--no-default-features` passaram; o parser PowerShell não reportou erros sintáticos nos dois scripts VM. Nenhum destes resultados valida comportamento em execução. `cargo test` e os corpora novos aguardam VM.

Na documentação anterior, `docs/benchmark-live-lab.md` relata uma mediana de 711,7 ms para alerta visível em cinco ensaios benignos numa cloud Linux e medições de CPU/RAM. É evidência histórica desse cenário, não medição Windows, SLA ou precisão. A documentação anterior apresenta 82 testes release e recolha real benigna em Linux; não foram repetidos aqui.

## Diagnóstico e alteração

O caso `file-copy-benign` do corpus original regista falso positivo: a regra `FILESYSTEM-BURST-DEMO` exige cinco notificações genéricas em dez segundos e não distingue cópia legítima de outras origens. `notify` não garante uma notificação por ficheiro e o watcher ignora caminhos e conteúdo. Por isso, aumentar limiares ou chamar ransomware a uma sequência seria enganador.

O perfil opt-in `capture-files-context` / `watch-files-context` preserva categorias de criação, modificação, renomeação e remoção, sem guardar nome, caminho ou conteúdo. `filesystem.modified` também inclui notificações de tipo desconhecido (`ModifyKind::Any`), pois o backend Windows de `notify` usa esse tipo para `FILE_ACTION_MODIFIED`. O perfil legacy permanece inalterado e ignora esse tipo. Não há atribuição a processo, utilizador, ficheiro ou operação completa. Eventos podem ser duplicados, agregados ou em falta por limitações da origem.

A regra separada `examples/files-context-rules.yaml` correlaciona, no mesmo endpoint, pelo menos cinco notificações correspondentes em dez segundos e exige modificação, renomeação e remoção. Criações não contam. É um exemplo opt-in de triagem, **não uma deteção validada de ataque**. Os comandos legacy mantêm o perfil e as regras anteriores. Os novos `queue-capture-files-context` e `queue-monitor-files-context` encaminham as categorias opt-in para a fila durável; o collector deve ser iniciado explicitamente com `examples/files-context-rules.yaml` num journal de laboratório novo. O envio usa os comandos de fila já existentes e o painel exibe os eventos normalizados. Esta integração está compilada mas ainda não foi executada. Uma cópia/instalação que faça também operações mistas pode disparar; um ataque que não produza os três tipos pode não disparar. Não há evidência suficiente para afirmar melhoria real de precisão.

O avaliador contabiliza agora casos com regra esperada ausente como falsos negativos e regras não esperadas como falsos positivos, mesmo quando outro alerta existe. Um caso com várias regras pode contribuir para TP, FP e FN em simultâneo; as contagens não são uma matriz de confusão exclusiva. `exact_match_cases` continua a exigir todas as regras certas e nenhuma extra.

## Corpora sintéticos e resultados esperados, não executados após a alteração

- Original: `examples/corpus-rules.yaml` e `examples/evaluation-corpus.json`, nove casos; resultado histórico 8 correspondências exatas e 1 FP (`docs/corpus-results-v0.8.json`).
- Afinação: `examples/files-context-tuning.json`.
- Validação separada: `examples/files-context-validation.json`, 11 casos. Os cenários são desenhados artificialmente, não amostras independentes reais. Quatro cenários benignos mistos são rotulados negativos e deverão permanecer como FP. Dois cenários positivos são atividade benigna escolhida para testar acionamento, não ameaças.
- Pela leitura das fixtures, o teste `tests/files_context.rs` espera contextual: 2 casos de sinais esperados detetados, 4 FP, 5 TN e 0 FN. A regra por contagem aplicada por projeção aos mesmos 11 casos espera 2 TP, 6 FP, 3 TN, 0 FN. **Estes são valores esperados do teste, não resultados medidos nesta revisão**. A projeção não reproduz o filtro do watcher legacy no Windows.

Na VM dedicada, depois de construir sem downloads ou instalações não autorizadas, correr a partir de `defender/`:

```powershell
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --no-default-features -- -D warnings
cargo test --offline --locked
cargo run --offline --locked -- evaluate-corpus examples/corpus-rules.yaml examples/evaluation-corpus.json
cargo run --offline --locked -- evaluate-corpus examples/files-context-rules.yaml examples/files-context-tuning.json
cargo run --offline --locked -- evaluate-corpus examples/files-context-rules.yaml examples/files-context-validation.json
python scripts/context_pipeline_test.py
```

Uma saída com `passed: false` para o FP conhecido é esperada e não deve ser eliminada do relatório. O comando de avaliação emite JSON, e o seu código de saída não significa que todos os casos coincidam. Guardar versões e resultados, mas não dados de utilizadores.
O script adicional usa eventos sintéticos e loopback na VM, insere-os por `queue-add`, força uma tentativa offline antes do collector e reenvia o lote de uma fila nova após confirmação para testar deduplicação no journal e visibilidade na API do painel. Não testa o watcher nem falha/perda real de ACK. Requer Python e binário já presentes; não instalar nada sem autorização. Também não foi executado nesta revisão.

## Ensaio nativo de ficheiros na VM

Após build Windows com artefactos previamente autorizados e snapshot, executar cada cenário numa pasta **nova e exclusiva**:

```powershell
.\scripts\windows-file-scenarios.ps1 -ConfirmDedicatedSnapshotVm `
  -Executable .\target\release\defender-detector.exe `
  -Scenario copy -NewTestDirectory .\vm-copy
# Repetir com -Scenario mixed -NewTestDirectory .\vm-mixed
# e -Scenario normal -NewTestDirectory .\vm-normal
```

O script cria dados fictícios apenas na pasta de ensaio, espera a mensagem de prontidão do watcher e isola cada cenário numa captura de 24 s. Uma pasta tem observação não recursiva. Nunca apontar para dados reais. O relatório mostra notificações observadas, alertas no replay contextual e na projeção por contagem, tempo de replay, CPU cumulativa e pico de working set na última amostra disponível. O intervalo desde a primeira operação até ao timestamp do primeiro alerta é **latência até ao evento desencadeador no replay**, não inclui persistência, transporte, API ou apresentação e depende de relógio UTC. A CPU é tempo acumulado, não percentagem; as amostras podem estar ausentes/subestimar o final. Se não houver alertas a latência é nula; se não houver eventos, o ensaio é inconclusivo. Rever manualmente timestamps, contagens e falsos positivos; não converter indisponibilidade em zero.

Repetir cenários várias vezes com pastas novas. Para instalações autorizadas e tarefas normais, usar apenas software já presente e aprovado na VM, sem instalar nada durante o desenvolvimento nem alterar proteções; caso contrário registar **não executado**. Definir cenários de validação futuros antes de afinar regras. Calcular falsos positivos por cenário benigno, sinais esperados detetados e respetivos denominadores; não extrapolar para prevalência ou cobertura de malware.

## Windows Event Log, privacidade e bloqueios

Consultar `docs/windows-vm-validation.md` para permissão mínima, System/Security e Sysmon quando disponíveis, continuidade, reinício, duplicados e falhas. O script nativo não demonstra por si só entrega, ausência de duplicados ou recuperação após rotação; a matriz exige verificação e evidência separadas. Não exportar `.evtx`, XML, bookmark, utilizadores ou conteúdo.

`docs/evidencias-privacidade-piloto.md` descreve o mínimo útil, pseudonimização operacional e decisões de retenção. Ainda faltam retenção automatizada, gestão de credenciais, monitorização de perda/filas, múltiplos canais e testes longos; a ordem temporal por endpoint pode rejeitar eventos atrasados ou após retrocesso do relógio. A IA continua opcional, sem alterações e sem ações reais.

**Próximos gates:** VM dedicada com snapshot e permissões confirmadas; testes nativos positivos e negativos incluindo reinício real, acesso negado e fila cheia, validação de Sysmon apenas se já existir; benchmark longo, ambientes e cargas representativas; revisão independente e plano de privacidade/retensão antes de qualquer piloto. Não atribuir versão 1.0.
