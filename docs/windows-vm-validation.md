# Protocolo de validação nativa Windows em VM

Este protocolo valida comportamento de aquisição/continuidade, não eficácia contra malware. No anfitrião só se inspecionam código e fixtures. O executável, os testes e a leitura de Event Log correm na VM descartável dedicada.

## Preparação e limites

1. Criar uma VM Windows isolada, sem dados pessoais nem credenciais reais; atualizar a imagem por processo normal e criar um snapshot limpo identificável. Desligar integração de pastas/clipboard se não for necessária. Não ligar a redes/terceiros; limitar rede ao mínimo para transferir artefactos aprovados.
2. Usar conta padrão com apenas leitura dos canais alvo e escrita numa pasta de ensaio protegida pelo utilizador. Não elevar para administrador. Não conceder permissões novas a canais. Se a leitura falhar por ACL, marcar **inconclusivo** — não mudar ACL/política.
3. Defender e Sysmon são opcionais e apenas se já instalados e configurados por administração legítima. Não instalar, reconfigurar, desativar nem gerar eventos de segurança deliberadamente. Selecionar um canal existente de baixo volume (por exemplo `System`); anotar a escolha. Segurança, Defender e Sysmon podem conter dados sensíveis.
4. Confirmar hash/versão do binário e versão do Windows fora do conjunto de dados. Preparar um caminho dedicado para fila e resultados; restringir ambos à conta do ensaio. Proteger snapshot e eliminar resultados segundo política local.

## Separação entre ensaios

- **Sintético/portátil:** testes Rust existentes e fixtures XML/JSON construídas; podem validar regras, deduplicação, transações, rollback e associação bookmark/evento. Não provam que API Win32, permissões, rotação de Event Log ou reinício nativo funcionam.
- **Nativo:** `scripts/windows-vm-validation.ps1` lança `queue-capture-resume` em processos separados, lê eventos reais do canal escolhido e não cria eventos. Guarda apenas contagens, progressão do bookmark sem o seu valor, duração, código de saída e a última amostra de CPU cumulativa e pico de working set. Essas amostras podem ser nulas ou subestimar o uso final. A execução é sequencial, sem outro escritor/emissor nessa fila. Não anexar/exportar logs reais.

Exemplo na VM, a partir da pasta do projeto (ajustar caminhos):

```powershell
New-Item -ItemType Directory .\vm-run
.\scripts\windows-vm-validation.ps1 `
  -ConfirmDedicatedSnapshotVm `
  -Executable .\target\release\defender-detector.exe `
  -Endpoint VM-TEST `
  -Channel System `
  -QueuePath .\vm-run\queue.sqlite `
  -CaptureSeconds 30 `
  -Rounds 3 `
  -ResultsPath .\vm-run\measurements.json
```

Requer build Windows com feature `transport`. O switch é uma confirmação do operador, não deteta virtualização. Se o canal ficar sem eventos, um código de saída zero não demonstra continuidade: registar como inconclusivo. Usar uma fila e relatório com nomes novos para cada canal. Em caso de timeout, o harness termina apenas o processo próprio e regista a falha; inspecionar a fila dentro da VM antes de tentar retomar.

## Matriz manual de continuidade (snapshot antes de cada cenário)

Use um canal de baixo volume e a mesma fila de ensaio. Não tente provocar eventos Security/Defender/Sysmon; aguarde atividade benigna natural ou declare o cenário sem dados observáveis.

| Cenário | Procedimento | Evidência segura / critério |
|---|---|---|
| Primeira captura | Com fila vazia, iniciar `queue-capture-resume` por janela finita. | Exit code 0; estado da fila e contagem agregada. Primeira leitura pode começar no registo retido mais antigo, não em histórico completo. |
| Bookmark | Repetir captura com a mesma fila. | Continuidade mantém canal e posição; cursor não deve ser exportado para relatório. Comparar contagens/RecordID apenas dentro da VM, sem copiar valores. |
| Duplicados | Repetir a mesma janela sem gerar atividade e comparar o estado antes/depois. | Nenhum evento já confirmado deve ser readmitido; distinguir deduplicação de canal silencioso. |
| Reinício | Terminar normalmente o processo entre rondas, relançar com mesma fila. | Processo novo retoma após bookmark durável. Não matar processo durante escrita; para crash controlado usar apenas encerramento da VM/snapshot e marcar possível lote em memória como não confirmado. |
| Desconexão/retoma | Com conectividade do coletor laboratorial deliberadamente indisponível apenas se o cenário de transporte estiver configurado, executar captura local e depois restaurar a ligação autorizada. | A captura local e o envio são fases distintas. Não simular ataques nem interromper serviços do sistema. Medir itens em fila antes/depois; exigir ACK para remoção. |
| Falha de origem/permissões | Selecionar canal inexistente ou sem leitura apenas como parâmetro inválido/conta padrão; não alterar ACL. | Erro explícito, cursor não avança e fila anterior permanece íntegra. Reverter ao canal válido pelo snapshot. |
| Falha/rotação | Não limpar nem forçar rotação. Se ocorrer naturalmente durante o ensaio, registar apenas que houve erro/perda de continuidade. | Falha explícita é aceitável; não alegar recuperação de eventos apagados/rotacionados. |

O binário atual não oferece comandos de pausa/reconexão controlada nem injeção de eventos; por isso esses passos exigem observação manual do estado/ambiente e não são automatizados pelo script. O script não testa política de auditoria, reinício forçado, falha artificial do Event Log, nem a entrega a coletor remoto.

## Medições e registo

Guardar somente: snapshot/identificador da VM, build/hash, versão Windows, canal (sem conteúdo), configuração de permissões já existente, duração pedida, latência total, exit code, contagens agregadas de fila/ACK e resultado por cenário. Não guardar XML, bookmark, EventData, nomes, IPs, caminhos, command lines, screenshots do Event Viewer ou exportações `.evtx`. Registar hora em UTC, quantidade de eventos observada como agregado e limitações (canal silencioso, rotação, acesso negado). Informar média, mediana, máximo e número de falhas; não extrapolar para taxas de deteção.

## Validação estática no anfitrião

No computador principal, revisar o diff e analisar a sintaxe sem executar o harness:

```powershell
$tokens = $null
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path .\scripts\windows-vm-validation.ps1),
  [ref]$tokens,
  [ref]$errors
) | Out-Null
if ($errors.Count) { $errors | ForEach-Object { $_.ToString() }; exit 1 }
"PowerShell syntax: OK"
```

Isto apenas invoca o parser PowerShell e não executa o script. Uma revisão estática não substitui execução controlada na VM.
