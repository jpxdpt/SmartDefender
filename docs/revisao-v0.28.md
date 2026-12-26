# Defender v0.28 — readiness e medição real
 
Entrega de medição reproduzível e validação de distribuição do demonstrador, sem acrescentar mecanismos de contenção ou alterar lógica de deteção.
 
- Novo benchmark Linux: execução release, cinco instâncias independentes, alterações benignas em pasta temporária, real watcher→fila→collector→journal→API autenticado. Cada ensaio produziu uma regra acionada e 10 referências reais. Mediana 711,731 ms desde início da escrita até observação do alerta no API (min 706,610; max 812,091). Inclui poll de 100 ms nominais e batching; não é tempo interno de deteção nem bloqueio real.
- Endpoint (dois processos próprios): 0,124% CPU de um núcleo e 12,785 MiB RSS mediana em repouso; 0,330% CPU e 12,859 MiB na janela de atividade. Soma dos quatro processos: 1,618%/26,781 MiB em repouso, 1,814%/27,031 MiB em atividade. Exclui browser, Python observador e modelo IA; RSS pode contar partilhados repetidamente. Cloud 9 CPUs lógicas e 9,73 GiB visíveis, sem extrapolar Windows.
- Relatório de prontidão do piloto e roteiro simples de demonstração; distinguir Linux real, Windows cross-compilation, IA local experimental/opt-in e resposta virtual. Sem dados pessoais, sem publicação, sem testes na máquina de Pedro.
- Sete scripts de teste passam a aceitar `DEFENDER_BIN` opcional (fallback debug igual ao anterior), permitindo testar diretamente o executável release. Scripts de deteção não mudaram.
- 82 Rust testes em release, Clippy release, cross-check MSVC mínimo, regressões completas com release Linux, incluindo browser, capacidades, RBAC, TLS/mTLS, queue e launcher nativo. A inferência real v0.27 permanece evidência anterior, não repetida aqui; política de modelo mock testada na v0.28.
- Linux release v0.28.0 empacotado com relatório e resultados. O pacote foi extraído, manifesto/hash verificados, launcher real deu heartbeat, métricas e alerta benigno, encerrando limpo. Não precisa de Python para lançar a demo; o benchmark e preparação opcional de modelo usam Python.
 
Ver `benchmark-live-lab.md`, `benchmark-live-lab.json`, `readiness-lab.md`, `test-results-v0.28.txt`. A v0.28 é candidata a demonstração de laboratório, não sistema de proteção de produção.
 
## Compilação Windows x64 completa (08:52 UTC)
 
Rust 1.100.1, alvo x86_64-pc-windows-gnullvm, LLVM MinGW UCRT 20261215 (archive SHA256 verificado), features default completas. Build release passou em 5m50s. O PE32+ AMD64 tem 11 501 568 bytes e SHA256 `12cbd2e99ca294973e144fe9fbf3afe334daba0d647fb348905c444e3e4888ac`. Importações estáticas do Event Log, bookmarks, métricas Windows e tratamento de sinal presentes; apenas DLLs de sistema/API-set. **Não foi executado em Windows.** Sem validação nativa, assinatura de binário ou instalação de produção. O pacote Windows privado LAB é para avaliação futura numa VM dedicada.
