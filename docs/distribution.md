# Distribuição privada de laboratório — v0.21

Objetivo: fornecer binários verificáveis e um arranque de demonstração sem instalação global. Não é um instalador, agente de serviço, EDR de produção ou pacote pronto para implantação comercial. A demonstração só usa uma pasta temporária, tokens efémeros e portas loopback. A IA local é opcional e o modelo e runtime são separados. Não inclui dados, chaves, certificados, journal, tokens ou pesos. Não executar o binário Windows no computador principal como teste; usar uma VM Windows autorizada. A compilação cruzada não valida a execução.

## Construção em Linux

Rust estável, Cargo.lock e features padrão (journal, dashboard, agente/IA e transport).

```bash
cargo build --locked --release
./target/release/defender-detector --version
```

O comando de versão informa plataforma, arquitetura, features e modo exclusivamente de observação. O launcher de laboratório usa `DEFENDER_BIN` quando explicitamente definido para um binário empacotado; caso contrário usa o build debug.

## Compilação cruzada Windows

Alvo Rust x86_64-pc-windows-gnullvm (UCRT; ver [Rust platform support](https://doc.rust-lang.org/rustc/platform-support/windows-gnullvm.html)), toolchain [llvm-mingw 20261215](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261215) UCRT Ubuntu 22.04 x86_64, 84086044 bytes, SHA256 7f4e94c4c3a22644d55d161c15c3c0cb4aae2373a83af87e460bb8c0af7058be. Verificar o arquivo antes de o extrair para pasta de ferramentas local; não instalar globalmente.

```bash
rustup target add x86_64-pc-windows-gnullvm
export PATH="$TOOLCHAIN/bin:$PATH"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER="$TOOLCHAIN/bin/x86_64-w64-mingw32-clang"
export CC_x86_64_pc_windows_gnullvm="$TOOLCHAIN/bin/x86_64-w64-mingw32-clang"
export AR_x86_64_pc_windows_gnullvm="$TOOLCHAIN/bin/llvm-ar"
cargo build --locked --release --target x86_64-pc-windows-gnullvm
```

A validação estática inclui arquitetura PE32+ x64 e importações. A validação de execução e permissões nativas Windows ainda requer VM dedicada.

## Empacotamento

`cargo metadata --locked --format-version 1 > metadata.json`. Executar `scripts/package_release.py` com binário, metadata, plataforma e destino explícito; opcionalmente apontar `--rust-doc` para pasta com avisos da toolchain Rust. Os pacotes contêm START-HERE.txt, BUILD.json, SHA256SUMS.txt, binário, launcher, exemplos mínimos, documentação e avisos de dependências (incluindo texto de licenças disponível nos crates). São uma entrega privada de laboratório; revisão de licenças, assinatura e testes de implantação continuam necessários antes de qualquer redistribuição pública. O modo Linux será verificado pelo comando de versão e execução live; Windows será declarado apenas cross-compiled enquanto não existir teste nativo.

Não há execução real de contenção, alterações de rede ou políticas do SO. O modo Windows Event Log é opt-in e requer permissões adequadas. O launcher não o ativa.

## Resultado de compilação Windows em 24/12/2026

O build release completo com features padrão e alvo x86_64-pc-windows-gnullvm terminou com sucesso. O executável PE32+ AMD64 tem 11 015 168 bytes, SHA256 8c088810db92bad014db183b71bd5eb0ca6aef55a3a8419957d1957cb5fe6f0e. Importa as funções nativas de Event Log (incluindo os bookmarks) e métricas Windows; os nomes de DLL importados são bibliotecas de sistema/API-set do Windows, sem DLL SQLite/LLVM separada. Isto confirma linkagem da aplicação completa, não que os caminhos de execução funcionem, não valida permissões nem constitui certificação de compatibilidade. Alvo Windows 10+; não foi executado nestes testes. O pacote Windows privado com launcher e manifesto foi extraído e verificado estaticamente (todos os hashes e formato PE corretos). Importações em test-results-v0.21-windows-static.txt.

## Resultado Linux em 24/12/2026

Build release Linux x86_64 completo, 11 807 232 bytes, SHA256 cd606b10690f7d219b380453d0cfe587cc61a8de36a5e1b99b741164e0f29f2a. ELF PIE x86_64 com dependências dinâmicas de sistema libc, libm e libgcc_s; símbolos GLIBC até 2.34 (a compatibilidade com outras distribuições exige teste; o ambiente validado foi Debian 13). `--version` confirmou versão 0.21.0 e features journal/dashboard/agent/transport. O pacote ZIP foi extraído, verificados CRC/hashes e todos os ficheiros do manifesto; o launcher próprio executou o binário otimizado, gerou heartbeat e alterações benignas reais, alerta da regra e métricas persistidas, e terminou normalmente. O pacote Windows correspondente foi verificado estaticamente, não executado. Ambos são privados e não contêm instalador, malware, modelo ou dados pessoais. O código-fonte continua separado.

## Launcher nativo (v0.23)

O subcomando `demo-lab 180` elimina a necessidade de Python para abrir a demonstração de laboratório. A aplicação arranca quatro processos do próprio executável (collector, painel, captura de uma pasta temporária e envio), com portas de escuta loopback obtidas do sistema em vez de reservar e libertar portas manualmente. Os tokens efémeros de 32 bytes usam aleatoriedade do sistema; na configuração persistem apenas os hashes e o token de envio fica no ambiente do seu próprio processo. A pasta temporária é criada com nome imprevisível e permissão 0700 em Unix; no Windows usa as permissões/ACL do diretório temporário do utilizador, que deve ser privado. Não se escolhe uma pasta de trabalho existente.

Após 15 segundos, a própria demo cria 12 ficheiros de texto inofensivos. O watcher real e a regra de laboratório produzem o alerta se a recolha funcionar. O período é finito (30–600 s); Ctrl+C ou SIGTERM em Unix também pedem o encerramento. O launcher encerra apenas os handles dos processos que iniciou, espera a sua conclusão e remove a pasta temporária própria. Se não conseguir verificar a paragem de um filho, reporta o erro e conserva a pasta em vez de a eliminar; encerramento forçado do processo, falha do SO ou corte de energia não garantem limpeza. Sem serviço permanente, reinício automático ou contenção real. O modo não altera uma política de regras assinadas existente: recusa o arranque com DEFENDER_RULE_VERIFY_KEY definido.

A variante `demo-lab 180 <alias> <porta>` pressupõe servidor IA local já ativo, como descrito em local-model.md; não o lança, descarrega ou instala, nem aceita destinos remotos. O pacote novo terá launcher nativo e conservará scripts Python apenas para desenvolvimento e preparação opcional de modelo. O teste Windows nativo continua pendente; a última build completa anterior é v0.21, que tinha launcher Python. Recompilar o pacote final com a versão mais recente antes de distribuir.

Dependências novas do launcher (fixadas no Cargo.lock): getrandom 0.4.4 (já transitiva; CSPRNG do SO), tempfile 3.27.0 (pastas temporárias e encerramento), ctrlc 3.5.4 (sinais). [getrandom](https://docs.rs/getrandom/0.4.4/getrandom/), [tempfile](https://docs.rs/crate/tempfile/3.27.0), [ctrlc](https://docs.rs/crate/ctrlc/3.5.4) — licenças MIT/Apache-2.0; consultar textos de licença no pacote. Auditoria RustSec cargo-audit 0.23.0 em 24/12/2026 carregou 1691 avisos e analisou 219 dependências bloqueadas. Nenhuma vulnerabilidade conhecida foi assinalada; um aviso de manutenção do chrono 0.4.46 (RUSTSEC-2026-0543, sem versão corrigida). Isto não garante segurança nem substitui revisão. A compilação não modificou dependências existentes, exceto acrescentar o launcher e respetivas transitivas.
Base de avisos usada: commit b935532369496f94343cd356147c9516516e0f42 do repositório oficial RustSec/advisory-db; cargo-audit 0.23.0 oficial (arquivo Linux musl SHA256 4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811). Resultado bruto (com caminho local sanitizado na entrega) em test-results-v0.23-audit.txt.

Validação v0.23: no Linux isolado, o executável demo-lab sem Python iniciou o painel, watcher e fila reais; o browser recebeu heartbeat, métricas e alerta causado pelos ficheiros benignos. A paragem ao fim de 30 s, SIGINT e SIGTERM removeu apenas a pasta temporária própria e fechou os serviços locais. O modo IA opcional foi igualmente ensaiado com Qwen CPU real: investigação do alerta real, 4 evidências validadas, registo auditado, resposta review_evidence, 17,604 s medidos neste ensaio, zero ações reais. Ao terminar o laboratório, o servidor de modelo iniciado separadamente continuou ativo, conforme previsto.

A compilação Windows release completa com o launcher nativo e todas as features foi bem-sucedida; PE32+ AMD64, 11 350 528 bytes, SHA256 02600b6cd5bd24d731fb4982ed824b33ddf115b3373fac14fc0c8031d078c6ab. Importa SetConsoleCtrlHandler e ProcessPrng além do Event Log, bookmarks e métricas, apenas DLLs de sistema/API-set; foi verificado o ZIP/manifesto. Nenhum binário Windows foi executado. Isto não valida sinais, cleanup ou permissões em Windows nativo. A distribuição privada LAB atualizada substitui a versão antiga com Python para este incremento; a versão final deverá ser recompilada depois das alterações seguintes.

O executável Linux v0.23 foi compilado em release x86_64, 12 190 280 bytes, SHA256 9220f0c535ad6c20463570c4c22e15e1517f553a220e874a3d3a1b3a83f55971; comando de versão confirmou demo_lab e restantes features padrão. Nesta build o símbolo GLIBC máximo requerido é GLIBC_2.39 (aumentou após a introdução do launcher; ambiente testado Debian 13). Não se promete compatibilidade com distribuições antigas.
