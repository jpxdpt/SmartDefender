# Defender v0.8 — corpus e dependências

- Adicionada avaliação reproduzível de nove cenários sintéticos com resultados esperados por regra. O relatório separa falsos positivos e negativos, em vez de medir apenas a execução sem erros. Resultado: 2 cenários positivos identificados, 6 negativos corretamente ignorados, 1 falso positivo conhecido por alterações intensivas benignas, 0 falsos negativos neste conjunto reduzido. Oito correspondências exatas em nove. Não extrapolar para precisão real em produção.
- Executada auditoria local do Cargo.lock com a base RustSec (1689 avisos, em 23/12/2026). Identificadas três vulnerabilidades: duas de negação de serviço em quick-xml 0.39.4 e uma em libsqlite3-sys 0.37.0. Atualizados para quick-xml 0.41.0 e libsqlite3-sys 0.39.1 por rusqlite 0.41.1; nova auditoria já não apresenta vulnerabilidades conhecidas para este lockfile. Permanecem dois avisos de manutenção: chrono e rustls-pemfile. O pacote serde_yaml descontinuado foi substituído por yaml_serde.
- Consultar audit-v0.8-before.txt e audit-v0.8.txt para evidência e IDs RustSec. O resultado não demonstra ausência de vulnerabilidades não publicadas ou erros no próprio código.
- Todos os testes de execução são locais na cloud, com dados sintéticos e ficheiros temporários benignos. Nada executado no computador de Pedro.
- 33 testes Rust, Clippy, verificação de compilação cruzada do agente Windows, smoke, mTLS e browser; consultar test-results-v0.8.txt. Não é uma certificação nem teste de execução Windows.

Próximos gates: regras assinadas, substituição de dependências sem manutenção, identidade/RBAC real, integração da captura com a fila, testes de continuidade e VM Windows isolada. A contenção permanece virtual.
