# Defender v0.26 — contexto eficiente da investigação IA local

Agrupamento exato de metadados (tipo, source e health) mantendo cada referência 1..16 na posição original, sem colapsar medições diferentes, num formato validado. Os indicadores de tamanho são produzidos pelo host e revalidados no commit, compatíveis com histórico antigo sem o campo. Interface mostra referências, grupos e bytes, sem execução automática. O modelo continua fora do percurso crítico da deteção.

## Medição real, 24/12/2026
Qwen2.5 0.5B Q4_K_M em llama.cpp build 13681, CPU local na cloud, 4 threads, 4096 contexto, sem inferência remota. Alerta benigno real de 10 eventos de ficheiro:
- 941 → 228 bytes de JSON de contexto (-75,8%).
- Mesmo processo e alerta, tokens de prompt reportados pelo servidor: 326 → 207 (-36,5%), incluindo instruções e contexto. Tokens de resposta: 39 → 52.
- Quatro pedidos comparativos alternados: sem agrupar 22,420 / 22,656 s; agrupado 27,271 / 19,021 s. Todos retornaram 4 referências válidas e observação file_activity. Não foi demonstrada uma melhoria consistente de latência.
- Caso real de recursos com uma medição: 328 → 331 bytes, classificação resource_measurements, 25,378 s. O agrupamento não é vantajoso em todos os casos.
- A investigação nativa via painel com alerta real e histórico persistente foi validada duas vezes (51,026 s e 37,877 s nesta cloud). A última esperou que a contagem de histórico da consola refletisse o registo antes do screenshot. Quatro referências reais destacadas, recomendação review_evidence e zero ações reais; modelo externo ficou ativo depois do laboratório terminar.

82 testes Rust, Clippy, cross-check Windows MSVC mínimo e regressões Linux reais/queue/mTLS/RBAC/browser/capacidade/native launcher/sinal passaram. Testes novos: agrupamento não contíguo, 16 referências, histórico antigo/novo e métricas adulteradas. Sem novas dependências. Nenhum teste na máquina pessoal e nenhum malware/ação de contenção. Última distribuição binária v0.23; esta entrega v0.26 é o checkpoint de código-fonte.
