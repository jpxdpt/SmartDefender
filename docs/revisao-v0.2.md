# Revisão de desenvolvimento — Defender v0.2

Data: 23/12/2026. A cópia de origem de 11 ficheiros foi lida do PC de Pedro e os SHA-256 foram comparados antes de escrever a cópia isolada Linux. A versão original não foi modificada, executada nem testada. Foram excluídos `target/` e quaisquer ficheiros fora do projeto.

## Revisão inicial

A versão v0.1 era uma base coerente de replay sintético. Os cinco testes originais passaram sem alterações no seu ambiente de cópia. O README já identificava corretamente os principais limites. A revisão encontrou as seguintes lacunas de implementação, não vulnerabilidades exploradas numa rede:

| Área | Estado anterior | Incremento |
|---|---|---|
| `src/lib.rs` | Estado e conjunto de IDs sem limites; consumo crescia durante replay | Limites por regra/estado e globais, expiração de entradas, erros explícitos e métricas |
| `src/lib.rs` | Ordem cronológica verificada antes da deduplicação; conflito de ID ignorado | Retransmissão exata dentro da retenção não altera relógio; conflito rejeitado |
| `src/lib.rs` | Só contagem de um tipo de evento | Filtro de origem e correlação de múltiplos sinais obrigatórios |
| `src/main.rs` | `BufRead::lines` e YAML sem limite explícito | Limites de leitura JSONL/XML/YAML |
| Persistência | Deduplicação e janelas perdidas após reinício | Journal SQLite atómico por lote, replay de estado, deduplicação persistente |
| Telemetria | Só exemplos JSONL sintéticos | Normalização de XML Windows, subscrição nativa limitada e watcher de pasta |
| Investigação | Inexistente | Adaptador de modelo em loopback, validação tipada, modo demo e política sem execução |
| UI | Inexistente | Dashboard local de leitura em Axum, proteção de Host e CSP; ingestão de laboratório autenticada e restrita a um endpoint |

## Validação (isolada)

- Rust 1.100.1, Linux x86_64, toolchain instalado na área de desenvolvimento isolada.
- Testes originais: 5/5 antes das alterações.
- Testes finais: 21/21; clippy com avisos tratados como erros e smoke test passaram. Testes novos: relógio, deduplicação, conflitos, sinais independentes, limites, rejeição sem mutação, janela/cooldown, XML, persistência com rollback e reinício, fonte de sinal antivírus, política de investigação e rejeição de ações não suportadas.
- Smoke test: replay → journal → restart/dedup → alertas → proposta determinística → protocolo HTTP de modelo simulado (rejeição de endpoint incorreto) → API/dashboard e host inválido rejeitado. Observação real de notificações de seis ficheiros benignos temporários: um alerta, nenhum caminho de ficheiro persistido ou emitido. Fluxo real de notificações de ficheiros benignos → API de ingestão em loopback → SQLite → dashboard demonstrado; token e endpoint incorretos rejeitados.
- Windows: `cargo check --target x86_64-pc-windows-msvc --no-default-features --locked` verifica tipos e APIs do detector leve. Não é um binário executado nem teste de serviço no Windows.

## Benchmark sintético (detector apenas)

`cargo run --release --no-default-features --example benchmark --locked`: três execuções, 100 000 eventos sintéticos distribuídos por 50 endpoints e 850 alertas esperados. Em todas: 850 alertas, zero rejeitados.

| Execução | Eventos/s | p95 da chamada process (µs) |
|---|---:|---:|
| 1 | 218 732 | 2,815 |
| 2 | 274 075 | 2,784 |
| 3 | 297 917 | 2,755 |
| Mediana | 274 075 | 2,784 |

Pico RSS dos processos filhos durante as três execuções (Linux): 11 008 KiB (~10,75 MiB). O benchmark gera eventos em memória, não mede Windows, idle, recolha real, rede, SQLite, IA ou dashboard, e não constitui requisito de produção. A variação de throughput ilustra a influência do ambiente partilhado. Não foi medida a taxa de falsos positivos em logs de produção.

## Lacunas críticas antes de um piloto

1. Recolha real Windows ainda não validada: testar subscrições, permissões, perda de registos, atrasos, relógios e reinício numa VM. Captura atual não tem bookmark nem garantia de continuidade.
2. Criar corpus de casos benignos representativos e medir falsos positivos. A regra de falhas de autenticação agrega por dispositivo, não distingue identidades; nunca tratar como ataque confirmado. O alerta AV não prova que a ameaça continua ativa.
3. Evoluir o journal para fila limitada com retenção, confirmação e recuperação incremental; atualmente reconstrói estado a partir do histórico e rejeita lotes acima dos limites.
4. Evoluir a API de laboratório para backend de gestão: identidade por dispositivo e mTLS, transmissão autenticada, RBAC, operações, políticas assinadas e testes de isolamento por organização. O dashboard atual é apenas local; a UI ainda não é React.
5. O modelo recebe metadados e produz uma proposta; não há investigação multi-etapa nem executor de resposta. Implementar ferramentas de leitura de âmbito restrito e executor tipado, auditável, com política independente e teste de rollback em laboratório.
6. Rever dependências, incluindo a biblioteca YAML legada, licenças e vulnerabilidades antes de release. Não copiar código ou regras do Wazuh; usar o levantamento funcional existente como referência.

**Decisão:** manter observação por defeito. Não avançar para isolamento de equipamentos até existir validação Windows e um executor com controlos aprovados, testes de recuperação e métricas comprovadas.
