# Defender v0.4 — laboratório multi-organização

Apenas cópia na cloud; nenhuma alteração ou teste no PC pessoal.

- **Relógios independentes:** ordenação, janelas, cooldowns e expiração da deduplicação por endpoint. Um evento atrasado face a outro equipamento deixa de ser rejeitado. Ainda se rejeitam eventos novos fora de ordem no mesmo equipamento; relógios adiantados num endpoint não expiram estados de outros. Endpoints inativos mantêm estado limitado até ao novo evento; ao atingir capacidade, falha explícita. Snapshot v2 guarda os relógios, migra v1 por replay do histórico.
- **Multi-organização:** collector de laboratório em loopback com digest SHA-256 de token aleatório por endpoint, bases SQLite independentes por organização, validação estrita de configuração e corpo JSONL, limite por lote, autenticação por token antes de ingestão, rejeição de falsificação do endpoint, controlo de concorrência por organização. Não oferece API de leitura cruzada nem exposição remota. Não é mTLS nem RBAC de produção.
- **Agente local multietapa:** modelo compatível com chamadas de ferramentas consulta evidências do alerta e resumos do grupo de incidentes. Ferramentas sem parâmetros, limite de duas chamadas de leitura e quatro chamadas de modelo, verificação de IDs/evidências, recusa de ferramentas e argumentos desconhecidos. O modelo nunca dispõe de shell ou executor; a decisão é proposta para revisão. Smoke usa API mock, não IA real.

Continuam a faltar: fila durável de transporte, bookmarks Windows, TLS/mTLS e políticas de acesso em ambiente de produção, logs auditáveis de investigação, execução real e reversível tipada validada em VM de laboratório, avaliação de falsos positivos e segurança de dependências. O objetivo é aproximar-se de um MVP verificável, não carimbar 1.0 antes de validar.

**Validação final:** 28/28 testes Rust, Clippy, cargo check Windows sem features de servidor, smoke test incluindo collector multi-organização e chamadas multi-etapa simuladas, browser desktop/mobile. Todos passaram na cloud.
