# Defender v0.7 — resposta virtual com workflow auditado

Continuação da cópia cloud, sem alterações ou execução de testes no computador pessoal.

- Estado de resposta persistente por alerta: `requested`, `approved`, `verified`, `rolled_back`. Transições com revisão esperada; rejeita simular antes de aprovar, autorização desatualizada, repetição indevida e conflito de plano num mesmo dispositivo virtual.
- A simulação altera e verifica apenas um registo de estado de ligação virtual na SQLite; rollback confirma restauração. Não chama APIs do sistema operativo, não altera rede, processos, contas ou ficheiros reais.
- Token local de operador (digest em memória) necessário para criar/avançar plano no servidor de laboratório explicitamente ativado. Modo `serve` normal mantém leitura. UI apresenta fluxo de aprovação, verificação, rollback e histórico. Ações reais = 0.
- Cadeia SHA-256 de entradas de auditoria em transação. Verificada antes de alterar o plano, teste de adulteração de entrada rejeitada. Não é uma cadeia assinada ou ancorada externamente; alguém com controlo da DB pode reescrever histórico completo.
- 32 testes Rust, Clippy, cross-check Windows leve, smoke, mTLS e browser desktop/mobile. O fluxo browser cria plano, aprova, simula/valida e repõe estado virtual.

Próximos gates: auditoria e licenças de dependências, métricas e corpus, identidade e RBAC real de operadores, assinatura de regras/políticas, fila integrada na captura, bookmarks Windows e VM Windows isolada. A análise real com modelo e execução real de contenção continuam por validar/implementar.
