# Defender v0.16 — revisão /unslop do painel

Aplicação da metodologia de Damir Sokolovsky (https://github.com/heydamir/unslop, CC BY 4.0) após pedido explícito do Pedro. Auditoria, direção e nove passes descritos em design-defender.md. Não instalaram skills globais nem foram executados scripts externos; foram lidas orientações e referência do autor.

A UI tem agora uma navegação funcional por secção, uma ilha discreta que mostra o heartbeat, métricas compactas agrupadas, gráfico real com escala e legenda por tipo de telemetria e lista de alertas em formato tabular. Dark mode neutro, sem gradientes/brilhos, iconografia linear e tipografia de sistema com numerais tabulares. Preservada a autenticação e autorização, os dados reais e a investigação/resposta virtual. O foco do botão não se perde quando o refresh traz alertas iguais.

47 testes Rust, Clippy, cross-check Windows leve, teste de recurso e dashboard live, navegação, foco, RBAC/browser, transporte, captura, smoke e mTLS passaram. Antes/depois verificados visualmente em execução real de laboratório. Não há alteração no computador pessoal nem vídeo antes das 10h.

Próximos: ampliar deteções Windows e recuperação de eventos, investigação IA local real se viável, embalagem/UX da demo comercial. Não confundir validação de laboratório com segurança de produção.
