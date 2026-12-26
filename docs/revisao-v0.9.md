# Defender v0.9 — regras verificadas e manutenção de dependências

- Novo modo opcional para verificar autenticidade e integridade de regras através de Ed25519. O processo recebe uma chave pública confiável por configuração externa e verifica a assinatura lateral antes de carregar YAML. Prefixo de domínio explícito; validação estrita da assinatura; rejeição de bytes alterados, assinatura incorreta, outra chave e assinatura de outro contexto.
- Teste de integração no executável: a falta do ficheiro de assinatura impede o replay; com a assinatura correta o replay é possível, e alterar o YAML mesmo por um byte impede carregamento. Chaves determinísticas exclusivamente para testes; não são chaves operacionais.
- O modo unsigned continua disponível para exemplos na ausência da variável. Não protege contra quem controla o ambiente de configuração, o executável ou a chave pública; falta proteção anti-rollback independente do journal, gestão de chaves e distribuição segura.
- Usado ed25519-dalek 3.0 com curve25519-dalek 5.1.0, depois de a auditoria revelar a vulnerabilidade RUSTSEC-2026-0620 na versão inicial ensaiada. Não foi necessário desativar avisos. Substituído rustls-pemfile pelo suporte PEM atual de rustls-pki-types; recusa ficheiros com múltiplas chaves privadas, mantendo limites de tamanho.
- Auditoria atual de 208 dependências: nenhuma vulnerabilidade conhecida na base consultada, um aviso de manutenção para chrono. Resultado limitado aos avisos registados, não uma garantia de segurança.
- Todos os testes de execução na cloud e em laboratório, sem ações reais de contenção ou interação com o computador pessoal.
- 35/35 testes Rust, Clippy, cross-check Windows leve, smoke, mTLS e browser desktop/mobile passaram. Ver test-results-v0.9.txt.
