# Defender v0.6 — transporte mTLS (laboratório)

Trabalho na cópia da cloud. O computador pessoal não foi ligado para alterações ou execução de testes.

- Novo collector mTLS restrito a loopback, TLS 1.3, validação de CA privada e certificado cliente obrigatório. O servidor observa a impressão digital SHA-256 DER do certificado da sessão TLS e compara com o registo do endpoint autenticado por token. Cabeçalhos do cliente não são fonte de identidade TLS. Configuração com certificado obrigatório não é aceite pelo modo HTTP. Limites de handshake, concorrência e duração da ligação, sem early data.
- Novo envio mTLS pela fila persistente; valida certificado e nome/IP do servidor com a CA explícita, apresenta certificado/ chave local, sem proxies/redirecionamentos. ACK inclui digest SHA-256 do lote, verifica confirmação exata antes de eliminar dados. Testes rejeitam certificado ausente, CA de ambos os lados não confiável, certificado válido mas não associado ao token e evento de outro endpoint; envio correto e reenvio idempotente confirmados.
- PKI de teste gerada temporariamente com OpenSSL e removida no fim. Nenhuma chave/token de teste incluída no ZIP. TLS 1.3 clássico com ring, sem promessa pós-quântica; rotação e revogação de certificados continuam por implementar.

Validação: 30/30 testes Rust, Clippy, cargo check Windows do agente leve, smoke test incluindo API e fila, teste mTLS real (loopback). Não validado Windows runtime, autoridade de certificação de produção, rede externa ou modelo real. O executor continua virtual. Próxima etapa: auditoria persistente das investigações e transições da resposta simulada, políticas de autorização e UI de gestão de incidentes.

Browser desktop/mobile passou após a integração mTLS.
