# Defender v0.5 — transporte persistente

Incremento na cópia cloud, sem testes ou alterações no computador pessoal.

- Fila SQLite local com limite de 256 lotes/16 MiB, máximo 256 eventos e 64 KiB por lote, identidade fixa de endpoint, ordenação e digest SHA-256. Duplicados pendentes são reconhecidos; não mistura dispositivos nem descarta lotes ao atingir limite.
- Envio para `127.0.0.1` apenas, por ordem, token de laboratório em ambiente, sem proxies/redirecionamentos. Transação retira o lote somente após confirmação válida do collector. Timeout, token errado ou ACK inconsistente mantêm o lote; se confirmação se perder após commit do servidor, reenvia e o servidor deduplica.
- Validação: 30/30 testes Rust, Clippy, cargo check Windows do modo leve e smoke ponta a ponta. Testado token inválido com lote preservado e reenvio de dados já persistidos com ACK e retirada local, sem novos alertas duplicados.

Ainda não integra fila com assinatura Windows, não recomeça automaticamente a recolha durante downtime, usa apenas HTTP loopback e não tem mTLS. O próximo incremento deve validar TLS com CA privada de laboratório e identidade de certificado vinculada ao endpoint autorizado. Operação de produção permanece fora do ambiente testado.

Browser desktop/mobile também validado.
