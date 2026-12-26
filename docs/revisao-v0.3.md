# Defender v0.3 — incremento noturno

Partiu da v0.2 entregue, sempre numa cópia da cloud. O PC de Pedro não foi usado para execução ou alteração.

## Melhorias

- **Checkpoint persistente:** o journal guarda um snapshot versionado do estado limitado do detector, janelas, cooldowns, deduplicação recente e relógio. O snapshot, eventos e alertas são escritos na mesma transação SQLite. Ao voltar a abrir, verifica versão, ordem, limites, referências, regras, métricas e contagens do journal. Um journal v0.2 é migrado por replay integral uma vez; divergências posteriores bloqueiam ingestão em vez de aceitar estado inconsistente. Não é uma assinatura criptográfica dos dados nem substitui backups.
- **Agrupamento de incidentes:** alertas do mesmo endpoint separados no máximo por cinco minutos são agrupados para revisão, com severidade máxima e contagem. Os agrupamentos não demonstram origem comum do ataque. Journal legado migra em transação.
- **Investigação navegável:** dashboard atualizado com eventos, endpoints, alertas, grupos de incidentes e seleção de alerta. A investigação determinística obtém evidências reais do journal, mostra recomendações e limites da política; não se apresenta como IA real.
- **Simulação virtual:** alertas altos/críticos permitem autorização explícita de uma simulação puramente em memória: estado virtual conectado para isolado, verificado por leitura do estado. Zero operações reais no sistema operativo, sem execução de shell, rede ou ficheiros.

## Testes
26/26 testes automatizados, Clippy com avisos tratados como erros e compilação de verificação para Windows MSVC (detector leve). Smoke test: replay, XML, deduplicação, sincronização SQLite, modelo local simulado, API/dashboard, recolha real de alterações benignas em pasta temporária, ingestão autenticada e simulação virtual. O teste de browser desktop/mobile passou, incluindo a interação real de abrir investigação e autorizar simulação virtual. Não executar testes no computador de uso pessoal.

## A seguir

1. UI validada num Chromium headless alternativo na cloud (desktop/mobile, abrir investigação e aprovar simulação virtual); gravação agendada para as 10h.
2. Ingestão multi-endpoint: rever relógios por endpoint e eventos atrasados; autenticação por dispositivo, isolamento entre organizações, permissões e mTLS. O servidor continua restrito a loopback.
3. Persistência com fila de agente durável e bookmarks Windows; testes de reconexão, perda de eventos e rollback.
4. Agente de investigação com ferramentas tipadas e só-leitura, orçamento e auditoria. Modelo real e Windows runtime por validar; nenhum executor de contenção em produção.
