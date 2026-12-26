# Política de observação Windows — v0.17

Perfil opt-in, somente leitura. Os oito novos sinais são eventos registados pelo sistema, não deteções próprias de malware. Os dois exemplos anteriores mantêm-se. Todos os filtros exigem correspondência exata de canal, fornecedor e código; não são assinaturas de malware. A prioridade é triagem em laboratório, não uma classificação de incidente confirmada.

| Canal | Código | Sinal | Prioridade | Contexto e limitações |
|---|---:|---|---|---|
| Security | 4625 | Falhas de logon repetidas | média | cinco no mesmo equipamento em 60 s; não distingue utilizadores ou origens |
| Defender Operational | 1116 | Deteção do antivírus | alta | verificar remediação; não confirma comprometimento |
| Security | 1102 | Registo de auditoria limpo | alta | validar manutenção autorizada; indica evento ocorrido, não motivo |
| Security | 4719 | Política de auditoria alterada | média | pode ser atualização legítima de política |
| Security | 4697 | Serviço instalado | baixa | instalações e atualizações normais geram o mesmo sinal |
| Security | 4698 | Tarefa agendada criada | baixa | tarefas administrativas normais são comuns |
| Security | 4732 | Adição a grupo de segurança local | baixa | não identifica grupo privilegiado; nenhum SID retido |
| Defender Operational | 5001 | Proteção em tempo real desativada | alta | confirmar estado atual, pois pode ter sido reativada |
| Sysmon Operational | 16 | Configuração alterada | média | alterações legítimas de filtros também contam |
| Sysmon Operational | 255 | Erro do Sysmon | média | problema de visibilidade, não necessariamente ataque |

Requisitos: logs existentes e permissões de leitura; falhas de logon e eventos de alterações necessitam das subcategorias de auditoria aplicáveis no endpoint. Defender e Sysmon têm de estar instalados/ativos e a gerar os respetivos eventos. O perfil não os instala nem altera auditoria. A captura experimental é por canal e duração finita; não há ainda continuidade persistente ou agregação temporal de vários canais. Os eventos rotineiros Sysmon (criação de processo, ligação, ficheiro) continuam disponíveis como metadados, sem alerta por si só. Não são recolhidos argumentos, dados EventData, nomes de utilizadores, IPs, caminhos, ficheiros ou conteúdo. Não assumir ausência de ataque quando um canal não produz eventos.

**Fontes primárias:** Microsoft Learn [1102](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-1102), [4719](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4719), [4697](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4697), [4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698), [4732](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4732), [política de auditoria](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration), [Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus), [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). Consultadas em 24/12/2026.

Validação: fixtures de XML construídos, regras e origem incorreta, preservação de tipo numérico e ausência de dados pessoais, duplicados, isolamento de endpoint, eventos rotineiros sem alerta e compilação cruzada. O XML fornecido manualmente pode ser falsificado; não há atestação criptográfica a partir do texto. A ligação mTLS protege o transporte, não garante que o endpoint não esteja comprometido. Windows nativo ainda não validado em execução; não são estimadas taxas de deteção de ataques.
