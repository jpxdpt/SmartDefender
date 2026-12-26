# Defender | avaliação de prontidão do piloto
24 de dezembro de 2026 · versão de laboratório, não produção
 
## Proposta de valor
Dar visibilidade a uma escola/PME sobre atividade relevante em vários equipamentos e reduzir o trabalho manual de triagem. Um motor de regras em Rust recolhe e correlaciona sinais independentemente da IA. A análise local opcional ajuda a rever evidências após a deteção. Não substitui o antivírus/EDR nem garante prevenção de incidentes.
 
## Estado das capacidades
 
| Capacidade | Evidência disponível | Estado |
|---|---|---|
| Captura real de ficheiros, heartbeat e CPU/RAM/tarefas | Alterações benignas na pasta própria do laboratório Linux, via fila autenticada, collector, journal e dashboard | Validada em laboratório Linux |
| Eventos Windows de segurança, Defender e Sysmon | Normalização de XML, regras e testes de fixtures; build release Windows x64 completo estático v0.28 (08:52 UTC) | **Execução nativa por validar** |
| Recuperação offline | Fila durável, reenvio e deduplicação após interrupção observada; bookmark Windows implementado, sem execução nativa | Linux laboratório; Windows por validar |
| Gestão de vários equipamentos/organizações | Tokens scoped, RBAC de quatro papéis, TLS/mTLS em loopback, journals isolados, testes de isolamento | Laboratório; não implantação real |
| Investigação IA local | Qwen2.5 0.5B Q4_K_M em CPU, a partir de alertas reais de ficheiros e recursos benignos; contexto compacto, validação de referências e histórico auditado | Real, experimental e **manual** |
| Resposta a incidente | Pedido, aprovação, isolamento **virtual**, verificação e rollback; auditoria | Simulação, zero ações reais |
| Limites/capacidade | Contagens persistidas, avisos e exportação scoped; regras assinadas e versão opt-in | Laboratório; não gestão integral de retenção |
| Distribuição | Executável mais launcher nativo; Linux testado; Windows apenas compilado/inspecionado | Pacote LAB, não instalador de produção |
 
## Demonstrar em 3 minutos
1. Abrir o launcher apenas numa VM de laboratório. Iniciar browser e entrar como analista. Nunca gravar tokens nem dados pessoais.
2. Mostrar heartbeat, contagem, CPU/RAM e gráfico real. Aguardar criação automática de ficheiros inofensivos na pasta privada de teste e mostrar um alerta do motor; não simular uma intrusão real.
3. Abrir investigação e mostrar as referências verificáveis. Opcional: clicar em IA local configurada separadamente; pode demorar até 120 s. A análise não confirma intrusão nem comanda o sistema. Em vídeo, indicar qualquer corte da espera e o tempo observado.
4. Mostrar a mudança de estado de um plano de resposta **virtual** com as permissões corretas. Se demonstrado, aprovar num perfil distinto e manter o rótulo de zero operações reais.
5. Terminar o laboratório; pasta temporária e processos próprios encerrados. Nenhuma operação no computador pessoal de Pedro.
 
## Portas de qualidade antes de um piloto numa instituição
- Validação nativa em VM Windows dedicada (recolha real Security/Sysmon/Defender sob permissões mínimas, reboot/bookmarks, offline, eventos perdidos e carga).
- Testes de precisão/ruído com corpus consentido e representativo; medir deteções por cenário, falsos positivos e tempo de triagem. Alterações benignas não representam eficácia contra malware.
- Gestão de implantação, identidade e certificados por agente, rotação de chaves, atualizações assinadas, recuperação/backup e retenção, controlo e auditoria operacional; revisão de segurança independente.
- Medição de desempenho nas máquinas-alvo. A medição Linux do laboratório não é previsão de recursos ou latência em Windows nem prova de SLA.
- Quaisquer ações reais exigem modelo de autorização, avaliação de impacto, mecanismo de recuperação e testes separados num ambiente isolado. O produto atual não as implementa.
- RGPD: minimizar telemetria, acesso por organização, base de licitude, política de retenção e avaliação de impacto quando aplicável. Não recolher informação pessoal para a demo.
 
**Conclusão:** demonstrador comercial utilizável para apresentar o conceito e procurar um piloto controlado. Não está pronto para proteger sistemas de produção nem para prometer deteção ou resposta autónoma.
