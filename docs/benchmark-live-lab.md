# Benchmark real do Defender v0.28 (Linux, laboratório)
 
**0,712 s** de mediana desde o início da escrita benigna até o alerta estar visível no API autenticado; intervalo observado **0,707–0,812 s**, cinco repetições independentes. Em todas, recolha real de ficheiros, uma regra acionada, dez referências de evidência reais verificadas. Não é tempo de bloqueio de um ataque, nem medição de latência interna do motor ou SLA.
 
## Recursos observados
 
A medição usou o executável otimizado Linux x86_64, Rust 1.100.1, cloud com 9 CPUs lógicas e 9,73 GiB RAM visíveis, sem browser, sem IA e sem tráfego externo. Cada repetição criou um laboratório separado, iniciou heartbeat, observou oito segundos em repouso e seis segundos com atividade benigna (12 ficheiros; intervalo nominal 80 ms). API de visão geral consultada a cada 100 ms nominais. O atraso de consulta e entrega em lote integra o tempo medido.
 
| Grupo de processos próprios | CPU em repouso (% de **um** núcleo) | RSS em repouso (MiB) | CPU na janela de atividade (% de **um** núcleo) | RSS na atividade (MiB) |
|---|---:|---:|---:|---:|
| Endpoint (captura + envio) | 0,124% | 12,785 | 0,330% | 12,859 |
| Central (collector + painel API) | 1,494% | 13,930 | 1,491% | 14,180 |
| Soma dos quatro processos | 1,618% | 26,781 | 1,814% | 27,031 |
 
CPU: mediana das médias das cinco janelas por grupo. RSS: mediana das medianas; máximo observado do endpoint 13,059 MiB na janela de atividade; combinado 27,141 MiB. RSS somado pode contar páginas partilhadas mais de uma vez, não equivale a memória física exclusiva. Métricas do Python observador, seu processo de benchmark, navegador e modelo local não estão incluídas. As chamadas API do observador contribuem para a carga no servidor. As medições não caracterizam carga de longa duração, múltiplos endpoints ou picos sustentados.
 
## Repetições e reproduzir
 
| Repetição | Início de escrita → alerta visível |
|---|---:|
| 1 | 811,2 ms |
| 2 | 812,1 ms |
| 3 | 711,4 ms |
| 4 | 706,6 ms |
| 5 | 711,7 ms |
 
Raw: [benchmark-live-lab.json](benchmark-live-lab.json), contém identificação e SHA256 do binário medido, contadores agregados, janelas e estatísticas, não segredos, PIDs, nomes de ficheiros privados ou logs pessoais.
 
```sh
cargo build --release --locked
DEFENDER_BIN=./target/release/defender-detector python3 scripts/benchmark_live_lab.py --output resultados-lab.json
```
 
O benchmark só usa processos próprios e uma pasta temporária benignamente preenchida. O script falha se espera um alerta que não ocorre, se eventos/resultados não são verificáveis ou se os processos acabam antes de medir. Não gera incidentes fictícios nem recorre a replay.
 
## Limites e contexto
 
O benchmark sintético anterior do motor isolado (docs/benchmark-final.json, v0.2) indicava cerca de 274 mil eventos/s em mediana. Esse ensaio **não** mediu recolha real, armazenamento, transporte, UX ou eficácia de deteção. Não comparar diretamente throughput sintético com latência live.
 
A inferência CPU opcional da v0.27 teve resultado auditado em 78,335 s numa cloud distinta e lenta, separada do percurso crítico e sem operações reais. Não incluída neste benchmark.
 
**Não extrapolar estes números para Windows, escolas ou produção.** O desempenho nativo Windows, consumo a longo prazo, throughput de vários agentes, cobertura de ataques e falsos positivos permanecem por validar num piloto autorizado.
