# Defender | início rápido (laboratório privado)
 
**Linux x64 testado; Windows x64 compilado, não validado em execução. Use uma VM dedicada, nunca uma máquina pessoal/produção.** O laboratório não instala serviços nem altera a configuração do sistema.
 
1. Extraia o pacote correspondente à VM. Abra um terminal na pasta e execute `./run-lab.sh` (Linux) ou `.\run-lab.cmd` (Windows, apenas avaliação futura numa VM). Os binários estão em `bin/`.
2. Abra o endereço HTTP loopback impresso no terminal. Copie localmente o token **analyst** para o campo de credencial. Não inclua o token em links, capturas ou gravações.
3. Aguarde o heartbeat e a criação automática de ficheiros benignos após 15 s. O alerta surge apenas se a recolha real satisfizer a regra. Observe CPU/RAM, atividade, equipamento e hora.
4. Abra **Investigar**. A avaliação determinística não é IA. Veja o resumo das evidências; **Ver todas** mostra todos os eventos, cada linha revela a proveniência. As referências selecionadas pelo modelo permanecem visíveis quando voltar ao resumo.
5. O botão de IA só aparece para o analista se tiver sido configurado um servidor de modelo local; se estiver desligado, a análise devolve um erro explícito. Veja `local-model.md`. A configuração não descarrega nem instala o modelo; a análise não é automática, não confirma uma intrusão e não altera o plano.
6. Os restantes tokens permitem demonstrar os papéis de consulta, aprovação e resposta virtual em sessões separadas. A aplicação não isola realmente o equipamento.
7. Termine com Ctrl+C ou aguarde a duração. O processo encerra os seus próprios componentes e remove a pasta temporária. Os dados do laboratório não são persistentes após a saída.
 
O cenário demonstra recolha e deteção de atividade benigna, não deteção garantida de malware ou resposta de produção.
