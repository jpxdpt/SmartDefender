# Direção visual — Defender (v0.16)

Revisão segundo **unslop**, de Damir Sokolovsky (@heydamir), CC BY 4.0: https://github.com/heydamir/unslop. Foram consultados o SKILL.md, signs.md, tokens.md, visuals.md, refs.md e a referência visual de dashboard. Não se copiou a composição ou o tema financeiro da referência; não se executaram scripts externos.

## Auditoria do render original v0.15 (telemetria real)
- Cor e superfícies: lavagem radial verde na página, gradientes nos cartões e no logótipo, brilho no indicador de estado, sombras em dark mode, excesso de verdes a competir entre si.
- Tipo: título de marketing demasiado grande para uma consola operacional, labels em maiúsculas com tracking, tamanhos pequenos inconsistentes, pesos 650–850, meta de baixa legibilidade.
- Ícones: quadrado genérico usado como ícone de equipamento; marca com gradiente.
- Espaçamento: paddings 19/22, gaps 7/9/14/15, demasiado espaço acima da telemetria, pouca separação entre o estado e a evidência; painel central com margem excessiva.
- Cópia: título genérico e pontuação em labels, duplicação estado/telemetria; termos mistos inglês/português. Não alterar factos nem criar dados.
- Componentes: cartão e border para praticamente cada valor, demasiadas cápsulas; gráfico pequeno com barras de altura mínima mesmo quando o valor é zero, sem escala nem categorias; alerta escondido abaixo da primeira vista.
- Layout: sem navegação de secções; primeiro ecrã mais parecido com landing page do que posto de operações. Proporção desktop pode mostrar as mesmas secções com mais contexto.
- Visuais/motion: não precisa de imagens; a matéria visual são as observações reais do agente. Sem efeitos decorativos, nem animações incessantes.

## Cinco linhas de direção
- Produto: consola de monitorização e triagem de incidentes para pequenas organizações, com evidência recolhida, permissões e resposta virtual auditada.
- Caráter: preciso, reservado, legível sob pressão.
- Mundo: instrumentos de observação num centro de operações em turno noturno; grafite neutro-ink, números e sinais de estado.
- Momentos: histograma de atividade real por fonte, fila de alertas com prioridade verdadeira da regra.
- Assinatura: ilha central de estado com um ponto estático e indicação de heartbeat recente; só aparece na ligação, não como decoração.

O pedido explícito de Pedro foi executar já a revisão e preservar estética Apple/dark com ilha dinâmica. Por isso avançou sem interromper o desenvolvimento noturno.

## Passes aplicados
1. Espaçamento: grelha de 4 px para margens, padding e gaps; barra de 64 px, rail de 224–240 px, controlos 36 px. Métricas num único grupo com separadores.
2. Cor: fundo grafite neutro-ink e três tons de texto legíveis, sem lavagem verde, gradientes ou sombras. Cor significa estado, fonte de telemetria, prioridade; botão primário branco neutro.
3. Ícones: símbolo do Defender em traço e iconografia funcional 16/18 px, sem emojis; ponto estático para estado. Nada de ícones ornamentais em cartões.
4. Cópia: título "Visão geral", labels em português, identificação do contexto e limites sem hero de marketing. Prioridade em português e hora local legível; não inventámos dados.
5. Tipo: família de sistema consistente com preferência Apple, numerais e meta em mono/tabulares, pesos contidos, sentence case, tamanhos de 12–32 px.
6. Layout: aplicação em largura real, navegação para secções existentes, faixa de números, equipamentos e gráfico de atividade, tabela de alertas e investigação. Navegação e layout adaptados a móvel.
7. Detalhes: painéis 12 px e controlos 8 px, hairlines, estados simples, foco de teclado visível e preservado durante atualização de alertas inalterados. Uma única cápsula de destaque para a ligação em direto.
8. Visuais: histograma principal de eventos reais agrupados em intervalos de cinco segundos, empilhado por tipo/fonte, escala e legenda, vazio realmente vazio. Não foram geradas imagens decorativas. Valores CPU/RAM/tarefas mantidos no equipamento.
9. Movimento: só feedback curto de cor/superfície; sem pulsação, brilho, parallax ou mudanças de layout animadas; respeita prefers-reduced-motion.

## Verificação
Capturas reais do v0.15 antes e v0.16 depois, com o mesmo cenário de ficheiros benignos, heartbeat e recursos medidos (não os mesmos valores, porque são leituras reais em instantes diferentes). Render revisto e corrigido uma vez: altura mais contida do gráfico, labels móveis, estabilidade do foco. Desktop e mobile verificados, teste live confirma que o histograma contém séries reais, navegação para alertas funciona e o botão de investigação mantém foco mesmo com atualização automática. RBAC, sessão e workflow virtual permanecem. Não foi criado vídeo neste passo; gravação agendada para as 10h.
