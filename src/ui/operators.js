'use strict';
const q=id=>document.getElementById(id);
const make=(tag,text,className)=>{const e=document.createElement(tag);e.textContent=String(text);if(className)e.className=className;return e;};
const roles={viewer:'Consulta',analyst:'Analista',approver:'Aprovador',responder:'Operador de resposta'};
let token='',identity=null,controller=null,generation=0,selected=null,investigationEpoch=0,alertFingerprint='';
const number=value=>Number(value).toLocaleString('pt-PT');
const percent=value=>value.toLocaleString('pt-PT',{minimumFractionDigits:1,maximumFractionDigits:1})+'%';
const severityLabels={low:'Baixa',medium:'Média',high:'Alta',critical:'Crítica',unknown:'Desconhecida'};
function lineIcon(paths){const n='http://www.w3.org/2000/svg',svg=document.createElementNS(n,'svg');svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('aria-hidden','true');for(const d of paths){const path=document.createElementNS(n,'path');path.setAttribute('d',d);svg.append(path);}return svg;}
function reset(message='Sessão terminada.'){
  generation++;investigationEpoch++;if(controller)controller.abort();controller=null;token='';identity=null;selected=null;alertFingerprint='';
  q('credential').value='';q('console').hidden=true;q('login').hidden=false;
  q('identity').textContent='—';q('role').textContent='—';q('rows').replaceChildren();q('investigation').replaceChildren();q('investigation').hidden=true;
  for(const key of ['events','endpoints','alerts','incidents'])q(key).textContent='—';
  q('status').textContent='—';q('login-status').textContent=message;q('nav-alert-count').textContent='—';q('alert-table-head').hidden=true;delete q('alerts').dataset.alerts;for(const link of document.querySelectorAll('.nav-link')){if(link.getAttribute('href')==='#overview')link.setAttribute('aria-current','location');else link.removeAttribute('aria-current');}
  q('device-rows').replaceChildren();q('event-rows').replaceChildren();q('activity-chart').replaceChildren();q('active-agents').textContent='—';q('updated-at').textContent='—';clearCapacity();q('build-version').textContent='—';setLive('Laboratório local','stale');
}
async function call(path,body,session=generation){
  if(session!==generation||!token)throw Error('Sessão alterada');
  const headers={'Authorization':'Bearer '+token};const options={headers,cache:'no-store',signal:controller.signal};
  if(body!==undefined){headers['Content-Type']='application/json';options.method='POST';options.body=JSON.stringify(body);}
  const r=await fetch(path,options);
  if(session!==generation)throw Error('Sessão alterada');
  if(!r.ok){if(r.status===401)reset('Credencial inválida ou sessão terminada.');const error=Error('Pedido rejeitado ('+r.status+').');error.status=r.status;throw error;}
  const value=await r.json();if(session!==generation)throw Error('Sessão alterada');return value;
}
q('login-form').addEventListener('submit',async e=>{
  e.preventDefault();const entered=q('credential').value;reset('A validar…');token=entered;controller=new AbortController();const session=generation;
  try{
    identity=await call('/api/session',undefined,session);
    q('identity').textContent=identity.organization+' · '+identity.id;q('role').textContent=roles[identity.role]||identity.role;q('build-version').textContent='v'+identity.version;
    q('login').hidden=true;q('console').hidden=false;await refresh();
  }catch(error){if(session===generation)reset('Não foi possível iniciar sessão.');}
});
q('logout').addEventListener('click',()=>reset());
const timeLabel=value=>{const d=new Date(value);return Number.isNaN(d.getTime())?'—':d.toLocaleTimeString('pt-PT',{hour:'2-digit',minute:'2-digit',second:'2-digit'});};
function setLive(label,state){const island=q('live-status');island.dataset.state=state;island.replaceChildren(make('span','','live-dot'),make('span',label));}
function telemetryView(data){
  const statuses={recent_heartbeat:'Ativo',stale_heartbeat:'Sem heartbeat recente',no_heartbeat:'Sem heartbeat',clock_skew:'Relógio divergente'};
  const active=data.devices.filter(d=>d.status==='recent_heartbeat').length;
  q('active-agents').textContent=active+(active===1?' ativo':' ativos');
  q('updated-at').textContent=timeLabel(data.observed_at);
  setLive(active?('Em direto · '+active+' agente'+(active===1?'':'s')):'Painel atualizado · sem agentes ativos',active?'live':'stale');
  const deviceRows=q('device-rows');deviceRows.replaceChildren();
  if(!data.devices.length)deviceRows.append(make('p','Nenhum equipamento observado.','empty-state'));
  for(const d of data.devices.slice(0,8)){
    const row=make('div','','device-row'),main=make('div','','device-main'),info=make('div','');
    info.append(make('strong',d.endpoint_id),make('small',number(d.events)+' eventos · '+timeLabel(d.last_event_utc)));
    const icon=make('span','','device-icon');icon.append(lineIcon(['M5 4h14a2 2 0 0 1 2 2v10H3V6a2 2 0 0 1 2-2Z','M8 20h8m-4-4v4']));main.append(icon,info);row.append(main,make('span',statuses[d.status]||'Desconhecido','state '+d.status));deviceRows.append(row);
    const health=make('div','','health-grid');
    function resource(label,percentage,detail){
      const card=make('div','','health-card'),header=make('div','','health-heading');
      header.append(make('span',label),make('strong',percentage===null?'—':percent(percentage)));
      card.append(header);const meter=document.createElement('meter');meter.min=0;meter.max=100;meter.value=percentage===null?0:percentage;meter.setAttribute('aria-label',label);if(percentage!==null)card.append(meter);
      card.append(make('small',detail));health.append(card);
    }
    if(d.health){
      const cpu=d.health.cpu_basis_points===null?null:d.health.cpu_basis_points/100;
      const used=d.health.memory_total_bytes-d.health.memory_available_bytes;
      const ram=100*used/d.health.memory_total_bytes;
      resource('CPU',cpu,cpu===null?'A medir intervalo':'Utilização agregada');
      resource('RAM',ram,(used/1073741824).toLocaleString('pt-PT',{maximumFractionDigits:1})+' / '+(d.health.memory_total_bytes/1073741824).toLocaleString('pt-PT',{maximumFractionDigits:1})+' GiB');
      const taskCard=make('div','','health-card task-card'),taskHead=make('div','','health-heading');
      const rate=d.health.task_creations_per_second;
      taskHead.append(make('span','Criações de tarefas/s'),make('strong',rate===undefined||rate===null?'—':rate.toLocaleString('pt-PT')));
      taskCard.append(taskHead,make('small',rate===undefined||rate===null?'Métrica indisponível neste intervalo/SO':'Taxa agregada do kernel'));
      health.append(taskCard);
      if(d.status!=='recent_heartbeat')health.append(make('small','Última amostra · não atual','health-stale'));
    }else{health.append(make('small','Métricas de recursos indisponíveis','health-stale'));}
    deviceRows.append(health);
  }
  const events=q('event-rows');events.replaceChildren();
  if(!data.recent_events.length)events.append(make('p','À espera de telemetria…','empty-state'));
  for(const e of data.recent_events.slice(0,3)){
    const row=make('div','','event-row'),info=make('div','');
    const label=e.event_type==='agent.heartbeat'?'Heartbeat do agente':e.event_type==='filesystem.change'?'Alteração real de ficheiro':e.event_type;
    info.append(make('strong',label),make('small',e.endpoint_id+' · '+e.source));
    row.append(make('span','','event-dot'+(e.event_type==='filesystem.change'?' file':'')),info,make('time',timeLabel(e.timestamp_utc)));events.append(row);
  }
  const chart=q('activity-chart');chart.replaceChildren();
  // Actual recent-event histogram, with source categories and labeled axes.
  // Empty buckets are empty, not decorative bars; the range is explicitly a sample.
  const bins=Array.from({length:12},()=>({file:0,heartbeat:0,other:0})),now=new Date(data.observed_at).getTime();
  for(const e of data.recent_events){
    const age=now-new Date(e.timestamp_utc).getTime();
    if(age>=0&&age<60000){
      const key=e.event_type==='filesystem.change'?'file':e.event_type==='agent.heartbeat'?'heartbeat':'other';
      bins[11-Math.floor(age/5000)][key]++;
    }
  }
  const total=b=>b.file+b.heartbeat+b.other;
  const max=Math.max(2,...bins.map(total)),top=Math.ceil(max/2)*2;
  const n='http://www.w3.org/2000/svg',svg=document.createElementNS(n,'svg');
  svg.setAttribute('viewBox','0 0 600 216');svg.setAttribute('class','histogram');svg.setAttribute('role','img');svg.setAttribute('aria-label','Histograma de eventos reais agrupados em intervalos de cinco segundos');
  function node(tag,attrs,label){const e=document.createElementNS(n,tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,v);if(label!==undefined)e.textContent=label;svg.append(e);return e;}
  for(const value of [0,top/2,top]){const y=180-160*value/top;node('line',{x1:42,x2:596,y1:y,y2:y,class:'grid-line'});node('text',{x:4,y:y+4,class:'axis-text'},number(value));}
  bins.forEach((b,i)=>{
    let y=180;
    for(const key of ['heartbeat','other','file']){
      const h=160*b[key]/top;if(!h)continue;y-=h;
      const rect=node('rect',{x:48+i*46,y,width:28,height:h,rx:0,class:'bar-'+key});
      const title=document.createElementNS(n,'title');title.textContent=key+': '+b[key];rect.append(title);
    }
  });
  for(const [x,label,anchor] of [[48,'−60 s','start'],[186,'−45 s','middle'],[324,'−30 s','middle'],[462,'−15 s','middle'],[596,'Agora','end']])node('text',{x,y:204,class:'axis-text'+([186,462].includes(x)?' axis-intermediate':''),'text-anchor':anchor},label);
  const legend=make('div','','chart-legend');
  for(const [key,label] of [['file','Ficheiros'],['heartbeat','Heartbeats'],['other','Outros']]){
    const item=make('span','','legend-item');item.append(make('span','','legend-swatch '+key),make('span',label));legend.append(item);
  }
  const caption=make('div','','chart-caption');caption.append(make('span','Amostra · até 50 eventos'),make('span',number(bins.reduce((a,b)=>a+total(b),0))+' eventos'));
  chart.append(legend,svg,caption);
}
let capacityFingerprint='';
function clearCapacity(){
  capacityFingerprint='';q('capacity-rows').replaceChildren();q('capacity-status').textContent='Contagem indisponível';q('capacity-panel').dataset.state='unknown';q('capacity-export').disabled=true;
}
function capacityView(value){
  if(!value||!value.events||!value.alerts){clearCapacity();return;}
  const rows=[['Eventos',value.events],['Alertas',value.alerts],['Investigações IA',value.ai_history]];
  const issues=rows.filter(([,u])=>u&&u.level!=='available');
  const label={available:'Disponível',near_limit:'Próximo do limite',full:'Limite atingido',over_limit:'Acima do limite'};
  const mismatch=['count_mismatch','incomplete_schema'].includes(value.ai_history_state);
  const blocked=issues.some(([,u])=>['full','over_limit'].includes(u.level));
  const state=mismatch||blocked?'critical':issues.length?'warning':'available';
  const status=mismatch?'Histórico IA: estado inconsistente. Rever a base antes de investigar.':
      blocked?'Limite atingido. Rever e arquivar o journal antes de continuar.':
      issues.length?'A aproximar-se de um limite. Preparar arquivo do journal.':'Registos abaixo dos limites configurados';
  q('capacity-panel').dataset.state=state;
  if(q('capacity-status').textContent!==status)q('capacity-status').textContent=status;
  const fingerprint=JSON.stringify(rows);
  if(fingerprint!==capacityFingerprint){
    capacityFingerprint=fingerprint;q('capacity-rows').replaceChildren();
    for(const [name,u] of rows){
      const group=make('div','','capacity-item');
      if(!u){group.append(make('span',name),make('strong','Não inicializado'));q('capacity-rows').append(group);continue;}
      group.dataset.level=u.level;
      const title=make('div','','capacity-item-heading');title.append(make('span',name),make('strong',number(u.used)+' / '+number(u.limit)));
      const meter=document.createElement('meter');meter.min=0;meter.max=u.limit;meter.value=Math.min(u.used,u.limit);meter.setAttribute('aria-label',name+' · '+label[u.level]);meter.title=label[u.level];
      group.append(title,meter,make('small',label[u.level]+' · '+number(u.remaining)+' restantes'));q('capacity-rows').append(group);
    }
  }
  q('capacity-export').disabled=false;
}
q('capacity-export').addEventListener('click',async()=>{
  if(!identity)return;const session=generation;const b=q('capacity-export');b.disabled=true;
  try{
    const summary=await call('/api/capacity',undefined,session);
    if(session!==generation||summary.organization!==identity.organization)throw Error('Sessão alterada');
    const blob=new Blob([JSON.stringify(summary,null,2)+'\n'],{type:'application/json'});
    const url=URL.createObjectURL(blob),link=document.createElement('a');
    link.href=url;link.download='defender-capacidade-'+identity.organization+'.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch(e){if(session===generation)q('capacity-status').textContent='Não foi possível exportar: '+e.message;}
  finally{if(session===generation)b.disabled=false;}
});
let refreshing=false;
async function refresh(){
  if(!identity||refreshing)return;const session=generation;refreshing=true;q('refresh').disabled=true;
  try{
    const [data,telemetry]=await Promise.all([call('/api/overview',undefined,session),call('/api/telemetry',undefined,session)]);
    if(session!==generation)return;
    for(const k of ['events','endpoints','alerts','incidents'])q(k).textContent=number(data[k]);
    q('nav-alert-count').textContent=number(data.alerts);q('alerts').dataset.alerts=data.alerts?'positive':'none';
    capacityView(data.capacity);telemetryView(telemetry);
    // Keep existing alert rows/focus when nothing changed during auto-refresh.
    const fingerprint=JSON.stringify(data.recent_alerts);
    if(fingerprint!==alertFingerprint){
      alertFingerprint=fingerprint;q('rows').replaceChildren();q('alert-table-head').hidden=!data.recent_alerts.length;
      for(const a of data.recent_alerts){
        const box=make('article','','alert'),info=make('div','');
        info.append(make('h3',a.summary),make('p',a.endpoint_id+' · '+a.rule_id));
        const severity=['low','medium','high','critical'].includes(a.severity)?a.severity:'unknown';
        const clock=make('time',timeLabel(a.timestamp_utc),'alert-time');clock.dateTime=a.timestamp_utc;clock.title=a.timestamp_utc;
        box.append(info,make('span',severityLabels[severity],'severity '+severity),clock);
        const b=make('button',identity.local_ai_model?'Investigar':'Investigar (demo)','investigate');b.dataset.alertId=a.alert_id;b.setAttribute('aria-controls','investigation');b.setAttribute('aria-expanded',String(selected===a.alert_id));b.onclick=()=>investigate(a.alert_id);box.append(b);q('rows').append(box);
      }
      if(!data.recent_alerts.length)q('rows').append(make('p','Nenhum alerta registado. A observação continua.','empty-state'));
    }
    q('status').textContent=number(data.recent_alerts.length)+(data.recent_alerts.length===1?' alerta mais recente':' alertas mais recentes');
  }catch(e){if(session===generation){q('rows').replaceChildren();alertFingerprint='';q('alert-table-head').hidden=true;q('nav-alert-count').textContent='—';delete q('alerts').dataset.alerts;q('status').textContent=e.message;for(const k of ['events','endpoints','alerts','incidents'])q(k).textContent='—';q('device-rows').replaceChildren();q('event-rows').replaceChildren();q('activity-chart').replaceChildren();q('active-agents').textContent='—';clearCapacity();setLive('Dados indisponíveis','stale');}}
  finally{refreshing=false;q('refresh').disabled=false;if(session!==generation&&identity)void refresh();}
}
q('refresh').addEventListener('click',refresh);setInterval(()=>{if(identity&&!document.hidden)void refresh();},2000);
function syncInvestigationButtons(){
  for(const b of document.querySelectorAll('button.investigate'))b.setAttribute('aria-expanded',String(b.dataset.alertId===selected));
}
function closeInvestigation(){
  if(!selected)return;
  const previous=selected,panel=q('investigation');investigationEpoch++;selected=null;panel.hidden=true;panel.replaceChildren();syncInvestigationButtons();
  const opener=Array.from(document.querySelectorAll('button.investigate')).find(b=>b.dataset.alertId===previous);
  (opener||q('refresh')).focus();
}
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&selected&&!q('investigation').hidden){e.preventDefault();closeInvestigation();}});
async function investigate(alertId){
  if(!identity)return;selected=alertId;const epoch=++investigationEpoch,session=generation,panel=q('investigation');
  const current=()=>session===generation&&epoch===investigationEpoch&&selected===alertId;
  const head=make('div','','investigation-header'),intro=make('div',''),close=make('button','Fechar investigação','secondary investigation-close');
  close.onclick=closeInvestigation;
  const heading=make('h2','A obter evidências…');heading.id='investigation-heading';heading.tabIndex=-1;
  intro.append(make('p','ALERTA · INVESTIGAÇÃO','eyebrow'),heading);head.append(intro,close);
  panel.hidden=false;panel.replaceChildren(head);syncInvestigationButtons();heading.focus({preventScroll:true});panel.scrollIntoView({block:'start',behavior:'instant'});
  try{
    const suffix='?alert_id='+encodeURIComponent(alertId);
    const data=await call('/api/incident-demo'+suffix,undefined,session);if(!current())return;
    heading.textContent=data.alert.summary;intro.append(make('p',data.alert.endpoint_id+' · '+data.alert.rule_id));
    const observationLabels={file_activity:'Atividade de ficheiros',resource_measurements:'Medições de recursos',windows_event_metadata:'Eventos Windows',insufficient_context:'Contexto insuficiente'};
    const recommendationLabels={review_evidence:'Rever evidências',notify_operator:'Notificar operador (recomendação)'};
    const historyPanel=make('details','','ai-history'),historySummary=make('summary','Histórico de investigações IA'),historyList=make('div','','ai-history-list');
    const historyReload=make('button','Atualizar histórico','secondary');historyPanel.append(historySummary,historyList,historyReload);
    let historyRefreshEpoch=0;
    async function refreshHistory(){
      if(!current())return;const revision=++historyRefreshEpoch;historyReload.disabled=true;
      historyList.replaceChildren(make('p','A verificar histórico…','ai-meta'));
      try{
        const data=await call('/api/incident-ai-history'+suffix,undefined,session);
        if(!current()||revision!==historyRefreshEpoch)return;
        if(!data.verified)throw Error('Histórico não verificado');
        historySummary.textContent='Histórico de investigações IA · '+number(data.total);
        historyList.replaceChildren();
        if(!data.total)historyList.append(make('p','Ainda não existem avaliações do modelo guardadas.','ai-meta'));
        else{
          for(const record of data.records){
            const entry=record.entry,r=entry.result,choice=r.model_choice,proposal=r.evaluation.proposal;
            const item=make('article','','ai-history-item');
            const heading=make('div','','ai-history-heading');
            heading.append(make('strong',observationLabels[choice.observation]||'Observação inconclusiva'),make('span','Registo '+entry.seq+' · verificado','ai-meta'));
            item.append(heading,make('p',entry.actor+' · '+new Date(entry.timestamp).toLocaleString('pt-PT')+' · '+r.model,'ai-meta'),
              make('p',proposal.assessment),make('p',number(proposal.evidence_refs.length)+' evidências · '+(recommendationLabels[choice.recommendation]||'Rever')+' · zero ações reais','ai-meta'));
            historyList.append(item);
          }
          if(data.total>data.records.length)historyList.append(make('p','A mostrar as '+number(data.records.length)+' avaliações mais recentes.','ai-meta'));
          if(identity.role!=='analyst')historyPanel.open=true;
        }
      }catch(error){
        if(current()&&revision===historyRefreshEpoch){historySummary.textContent='Histórico IA · indisponível';historyList.replaceChildren(make('p','Não foi possível verificar o histórico. Nenhum registo não verificado é apresentado.','ai-error'));}
      }finally{if(current()&&revision===historyRefreshEpoch)historyReload.disabled=false;}
    }
    historyReload.onclick=()=>void refreshHistory();
    const evidenceRows=new Map(),evidenceSection=make('section','','evidence-section'),evidenceList=make('div','','evidence-list');
    const evidenceHeader=make('div','','evidence-header'),evidenceTitle=make('h3','Evidências'),evidenceSummary=make('p','','evidence-summary');
    const reveal=make('button','Ver todas','secondary evidence-toggle');reveal.setAttribute('aria-controls','investigation-evidence');
    evidenceList.id='investigation-evidence';let showAll=false;
    evidenceHeader.append(evidenceTitle,reveal);evidenceSection.append(evidenceHeader,evidenceSummary,evidenceList);
    function refreshEvidenceVisibility(){
      const rows=Array.from(evidenceRows.values()),count=rows.filter(r=>r.dataset.aiSelected==='true').length;
      rows.forEach((row,i)=>{row.hidden=!showAll&&i>=3&&row.dataset.aiSelected!=='true';});
      const visible=rows.filter(r=>!r.hidden).length;
      evidenceSummary.textContent=number(visible)+' de '+number(rows.length)+' '+(rows.length===1?'evidência':'evidências')+(count?' · '+number(count)+' '+(count===1?'selecionada pela IA':'selecionadas pela IA'):'');
      reveal.hidden=rows.length<=3;
      reveal.textContent=showAll?'Mostrar resumo':'Ver todas ('+number(rows.length)+')';
      reveal.setAttribute('aria-expanded',String(showAll));
    }
    reveal.onclick=()=>{showAll=!showAll;refreshEvidenceVisibility();};
    function markEvidence(refs){
      const ids=new Set(refs);
      for(const [id,row] of evidenceRows){row.dataset.aiSelected=ids.has(id)?'true':'false';const tag=row.querySelector('.ai-selected-tag');if(tag)tag.remove();if(ids.has(id))row.append(make('small','Selecionada pelo modelo','ai-selected-tag'));}refreshEvidenceVisibility();
    }
    panel.append(make('h3','Avaliação determinística · não IA'),make('p',data.evaluation.proposal.assessment));
    if(identity.role==='analyst'&&identity.local_ai_model){
      const ai=make('section','','ai-section'),header=make('div','','ai-heading'),title=make('div','');
      title.append(make('p','MODELO LOCAL · LABORATÓRIO','eyebrow'),make('h3','Investigação assistida por IA'));
      const badge=make('span','Só leitura','ai-badge');header.append(title,badge);ai.append(header);
      ai.append(make('p','Modelo configurado: '+identity.local_ai_model+'. A análise é opcional e não executa ações.','ai-meta'));
      const result=make('div','','ai-result');result.setAttribute('role','status');result.setAttribute('aria-live','polite');
      const run=make('button','Analisar com IA local','ai-run');
      run.onclick=async()=>{
        if(!current())return;markEvidence([]);run.disabled=true;ai.setAttribute('aria-busy','true');result.replaceChildren(make('p','A analisar evidências no modelo local… Pode demorar até 2 minutos.','ai-progress'));
        try{
          const reply=await call('/api/incident-ai',{alert_id:alertId},session);
          if(!current())return;
          if(reply.mode!=='local_schema_constrained_model_response'||reply.real_operations!==0||reply.evaluation.proposal.alert_id!==alertId||!reply.audit)throw Error('Resultado incompatível.');
          const proposal=reply.evaluation.proposal;markEvidence(proposal.evidence_refs);
          result.replaceChildren(make('p','Resposta do modelo local · validada pelo sistema','eyebrow'),make('h4',observationLabels[reply.model_choice.observation]||'Observação inconclusiva'),make('p',proposal.assessment));
          const facts=make('div','','ai-facts');
          for(const [label,value] of [['Evidências',number(proposal.evidence_refs.length)+' verificadas'],['Recomendação',recommendationLabels[reply.model_choice.recommendation]||'Rever'],['Tempo', (reply.elapsed_ms/1000).toLocaleString('pt-PT',{maximumFractionDigits:2})+' s']]){
            const fact=make('div','','ai-fact');fact.append(make('small',label),make('strong',value));facts.append(fact);
          }
          result.append(facts);if(reply.context){const m=reply.context;result.append(make('p','Contexto: '+number(m.references)+' '+(m.references===1?'referência':'referências')+' em '+number(m.groups)+' '+(m.groups===1?'grupo':'grupos')+' · '+number(m.input_bytes)+' B / '+number(m.ungrouped_bytes)+' B sem agrupamento','ai-meta'));}
          result.append(make('p','Guardado no histórico · '+reply.audit.actor+' · registo '+reply.audit.seq,'ai-meta'),make('p','Sem confirmação de intrusão · zero ações reais','ai-meta'));void refreshHistory();
        }catch(error){
          if(current())result.replaceChildren(make('p',error.status===429?'Modelo local ocupado. Tenta novamente.':'Modelo local ou histórico indisponível, ou resposta rejeitada. Nenhuma avaliação de IA foi apresentada.','ai-error'));
        }finally{
          if(current()){run.disabled=false;ai.setAttribute('aria-busy','false');}
        }
      };
      ai.append(run,result);panel.append(ai);
    }
    panel.append(historyPanel);void refreshHistory();
    panel.append(evidenceSection);
    for(const e of data.evidence){const row=make('div','','evidence');const details=make('details','','evidence-details');const summary=make('summary','');summary.append(make('strong',e.event_type),make('time',timeLabel(e.timestamp_utc)));details.append(summary,make('span',e.timestamp_utc+' · '+e.event_id),make('span',e.source));row.append(details);if(e.health){
      const metric=e.health;
      details.append(make('span','CPU: '+(metric.cpu_basis_points===null?'—':(metric.cpu_basis_points/100).toFixed(1)+'%')+' · RAM disponível: '+Math.round(100*metric.memory_available_bytes/metric.memory_total_bytes)+'% · tarefas/s: '+(metric.task_creations_per_second??'—')));
    }evidenceRows.set(e.event_id,row);evidenceList.append(row);}refreshEvidenceVisibility();
    panel.append(make('p','Resposta virtual: zero operações reais','notice'));
    const workflow=make('div','','workflow');panel.append(workflow);
    function render(value){
      if(!current())return;workflow.replaceChildren(make('h3','Plano de resposta'));
      const plan=value.plan;
      if(!plan){
        workflow.append(make('p','Ainda não existe plano virtual.'));
        if(identity.role==='analyst'&&data.evaluation.proposal.actions.includes('request_containment_review'))action('Criar plano virtual','/api/workflow/request',{alert_id:alertId});
        else workflow.append(make('p','A criação de um plano elegível é reservada ao analista.'));
      }else{
        workflow.append(make('p','Estado: '+plan.state+' · revisão '+plan.revision,'notice'),make('p','Ligação virtual: '+(plan.virtual_connected?'conectada':'isolada')+' · operações reais: '+plan.real_operations));
        const actions={requested:['approver','Aprovar plano virtual','approve'],approved:['responder','Simular e verificar isolamento','simulate'],verified:['responder','Repor ligação virtual','rollback']};
        const next=actions[plan.state];if(next){if(identity.role===next[0])action(next[1],'/api/workflow/advance',{id:plan.id,revision:plan.revision,transition:next[2]});else workflow.append(make('p','Próximo passo reservado a: '+roles[next[0]]+'.'));}
        workflow.append(make('h3','Auditoria'));
        for(const a of value.audit)workflow.append(make('p','Rev. '+a.entry.revision+' · '+a.entry.from+' → '+a.entry.to+' · '+a.entry.actor));
      }
      const reload=make('button','Atualizar plano');reload.onclick=async()=>{try{render(await call('/api/workflow/plan'+suffix,undefined,session));}catch(e){if(current())workflow.append(make('p',e.message));}};workflow.append(reload);
    }
    function action(label,path,body){const b=make('button',label);b.onclick=async()=>{b.disabled=true;try{render(await call(path,body,session));}catch(e){if(current()){workflow.append(make('p',e.message));b.disabled=false;}}};workflow.append(b);}
    render(await call('/api/workflow/plan'+suffix,undefined,session));
    
  }catch(error){if(current()){heading.textContent='Investigação indisponível';panel.replaceChildren(head,make('p',error.message));}}
}

for(const link of document.querySelectorAll('.nav-link'))link.addEventListener('click',()=>{
  for(const other of document.querySelectorAll('.nav-link'))other.removeAttribute('aria-current');
  link.setAttribute('aria-current','location');
});
