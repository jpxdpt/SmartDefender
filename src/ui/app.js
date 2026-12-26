'use strict';
const q=id=>document.getElementById(id);
const make=(tag,text,className)=>{const e=document.createElement(tag);e.textContent=String(text);if(className)e.className=className;return e;};
let selectedAlert=null,lastPayload='';
async function investigate(alert){
  selectedAlert=alert.alert_id;
  const panel=q('investigation');panel.hidden=false;panel.replaceChildren(make('p','A obter evidências…'));
  try{
    const response=await fetch('/api/incident-demo?alert_id='+encodeURIComponent(alert.alert_id),{cache:'no-store'});
    if(!response.ok)throw Error('Indisponível');
    const data=await response.json();if(selectedAlert!==alert.alert_id)return;
    panel.replaceChildren();
    panel.append(make('p','INVESTIGAÇÃO · DEMONSTRAÇÃO DETERMINÍSTICA','eyebrow'),make('h2',data.alert.summary),make('p',`${data.alert.endpoint_id} · ${data.alert.rule_id}`));
    panel.append(make('h3','1. Evidências recolhidas'));
    const evidence=make('div','','evidence-list');for(const e of data.evidence){const event=make('div','','evidence');event.append(make('strong',e.event_type),make('span',`${e.timestamp_utc} | ${e.event_id}`));evidence.append(event);}panel.append(evidence);
    panel.append(make('h3','2. Avaliação'),make('p',data.evaluation.proposal.assessment));
    panel.append(make('h3','3. Ações propostas e permissões'));
    const actions=make('div','','actions');const labels={review_evidence:'Rever evidências',notify_operator:'Notificar responsável',request_containment_review:'Pedir revisão para contenção'};
    for(const d of data.evaluation.decisions){const row=make('div','','evidence');row.append(make('strong',labels[d.action]||d.action),make('span',d.disposition==='recommendation_only'?'Recomendação, não executada':'Aprovação humana necessária · executor real não implementado'));actions.append(row);}panel.append(actions);
    panel.append(make('p','Estado: investigação disponível. Nenhuma medida foi executada no sistema operativo.','notice'));
    if(data.evaluation.decisions.some(d=>d.action==='request_containment_review')){
      const button=make('button','Autorizar simulação virtual','investigate');
      const result=make('div','','notice');result.hidden=true;
      button.onclick=async()=>{button.disabled=true;try{const r=await fetch('/api/simulate-demo',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({alert_id:alert.alert_id,approve_virtual_simulation:true})});if(!r.ok)throw Error('rejeitada');const sim=await r.json();result.hidden=false;result.replaceChildren(make('strong','Contenção virtual verificada'),make('p',`Estado virtual: ${sim.before_virtual_connection} → ${sim.after_virtual_connection}. Operações reais: ${sim.real_operations}.`));}catch(e){result.hidden=false;result.textContent='Simulação indisponível.';}finally{button.disabled=false;}};
      panel.append(button,result);
    }

    if(data.evaluation.decisions.some(d=>d.action==='request_containment_review')){
      const enabled=await fetch('/api/review-enabled').then(r=>r.json()).catch(()=>({enabled:false}));
      if(enabled.enabled&&selectedAlert===alert.alert_id){
        panel.append(make('h3','4. Workflow persistente de laboratório'));
        const tokenField=document.createElement('input');tokenField.type='password';tokenField.placeholder='Token local de operador (não guardado)';tokenField.autocomplete='off';tokenField.setAttribute('aria-label','Token local de operador');tokenField.className='operator-token';
        const start=make('button','Criar ou retomar plano virtual');const workflow=make('div','','workflow');panel.append(tokenField,start,workflow);
        start.onclick=async()=>{const token=tokenField.value;tokenField.value='';start.disabled=true;const headers={'Content-Type':'application/json','Authorization':'Bearer '+token};
          async function call(path,body){const r=await fetch(path,{method:'POST',headers,body:JSON.stringify(body)});if(!r.ok)throw Error('Pedido rejeitado; verificar token ou revisão');return r.json();}
          function render(value){const p=value.plan;workflow.replaceChildren(make('p',`Estado do plano: ${p.state} | revisão ${p.revision}`,'notice'),make('p',`Dispositivo virtual: ${p.virtual_connected?'conectado':'isolado'} · operações reais: ${p.real_operations}`));
            const map={requested:['Aprovar plano virtual','approve'],approved:['Simular e verificar isolamento','simulate'],verified:['Repor ligação virtual','rollback']};
            if(map[p.state]){const [label,transition]=map[p.state];const button=make('button',label);button.onclick=async()=>{button.disabled=true;try{render(await call('/api/workflow/advance',{id:p.id,revision:p.revision,transition}));}catch(e){workflow.append(make('p',e.message));button.disabled=false;}};workflow.append(button);}
            workflow.append(make('h3','Histórico de auditoria virtual'));for(const a of value.audit){workflow.append(make('p',`Rev. ${a.entry.revision} · ${a.entry.from} → ${a.entry.to} · ${a.entry.timestamp}`));}
          }
          try{render(await call('/api/workflow/request',{alert_id:alert.alert_id}));}catch(e){workflow.replaceChildren(make('p',e.message));}finally{start.disabled=false;}
        };
      }
    }
    const close=make('button','Fechar investigação');close.onclick=()=>{selectedAlert=null;panel.hidden=true;};panel.append(close);
  }catch(e){if(selectedAlert===alert.alert_id)panel.replaceChildren(make('p','Não foi possível ler a investigação.'));}
}
async function refresh(){
  q('refresh').disabled=true;
  try{
    const r=await fetch('/api/overview',{cache:'no-store'});if(!r.ok)throw Error('journal indisponível');const data=await r.json();document.getElementById('build-version').textContent='v'+data.version;
    for(const key of ['events','endpoints','alerts','incidents'])q(key).textContent=data[key];
    q('incident-rows').replaceChildren();
    if(!data.recent_incidents.length)q('incident-rows').append(make('p','Sem incidentes agrupados.'));
    for(const incident of data.recent_incidents){const row=make('div','','evidence');row.append(make('strong',`${incident.endpoint_id} · ${incident.alert_count} alerta(s)`),make('span',`Primeiro sinal: ${new Date(incident.first_utc*1000).toISOString()} | Necessita de investigação`));q('incident-rows').append(row);}
    const payload=JSON.stringify(data.recent_alerts);
    if(payload!==lastPayload){lastPayload=payload;q('rows').replaceChildren();for(const a of data.recent_alerts){
      const box=make('article','','alert');const info=make('div','');info.append(make('h3',a.summary),make('p',`${a.endpoint_id} · ${a.rule_id} · ${a.timestamp_utc}`));
      const sev=['low','medium','high','critical'].includes(a.severity)?a.severity:'unknown';box.append(info,make('span',sev,`severity ${sev}`));
      const details=make('details','');details.append(make('summary','Evidências e estado'),make('p',`IDs: ${a.evidence_refs.join(', ')}`),make('p',`Estado: ${a.status}. Revisão humana necessária.`));box.append(details);
      if(a.evidence_refs.length){const action=make('button','Investigar (demo)','investigate');action.onclick=()=>investigate(a);box.append(action);}
      q('rows').append(box);
    }}
    q('status').textContent=data.recent_alerts.length?`${data.recent_alerts.length} alertas mais recentes`:'Sem alertas registados.';
  }catch(e){for(const key of ['events','endpoints','alerts','incidents'])q(key).textContent='—';q('rows').replaceChildren();lastPayload='';q('status').textContent='Não foi possível ler o journal. Dados indisponíveis.';}finally{q('refresh').disabled=false;}
}
q('refresh').addEventListener('click',refresh);refresh();setInterval(()=>{if(!document.hidden&&!q('refresh').disabled)refresh();},3000);
