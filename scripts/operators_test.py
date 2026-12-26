"""RBAC/tenant isolation integration and real-browser role workflow on synthetic journals."""
import hashlib,json,os,pathlib,secrets,socket,subprocess,tempfile,urllib.parse,urllib.request,urllib.error
from playwright.sync_api import sync_playwright,expect
ROOT=pathlib.Path(__file__).resolve().parents[1]
from live_demo import BIN
def run(*args, expected=0):
    p=subprocess.run([str(BIN),*map(str,args)],cwd=ROOT,text=True,capture_output=True,timeout=10)
    assert p.returncode==expected,(p.returncode,p.stderr)
    return p.stdout

with tempfile.TemporaryDirectory(prefix='defender-operators-') as tmp:
    root=pathlib.Path(tmp);config=root/'operators.json';events=root/'other.jsonl'
    events.write_text((ROOT/'examples/events.jsonl').read_text().replace('LAB-PC-01','ORG-B-PC')+json.dumps({'schema_version':1,'event_id':'fixture-extra','endpoint_id':'ORG-B-PC','source':'fixture','timestamp_utc':'2026-12-23T22:00:07Z','event_type':'fixture.unrelated'})+'\n')
    alert_a=json.loads(run('replay-store','examples/rules.yaml','examples/events.jsonl',root/'org-a.db'))
    alert_b=json.loads(run('replay-store','examples/rules.yaml',events,root/'org-b.db'))
    assert alert_a['alert_id']!=alert_b['alert_id']
    records=[];tokens={}
    for org in ('org-a','org-b'):
        for role in ('viewer','analyst','approver','responder'):
            id=org+'-'+role;tok=secrets.token_hex(32);tokens[id]=tok
            records.append({'id':id,'organization':org,'role':role,'token_sha256':hashlib.sha256(tok.encode()).hexdigest()})
    config.write_text(json.dumps({'operators':records+[dict(records[0],id='other')]}))
    run('serve-operators-lab',root,config,0,expected=1)
    config.write_text(json.dumps({'operators':[dict(records[0],organization='../evil')]}))
    run('serve-operators-lab',root,config,0,expected=1)
    if os.name!='nt':
        os.link(root/'org-a.db',root/'linked.db')
        config.write_text(json.dumps({'operators':[records[0],dict(records[1],organization='linked')]}))
        run('serve-operators-lab',root,config,0,expected=1)
    config.write_text(json.dumps({'operators':records}))
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    server=subprocess.Popen([str(BIN),'serve-operators-lab',str(root),str(config),str(port)],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    try:
        assert 'Painel de operadores LAB' in server.stderr.readline()
        url=f'http://127.0.0.1:{port}'
        def call(path,who=None,body=None,status=200,extra=None):
            h={} if who is None else {'Authorization':'Bearer '+tokens.get(who,who)}
            if extra:h.update(extra)
            if body is not None:h['Content-Type']='application/json'
            req=urllib.request.Request(url+path,headers=h,data=None if body is None else json.dumps(body).encode())
            try:
                with urllib.request.urlopen(req,timeout=4) as r:
                    assert r.status==status,(r.status,status)
                    return json.load(r)
            except urllib.error.HTTPError as error:
                assert error.code==status,(error.code,status,path)
        call('/api/overview',status=401)
        call('/api/overview','0'*64,status=401)
        call('/api/overview','org-a-viewer',status=403,extra={'Host':'unexpected.example'})
        assert call('/api/session','org-a-viewer')['role']=='viewer'
        assert call('/api/session','org-a-analyst')['local_ai_model'] is None
        call('/api/incident-ai','org-a-analyst',{'alert_id':alert_a['alert_id']},503)
        call('/api/incident-ai','org-a-viewer',{'alert_id':alert_a['alert_id']},403)
        call('/api/capacity',status=401)
        ca=call('/api/capacity?organization=org-b','org-a-viewer')
        cb=call('/api/capacity?organization=org-a','org-b-viewer')
        assert ca['organization']=='org-a' and cb['organization']=='org-b'
        assert ca['capacity']['events']['used']==3 and cb['capacity']['events']['used']==4
        assert ca['capacity']['alerts']['used']==1 and cb['capacity']['alerts']['used']==1
        assert ca['capacity']['ai_history']['used']==0
        assert not any(x in json.dumps(ca) for x in ('LAB-PC-01','ORG-B-PC','synthetic-001','token_sha256','.db'))
        data=call('/api/overview','org-a-viewer')
        assert data['capacity']['events']['used']==data['events'] and data['capacity']['alerts']['used']==data['alerts']

        assert len(data['recent_alerts'])==1 and data['recent_alerts'][0]['alert_id']==alert_a['alert_id']
        assert call('/api/overview','org-b-viewer')['recent_alerts'][0]['alert_id']==alert_b['alert_id']
        foreign='?'+urllib.parse.urlencode({'alert_id':alert_a['alert_id']})
        call('/api/incident-demo'+foreign,'org-b-viewer',status=404)
        assert call('/api/workflow/plan'+foreign,'org-b-viewer')['plan'] is None
        call('/api/workflow/request','org-a-viewer',{'alert_id':alert_a['alert_id']},403)
        call('/api/workflow/request','org-a-approver',{'alert_id':alert_a['alert_id']},403)
        call('/api/workflow/request','org-b-analyst',{'alert_id':alert_a['alert_id']},422)
        plan=call('/api/workflow/request','org-a-analyst',{'alert_id':alert_a['alert_id']})['plan']
        pid=plan['id'];assert plan['state']=='requested'
        def advance(who,revision,transition,status=200):return call('/api/workflow/advance',who,{'id':pid,'revision':revision,'transition':transition},status)
        advance('org-a-analyst',0,'approve',403)
        advance('org-a-responder',0,'simulate',409)
        advance('org-b-approver',0,'approve',409)
        advance('org-a-approver',0,'approve')
        advance('org-a-approver',1,'simulate',403)
        advance('org-a-responder',0,'simulate',409)
        assert advance('org-a-responder',1,'simulate')['plan']['real_operations']==0
        final=advance('org-a-responder',2,'rollback')
        assert final['plan']['state']=='rolled_back'
        assert [x['entry']['actor'] for x in final['audit']]==['org-a-analyst','org-a-approver','org-a-responder','org-a-responder']
        call('/api/simulate-demo','org-a-viewer',{'alert_id':alert_a['alert_id'],'approve_virtual_simulation':True},404)
        print('PASS: authenticated role enforcement, cross-organisation read/write rejection, correct actors in virtual audit, no legacy simulation bypass.')
        with sync_playwright() as p:
            options={'headless':True}
            if os.environ.get('DEFENDER_BROWSER_EXECUTABLE'):options.update(executable_path=os.environ['DEFENDER_BROWSER_EXECUTABLE'],args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
            browser=p.chromium.launch(**options);page=browser.new_page(viewport={'width':1366,'height':900})
            errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
            page.goto(url)
            def login(role):
                page.get_by_label('Token de operador').fill(tokens['org-b-'+role])
                page.get_by_role('button',name='Entrar').click()
                expect(page.locator("#alerts")).to_have_text("1")
                expect(page.locator("#capacity-panel")).to_have_attribute("data-state","available")
                expect(page.locator("#capacity-rows")).to_contain_text("4 / 100")
                expect(page.locator("#build-version")).to_have_text('v'+data['version'])

                assert 'ORG-B-PC' in page.locator('#rows').inner_text() and 'LAB-PC-01' not in page.locator('#rows').inner_text()
                page.get_by_role('button',name='Investigar (demo)').click()
                page.get_by_text('Plano de resposta',exact=True).wait_for()
            def logout():
                page.get_by_role('button',name='Terminar sessão').click()
                assert not page.locator('#console').is_visible()
                assert page.locator('#rows').inner_text()=='' and page.locator('#investigation').inner_text()=='' and page.locator('#capacity-rows').inner_text()==''
            login('viewer')
            with page.expect_download() as downloaded:page.get_by_role('button',name='Exportar resumo').click()
            result=json.loads(pathlib.Path(downloaded.value.path()).read_text())
            assert result['organization']=='org-b' and result['capacity']['events']['used']==4
            assert page.get_by_role('button',name='Criar plano virtual').count()==0;logout()
            login('analyst');page.get_by_role('button',name='Criar plano virtual').click();page.get_by_text('Estado: requested · revisão 0').wait_for();logout()
            login('approver');page.get_by_role('button',name='Aprovar plano virtual').click();page.get_by_text('Estado: approved · revisão 1').wait_for();logout()
            login('responder');page.get_by_role('button',name='Simular e verificar isolamento').click();page.get_by_text('Estado: verified · revisão 2').wait_for();page.get_by_role('button',name='Repor ligação virtual').click();page.get_by_text('Estado: rolled_back · revisão 3').wait_for()
            assert 'org-b-analyst' in page.locator('.workflow').inner_text() and 'org-b-approver' in page.locator('.workflow').inner_text()
            assert page.evaluate('localStorage.length===0 && sessionStorage.length===0')
            page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
            assert not errors,errors;browser.close()
        print('PASS: browser consoles for viewer, analyst, approver, responder; separate organisations, logout clears data; mobile layout.')
    finally:server.terminate();server.communicate(timeout=5)
