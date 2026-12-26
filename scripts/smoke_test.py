"""Synthetic end-to-end check; no access to OS logs, external network or real models.
Run from repo root after `cargo build --locked`.
"""
import http.server, json, os, pathlib, socket, subprocess, tempfile, threading, time, urllib.request, urllib.error, urllib.parse
ROOT=pathlib.Path(__file__).resolve().parents[1]
from live_demo import BIN
def run(*args, expected=0):
    p=subprocess.run([str(BIN),*map(str,args)], cwd=ROOT, text=True, capture_output=True,timeout=40)
    assert p.returncode==expected,(p.returncode,p.stdout,p.stderr)
    return p.stdout

def load_json(url):
    with urllib.request.urlopen(url,timeout=3) as r: return json.load(r)

with tempfile.TemporaryDirectory(prefix='defender-smoke-') as tmp:
    db=pathlib.Path(tmp)/'demo.db'
    result=run('replay-store','examples/rules.yaml','examples/events.jsonl',db)
    alert=json.loads(result); aid=alert['alert_id']
    assert not run('replay-store','examples/rules.yaml','examples/events.jsonl',db).strip()
    assert json.loads(run('alerts',db))==alert
    assert json.loads(run('normalize-xml','LAB','examples/windows-event.xml'))['event_type']=='windows.security.logon_failure'
    print('PASS: replay → journal → restart → dedup → XML normalisation')
    demo=json.loads(run('investigate-demo',db,aid)); assert demo['mode']=='observation_only_no_actions_executed'
    assert any(d['disposition']=='human_approval_required_no_executor' for d in demo['decisions'])
    print('PASS: deterministic investigation demonstration, no execution')

    class Mock(http.server.BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def do_POST(self):
            assert self.path=='/v1/chat/completions'
            request=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            assert request['model']=='mock-local' and request['max_tokens']==512
            ctx=json.loads(request['messages'][1]['content'])
            assert ctx['endpoint_id']==alert['endpoint_id']
            has_tools='tools' in request
            if has_tools and request['messages'][-1]['role']=='user':
                name='unknown_shell' if getattr(self.server,'invalid_tool',False) else 'read_evidence'
                body=json.dumps({'choices':[{'message':{'content':None,'tool_calls':[{'id':'call-evidence','type':'function','function':{'name':name,'arguments':'{}'}},{'id':'call-related','type':'function','function':{'name':'read_related_alerts','arguments':'{}'}}]}}]}).encode()
            else:
                if has_tools:
                    results={m['tool_call_id']:json.loads(m['content']) for m in request['messages'] if m['role']=='tool'}
                    assert len(results['call-evidence'])==3 and results['call-related']==[]
                    refs=[e['event_id'] for e in results['call-evidence']]
                else:
                    assert len(ctx['events'])==3
                    refs=ctx['evidence_refs']
                response={'alert_id':ctx['alert_id'],'endpoint_id':ctx['endpoint_id'],'assessment':'Sintético: investigar evidências','evidence_refs':refs,'actions':['review_evidence','request_containment_review']}
                if getattr(self.server,'invalid',False):response['endpoint_id']='DIFFERENT-ENDPOINT'
                body=json.dumps({'choices':[{'message':{'content':json.dumps(response)}}]}).encode()
            self.send_response(200);self.send_header('Content-type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    server=http.server.HTTPServer(('127.0.0.1',0),Mock)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        result=json.loads(run('investigate-local',db,aid,'mock-local',server.server_port));assert result['mode']=='observation_only_no_actions_executed'
        server.invalid=True;run('investigate-local',db,aid,'mock-local',server.server_port,expected=1)
        server.invalid=False; agent=json.loads(run('investigate-agent-local',db,aid,'mock-local',server.server_port));assert agent['mode']=='read_only_agent_no_actions_executed' and agent['model_calls']==2 and len(agent['tool_audit'])==2
        server.invalid_tool=True;run('investigate-agent-local',db,aid,'mock-local',server.server_port,expected=1)
    finally:server.shutdown();server.server_close();thread.join()
    print('PASS: loopback model and multi-step agent protocol, scoped evidence, invalid responses/tools rejected (mock only)')

    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    proc=subprocess.Popen([str(BIN),'serve',str(db),str(port)],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    try:
        url=f'http://127.0.0.1:{port}'
        for i in range(50):
            try: overview=load_json(url+'/api/overview');break
            except (OSError,urllib.error.URLError): time.sleep(.1)
        else: raise AssertionError('dashboard unavailable')
        assert overview['events']==3 and overview['alerts']==1 and overview['endpoints']==1 and overview['incidents']==1
        investigation=load_json(url+'/api/incident-demo?'+urllib.parse.urlencode({'alert_id':aid}));assert len(investigation['evidence'])==3 and investigation['investigation_mode']=='deterministic_demo_not_ai'
        simreq=urllib.request.Request(url+'/api/simulate-demo',data=json.dumps({'alert_id':aid,'approve_virtual_simulation':True}).encode(),headers={'Content-Type':'application/json'},method='POST')
        with urllib.request.urlopen(simreq,timeout=3) as simr: sim=json.load(simr);assert sim['real_operations']==0 and sim['verified_virtual_state']
        with urllib.request.urlopen(url,timeout=3) as r:
            assert 'Defender' in r.read().decode() and 'frame-ancestors' in r.headers['Content-Security-Policy']
        for asset in ('/app.js','/style.css'):
            with urllib.request.urlopen(url+asset,timeout=3) as r: assert r.status==200
        try: urllib.request.urlopen(urllib.request.Request(url+'/api/overview',headers={'Host':'unexpected.example'}),timeout=3)
        except urllib.error.HTTPError as e: assert e.code==403
        else:raise AssertionError('unexpected host accepted')
        print('PASS: dashboard API, 3 events / 1 alert, assets, CSP, host allowlist')
    finally: proc.terminate();proc.communicate(timeout=5)
with tempfile.TemporaryDirectory(prefix='defender-filewatch-') as tmp:
    directory=pathlib.Path(tmp)
    proc=subprocess.Popen([str(BIN),'watch-files','examples/files-rules.yaml','LAB-FILES',str(directory),'4'],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        ready=proc.stderr.readline(); assert 'Observação de pasta ativa' in ready,ready
        for i in range(6):
            (directory/f'benign-fixture-{i}.txt').write_text('Synthetic harmless file.\n',encoding='utf-8')
            time.sleep(.07)
        stdout,stderr=proc.communicate(timeout=10)
        assert proc.returncode==0,(stdout,stderr)
        alerts=[json.loads(line) for line in stdout.splitlines() if line.strip()]
        assert len(alerts)==1 and alerts[0]['rule_id']=='FILESYSTEM-BURST-DEMO',stdout
        assert 'benign-fixture-' not in stdout
        print('PASS: live filesystem notifications on isolated benign temporary fixtures, metadata only, no action')
    finally:
        if proc.poll() is None:proc.terminate();proc.communicate(timeout=5)
with tempfile.TemporaryDirectory(prefix='defender-ingest-') as tmp:
    import secrets
    root=pathlib.Path(tmp); folder=root/'watch';folder.mkdir();db=root/'collector.db'
    capture=subprocess.Popen([str(BIN),'capture-files','LAB-INGEST',str(folder),'3'],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        assert 'Observação de pasta ativa' in capture.stderr.readline()
        for i in range(6):
            (folder/f'benign-{i}.txt').write_text('Synthetic harmless file.\n',encoding='utf-8');time.sleep(.07)
        captured,err=capture.communicate(timeout=10);assert capture.returncode==0,err
        assert len(captured.splitlines())>=5 and 'benign-' not in captured
    finally:
        if capture.poll() is None:capture.terminate();capture.communicate(timeout=5)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    token=secrets.token_hex(32)
    collector=subprocess.Popen([str(BIN),'serve-lab',str(db),'examples/files-rules.yaml','LAB-INGEST',str(port)],cwd=ROOT,env={**os.environ,'DEFENDER_LAB_TOKEN':token},stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    try:
        url=f'http://127.0.0.1:{port}'; endpoint=url+'/api/lab/events'
        for _ in range(50):
            try:load_json(url+'/api/overview');break
            except (OSError,urllib.error.URLError):time.sleep(.1)
        else:raise AssertionError('collector unavailable')
        def post(data,auth,expected):
            req=urllib.request.Request(endpoint,data=data.encode(),headers={'Content-Type':'application/x-ndjson','Authorization':'Bearer '+auth},method='POST')
            try:
                with urllib.request.urlopen(req,timeout=5) as r:assert r.status==expected; return json.load(r)
            except urllib.error.HTTPError as error:assert error.code==expected,(error.code,expected)
        post(captured,'0'*64,401)
        post(captured.replace('LAB-INGEST','FOREIGN'),token,403)
        post(captured+'malformed\n',token,400)
        assert load_json(url+'/api/overview')['events']==0
        result=post(captured,token,200);assert result['new_alerts']==1
        result=post(captured,token,200);assert result['new_alerts']==0
        overview=load_json(url+'/api/overview');assert overview['events']==len(captured.splitlines()) and overview['alerts']==1
        print('PASS: real benign file events → authenticated loopback ingest → SQLite → dashboard; wrong token and endpoint rejected')
    finally:collector.terminate();collector.communicate(timeout=5)
with tempfile.TemporaryDirectory(prefix='defender-multi-') as tmp:
    import hashlib,secrets
    root=pathlib.Path(tmp); dbroot=root/'dbs';dbroot.mkdir();tokens=[secrets.token_hex(32) for _ in range(3)]
    def enrollment(endpoint,token):return {'id':endpoint,'token_sha256':hashlib.sha256(token.encode()).hexdigest()}
    config=root/'enrolments.json';config.write_text(json.dumps({'organizations':[{'id':'org-a','endpoints':[enrollment('LAB-PC-01',tokens[0]),enrollment('LAB-OTHER',tokens[1])]},{'id':'org-b','endpoints':[enrollment('LAB-PC-01',tokens[2])]}]}))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    proc=subprocess.Popen([str(BIN),'serve-collector-lab',str(dbroot),str(config),'examples/rules.yaml',str(port)],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    try:
        assert 'Collector multi-org LAB' in proc.stderr.readline()
        url=f'http://127.0.0.1:{port}/v1/events';data=(ROOT/'examples/events.jsonl').read_text()
        def post(data,token,status):
            req=urllib.request.Request(url,data=data.encode(),headers={'Content-Type':'application/x-ndjson','Authorization':'Bearer '+token},method='POST')
            try:
                with urllib.request.urlopen(req,timeout=5) as r:assert r.status==status;return json.load(r)
            except urllib.error.HTTPError as error:assert error.code==status,(error.code,status)
        post(data,'0'*64,401);post(data,tokens[1],403)
        assert post(data,tokens[0],200)['new_alerts']==1
        # A second endpoint may have an earlier clock, but cannot spoof the first.
        earlier=data.replace('LAB-PC-01','LAB-OTHER').replace('22:00','21:00');assert post(earlier,tokens[1],200)['new_alerts']==1
        assert not run('alerts',dbroot/'org-b.db').strip()
        assert post(data,tokens[2],200)['new_alerts']==1
        assert len(run('alerts',dbroot/'org-a.db').splitlines())==2 and len(run('alerts',dbroot/'org-b.db').splitlines())==1
        assert post(data,tokens[0],200)['new_alerts']==0
        queue=root/'spool.db';assert json.loads(run('queue-add',queue,'examples/events.jsonl'))['queued'];assert not json.loads(run('queue-add',queue,'examples/events.jsonl'))['queued']
        def send_queue(token):return subprocess.run([str(BIN),'queue-send-local',str(queue),str(port)],cwd=ROOT,env={**os.environ,'DEFENDER_LAB_TOKEN':token},capture_output=True,text=True,timeout=20)
        failed=send_queue('0'*64);assert failed.returncode!=0 and json.loads(run('queue-status',queue))['events']==3
        # Already committed collector events must be safely acknowledged again.
        sent=send_queue(tokens[0]);assert sent.returncode==0,sent.stderr;assert json.loads(sent.stdout)['acknowledged_events']==3
        assert json.loads(run('queue-status',queue))['events']==0 and len(run('alerts',dbroot/'org-a.db').splitlines())==2
        print('PASS: durable local queue, wrong token retains batch, idempotent retry acknowledged and removed')
        print('PASS: multi-organisation collector, hashed scoped tokens, independent endpoint clocks, separate databases, dedup')
    finally:proc.terminate();proc.communicate(timeout=5)
print('All smoke checks passed.')
