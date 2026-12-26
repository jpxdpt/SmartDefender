"""AI route policy, scoped synthetic fixtures + explicitly mocked local model."""
import hashlib,json,pathlib,secrets,subprocess,tempfile,threading,urllib.request,urllib.error
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from live_demo import ROOT,BIN,free_port
calls=[];entered=threading.Event();release=threading.Event()
class ModelStub(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def do_POST(self):
        request=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        calls.append(request)
        entered.set()
        if not release.wait(10):raise RuntimeError('Test release timeout')
        response=json.dumps({'model':'test-local','choices':[{'finish_reason':'stop','message':{'content':json.dumps({'observation':'insufficient_context','evidence':[1],'recommendation':'review_evidence'})}}]}).encode()
        self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(response)));self.end_headers();self.wfile.write(response)
def request(url,path,token=None,body=None,status=200,timeout=10):
    headers={} if token is None else {'Authorization':'Bearer '+token}
    if body is not None:headers['Content-Type']='application/json'
    req=urllib.request.Request(url+path,headers=headers,data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=timeout) as response:
            assert response.status==status
            return json.load(response)
    except urllib.error.HTTPError as error:
        assert error.code==status,(error.code,status,path)
        return None
def run(*args):
    return subprocess.run([str(BIN),*map(str,args)],cwd=ROOT,text=True,capture_output=True,check=True,timeout=10).stdout
with tempfile.TemporaryDirectory(prefix='defender-ai-policy-') as tmp:
    root=pathlib.Path(tmp);cfg=root/'operators.json';other=root/'other.jsonl'
    other.write_text((ROOT/'examples/events.jsonl').read_text().replace('LAB-PC-01','ORG-B-PC'))
    alert_a=json.loads(run('replay-store','examples/rules.yaml','examples/events.jsonl',root/'org-a.db'))
    alert_b=json.loads(run('replay-store','examples/rules.yaml',other,root/'org-b.db'))
    tokens={};config=[]
    for org in ('org-a','org-b'):
        for role in ('viewer','analyst','approver','responder'):
            name=f'{org}-{role}';token=secrets.token_hex(32);tokens[name]=token
            config.append({'id':name,'organization':org,'role':role,'token_sha256':hashlib.sha256(token.encode()).hexdigest()})
    cfg.write_text(json.dumps({'operators':config}))
    model=ThreadingHTTPServer(('127.0.0.1',0),ModelStub)
    thread=threading.Thread(target=model.serve_forever,daemon=True);thread.start()
    port=free_port();url=f'http://127.0.0.1:{port}'
    server=subprocess.Popen([str(BIN),'serve-operators-ai-lab',str(root),str(cfg),str(port),'test-local',str(model.server_port)],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    try:
        assert 'Painel de operadores LAB' in server.stderr.readline()
        def call(path,who=None,body=None,status=200):return request(url,path,tokens.get(who),body,status)
        path='/api/incident-ai';body={'alert_id':alert_a['alert_id']}
        call(path,body=body,status=401)
        for role in ('viewer','approver','responder'):
            assert call('/api/session','org-a-'+role)['local_ai_model'] is None
            call(path,'org-a-'+role,body,403)
        assert call('/api/session','org-a-analyst')['local_ai_model']=='test-local'
        call(path,'org-b-analyst',body,404)
        call(path,'org-a-analyst',dict(body,port=1),422)
        call(path,'org-a-analyst',dict(body,model='other'),422)
        call(path,'org-a-analyst',{'alert_id':''},400)
        assert len(calls)==0
        result=[];errors=[]
        def execute():
            try:result.append(call(path,'org-a-analyst',body))
            except BaseException as e:errors.append(e)
        worker=threading.Thread(target=execute);worker.start()
        assert entered.wait(5)
        call(path,'org-b-analyst',{'alert_id':alert_b['alert_id']},429)
        assert call('/api/overview','org-b-viewer')['alerts']==1
        release.set();worker.join(10)
        assert not errors and len(result)==1
        assert result[0]['model']=='test-local' and result[0]['real_operations']==0
        assert result[0]['audit']['actor']=='org-a-analyst' and result[0]['audit']['seq']==1
        assert result[0]['evaluation']['proposal']['alert_id']==alert_a['alert_id']
        assert result[0]['evaluation']['proposal']['endpoint_id']==alert_a['endpoint_id']
        assert len(calls)==1
        sent=json.loads(calls[0]['messages'][1]['content'])
        assert 'endpoint_id' not in sent and 'alert_id' not in sent
        import urllib.parse
        suffix='?'+urllib.parse.urlencode(body)
        assert call('/api/workflow/plan'+suffix,'org-a-analyst')['plan'] is None
        history_path='/api/incident-ai-history'+suffix
        saved=call(history_path,'org-a-viewer')
        assert saved['verified'] and saved['total']==1 and saved['records'][0]['entry']['actor']=='org-a-analyst'
        assert saved['records'][0]['entry']['result']['model']=='test-local'
        call(history_path,'org-b-analyst',status=404)
        call(history_path,status=401)
        import sqlite3
        with sqlite3.connect(root/'org-a.db') as conn:
            conn.execute("CREATE TRIGGER reject_ai_head BEFORE UPDATE ON ai_audit_head BEGIN SELECT RAISE(ABORT,'test rollback'); END;")
        # Model may answer but failure to persist prevents a fresh result.
        call(path,'org-a-analyst',body,503)
        assert call(history_path,'org-a-viewer')['total']==1 and len(calls)==2
        with sqlite3.connect(root/'org-a.db') as conn:
            conn.execute("DROP TRIGGER reject_ai_head")

        model.shutdown();model.server_close();thread.join(5)
        call(path,'org-a-analyst',body,502)
        assert call(history_path,'org-a-viewer')['total']==1
        with sqlite3.connect(root/'org-a.db') as conn:
            conn.execute("UPDATE ai_audit SET entry=replace(entry,'org-a-analyst','tampered') WHERE seq=1")
        call(history_path,'org-a-analyst',status=503)
        call(path,'org-a-analyst',body,503)
        print('PASS: mocked model policy, roles/tenant scope, request fields, single inference gate, unaffected overview, no plan change, audit commit failure denies result, history scoped, tampering rejected and unavailable model fails without fallback.')
    finally:
        release.set()
        if server.poll() is None:server.terminate()
        server.communicate(timeout=10)
        model.server_close()
