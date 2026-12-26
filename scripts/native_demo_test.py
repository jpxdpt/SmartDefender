"""Real native lab launcher smoke test; tests use only a private tmp parent.
Credentials are captured in memory, never printed in the test result.
"""
import json,os,pathlib,queue,signal,subprocess,tempfile,threading,time,urllib.request,urllib.error
from live_demo import BIN
from playwright.sync_api import sync_playwright,expect

def get(url,path,token):
    req=urllib.request.Request(url+path,headers={'Authorization':'Bearer '+token})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=3) as r:return json.load(r)
def read_ready(proc,lines):
    url=None;tokens={}
    end=time.monotonic()+15
    while time.monotonic()<end:
        try:line=lines.get(timeout=.25)
        except queue.Empty:
            if proc.poll() is not None:raise RuntimeError('Native launcher exited before readiness')
            continue
        if line.startswith('Laboratório Defender: '):url=line.split(': ',1)[1]
        for role in ('analyst','viewer','approver','responder'):
            if line.startswith(role+': '):tokens[role]=line.split(': ',1)[1]
        if url and len(tokens)==4:
            assert url.startswith('http://127.0.0.1:')
            assert all(len(token)==64 for token in tokens.values())
            assert len(set(tokens.values()))==4
            return url,tokens
    raise RuntimeError('Native launcher readiness timeout')
def start(parent,duration,model=None):
    env={**os.environ,'TMPDIR':str(parent),'TMP':str(parent),'TEMP':str(parent)}
    env.pop('DEFENDER_RULE_VERIFY_KEY',None)
    args=[str(BIN),'demo-lab',str(duration)]
    if model:args.extend(map(str,model))
    proc=subprocess.Popen(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    lines=queue.Queue()
    def read():
        for line in proc.stdout:lines.put(line.strip())
    thread=threading.Thread(target=read,daemon=True);thread.start()
    try:
        url,tokens=read_ready(proc,lines)
        return proc,thread,lines,url,tokens
    except BaseException:
        proc.terminate();proc.wait(timeout=10);thread.join(timeout=3);raise
def finish(proc,thread,lines,parent,url,token,timeout):
    assert proc.wait(timeout=timeout)==0,proc.stderr.read()
    thread.join(timeout=3)
    assert not list(parent.iterdir()),'Laboratory temp directory remained'
    output=[]
    while not lines.empty():output.append(lines.get_nowait())
    assert any('Laboratório encerrado; pasta temporária removida.' in x for x in output)
    try:get(url,'/api/overview',token)
    except urllib.error.HTTPError as error:raise AssertionError('HTTP endpoint still responding after shutdown') from error
    except urllib.error.URLError:pass
    else:raise AssertionError('Owned dashboard still listening after shutdown')
def stop_if_needed(proc):
    if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
def run_base():
    with tempfile.TemporaryDirectory(prefix='defender-native-test-') as name:
        parent=pathlib.Path(name)
        # Reject invalid parameters and existing external rule policy before touching temp.
        env={**os.environ,'TMPDIR':name,'TMP':name,'TEMP':name,'DEFENDER_RULE_VERIFY_KEY':'not-used'}
        bad=subprocess.run([str(BIN),'demo-lab','30'],env=env,capture_output=True,text=True,timeout=5)
        assert bad.returncode!=0 and not list(parent.iterdir())
        env.pop('DEFENDER_RULE_VERIFY_KEY')
        bad=subprocess.run([str(BIN),'demo-lab','30','local','0'],env=env,capture_output=True,text=True,timeout=5)
        assert bad.returncode!=0 and not list(parent.iterdir())
        proc,thread,lines,url,tokens=start(parent,30)
        try:
            initial=get(url,'/api/overview',tokens['analyst']);assert initial['alerts']==0
            with sync_playwright() as p:
                opts={'headless':True}
                if os.environ.get('DEFENDER_BROWSER_EXECUTABLE'):opts.update(executable_path=os.environ['DEFENDER_BROWSER_EXECUTABLE'],args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
                b=p.chromium.launch(**opts);page=b.new_page(viewport={'width':1366,'height':900})
                page.goto(url);page.get_by_label('Token de operador').fill(tokens['analyst']);page.get_by_role('button',name='Entrar').click()
                expect(page.locator('#active-agents')).to_have_text('1 ativo',timeout=8000)
                expect(page.locator('#alerts')).to_have_text('1',timeout=24000)
                telemetry=get(url,'/api/telemetry',tokens['analyst'])
                assert {'filesystem.notify','defender.agent'} <= {e['source'] for e in telemetry['recent_events']}
                assert telemetry['devices'][0]['health']['memory_total_bytes']>0
                cap=get(url,'/api/capacity',tokens['analyst'])['capacity'];assert cap['events']['used']>=12 and cap['alerts']['used']==1
                expect(page.locator('#capacity-panel')).to_have_attribute('data-state','available')
                assert not page.get_by_role('button',name='Analisar com IA local').count()
                if os.environ.get('DEFENDER_CAPACITY_SCREENSHOT'):page.screenshot(path=os.environ['DEFENDER_CAPACITY_SCREENSHOT'],full_page=True)
                print('PASS: native executable-only launcher, actual browser, real heartbeat/metrics and benign file alert; no automatic AI.',flush=True)
                b.close()
            finish(proc,thread,lines,parent,url,tokens['analyst'],timeout=25)
            print('PASS: finite duration closes own components and removes temp directory.',flush=True)
        finally:stop_if_needed(proc)
        if os.name=='posix':
            for sig in (signal.SIGINT,signal.SIGTERM):
                proc,thread,lines,url,tokens=start(parent,60)
                try:
                    proc.send_signal(sig)
                    finish(proc,thread,lines,parent,url,tokens['analyst'],timeout=10)
                    print('PASS: signal '+sig.name+' closes only owned components and removes temporary directory.',flush=True)
                finally:stop_if_needed(proc)

if __name__=='__main__':run_base()
