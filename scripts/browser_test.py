"""Real browser test on loopback with synthetic data. No screenshot/video is saved."""
import os,pathlib,subprocess,tempfile,socket,time,secrets
from playwright.sync_api import sync_playwright
root=pathlib.Path(__file__).resolve().parents[1]
from live_demo import BIN as binary
with tempfile.TemporaryDirectory(prefix='defender-ui-') as tmp:
 db=pathlib.Path(tmp)/'demo.db'
 subprocess.run([str(binary),'replay-store','examples/rules.yaml','examples/events.jsonl',str(db)],cwd=root,check=True,capture_output=True)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 token=secrets.token_hex(32)
 server=subprocess.Popen([str(binary),'serve-review-lab',str(db),str(port)],cwd=root,env={**os.environ,'DEFENDER_OPERATOR_TOKEN':token},stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
 try:
  assert 'http://' in server.stderr.readline()
  with sync_playwright() as p:
   options={'headless':True}
   if os.environ.get('DEFENDER_BROWSER_EXECUTABLE'):options.update(executable_path=os.environ['DEFENDER_BROWSER_EXECUTABLE'],args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
   browser=p.chromium.launch(**options); page=browser.new_page(viewport={'width':1366,'height':900});errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
   page.goto(f'http://127.0.0.1:{port}');page.locator('#alerts').wait_for();page.wait_for_function("document.getElementById('alerts').textContent==='1'")
   assert page.locator('#events').inner_text()=='3' and page.locator('#incidents').inner_text()=='1'
   page.get_by_role('button',name='Investigar (demo)').click();page.get_by_text('1. Evidências recolhidas').wait_for();assert page.locator('#investigation .evidence-list .evidence').count()==3
   page.get_by_role('button',name='Autorizar simulação virtual').click();page.get_by_text('Contenção virtual verificada').wait_for();assert 'Operações reais: 0' in page.locator('#investigation').inner_text()
   assert page.evaluate("async()=> (await fetch('/api/workflow/request',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({alert_id:'invalid'})})).status")==401
   page.get_by_label('Token local de operador').fill(token);page.get_by_role('button',name='Criar ou retomar plano virtual').click();page.get_by_text('Estado do plano: requested | revisão 0').wait_for()
   page.get_by_role('button',name='Aprovar plano virtual').click();page.get_by_text('Estado do plano: approved | revisão 1').wait_for()
   page.get_by_role('button',name='Simular e verificar isolamento').click();page.get_by_text('Estado do plano: verified | revisão 2').wait_for();assert 'operações reais: 0' in page.locator('.workflow').inner_text()
   page.get_by_role('button',name='Repor ligação virtual').click();page.get_by_text('Estado do plano: rolled_back | revisão 3').wait_for();assert 'conectado' in page.locator('.workflow').inner_text()
   assert not errors,errors
   page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
   browser.close()
  print('PASS: browser desktop/mobile, incident counts, evidence investigation, approved virtual simulation and persisted approve/verify/rollback workflow (0 real operations).')
 finally:server.terminate();server.communicate(timeout=5)
