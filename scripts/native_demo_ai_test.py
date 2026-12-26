"""Opt-in real Qwen and actual native executable lab, no Python in the lab process."""
import argparse,os,pathlib,signal,tempfile,urllib.parse
from playwright.sync_api import sync_playwright,expect
from local_model_test import local_model_server,MODEL_NAME,get_json
from native_demo_test import start,finish,stop_if_needed,get
def run(runtime,weights):
    if os.name!='posix':raise SystemExit('This test is for the isolated Linux lab')
    with local_model_server(runtime,weights) as (port,_),tempfile.TemporaryDirectory(prefix='defender-native-ai-') as tmp:
        parent=pathlib.Path(tmp)
        proc,thread,lines,url,tokens=start(parent,300,(MODEL_NAME,port))
        try:
            with sync_playwright() as p:
                opts={'headless':True}
                if os.environ.get('DEFENDER_BROWSER_EXECUTABLE'):opts.update(executable_path=os.environ['DEFENDER_BROWSER_EXECUTABLE'],args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
                browser=p.chromium.launch(**opts);page=browser.new_page(viewport={'width':1366,'height':900})
                page.goto(url);page.get_by_label('Token de operador').fill(tokens['analyst']);page.get_by_role('button',name='Entrar').click()
                expect(page.locator('#active-agents')).to_have_text('1 ativo',timeout=8000)
                expect(page.locator('#alerts')).to_have_text('1',timeout=24000)
                opener=page.get_by_role('button',name='Investigar',exact=True)
                opener.click()
                expect(page.locator('#investigation-heading')).to_be_focused()
                expect(opener).to_have_attribute('aria-expanded','true')
                expect(page.locator('.evidence:visible')).to_have_count(3)
                page.get_by_role('button',name='Ver todas',exact=False).click()
                expect(page.locator('.evidence:visible')).to_have_count(10)
                page.locator('.evidence-details summary').first.click()
                expect(page.locator('.evidence-details').first).to_have_attribute('open','')
                page.get_by_role('button',name='Mostrar resumo').click()
                expect(page.locator('.evidence:visible')).to_have_count(3)
                page.keyboard.press('Escape')
                expect(page.locator('#investigation')).to_be_hidden()
                expect(opener).to_be_focused()
                expect(opener).to_have_attribute('aria-expanded','false')
                opener.click()
                with page.expect_response(lambda r:urllib.parse.urlparse(r.url).path=='/api/incident-ai',timeout=140000) as response:
                    page.get_by_role('button',name='Analisar com IA local',exact=True).click()
                assert response.value.status==200, "Local model HTTP status: "+str(response.value.status)
                reply=response.value.json()
                assert reply['model']==MODEL_NAME and reply['real_operations']==0 and reply['audit']['actor']=='demo-analyst'
                expect(page.get_by_text('Resposta do modelo local · validada pelo sistema',exact=True)).to_be_visible(timeout=5000)
                expect(page.get_by_text('Histórico de investigações IA · 1',exact=True)).to_be_visible()
                query=urllib.parse.urlencode({'alert_id':reply['evaluation']['proposal']['alert_id']})
                history=get(url,'/api/incident-ai-history?'+query,tokens['viewer']);assert history['total']==1
                assert history['records'][0]['entry']['result']['context']==reply['context']
                assert reply['context']['format']=='grouped_v1' and reply['context']['input_bytes']<reply['context']['ungrouped_bytes']
                expect(page.get_by_text('Contexto:',exact=False)).to_be_visible()
                selected=page.locator('.evidence[data-ai-selected=true]')
                assert selected.count()==len(reply['evaluation']['proposal']['evidence_refs'])
                assert all(selected.nth(i).is_visible() for i in range(selected.count()))
                expect(page.locator('.evidence-toggle')).to_have_attribute('aria-expanded','false')
                page.get_by_role('button',name='Ver todas',exact=False).click()
                expect(page.locator('.evidence:visible')).to_have_count(10)
                page.get_by_role('button',name='Mostrar resumo').click()
                assert all(selected.nth(i).is_visible() for i in range(selected.count()))
                page.set_viewport_size({'width':390,'height':844})
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                page.set_viewport_size({'width':1366,'height':900})

                expect(page.locator('#capacity-rows meter').nth(2)).to_have_attribute('value','1',timeout=8000)
                if os.environ.get('DEFENDER_AI_SCREENSHOT'):page.screenshot(path=os.environ['DEFENDER_AI_SCREENSHOT'],full_page=True)
                if os.environ.get('DEFENDER_AI_DETAIL_SCREENSHOT'):page.locator('.ai-section').screenshot(path=os.environ['DEFENDER_AI_DETAIL_SCREENSHOT'])
                print('PASS: native lab + actual CPU model + real watcher alert + durable audit and browser verified, no real operations.',flush=True)
                print('Actual local model response:',reply['model_choice'],'elapsed ms:',reply['elapsed_ms'],flush=True)
                browser.close()
            proc.send_signal(signal.SIGINT)
            finish(proc,thread,lines,parent,url,tokens['analyst'],timeout=10)
            assert get_json(f'http://127.0.0.1:{port}/health').get('status')=='ok'
            print('PASS: model-enabled native launcher stopped its own lab and did not stop the separate local model.',flush=True)
        finally:stop_if_needed(proc)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=pathlib.Path,required=True)
    parser.add_argument('--weights',type=pathlib.Path,required=True)
    args=parser.parse_args();run(args.runtime,args.weights)
