"""Real local CPU model + real capture + actual authenticated browser workflow.
Optional screenshot contains the lab result only, never credentials.
"""
import argparse,os,pathlib,urllib.parse
from playwright.sync_api import sync_playwright,expect
from live_demo import DemoLab,free_port
from local_model_test import local_model_server,MODEL_NAME,get_json
def run(runtime,weights,screenshot=None):
    with local_model_server(runtime,weights) as (port,_):
        with DemoLab(90,local_model=(MODEL_NAME,port)) as lab, sync_playwright() as p:
            options={'headless':True}
            if os.environ.get('DEFENDER_BROWSER_EXECUTABLE'):
                options.update(executable_path=os.environ['DEFENDER_BROWSER_EXECUTABLE'],args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
            browser=p.chromium.launch(**options)
            page=browser.new_page(viewport={'width':1440,'height':1000})
            errors=[];requests=[]
            page.on('pageerror',lambda e:errors.append(str(e)))
            page.on('request',lambda r:requests.append(r.url) if urllib.parse.urlparse(r.url).path=='/api/incident-ai' else None)
            def login(role):
                page.get_by_label('Token de operador').fill(lab.tokens[role])
                page.get_by_role('button',name='Entrar').click()
                expect(page.locator('#role')).not_to_have_text('—',timeout=8000)
            page.goto(lab.url);login('analyst')
            expect(page.locator('#active-agents')).to_have_text('1 ativo',timeout=8000)
            expect(page.locator('#alerts')).to_have_text('0')
            lab.burst()
            expect(page.locator('#alerts')).to_have_text('1',timeout=10000)
            page.get_by_role('button',name='Investigar',exact=True).click()
            button=page.get_by_role('button',name='Analisar com IA local',exact=True)
            expect(button).to_be_visible(timeout=5000)
            expect(page.get_by_text('Avaliação determinística · não IA',exact=True)).to_be_visible()
            assert not requests
            with page.expect_response(lambda r:urllib.parse.urlparse(r.url).path=='/api/incident-ai',timeout=140000) as response:
                button.click()
                expect(button).to_be_disabled()
            reply=response.value.json();assert response.value.status==200
            assert reply['model']==MODEL_NAME and reply['real_operations']==0
            assert reply['audit']['actor']=='demo-analyst' and reply['audit']['seq']==1
            assert reply['model_choice']['observation']=='file_activity'
            expect(page.get_by_text('Resposta do modelo local · validada pelo sistema',exact=True)).to_be_visible(timeout=5000)
            expect(page.locator('.ai-result h4')).to_have_text('Atividade de ficheiros')
            expect(page.get_by_text('Sem confirmação de intrusão · zero ações reais',exact=True)).to_be_visible()
            expect(page.get_by_text('Guardado no histórico · demo-analyst · registo 1',exact=True)).to_be_visible()
            expect(page.get_by_text('Histórico de investigações IA · 1',exact=True)).to_be_visible()
            expect(button).to_be_enabled()
            assert page.locator('.evidence[data-ai-selected=true]').count()==len(reply['evaluation']['proposal']['evidence_refs'])
            assert len(requests)==1
            query=urllib.parse.urlencode({'alert_id':reply['evaluation']['proposal']['alert_id']})
            assert get_json(lab.url+'/api/workflow/plan?'+query,lab.tokens['analyst'])['plan'] is None
            if screenshot:
                page.locator('.ai-history summary').click()
                expect(page.locator('.ai-history-item')).to_contain_text('demo-analyst')
                page.locator('.ai-section').scroll_into_view_if_needed()
                page.screenshot(path=str(screenshot))
            page.set_viewport_size({'width':390,'height':844})
            expect(page.locator('.ai-facts')).to_be_visible()
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
            page.get_by_role('button',name='Terminar sessão').click()
            login('viewer')
            page.get_by_role('button',name='Investigar (demo)',exact=True).click()
            expect(page.get_by_text('Avaliação determinística · não IA',exact=True)).to_be_visible()
            assert page.get_by_role('button',name='Analisar com IA local').count()==0
            assert not page.locator('.ai-result').count()
            expect(page.get_by_text('Histórico de investigações IA · 1',exact=True)).to_be_visible()
            expect(page.locator('.ai-history-item')).to_contain_text('demo-analyst')
            expect(page.locator('.ai-history-item')).to_contain_text('Atividade de ficheiros')
            assert page.evaluate('localStorage.length===0 && sessionStorage.length===0')
            assert len(requests)==1 and not errors
            print('PASS: actual browser + Qwen CPU + actual live file alert; analyst opt-in, valid evidence, no automatic inference, no plan, viewer has no model access, mobile, logout, and persisted scoped history passed.',flush=True)
            print('Model choice:',reply['model_choice'],'elapsed ms:',reply['elapsed_ms'],flush=True)
            browser.close()
    # Separate offline UI case: model port is intentionally not listening.
    with DemoLab(45,local_model=(MODEL_NAME,free_port())) as lab,sync_playwright() as p:
        browser=p.chromium.launch(**options);page=browser.new_page(viewport={'width':1366,'height':900})
        page.goto(lab.url);page.get_by_label('Token de operador').fill(lab.tokens['analyst']);page.get_by_role('button',name='Entrar').click()
        expect(page.locator('#active-agents')).to_have_text('1 ativo',timeout=8000);lab.burst()
        expect(page.locator('#alerts')).to_have_text('1',timeout=10000)
        page.get_by_role('button',name='Investigar',exact=True).click()
        button=page.get_by_role('button',name='Analisar com IA local',exact=True)
        button.click()
        expect(page.get_by_text('Modelo local ou histórico indisponível, ou resposta rejeitada. Nenhuma avaliação de IA foi apresentada.',exact=True)).to_be_visible(timeout=8000)
        expect(button).to_be_enabled()
        assert page.get_by_text('Resposta do modelo local · validada pelo sistema',exact=True).count()==0
        print('PASS: offline model visibly fails, no silent deterministic fallback.',flush=True)
        browser.close()
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=pathlib.Path,required=True)
    parser.add_argument('--weights',type=pathlib.Path,required=True)
    parser.add_argument('--screenshot',type=pathlib.Path)
    args=parser.parse_args();run(args.runtime,args.weights,args.screenshot)
