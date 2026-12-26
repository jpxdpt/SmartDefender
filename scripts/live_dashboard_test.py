"""Real benign live telemetry: dashboard starts empty, heartbeat appears, then OS file notifications generate an alert."""
import json,os,pathlib,urllib.request
from live_demo import DemoLab
from playwright.sync_api import sync_playwright,expect
with DemoLab(90) as lab:
    with sync_playwright() as p:
        opts={'headless':True}
        if os.environ.get('DEFENDER_BROWSER_EXECUTABLE'):opts.update(executable_path=os.environ['DEFENDER_BROWSER_EXECUTABLE'],args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
        browser=p.chromium.launch(**opts);page=browser.new_page(viewport={'width':1366,'height':1000})
        errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
        page.goto(lab.url)
        page.get_by_label('Token de operador').fill(lab.tokens['analyst']);page.get_by_role('button',name='Entrar').click()
        expect(page.locator('#active-agents')).to_have_text('1 ativo',timeout=8000)
        expect(page.locator('#alerts')).to_have_text('0')
        assert 'Heartbeat do agente' in page.locator('#event-rows').inner_text()
        expect(page.get_by_text('RAM',exact=True)).to_be_visible(timeout=5000)
        expect(page.get_by_text('Utilização agregada',exact=True)).to_be_visible(timeout=8000)
        lab.burst()
        expect(page.locator('#alerts')).to_have_text('1',timeout=10000)
        assert 'Alteração real de ficheiro' in page.locator('#event-rows').inner_text()
        request=urllib.request.Request(lab.url+'/api/telemetry',headers={'Authorization':'Bearer '+lab.tokens['analyst']})
        with urllib.request.urlopen(request,timeout=3) as response:data=json.load(response)
        assert data['devices'][0]['status']=='recent_heartbeat'
        health=data['devices'][0]['health']
        assert 0<=health['cpu_basis_points']<=10000 and health['memory_total_bytes']>0
        assert 0<=health['memory_available_bytes']<=health['memory_total_bytes']
        if os.name=='posix' and pathlib.Path('/proc/stat').exists():
            assert health['task_creations_per_second']>=0
            expect(page.get_by_text('Criações de tarefas/s',exact=True)).to_be_visible(timeout=5000)
        assert {e['source'] for e in data['recent_events']}=={'defender.agent','filesystem.notify'}
        assert not any('benign-' in str(e) for e in data['recent_events'])
        assert page.locator('.histogram rect.bar-file').count()>=1
        assert page.locator('.histogram rect.bar-heartbeat').count()>=1
        assert page.locator('.nav-link[href="#alerts-panel"] .nav-count').inner_text()=='1'
        alert_button=page.get_by_role('button',name='Investigar (demo)').first
        alert_button.focus()
        page.wait_for_timeout(2400)
        expect(alert_button).to_be_focused()
        page.locator('.nav-link[href="#alerts-panel"]').click()
        assert page.locator('.nav-link[href="#alerts-panel"]').get_attribute('aria-current')=='location'
        alert_button.click()
        page.get_by_text('Plano de resposta',exact=True).wait_for()
        assert 'filesystem.change' in page.locator('#investigation').inner_text()
        expect(page.locator('#investigation-heading')).to_be_focused()
        assert alert_button.get_attribute('aria-expanded')=='true'
        assert page.locator('.evidence:visible').count()==3
        total=page.locator('.evidence').count();assert total>3
        page.get_by_role('button',name='Ver todas',exact=False).click()
        assert page.locator('.evidence:visible').count()==total
        expect(page.locator('.evidence-toggle')).to_have_attribute('aria-expanded','true')
        first=page.locator('.evidence-details').first;first.locator('summary').click()
        expect(first).to_have_attribute('open','')
        assert 'filesystem.notify' in first.inner_text()
        page.get_by_role('button',name='Mostrar resumo').click()
        assert page.locator('.evidence:visible').count()==3
        page.keyboard.press('Escape')
        expect(page.locator('#investigation')).to_be_hidden()
        expect(alert_button).to_be_focused()
        expect(alert_button).to_have_attribute('aria-expanded','false')
        alert_button.click()
        page.get_by_role('button',name='Fechar investigação').click()
        expect(page.locator('#investigation')).to_be_hidden()
        expect(alert_button).to_be_focused()
        alert_button.click()
        page.get_by_text('Plano de resposta',exact=True).wait_for()
        page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        assert not errors,errors;browser.close()
print('PASS: real heartbeat, live automatic dashboard updates, genuine OS file notifications through queue and collector, actual rule alert and evidence. No synthetic replay.')
