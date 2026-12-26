"""Boundary UI test only: synthetic SQLite rows, never used in live lab demo."""
import hashlib,json,os,pathlib,secrets,sqlite3,subprocess,tempfile
from playwright.sync_api import sync_playwright,expect
ROOT=pathlib.Path(__file__).resolve().parents[1]
from live_demo import BIN
with tempfile.TemporaryDirectory(prefix='defender-capacity-fixture-') as name:
    root=pathlib.Path(name);db=root/'capacity-fixture.db'
    empty=root/'empty.jsonl';empty.write_text('')
    subprocess.run([str(BIN),'replay-store','examples/rules.yaml',str(empty),str(db)],cwd=ROOT,check=True,capture_output=True)
    conn=sqlite3.connect(db)
    # Valid event bodies but intentionally synthetic capacity-boundary records.
    sql="""WITH RECURSIVE n(i) AS (SELECT ?1 UNION ALL SELECT i+1 FROM n WHERE i<?2)
    INSERT INTO events(seq,endpoint,event_id,body) SELECT i,'capacity-fixture',printf('fixture-%d',i),
    json_object('schema_version',1,'event_id',printf('fixture-%d',i),'endpoint_id','capacity-fixture','source','fixture','timestamp_utc','2026-12-23T22:00:00Z','event_type','fixture.capacity') FROM n"""
    conn.execute(sql,(1,80000));conn.commit()
    token=secrets.token_hex(32);cfg=root/'operators.json';cfg.write_text(json.dumps({'operators':[{'id':'capacity-viewer','organization':'capacity-fixture','role':'viewer','token_sha256':hashlib.sha256(token.encode()).hexdigest()}]}))
    proc=subprocess.Popen([str(BIN),'serve-operators-lab',str(root),str(cfg),'0'],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    try:
        line=proc.stderr.readline();assert line.startswith('Painel de operadores LAB: '),line
        url=line.split(': ',1)[1].strip()
        with sync_playwright() as p:
            opts={'headless':True}
            if os.environ.get('DEFENDER_BROWSER_EXECUTABLE'):opts.update(executable_path=os.environ['DEFENDER_BROWSER_EXECUTABLE'],args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
            b=p.chromium.launch(**opts);page=b.new_page(viewport={'width':1366,'height':900})
            page.goto(url);page.get_by_label('Token de operador').fill(token);page.get_by_role('button',name='Entrar').click()
            expect(page.locator('#capacity-panel')).to_have_attribute('data-state','warning',timeout=15000)
            expect(page.locator('#capacity-status')).to_contain_text('A aproximar-se')
            conn.execute(sql,(80001,100000));conn.commit()
            expect(page.locator('#capacity-panel')).to_have_attribute('data-state','critical',timeout=15000)
            expect(page.locator('#capacity-status')).to_contain_text('Limite atingido')
            with page.expect_download() as downloaded:page.get_by_role('button',name='Exportar resumo').click()
            data=json.loads(pathlib.Path(downloaded.value.path()).read_text())
            assert data['capacity']['events']['used']==100000 and data['capacity']['events']['level']=='full'
            assert conn.execute('SELECT count(*) FROM events').fetchone()[0]==100000
            page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
            b.close()
        print('PASS: synthetic boundary fixture actual DB counts drive 80% warning, 100% limit, read-only browser export and mobile layout; no retention deletion.')
    finally:
        proc.terminate();proc.wait(timeout=10);conn.close()
