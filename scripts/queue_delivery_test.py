"""Supervised loopback delivery, nonblocking capture writes and ACK handling."""
import hashlib,http.server,json,os,pathlib,secrets,socket,subprocess,tempfile,threading,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
from live_demo import BIN
TOKEN=secrets.token_hex(32)
ENV={**os.environ,'DEFENDER_LAB_TOKEN':TOKEN}
def run(*args, expected=0, env=ENV):
    p=subprocess.run([str(BIN),*map(str,args)],cwd=ROOT,text=True,capture_output=True,timeout=25,env=env)
    assert p.returncode==expected,(p.returncode,p.stdout,p.stderr)
    return json.loads(p.stdout) if p.stdout.strip() else None
def spawn(*args,env=ENV):return subprocess.Popen([str(BIN),*map(str,args)],cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
def complete(proc,timeout=20):
    out,err=proc.communicate(timeout=timeout);assert proc.returncode==0,(out,err)
    return json.loads(out)
with tempfile.TemporaryDirectory(prefix='defender-delivery-') as tmp:
    root=pathlib.Path(tmp)
    queue=root/'queue.db';later=root/'later.jsonl'
    later.write_text((ROOT/'examples/events.jsonl').read_text().replace('synthetic-00','later-00').replace('22:00','22:01'))
    run('queue-add',queue,'examples/events.jsonl')
    # Hold the first ACK while an independent process appends a second batch.
    entered=threading.Event();release=threading.Event()
    class Fake(http.server.BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_POST(self):
            data=self.rfile.read(int(self.headers['Content-Length']))
            if not entered.is_set():entered.set();assert release.wait(5)
            if getattr(self.server,'race',False):self.server.barrier.wait(5)
            digest=hashlib.sha256(data).hexdigest()
            if getattr(self.server,'bad_ack',False):digest='0'*64
            answer=json.dumps({'submitted':len(data.splitlines()),'new_alerts':0,'batch_sha256':digest}).encode()
            self.send_response(200);self.send_header('Content-Length',str(len(answer)));self.end_headers();self.wfile.write(answer)
    httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),Fake)
    thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
    proc=spawn('queue-send-local',queue,httpd.server_port)
    try:
        assert entered.wait(3)
        start=time.monotonic();run('queue-add',queue,later);assert time.monotonic()-start<2.5
        assert run('queue-status',queue)['events']==6
        release.set();sent=complete(proc);assert sent['acknowledged_events']==6
        assert run('queue-status',queue)['events']==0
        # Malformed ACK cannot delete data and is a permanent protocol error.
        another=root/'bad.db';run('queue-add',another,'examples/events.jsonl')
        httpd.bad_ack=True
        run('queue-run-local',another,httpd.server_port,4,expected=1)
        assert run('queue-status',another)['events']==3
        httpd.bad_ack=False;httpd.race=True;httpd.barrier=threading.Barrier(2)
        race=root/'race.db';run('queue-add',race,'examples/events.jsonl')
        peers=[spawn('queue-send-local',race,httpd.server_port) for _ in range(2)]
        try:
            counts=[complete(peer)['acknowledged_events'] for peer in peers]
            assert sum(counts)==3 and run('queue-status',race)['events']==0
        finally:
            for peer in peers:
                if peer.poll() is None:peer.terminate();peer.communicate(timeout=5)
        print('PASS: append while ACK held; two concurrent senders acknowledge once locally; malformed ACK retains batch and stops.')
    finally:
        release.set()
        if proc.poll() is None:proc.terminate();proc.communicate(timeout=5)
        httpd.shutdown();httpd.server_close();thread.join()
    # Actual collector offline at startup then available, with new records queued concurrently.
    queue=root/'supervised.db';run('queue-add',queue,'examples/events.jsonl')
    dbroot=root/'collector';dbroot.mkdir();config=root/'config.json'
    config.write_text(json.dumps({'organizations':[{'id':'lab','endpoints':[{'id':'LAB-PC-01','token_sha256':hashlib.sha256(TOKEN.encode()).hexdigest()}]}]}))
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    runner=spawn('queue-run-local',queue,port,6)
    collector=None
    try:
        time.sleep(1.0);assert run('queue-status',queue)['events']==3
        run('queue-add',queue,later)
        collector=spawn('serve-collector-lab',dbroot,config,'examples/rules.yaml',port)
        assert 'Collector multi-org LAB' in collector.stderr.readline()
        report=complete(runner);assert report['retryable_failures']>=1 and report['acknowledged_events']==6 and report['pending']['events']==0
        # A receiver rejection is not retried until the duration expires.
        other=root/'auth.db';run('queue-add',other,'examples/events.jsonl')
        t=time.monotonic()
        run('queue-run-local',other,port,10,expected=1,env={**ENV,'DEFENDER_LAB_TOKEN':'0'*64})
        assert time.monotonic()-t<3 and run('queue-status',other)['events']==3
        alerts=subprocess.run([str(BIN),'alerts',str(dbroot/'lab.db')],cwd=ROOT,text=True,capture_output=True,check=True)
        assert len(alerts.stdout.splitlines())>=1
        print('PASS: finite supervised loop backs off offline, reconnects to actual collector, drains concurrent append; 401 stops without deletion.')
    finally:
        if runner.poll() is None:runner.terminate();runner.communicate(timeout=5)
        if collector is not None:collector.terminate();collector.communicate(timeout=5)
