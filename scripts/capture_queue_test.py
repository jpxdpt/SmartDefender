"""Live benign filesystem notifications -> offline spool -> loopback collector.
No user folders, real OS logs, malware, or real containment."""
import hashlib
import json
import os
import pathlib
import secrets
import socket
import subprocess
import tempfile
import time

ROOT=pathlib.Path(__file__).resolve().parents[1]
from live_demo import BIN

def invoke(*args, env=None):
    return subprocess.run([str(BIN),*map(str,args)], cwd=ROOT, env=env, text=True, capture_output=True, timeout=25)

def result(*args):
    p=invoke(*args)
    assert p.returncode==0,p.stderr
    return json.loads(p.stdout)

with tempfile.TemporaryDirectory(prefix='defender-capture-spool-') as tmp:
    root=pathlib.Path(tmp)
    folder=root/'watch';folder.mkdir()
    dbroot=root/'collector';dbroot.mkdir()
    queue=root/'spool.db'
    token=secrets.token_hex(32)
    config=root/'enrolments.json'
    config.write_text(json.dumps({'organizations':[{'id':'lab','endpoints':[{'id':'CAPTURE-LAB','token_sha256':hashlib.sha256(token.encode()).hexdigest()}]}]}))
    capture=subprocess.Popen([str(BIN),'queue-capture-files','CAPTURE-LAB',str(folder),'4',str(queue)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        assert 'Observação de pasta ativa' in capture.stderr.readline()
        for i in range(6):
            (folder/f'harmless-{i}.txt').write_text('Synthetic harmless file.\n')
            time.sleep(.07)
        time.sleep(.65)
        # Observe a committed prefix even while capture is running.
        assert result('queue-status',queue)['events']>=5
        out,err=capture.communicate(timeout=10)
        assert capture.returncode==0,(out,err)
        final=json.loads(out)
        assert final['events']>=5 and final['endpoint']=='CAPTURE-LAB' and final['batches']<=8
        assert 'harmless-' not in out
    finally:
        if capture.poll() is None:capture.terminate();capture.communicate(timeout=5)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    # The collector is offline: no records should be acknowledged or removed.
    env={**os.environ,'DEFENDER_LAB_TOKEN':token}
    assert invoke('queue-send-local',queue,port,env=env).returncode!=0
    assert result('queue-status',queue)==final
    collector=subprocess.Popen([str(BIN),'serve-collector-lab',str(dbroot),str(config),'examples/files-rules.yaml',str(port)],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    try:
        assert 'Collector multi-org LAB' in collector.stderr.readline()
        sent=invoke('queue-send-local',queue,port,env=env)
        assert sent.returncode==0,sent.stderr
        assert json.loads(sent.stdout)['acknowledged_events']==final['events']
        assert result('queue-status',queue)['events']==0
        alerts=invoke('alerts',dbroot/'lab.db')
        assert alerts.returncode==0,alerts.stderr
        assert any(json.loads(line)['rule_id']=='FILESYSTEM-BURST-DEMO' for line in alerts.stdout.splitlines())
        assert 'harmless-' not in alerts.stdout
    finally:
        collector.terminate();collector.communicate(timeout=5)
print('PASS: live benign capture commits batches while running, retains queue offline, acknowledges on reconnect, detects file activity with no path/content exposure.')
