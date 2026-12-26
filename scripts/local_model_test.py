"""Opt-in real inference test: local llama.cpp CPU, real benign Lab alert.
Use separately downloaded and hash-verified public weights/runtime (see docs/local-model.md).
No remote inference, simulated malware, personal files or real response operations.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.request
from live_demo import DemoLab, BIN, ROOT, free_port

MODEL_NAME='qwen2.5-0.5b-instruct-q4_k_m'
WEIGHT_SHA='74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db'
def hash_file(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()
def get_json(url,token=None):
    req=urllib.request.Request(url)
    if token: req.add_header('Authorization','Bearer '+token)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=2) as res:
        return json.load(res)
def wait_for(predicate, seconds):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            result=predicate()
            if result: return result
        except (OSError,ValueError): pass
        time.sleep(.25)
    raise RuntimeError('Timed out waiting for real local result')
@contextmanager
def local_model_server(runtime,weights):
    runtime=runtime.resolve();weights=weights.resolve()
    if not runtime.is_file() or not weights.is_file(): raise ValueError('Missing local runtime or model')
    if hash_file(weights)!=WEIGHT_SHA: raise ValueError('Unexpected model SHA256')
    version=subprocess.run([str(runtime),'--version'],capture_output=True,text=True,check=True)
    version_text=(version.stdout+version.stderr).strip()
    if '13681' not in version_text: raise ValueError('Unexpected runtime version; see docs/local-model.md')
    port=free_port()
    with tempfile.TemporaryFile(mode='w+b') as log:
        proc=subprocess.Popen([str(runtime),'-m',str(weights),'--alias',MODEL_NAME,'--host','127.0.0.1',
            '--port',str(port),'--offline','--no-webui','-ngl','0','-c','4096','-t','4','-tb','4','-np','1'],
            stdout=log,stderr=log,cwd=runtime.parent)
        try:
            wait_for(lambda: get_json(f'http://127.0.0.1:{port}/health').get('status')=='ok',60)
            models=get_json(f'http://127.0.0.1:{port}/v1/models')
            assert any(m['id']==MODEL_NAME for m in models['data']),models
            yield port,version_text
        finally:
            proc.terminate()
            try: proc.wait(timeout=10)
            except subprocess.TimeoutExpired: proc.kill();proc.wait()
def run_model_test(runtime,weights):
    with local_model_server(runtime,weights) as (port,version_text):
        def investigate(lab, expected):
            overview=wait_for(lambda: (v if (v:=get_json(lab.url+'/api/overview',lab.tokens['analyst']))['alerts']>0 else None),15)
            alert=overview['recent_alerts'][0]
            db=pathlib.Path(lab.tmp.name)/'dbs'/'lab-live.db'
            result=subprocess.run([str(BIN),'investigate-local-structured',str(db),alert['alert_id'],MODEL_NAME,str(port)],
                cwd=ROOT,capture_output=True,text=True,timeout=140)
            if result.returncode:
                raise RuntimeError('Local model response rejected: '+result.stderr.strip())
            data=json.loads(result.stdout)
            assert data['mode']=='local_schema_constrained_model_response'
            assert data['model']==MODEL_NAME and data['real_operations']==0
            ev=data['evaluation']
            assert ev['proposal']['alert_id']==alert['alert_id']
            assert ev['proposal']['endpoint_id']==alert['endpoint_id']
            assert ev['proposal']['evidence_refs'] and all(i in alert['evidence_refs'] for i in ev['proposal']['evidence_refs'])
            assert all(d['disposition']=='recommendation_only' for d in ev['decisions'])
            after=get_json(lab.url+'/api/overview',lab.tokens['analyst'])
            assert after['alerts']==overview['alerts']
            print('Actual local model response:',json.dumps(data['model_choice'],ensure_ascii=False),flush=True)
            print('Host validated:',ev['proposal']['assessment'],flush=True)
            print('Actual live alert evidence refs selected:',len(ev['proposal']['evidence_refs']),flush=True)
            print('Measured model+transport elapsed ms:',data['elapsed_ms'],flush=True)
            ctx=data['context'];assert ctx['format']=='grouped_v1' and ctx['references']==len(alert['evidence_refs'])
            print('Measured input context bytes / ungrouped bytes:',ctx['input_bytes'],ctx['ungrouped_bytes'],'groups:',ctx['groups'],flush=True)
            assert data['model_choice']['observation']==expected, 'Model did not select expected observation for this benign case'
            return data
        print('Model runtime:',version_text.splitlines()[0],flush=True)
        with DemoLab(60) as lab:
            wait_for(lambda: get_json(lab.url+'/api/overview',lab.tokens['analyst'])['events']>0,10)
            before=get_json(lab.url+'/api/overview',lab.tokens['analyst'])
            assert before['alerts']==0
            lab.burst()
            first=investigate(lab,'file_activity')
            print('PASS: real CPU inference over real benign filesystem alert, schema and evidence validated, no actions executed.',flush=True)
        # Intentional laboratory threshold: tests actual metric transport, not detection specificity.
        if pathlib.Path('/proc/stat').exists():
            rules="""- id: TASK-RATE-LAB-ONLY
  version: "1.0"
  severity: low
  summary: Amostra real de criação de tarefas; teste de laboratório
  source: defender.agent
  event_type: agent.heartbeat
  metric_filter:
    metric: task_creations_per_second
    at_least: 1
  threshold: 1
  window_seconds: 10
  cooldown_seconds: 60
"""
            with DemoLab(60,rules_override=rules) as lab:
                wait_for(lambda: get_json(lab.url+'/api/telemetry',lab.tokens['viewer'])['devices'],10)
                for _ in range(8):subprocess.run(['/bin/true'],check=True)
                investigate(lab,'resource_measurements')
                print('PASS: real CPU inference over actual aggregate kernel resource measurements, no actions executed.',flush=True)
        return first
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=pathlib.Path,required=True)
    parser.add_argument('--weights',type=pathlib.Path,required=True)
    args=parser.parse_args()
    run_model_test(args.runtime,args.weights)
