"""Interactive Defender laboratory with real filesystem notifications and heartbeat.
Only creates harmless files in its own temporary directory. No malware, real
containment, external network traffic, user-files, or stored credentials.
Run cargo build --locked first, then python scripts/live_demo.py --auto-burst.
"""
import argparse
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
BINARY_NAME='defender-detector.exe' if os.name=='nt' else 'defender-detector'
BIN=pathlib.Path(os.environ['DEFENDER_BIN']).resolve() if os.environ.get('DEFENDER_BIN') else ROOT/'target'/'debug'/BINARY_NAME
def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));return sock.getsockname()[1]

class DemoLab:
    def __init__(self, duration=120, resources=False, rules_override=None, local_model=None):
        if not 10<=duration<=600:raise ValueError('duration must be 10–600 seconds')
        self.duration=duration;self.processes=[];self.tmp=None;self.counter=0;self.resources=resources;self.rules_override=rules_override;self.local_model=local_model
    def _spawn(self,*args,env=None):
        p=subprocess.Popen([str(BIN),*map(str,args)],cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.processes.append(p);return p
    def _ready(self,p,text):
        line=p.stderr.readline()
        if text not in line:raise RuntimeError('Failed to start laboratory component: '+line.strip())
    def __enter__(self):
        try:
            if not BIN.is_file():raise RuntimeError('Defender binary missing; build it or set DEFENDER_BIN to the packaged executable')
            self.tmp=tempfile.TemporaryDirectory(prefix='defender-live-lab-')
            d=pathlib.Path(self.tmp.name);self.watch=d/'watch';self.watch.mkdir();dbs=d/'dbs';dbs.mkdir()
            self.queue=d/'queue.db';self.port=free_port();collector_port=free_port()
            endpoint='LAB-AGENTE-01';collector_token=secrets.token_hex(32)
            enrollment=d/'enrollment.json';enrollment.write_text(json.dumps({'organizations':[{'id':'lab-live','endpoints':[{'id':endpoint,'token_sha256':hashlib.sha256(collector_token.encode()).hexdigest()}]}]}))
            self.tokens={role:secrets.token_hex(32) for role in ('viewer','analyst','approver','responder')}
            operators=d/'operators.json';operators.write_text(json.dumps({'operators':[{'id':'demo-'+role,'organization':'lab-live','role':role,'token_sha256':hashlib.sha256(token.encode()).hexdigest()} for role,token in self.tokens.items()]}))
            rules=d/'rules.yaml'
            rules.write_text(self.rules_override if self.rules_override is not None else (ROOT/'examples/live-lab-rules.yaml').read_text()+ ('\n'+(ROOT/'examples/resource-rules.yaml').read_text() if self.resources else ''))
            self.collector=self._spawn('serve-collector-lab',dbs,enrollment,rules,collector_port)
            self._ready(self.collector,'Collector multi-org LAB')
            self.dashboard=self._spawn('serve-operators-ai-lab',dbs,operators,self.port,*self.local_model) if self.local_model else self._spawn('serve-operators-lab',dbs,operators,self.port)
            self._ready(self.dashboard,'Painel de operadores LAB')
            self.capture=self._spawn('queue-monitor-files',endpoint,self.watch,self.duration,self.queue)
            self._ready(self.capture,'Observação de pasta ativa')
            self.sender=self._spawn('queue-run-local',self.queue,collector_port,self.duration,env={**os.environ,'DEFENDER_LAB_TOKEN':collector_token})
            self.url=f'http://127.0.0.1:{self.port}'
            return self
        except BaseException:
            self.__exit__(None,None,None);raise
    def burst(self):
        if self.capture.poll() is not None:raise RuntimeError('Capture has ended; restart the laboratory.')
        for _ in range(12):
            self.counter+=1
            (self.watch/f'benign-{self.counter}.txt').write_text('Harmless laboratory fixture.\n')
            time.sleep(.08)
    def __exit__(self,*_):
        for p in reversed(self.processes):
            if p.poll() is None:p.terminate()
            try:p.communicate(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.communicate()
        if self.tmp:self.tmp.cleanup()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--duration',type=int,default=120)
    parser.add_argument('--resource-signals',action='store_true',help='enable optional example operational resource rules (not intrusion proof)')
    parser.add_argument('--local-model',nargs=2,metavar=('ALIAS','PORT'),help='explicit local model server; no automatic inference')
    parser.add_argument('--auto-burst',action='store_true',help='create harmless files after 15 seconds')
    args=parser.parse_args()
    if args.auto_burst and args.duration<25:parser.error('--auto-burst requires at least 25 seconds')
    with DemoLab(args.duration,resources=args.resource_signals,local_model=args.local_model) as lab:
        print('Live Defender laboratory:',lab.url,flush=True)
        print('Ephemeral operator tokens (local terminal only, not for sharing):',flush=True)
        for role,token in lab.tokens.items():print(role+': '+token,flush=True)
        if args.auto_burst:
            print('Harmless file activity starts in 15 seconds.',flush=True)
            time.sleep(15);lab.burst()
        else:
            input('Open the dashboard, then press Enter to create harmless files: ');lab.burst()
        print('Actual watcher activity generated. Dashboard remains open until Ctrl+C.',flush=True)
        try:
            while lab.capture.poll() is None:time.sleep(.5)
            print('Capture duration ended. The dashboard remains readable; heartbeat will become stale.',flush=True)
            input('Press Enter to close the laboratory: ')
        except KeyboardInterrupt:pass
if __name__=='__main__':main()
