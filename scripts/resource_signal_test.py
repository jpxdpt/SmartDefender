"""A real Linux aggregate task-creation sample triggers a clearly labeled lab rule.
The intentionally low threshold is for verifying wiring, not a production baseline.
"""
import json,os,pathlib,subprocess,time,urllib.request
from live_demo import DemoLab
if os.name!='posix' or not pathlib.Path('/proc/stat').exists():
    print('SKIP: Linux task creation aggregate not available');raise SystemExit(0)
rules='''- id: TASK-RATE-LAB-ONLY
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
'''
with DemoLab(18,rules_override=rules) as lab:
    def get(path):
        req=urllib.request.Request(lab.url+path,headers={'Authorization':'Bearer '+lab.tokens['viewer']})
        with urllib.request.urlopen(req,timeout=3) as r:return json.load(r)
    deadline=time.monotonic()+7
    while not get('/api/telemetry')['devices']:
        assert time.monotonic()<deadline;time.sleep(.2)
    # A small fixed number of benign child processes; no resource saturation.
    for _ in range(8):subprocess.run(['/bin/true'],check=True)
    deadline=time.monotonic()+8
    while True:
        overview=get('/api/overview')
        if overview['alerts']:break
        assert time.monotonic()<deadline;time.sleep(.25)
    alert=overview['recent_alerts'][0]
    assert alert['rule_id']=='TASK-RATE-LAB-ONLY'
    import urllib.parse
    evidence=get('/api/incident-demo?'+urllib.parse.urlencode({'alert_id':alert['alert_id']}))['evidence']
    assert len(evidence)==1 and evidence[0]['source']=='defender.agent'
    assert evidence[0]['health']['task_creations_per_second']>=1
    assert evidence[0]['event_type']=='agent.heartbeat'
    print('PASS: actual Linux kernel task-rate sample, persisted through live queue and collector, triggers typed lab rule; evidence contains measured rate, not synthetic replay.')
