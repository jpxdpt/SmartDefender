"""Ephemeral loopback PKI test. Creates temporary certificates; never exports keys."""
import hashlib,json,os,pathlib,secrets,socket,ssl,subprocess,tempfile,urllib.request,urllib.error
root=pathlib.Path(__file__).resolve().parents[1]
from live_demo import BIN as binary
with tempfile.TemporaryDirectory(prefix='defender-mtls-') as tmp:
 d=pathlib.Path(tmp); dbroot=d/'dbs';dbroot.mkdir()
 def ossl(*args):return subprocess.run(['openssl',*map(str,args)],cwd=d,check=True,capture_output=True).stdout
 def ca(name):
  ossl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout',name+'.key','-out',name+'.pem','-days','1','-subj','/CN=Defender Lab '+name,'-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
 def cert(name,issuer,server=False):
  ossl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name)
  ext=d/(name+'.ext');ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage='+('serverAuth\nsubjectAltName=IP:127.0.0.1\n' if server else 'clientAuth\n'))
  ossl('x509','-req','-in',name+'.csr','-CA',issuer+'.pem','-CAkey',issuer+'.key','-CAcreateserial','-out',name+'.pem','-days','1','-extfile',ext.name)
 def digest(name):return hashlib.sha256(ssl.PEM_cert_to_DER_cert((d/(name+'.pem')).read_text())).hexdigest()
 ca('ca');ca('otherca');cert('server','ca',True);cert('endpoint','ca');cert('otherendpoint','ca');cert('untrusted','otherca')
 token=secrets.token_hex(32);config=d/'enrollments.json';config.write_text(json.dumps({'organizations':[{'id':'org-lab','endpoints':[{'id':'LAB-PC-01','token_sha256':hashlib.sha256(token.encode()).hexdigest(),'cert_sha256':digest('endpoint')}]}]}))
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 proc=subprocess.Popen([str(binary),'serve-collector-mtls-lab',str(dbroot),str(config),'examples/rules.yaml',str(port),str(d/'server.pem'),str(d/'server.key'),str(d/'ca.pem')],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
 try:
  status=proc.stderr.readline();assert 'Collector multi-org mTLS LAB' in status,status
  url=f'https://127.0.0.1:{port}/v1/events';data=(root/'examples/events.jsonl').read_text()
  def context(client=None,trust='ca'):
   ctx=ssl.create_default_context(cafile=str(d/(trust+'.pem')));ctx.minimum_version=ssl.TLSVersion.TLSv1_3
   if client:ctx.load_cert_chain(str(d/(client+'.pem')),str(d/(client+'.key')))
   return ctx
  def submit(ctx,expected,body=data):
   req=urllib.request.Request(url,data=body.encode(),headers={'Content-Type':'application/x-ndjson','Authorization':'Bearer '+token},method='POST')
   try:
    with urllib.request.urlopen(req,context=ctx,timeout=4) as response:assert expected==response.status;return json.load(response)
   except urllib.error.HTTPError as error:assert error.code==expected,(error.code,expected)
   except (ssl.SSLError,urllib.error.URLError,OSError):assert expected=='tls_failure'
  submit(context(),'tls_failure');submit(context('untrusted'),'tls_failure');submit(context('endpoint','otherca'),'tls_failure');submit(context('otherendpoint'),403);submit(context('endpoint'),403,data.replace('LAB-PC-01','FOREIGN'))
  assert submit(context('endpoint'),200)['new_alerts']==1
  queue=d/'queue.db';subprocess.run([str(binary),'queue-add',str(queue),'examples/events.jsonl'],cwd=root,check=True,capture_output=True)
  def send(cert,ca):return subprocess.run([str(binary),'queue-send-mtls-local',str(queue),str(port),str(d/(ca+'.pem')),str(d/(cert+'.pem')),str(d/(cert+'.key'))],cwd=root,env={**os.environ,'DEFENDER_LAB_TOKEN':token},capture_output=True,text=True,timeout=30)
  assert send('otherendpoint','ca').returncode!=0
  assert send('endpoint','otherca').returncode!=0
  status=json.loads(subprocess.run([str(binary),'queue-status',str(queue)],cwd=root,check=True,text=True,capture_output=True).stdout);assert status['events']==3
  sent=send('endpoint','ca');assert sent.returncode==0,sent.stderr;assert json.loads(sent.stdout)['acknowledged_events']==3
  status=json.loads(subprocess.run([str(binary),'queue-status',str(queue)],cwd=root,check=True,text=True,capture_output=True).stdout);assert status['events']==0
  supervised=d/'supervised.db';subprocess.run([str(binary),'queue-add',str(supervised),'examples/events.jsonl'],cwd=root,check=True,capture_output=True)
  result=subprocess.run([str(binary),'queue-run-mtls-local',str(supervised),str(port),'1',str(d/'ca.pem'),str(d/'endpoint.pem'),str(d/'endpoint.key')],cwd=root,env={**os.environ,'DEFENDER_LAB_TOKEN':token},capture_output=True,text=True,timeout=10)
  assert result.returncode==0,result.stderr
  report=json.loads(result.stdout);assert report['acknowledged_events']==3 and report['pending']['events']==0 and report['retryable_failures']==0
  alerts=subprocess.run([str(binary),'alerts',str(dbroot/'org-lab.db')],cwd=root,check=True,text=True,capture_output=True).stdout.splitlines();assert len(alerts)==1
  print('PASS: TLS 1.3, client certificate required, untrusted CA rejected, certificate/token mismatch rejected, endpoint binding, valid accredited ingest, durable mTLS queue retry/dedup.')
 finally:proc.terminate();proc.communicate(timeout=5)
