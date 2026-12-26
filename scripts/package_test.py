"""Verify extracted release manifest and exercise the Linux launcher.
Windows packages are checked statically only, never executed by this script.
"""
import argparse,hashlib,json,os,pathlib,subprocess,tempfile,time,urllib.request,zipfile
from package_release import machine
def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def get(url,token):
    req=urllib.request.Request(url,headers={'Authorization':'Bearer '+token})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=3) as r:return json.load(r)
def test(archive):
    with tempfile.TemporaryDirectory(prefix='defender-package-test-') as tmp:
        root=pathlib.Path(tmp)
        with zipfile.ZipFile(archive) as z:
            assert z.testzip() is None
            for member in z.infolist():
                path=pathlib.PurePosixPath(member.filename)
                assert not path.is_absolute() and '..' not in path.parts
                extracted=pathlib.Path(z.extract(member,root))
                mode=member.external_attr>>16
                if mode & 0o111 and extracted.is_file():extracted.chmod(0o755)
        base=next(root.iterdir());manifest=json.loads((base/'BUILD.json').read_text())
        expected=set()
        for line in (base/'SHA256SUMS.txt').read_text().splitlines():
            digest,name=line.split('  ',1);expected.add(name)
            assert sha(base/name)==digest,name
        assert expected=={p.relative_to(base).as_posix() for p in base.rglob('*') if p.is_file() and p.name!='SHA256SUMS.txt'}
        binary=base/'bin'/manifest['binary'];machine(binary,manifest['platform'])
        assert sha(binary)==manifest['binary_sha256']
        print('PASS: archive integrity, complete manifest, executable machine/format and checksum.',flush=True)
        if manifest['platform']=='windows':
            assert not manifest['windows_native_validated']
            print('Windows PE verified statically. Native execution intentionally not performed.',flush=True)
            return
        assert os.name=='posix'
        version=json.loads(subprocess.run([str(binary),'--version'],check=True,capture_output=True,text=True,timeout=10).stdout)
        assert version['version']==manifest['version']
        assert all(version['features'][k] for k in ('journal','dashboard','agent','transport','demo_lab'))
        proc=subprocess.Popen([str(base/'run-lab.sh'),'30'],cwd=base,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            # URLs/tokens remain in test process memory, never printed.
            url=None;token=None
            deadline=time.monotonic()+15
            while not (url and token):
                if time.monotonic()>deadline or proc.poll() is not None:raise RuntimeError('Packaged launcher did not start')
                line=proc.stdout.readline().strip()
                if line.startswith('Laboratório Defender: '):url=line.split(': ',1)[1]
                if line.startswith('analyst: '):token=line.split(': ',1)[1]
            assert url.startswith('http://127.0.0.1:')
            before=get(url+'/api/overview',token);assert before['alerts']==0
            deadline=time.monotonic()+25
            while True:
                overview=get(url+'/api/overview',token)
                if overview['alerts']>0:break
                assert time.monotonic()<deadline;time.sleep(.4)
            assert overview['alerts']==1
            data=get(url+'/api/telemetry',token)
            assert {'filesystem.notify','defender.agent'} <= {e['source'] for e in data['recent_events']}
            assert data['devices'][0]['health']['memory_total_bytes']>0
            print('PASS: extracted optimized Linux binary and actual launcher produced live heartbeat, real OS file alert and metrics.',flush=True)
            # Native finite launcher shuts itself down, without input.
            proc.communicate(timeout=35)
            assert proc.returncode==0
            print('PASS: packaged lab exits cleanly.',flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate();proc.communicate(timeout=10)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive',type=pathlib.Path)
    test(parser.parse_args().archive)
