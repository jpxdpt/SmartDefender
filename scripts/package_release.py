"""Package an explicitly built local binary into a private lab release ZIP.
Checks machine format; Linux version is executed locally, Windows never executed.
Requires a cargo metadata JSON and optional Rust license directory.
"""
import argparse
import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import tempfile
import tomllib
import zipfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def machine(path,system):
    with path.open('rb') as f:
        header=f.read(64)
        if system=='linux':
            if header[:5]!=b'\x7fELF\x02' or header[5]!=1 or struct.unpack_from('<H',header,18)[0]!=62:
                raise ValueError('Expected Linux x86_64 ELF')
        else:
            if header[:2]!=b'MZ':raise ValueError('Expected Windows PE')
            f.seek(struct.unpack_from('<I',header,60)[0]);pe=f.read(26)
            if pe[:4]!=b'PE\x00\x00' or struct.unpack_from('<H',pe,4)[0]!=0x8664 or struct.unpack_from('<H',pe,24)[0]!=0x20b:
                raise ValueError('Expected Windows x86_64 PE32+')
def licenses(metadata, dest, rust_doc):
    data=json.loads(metadata.read_text());packages=sorted(data['packages'],key=lambda x:(x['name'],x['version']))
    lines=['# Dependency notices','', 'Cargo metadata includes all locked/resolved dependencies, including optional and target-specific packages; not all are linked into this binary.','']
    notices=dest/'licenses';notices.mkdir()
    for package in packages:
        if not package.get('source'):continue
        name=package['name']+'-'+package['version']
        if not all(c.isalnum() or c in '-._+' for c in name):raise ValueError('Invalid package name')
        folder=pathlib.Path(package['manifest_path']).parent
        listed=[]
        for path in folder.iterdir():
            if path.is_file() and path.resolve().is_relative_to(folder.resolve()) and path.name.upper().startswith(('LICENSE','LICENCE','COPYING','NOTICE','COPYRIGHT','UNLICENSE')):
                listed.append(path)
        if package.get('license_file'):
            path=folder/package['license_file']
            if path.is_file() and path.resolve().is_relative_to(folder.resolve()):listed.append(path)
        if listed:
            out=notices/name;out.mkdir()
            for f in sorted(set(listed)):
                shutil.copyfile(f,out/f.name)
        lines.append(f"- {name}: {package.get('license') or package.get('license_file') or 'not declared'}"+(f" (texts in licenses/{name}/)" if listed else " (declaration only; review before redistribution)"))
    if rust_doc:
        rust=notices/'rust-runtime';rust.mkdir()
        for f in rust_doc.iterdir():
            if f.is_file() and f.name.upper().startswith(('LICENSE','COPYRIGHT','NOTICE')):shutil.copyfile(f,rust/f.name)
    (dest/'THIRD-PARTY-NOTICES.md').write_text('\n'.join(lines)+'\n')
def package(system,binary,metadata,output,rust_doc=None,toolchain_license=None,import_report=None):
    version=tomllib.loads((ROOT/'Cargo.toml').read_text())['package']['version']
    binary=binary.resolve();machine(binary,system)
    if system=='linux':
        info=json.loads(subprocess.run([str(binary),'--version'],check=True,capture_output=True,text=True,timeout=10).stdout)
        if info['version']!=version or info['os']!='linux' or not all(info['features'][k] for k in ('journal','dashboard','agent','transport','demo_lab')):
            raise ValueError('Unexpected Linux binary version/features')
    else:
        info={'version':version,'os':'windows','arch':'x86_64','validation':'PE32+ machine check only; not executed on Windows'}
    with tempfile.TemporaryDirectory(prefix='defender-package-') as tmp:
        base=pathlib.Path(tmp)/f'Defender-{version}-{system}-x64-LAB';base.mkdir()
        bin_dir=base/'bin';bin_dir.mkdir()
        filename='defender-detector.exe' if system=='windows' else 'defender-detector'
        shutil.copy2(binary,bin_dir/filename)
        scripts=base/'scripts';scripts.mkdir()
        for name in ['live_demo.py','prepare_local_model.py','local_model_test.py','benchmark_live_lab.py']:
            shutil.copy2(ROOT/'scripts'/name,scripts/name)
        examples=base/'examples';examples.mkdir()
        for name in ['live-lab-rules.yaml','resource-rules.yaml','windows-rules.yaml','windows-observation-rules.yaml']:
            shutil.copy2(ROOT/'examples'/name,examples/name)
        docs=base/'docs';docs.mkdir()
        for name in ['local-model.md','windows-observation.md','windows-bookmarks.md','distribution.md','quickstart-lab.md','readiness-lab.md','benchmark-live-lab.md','benchmark-live-lab.json']:
            shutil.copy2(ROOT/'docs'/name,docs/name)
        for name in ['README.md','Cargo.lock']:shutil.copy2(ROOT/name,base/name)
        licenses(metadata,base,rust_doc)
        if toolchain_license:
            out=base/'licenses'/'cross-toolchain';out.mkdir()
            shutil.copyfile(toolchain_license,out/toolchain_license.name)
        if import_report:
            shutil.copyfile(import_report,base/'IMPORTS.txt')
        if system=='windows':
            runner=base/'run-lab.cmd'
            runner.write_text('@echo off\nsetlocal\ncd /d "%~dp0"\necho Defender LAB: Windows cross-compiled; execute only in a dedicated VM.\necho This demonstration only observes a temporary folder.\nchoice /C YN /N /M "Proceed in a dedicated VM [Y/N]?"\nif not "%errorlevel%"=="1" exit /b 1\n"%~dp0bin\\defender-detector.exe" demo-lab 180\nexit /b %errorlevel%\n',newline='\r\n')
            launcher='run-lab.cmd (in a dedicated Windows virtual machine; not on the main computer)'
        else:
            runner=base/'run-lab.sh'
            runner.write_text('#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\nif [ "$#" -eq 0 ]; then set -- 180; fi\nexec ./bin/defender-detector demo-lab "$@"\n')
            runner.chmod(0o755)
            launcher='./run-lab.sh'
        (base/'START-HERE.txt').write_text(f'''DEFENDER {version} — VERSÃO DE LABORATÓRIO (não produção)
Plataforma: {system} x86_64
Requisitos: navegador para a demonstração nativa. Não precisa de Python. Python 3.12+ apenas para scripts opcionais de preparação/teste de modelo.
Arranque: {launcher}
O launcher nativo (demo-lab 180) usa apenas uma pasta temporária, collector/painel em loopback e credenciais efémeras.
Abre o endereço local mostrado no terminal e usa o token de analista.
Ao fim de 15 segundos são criados ficheiros benignos; o alerta surge quando a recolha real satisfaz a regra.
Não partilhes os tokens. Ctrl+C termina o laboratório.
Não há persistência intencional dos dados fora da pasta temporária.
A IA local é OPCIONAL, não está incluída e nunca é descarregada automaticamente. Ver docs/local-model.md.
Não há contenção real, testes de malware, implantação remota ou garantia de produção.
A execução nativa Windows ainda não foi validada. Testar primeiro numa VM Windows dedicada.
Os comandos de compilação da documentação requerem o ZIP de código-fonte, entregue separadamente.
No Linux, caso o descompressor não preserve permissões de execução: chmod +x run-lab.sh bin/defender-detector
Guia de utilização: docs/quickstart-lab.md. Consultar THIRD-PARTY-NOTICES.md antes de qualquer redistribuição.
''')
        manifest={'version':version,'platform':system,'architecture':'x86_64','binary':filename,
                  'binary_sha256':sha(binary),'binary_bytes':binary.stat().st_size,'verification':info,
                  'windows_native_validated':False,'mode':'laboratory_observation_only'}
        (base/'BUILD.json').write_text(json.dumps(manifest,indent=2)+'\n')
        hashes=[]
        for f in sorted(base.rglob('*')):
            if f.is_file():hashes.append(f'{sha(f)}  {f.relative_to(base).as_posix()}')
        (base/'SHA256SUMS.txt').write_text('\n'.join(hashes)+'\n')
        output.parent.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED) as z:
            for f in sorted(base.rglob('*')):
                if f.is_file():z.write(f,base.name+'/'+f.relative_to(base).as_posix())
        with zipfile.ZipFile(output) as z:
            if z.testzip() is not None:raise ValueError('Archive CRC failure')
        print(json.dumps({'artifact':output.name,'sha256':sha(output),'bytes':output.stat().st_size,'build':manifest},indent=2))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--platform',choices=['linux','windows'],required=True)
    parser.add_argument('--binary',type=pathlib.Path,required=True)
    parser.add_argument('--metadata',type=pathlib.Path,required=True)
    parser.add_argument('--rust-doc',type=pathlib.Path)
    parser.add_argument('--toolchain-license',type=pathlib.Path)
    parser.add_argument('--import-report',type=pathlib.Path)
    parser.add_argument('--output',type=pathlib.Path,required=True)
    args=parser.parse_args()
    package(args.platform,args.binary,args.metadata,args.output,args.rust_doc,args.toolchain_license,args.import_report)
