"""Explicit opt-in acquisition of the pinned laboratory CPU runtime and public model.
No inference or installation to global locations; downloads only two known files.
Requires Python 3.12+ on Linux x86_64.
"""
import argparse
import hashlib
import pathlib
import platform
import shutil
import tarfile
import urllib.request

ARTIFACTS=[
    ('llama.tar.gz','https://github.com/ggml-org/llama.cpp/releases/download/b13681/llama-b13681-bin-ubuntu-x64.tar.gz',24819567,'1d016eb3f2836426cbc9460136f80ae291d3780bd240757db7f193b89773ed47'),
    ('qwen.gguf','https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/qwen2.5-0.5b-instruct-q4_k_m.gguf',491400032,'74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db'),
]
def verify(path,size,digest):
    if path.stat().st_size!=size: raise ValueError(f'Unexpected file size: {path.name}')
    with path.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=digest:raise ValueError(f'Unexpected SHA256: {path.name}')
def fetch(dest,name,url,size,digest):
    path=dest/name
    if path.exists():
        verify(path,size,digest);print(f'Verified existing {name}',flush=True);return path
    partial=dest/(name+'.part')
    if partial.exists():raise ValueError(f'Partial file exists: {partial}; inspect/remove before retry')
    try:
        with urllib.request.urlopen(url,timeout=45) as source,partial.open('xb') as f:
            if source.url.split(':',1)[0]!='https':raise ValueError('Non-HTTPS redirect')
            total=0
            while chunk:=source.read(1024*1024):
                total+=len(chunk)
                if total>size:raise ValueError('Download exceeds pinned size')
                f.write(chunk)
        verify(partial,size,digest)
        partial.rename(path);print(f'Downloaded and verified {name}',flush=True)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    return path
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination',type=pathlib.Path,required=True)
    args=parser.parse_args()
    if platform.system()!='Linux' or platform.machine() not in ('x86_64','AMD64'):
        raise SystemExit('Pinned runtime is Linux x86_64 only')
    dest=args.destination.resolve();dest.mkdir(parents=True,exist_ok=True)
    archive,model=[fetch(dest,*a) for a in ARTIFACTS]
    # Re-extract only into a new staging directory, never overwrite a runtime.
    runtime=dest/'runtime'
    if runtime.exists():raise SystemExit('Runtime directory exists; use the verified existing runtime or choose a new destination')
    stage=dest/'runtime.extract'
    stage.mkdir(exist_ok=False)
    try:
        with tarfile.open(archive) as tar:
            for m in tar.getmembers():
                p=pathlib.PurePosixPath(m.name)
                if p.is_absolute() or '..' in p.parts:raise ValueError('Unsafe archive member')
            tar.extractall(stage,filter='data')
        stage.rename(runtime)
    except BaseException:
        shutil.rmtree(stage,ignore_errors=True)
        raise
    print('Runtime:',runtime/'llama-b13681'/'llama-server')
    print('Model:',model)
if __name__=='__main__':main()
