"""Create the portable Windows x64 release. Run with Python 3.9+ and Go 1.26+."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

from engines import ROOT, package


def build(cache):
    package(cache)
    dist = ROOT / 'dist'
    dist.mkdir(exist_ok=True)
    target = dist / 'ragnar-rocket-windows-amd64.exe'
    resource = ROOT / 'cmd/ragnar-rocket/icon_windows_amd64.syso'
    with tempfile.TemporaryDirectory() as temp:
        obj = Path(temp) / resource.name
        subprocess.run(['go', 'run', 'github.com/akavel/rsrc@v0.10.2', '-arch', 'amd64',
                        '-ico', 'branding/ragnar-rocket.ico', '-o', str(obj)], cwd=ROOT, check=True)
        env = dict(os.environ, GOOS='windows', GOARCH='amd64', CGO_ENABLED='0')
        f = resource.open('xb')
        try:
            with f:
                f.write(obj.read_bytes())
            subprocess.run(['go', 'build', '-tags=bundled', '-trimpath', '-buildvcs=false',
                            '-ldflags=-s -w -H=windowsgui', '-o', str(target), './cmd/ragnar-rocket'],
                           cwd=ROOT, env=env, check=True)
        finally:
            resource.unlink()
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    target.with_suffix('.exe.sha256').write_text(f'{digest}  {target.name}\n', encoding='ascii')
    print(target, target.stat().st_size, 'bytes', digest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, help='reuse verified downloads from this directory')
    args = parser.parse_args()
    if args.cache:
        build(args.cache)
    else:
        with tempfile.TemporaryDirectory() as tempdir:
            build(Path(tempdir))
