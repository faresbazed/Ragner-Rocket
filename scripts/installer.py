#!/usr/bin/env python3
"""Build the Ragnar-Rocket Windows installer (NSIS) around the portable EXE."""
import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = ROOT / 'scripts/windows'
WINTUN_URL = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
WINTUN_ZIP = 'wintun-0.14.1.zip'
WINTUN_SHA256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'


def adapter_instance_id(name='Ragnar-Rocket'):
    """Must match adapterInstanceID() in internal/winvpn/adapter.go."""
    digest = hashlib.md5(('wintun' + name).encode('utf-8')).digest()
    guid = '%08x-%04x-%04x-%s-%s' % (
        struct.unpack('<I', digest[0:4])[0],
        struct.unpack('<H', digest[4:6])[0],
        struct.unpack('<H', digest[6:8])[0],
        digest[8:10].hex(), digest[10:16].hex())
    return 'SWD\\WINTUN\\{' + guid + '}'


def app_version():
    text = (ROOT / 'internal/desktop/app.go').read_text(encoding='utf-8')
    match = re.search(r'const Version = "([0-9]+(?:\.[0-9]+)+)"', text)
    if not match:
        raise SystemExit('Cannot read Version from internal/desktop/app.go')
    return match.group(1)


def wintun_payload(cache):
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / WINTUN_ZIP
    if archive.exists():
        raw = archive.read_bytes()
    else:
        print('Downloading', WINTUN_ZIP, flush=True)
        with urllib.request.urlopen(WINTUN_URL, timeout=60) as response:
            raw = response.read(64 * 1024 * 1024)
        archive.write_bytes(raw)
    if hashlib.sha256(raw).hexdigest() != WINTUN_SHA256:
        raise SystemExit(f'Invalid SHA-256 for {WINTUN_ZIP}; refusing to bundle it')
    with zipfile.ZipFile(archive) as bundle:
        return bundle.read('wintun/bin/amd64/wintun.dll'), bundle.read('wintun/LICENSE.txt')


def find_makensis(explicit):
    if explicit:
        return str(explicit)
    if os.environ.get('MAKENSIS'):
        return os.environ['MAKENSIS']
    found = shutil.which('makensis')
    if found:
        return found
    raise SystemExit('makensis (NSIS 3) not found. Install NSIS or pass --makensis /path/to/makensis '
                     '(and --nsisdir if its data lives outside /usr/share/nsis).')


def build(args):
    exe = args.exe.resolve()
    if not exe.is_file():
        raise SystemExit(f'Missing portable EXE: {exe} (run scripts/build.py first)')
    version = app_version()
    version4 = version + ('.0' if version.count('.') == 2 else '')
    instance = adapter_instance_id()
    stop_ps1 = WINDOWS / 'stop-processes.ps1'
    if instance not in stop_ps1.read_text(encoding='utf-8'):
        raise SystemExit('stop-processes.ps1 adapter id is out of sync with internal/winvpn/adapter.go')
    cache = args.cache or (ROOT.parent / 'rocket-downloads')
    wintun, wintun_license = wintun_payload(cache)
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    makensis = find_makensis(args.makensis)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / 'wintun.dll').write_bytes(wintun)
        (folder / 'LICENSE-Wintun.txt').write_bytes(wintun_license)
        env = dict(os.environ)
        nsisdir = args.nsisdir or os.environ.get('NSISDIR')
        if nsisdir:
            env['NSISDIR'] = str(nsisdir)
        cmd = [makensis,
               '-DAPP_VERSION=' + version,
               '-DAPP_VERSION_4=' + version4,
               '-DADAPTER_ID=' + instance,
               '-DSOURCE_EXE=' + str(exe),
               '-DSOURCE_WINTUN=' + str(folder / 'wintun.dll'),
               '-DSOURCE_WINTUN_LICENSE=' + str(folder / 'LICENSE-Wintun.txt'),
               '-DSOURCE_STOP_PS1=' + str(stop_ps1),
               '-DAPP_ICON=' + str(ROOT / 'branding/ragnar-rocket.ico'),
               '-DOUTPUT_EXE=' + str(out),
               str(WINDOWS / 'installer.nsi')]
        subprocess.run(cmd, cwd=WINDOWS, env=env, check=True)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    out.with_suffix('.exe.sha256').write_text(f'{digest}  {out.name}\n', encoding='ascii')
    print(out, out.stat().st_size, 'bytes', digest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, default=ROOT / 'dist/ragnar-rocket-windows-amd64.exe')
    parser.add_argument('--out', type=Path, default=ROOT / 'dist/ragnar-rocket-setup-amd64.exe')
    parser.add_argument('--cache', type=Path, help='directory holding the verified wintun-0.14.1.zip')
    parser.add_argument('--makensis', help='path to makensis (or set MAKENSIS)')
    parser.add_argument('--nsisdir', help='NSIS data directory (or set NSISDIR)')
    build(parser.parse_args())
