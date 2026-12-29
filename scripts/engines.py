#!/usr/bin/env python3
"""Build the flat, reproducible Windows amd64 engine archive for go:embed."""

import argparse
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import zipfile

from dnstt_patch import apply as patch_dnstt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'internal/desktop/bundle/engines.zip'
GH = 'https://github.com/'
RAW = 'https://raw.githubusercontent.com/'

# URL, local cache filename, SHA-256, source archive member -> installed filename.
# None as a member means use the downloaded file verbatim.
INPUTS = [
    (GH + 'XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip',
     'Xray-windows-64.zip', '911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d',
     {'xray.exe': 'xray.exe', 'LICENSE': 'LICENSE-Xray.txt'}),
    (RAW + 'net2share/dnstt/v1.20260501.0/COPYING', 'dnstt-COPYING',
     'a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499',
     {None: 'LICENSE-dnstt.txt'}),
    (GH + 'Mygod/slipstream-rust/releases/download/v0.1.1/slipstream-windows-x86_64.zip',
     'slipstream-windows-x86_64.zip', '7efc45bafab08aebacba10aa19562793de29dcd67e89f75ce8a3942b8da1e59e',
     {'slipstream-client.exe': 'slipstream-client.exe'}),
    (RAW + 'Mygod/slipstream-rust/v0.1.1/LICENSE', 'slipstream-rust-LICENSE',
     '558a83887803eac21f9bb362a05751bf1c0a01d26dd4bb2556b09d9463b9edf1',
     {None: 'LICENSE-slipstream.txt'}),
    (GH + 'SagerNet/sing-box/releases/download/v1.12.14/sing-box-1.12.14-windows-amd64.zip',
     'sing-box-1.12.14-windows-amd64.zip', 'aa57fe949c34bcb8f48cc9335e9af0f0f78c94e5bbe542ee00a26c7e3a3d7cd1',
     {'sing-box-1.12.14-windows-amd64/sing-box.exe': 'sing-box.exe',
      'sing-box-1.12.14-windows-amd64/LICENSE': 'LICENSE-sing-box.txt'}),
    ('https://www.wintun.net/builds/wintun-0.14.1.zip', 'wintun-0.14.1.zip',
     '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51',
     {'wintun/LICENSE.txt': 'LICENSE-Wintun.txt'}),
    ('https://raw.githubusercontent.com/coreutils/coreutils/master/COPYING', 'vpn-gpl-3.0.txt',
     '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986',
     {None: 'GPL-3.0.txt'}),
]

# dnstt-client is built from the pinned source with the Ragnar Turbo client
# patch (scripts/dnstt_patch.py): adaptive KCP window up to 512 packets, the
# panel server's no-delay/ACK settings and larger smux buffers.
DNSTT_SOURCE_URL = 'https://codeload.github.com/net2share/dnstt/tar.gz/refs/tags/v1.20260501.0'
DNSTT_SOURCE_SHA = '47be954e5310ef4b74314da052c45f2b5957d4229102afd6e3e75df06e7d7fe5'


def patched_dnstt(cache):
    raw = verified(DNSTT_SOURCE_URL, cache / 'dnstt-source.tar.gz', DNSTT_SOURCE_SHA)
    output = cache / 'dnstt-client-turbo-windows-amd64.exe'
    with tempfile.TemporaryDirectory(dir=cache.parent) as tmp:
        source = Path(tmp) / 'dnstt'
        source.mkdir()
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
            archive.extractall(source, filter='data')
        tree = next(source.iterdir())
        patch_dnstt(tree)
        env = dict(os.environ, GOOS='windows', GOARCH='amd64', CGO_ENABLED='0', GOWORK='off')
        subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w',
                        '-o', str(output), './dnstt-client'], cwd=tree, env=env, check=True)
    data = output.read_bytes()
    if not data.startswith(b'MZ'):
        raise SystemExit('Invalid executable: dnstt-client.exe')
    return data


def verified(url, cache_path, expected):
    cached = cache_path.exists()
    if cached:
        raw = cache_path.read_bytes()
    else:
        print('Downloading', cache_path.name, flush=True)
        raw = None
        for attempt in range(1, 5):
            try:
                with urllib.request.urlopen(url, timeout=60) as r:
                    raw = r.read(64 * 1024 * 1024)
                break
            except Exception as error:  # transient GitHub 5xx / rate limits on shared runners
                if attempt == 4:
                    raise SystemExit(f'Download failed for {cache_path.name}: {error}')
                wait = 3 * attempt
                print(f'Retry {attempt} for {cache_path.name} in {wait}s: {error}', flush=True)
                time.sleep(wait)
    if hashlib.sha256(raw).hexdigest() != expected:
        raise SystemExit(f'Invalid SHA-256 for {cache_path.name}; refusing to bundle it')
    if not cached:
        cache_path.write_bytes(raw)
    return raw


def package(cache):
    cache.mkdir(parents=True, exist_ok=True)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT.parent) as temp:
        archive = Path(temp) / OUT.name
        with zipfile.ZipFile(archive, 'w') as bundle:
            def add(name, data):
                if name.endswith('.exe') and not data.startswith(b'MZ'):
                    raise SystemExit(f'Invalid executable: {name}')
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100600 << 16
                bundle.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)

            for url, filename, digest, targets in INPUTS:
                raw = verified(url, cache / filename, digest)
                if None in targets:
                    add(targets[None], raw)
                else:
                    with zipfile.ZipFile(io.BytesIO(raw)) as source:
                        for member, target in targets.items():
                            add(target, source.read(member))
            add('dnstt-client.exe', patched_dnstt(cache))
            add('LICENSE-quic-go.txt', (ROOT / 'scripts/dnstt/LICENSE-quic-go.txt').read_bytes())
            add('ENGINE-SOURCES.txt', (ROOT / 'docs/engines.md').read_text(encoding='utf-8').encode())
        archive.replace(OUT)
    print('Created', OUT, OUT.stat().st_size, 'bytes')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, help='reuse downloads (always rechecked)')
    args = parser.parse_args()
    if args.cache:
        package(args.cache)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            package(Path(tmp))
