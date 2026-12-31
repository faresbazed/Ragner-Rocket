#!/usr/bin/env python3
"""Build the self-contained Ragnar-Rocket APK with the Android SDK and NDK."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

from android_engines import current_dnstt

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'android'
BRIDGE = APP / 'bridge'
TARGETS = {'arm64-v8a': ('arm64', 'aarch64'), 'x86_64': ('amd64', 'x86_64')}


def run(*args, **options):
    subprocess.run(args, check=True, **options)


def compile_app(work, bt, jar, app, assets=None):
    classes = work / 'classes'
    classes.mkdir()
    gen = work / 'gen'
    gen.mkdir()
    apk = work / 'unsigned.apk'
    resources = []
    if (app / 'res').is_dir():
        res = work / 'res.zip'
        run(bt / 'aapt2', 'compile', '--dir', app / 'res', '-o', res)
        resources.append(res)
    run(bt / 'aapt2', 'link', '-I', jar, '--manifest', app / 'AndroidManifest.xml',
        '--java', gen, '-o', apk, *(['-A', assets] if assets else []), *resources)
    run('javac', '-encoding', 'UTF-8', '--release', '8', '-classpath', jar, '-d', classes,
        *sorted((app / 'src').rglob('*.java')), *sorted(gen.rglob('*.java')))
    run(bt / 'd8', '--release', '--min-api', '26', '--lib', jar, '--output', work,
        *sorted(classes.rglob('*.class')))
    with zipfile.ZipFile(apk, 'a', compression=zipfile.ZIP_DEFLATED) as output:
        output.write(work / 'classes.dex', 'classes.dex')
    return apk


def sign(work, bt, apk, out, keystore, password):
    aligned = work / 'aligned.apk'
    run(bt / 'zipalign', '-f', '4', apk, aligned)
    run(bt / 'apksigner', 'sign', '--ks', keystore, '--ks-pass', 'file:' + str(password),
        '--v4-signing-enabled', 'false', '--out', out, aligned)
    run(bt / 'apksigner', 'verify', '--verbose', '--print-certs', out)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    out.with_suffix('.apk.sha256').write_text(f'{digest}  {out.name}\n')
    print(out, digest, flush=True)


def bridge_env(ndk, abi):
    arch, triple = TARGETS[abi]
    cc = ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin' / (triple + '-linux-android26-clang')
    return dict(os.environ, CGO_ENABLED='1', GOOS='android', GOARCH=arch, CC=str(cc))


def build_bridge(ndk, abi, dest):
    print('Building VPN bridge for', abi, flush=True)
    run('go', 'build', '-mod=readonly', '-trimpath', '-buildmode=c-shared', '-ldflags=-s -w',
        '-o', dest, '.', env=bridge_env(ndk, abi), cwd=BRIDGE)


def notices(dest, ndk):
    for item in (ROOT / 'branding').glob('*-LICENSE.txt'):
        shutil.copy(item, dest)
    env = bridge_env(ndk, 'arm64-v8a')
    modules = subprocess.check_output(['go', 'list', '-mod=readonly', '-deps', '-f',
        '{{if .Module}}{{.Module.Path}} {{.Module.Dir}}{{end}}', '.'], cwd=BRIDGE, env=env, text=True)
    for line in sorted(set(modules.splitlines())):
        if not line.strip() or line.startswith('github.com/faresbazed/Ragner-Rocket'):
            continue
        mod, folder = line.split(' ', 1)
        for name in ['LICENSE', 'LICENSE.txt', 'NOTICE']:
            source = Path(folder) / name
            if source.is_file():
                shutil.copy(source, dest / (mod.replace('/', '-') + '-' + name))
    goroot = subprocess.check_output(['go', 'env', 'GOROOT'], cwd=BRIDGE, text=True).strip()
    shutil.copy(Path(goroot) / 'LICENSE', dest / 'go-LICENSE')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ['bt', 'jar', 'ndk', 'engines', 'keystore', 'password']:
        parser.add_argument('--' + arg, type=lambda p: Path(p).resolve(), required=True)
    args = parser.parse_args()
    out = ROOT / 'dist' / 'ragnar-rocket-android.apk'
    out.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        # CI only stages the pinned Xray and Slipstream binaries. Build the
        # matching DNS client in scratch space when the staged one is stale.
        dns_engines = args.engines
        if any(not current_dnstt(args.engines / abi / 'libdnstt.so') for abi in TARGETS):
            dns_engines = work / 'dns-engines'
            run(sys.executable, ROOT / 'scripts/android_engines.py', '--dnstt-only',
                '--ndk', args.ndk, '--out', dns_engines)
        assets = work / 'assets'
        shutil.copytree(ROOT / 'internal/desktop/ui', assets / 'ui')
        shutil.copytree(args.engines / 'notices', assets / 'notices')
        if dns_engines != args.engines:
            shutil.copytree(dns_engines / 'notices', assets / 'notices', dirs_exist_ok=True)
        notices(assets / 'notices', args.ndk)
        apk = compile_app(work, args.bt, args.jar, APP, assets)
        with zipfile.ZipFile(apk, 'a', compression=zipfile.ZIP_DEFLATED) as output:
            for abi in TARGETS:
                path = work / abi
                path.mkdir()
                build_bridge(args.ndk, abi, path / 'librocket.so')
                for lib in ('rocket', 'xray', 'dnstt', 'slipstream'):
                    name = 'lib' + lib + '.so'
                    engines = dns_engines if lib == 'dnstt' else args.engines
                    src = (path if lib == 'rocket' else engines / abi) / name
                    output.write(src, 'lib/' + abi + '/' + name)
        sign(work, args.bt, apk, out, args.keystore, args.password)


if __name__ == '__main__':
    main()
