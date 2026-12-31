#!/usr/bin/env python3
"""Stage the three Android PIE command-line engines as package-manager-installed binaries.

Linux x86_64 host: Python 3.12+, Go 1.26, NDK r28c, GNU make, Perl, CMake 3.31,
Git and Rust stable with aarch64-linux-android and x86_64-linux-android std.
Pass --out DIR and set ANDROID_NDK_HOME. Only the ABI directories belong in
lib/ in the APK; package notices/ under assets/.
"""

import argparse
import hashlib
import io
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zipfile

from dnstt_patch import apply as patch_dnstt
from engines import verified

# Go arch, Rust arch, ELF e_machine, official Android Xray release digest.
TARGETS = {
    'arm64-v8a': ('arm64', 'aarch64', 183, 'ba5dd0993cb79f43f061cdc786d1b01bd7476782696d787b4e43388daf129373'),
    'x86_64': ('amd64', 'x86_64', 62, 'f64de50be70dbb916ffc1f780e1e69f633026be41939856c6e06039c8bc1d9c3'),
}
XRAY_URL = 'https://github.com/XTLS/Xray-core/releases/download/v26.12.22/'
DNSTT_URL = 'https://codeload.github.com/net2share/dnstt/tar.gz/refs/tags/v1.20260501.0'
SLIP_URL = 'https://codeload.github.com/Mygod/slipstream-rust/tar.gz/refs/tags/v0.1.1'
PICO_URL = 'https://codeload.github.com/Mygod/slipstream-picoquic/tar.gz/d4a865c54929cfeb2a61902a0340b8758ad5492e'
TLS_URL = 'https://codeload.github.com/h2o/picotls/tar.gz/5a4461d8a3948d9d26bf861e7d90cb80d8093515'
TEST_URL = 'https://codeload.github.com/h2o/picotest/tar.gz/a99858e0c33b97b24cd09ceae729f2be33ec01e1'


def dnstt_stamp(binary):
    # Bind each staged ABI to its exact binary, pinned source, build recipe,
    # patch and templates. A flag name alone cannot identify a behavior fix.
    script = Path(__file__)
    digest = hashlib.sha256(binary.parent.name.encode())
    for item in [script, script.with_name('dnstt_patch.py'), *sorted(script.with_name('dnstt').iterdir()), binary]:
        if item.is_file():
            digest.update(item.name.encode() + b'\0')
            digest.update(hashlib.sha256(item.read_bytes()).digest())
    return digest.hexdigest()


def current_dnstt(binary):
    stamp = binary.with_suffix('.sha256')
    return binary.is_file() and stamp.is_file() and stamp.read_bytes() == dnstt_stamp(binary).encode()


def extract(cache, directory, url, digest):
    raw = verified(url, cache / (digest + '.tar.gz'), digest)
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as source:
        source.extractall(directory, filter='data')
    return next(directory.iterdir())


def stage(path, data, machine):
    # Reject desktop binaries, non-PIE, wrong ABI and 4 KiB-only load segments.
    if (data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<HH', data, 16) != (3, machine)
            or b'/system/bin/linker64\0' not in data):
        raise SystemExit(f'Expected Android 64-bit PIE: {path.name}')
    offset, = struct.unpack_from('<Q', data, 32)
    size, count = struct.unpack_from('<HH', data, 54)
    for i in range(count):
        kind, _, start, addr, _, _, _, alignment = struct.unpack_from('<II6Q', data, offset + i * size)
        if kind == 1 and (alignment < 16384 or (addr - start) % 16384):
            raise SystemExit(f'Expected 16 KiB page support: {path.name}')
    path.write_bytes(data)
    path.chmod(0o755)
    print(f'Staged {path} ({len(data)} bytes)', flush=True)


def build(args, work):
    tools = args.ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin'
    args.cache.mkdir(parents=True, exist_ok=True)
    notices = args.out / 'notices'
    notices.mkdir(parents=True, exist_ok=True)
    dnstt = extract(args.cache, work / 'dnstt', DNSTT_URL,
                    '47be954e5310ef4b74314da052c45f2b5957d4229102afd6e3e75df06e7d7fe5')
    patch_dnstt(dnstt)
    # CI reuses the published Xray and Slipstream engines, but the DNS
    # client must always match the flags supported by this checkout.
    for abi in args.abis:
        goarch, arch, machine, _ = TARGETS[abi]
        dest = args.out / abi
        dest.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, CC=str(tools / (arch + '-linux-android26-clang')),
                   AR=str(tools / 'llvm-ar'), PATH=str(tools) + os.pathsep + os.environ['PATH'])
        subprocess.run(['go', 'build', '-mod=readonly', '-trimpath', '-buildvcs=false', '-buildmode=pie',
                        '-ldflags=-s -w -extldflags=-Wl,-z,max-page-size=16384',
                        '-o', work / 'dnstt-client', './dnstt-client'], cwd=dnstt, check=True,
                       env={**env, 'GOOS': 'android', 'GOARCH': goarch, 'CGO_ENABLED': '1',
                            'GOTOOLCHAIN': 'go1.26.0'})
        binary = dest / 'libdnstt.so'
        stage(binary, (work / 'dnstt-client').read_bytes(), machine)
        binary.with_suffix('.sha256').write_text(dnstt_stamp(binary))
    shutil.copyfile(dnstt / 'COPYING', notices / 'LICENSE-dnstt.txt')
    shutil.copyfile(Path(__file__).with_name('dnstt') / 'LICENSE-quic-go.txt', notices / 'LICENSE-quic-go.txt')
    if args.dnstt_only:
        return
    slip = extract(args.cache, work / 'slip', SLIP_URL,
                   '9a492520a60eec6dcefd9da1c0e1409334fdf63e58132c5f8ef4b7da736a15d1')
    pico = extract(args.cache, work / 'pico', PICO_URL,
                   'ac3eff6bdb7e55d8fbfa5dc6c50ae1e5c587599c8d2af636b8e125a054ed0479')
    tls = extract(args.cache, work / 'tls', TLS_URL,
                  '020a16e58e3a818df8607746d5db7319fdfdc2a285be7e4ce4d953b514e210fb')
    test = extract(args.cache, work / 'picotest', TEST_URL,
                   'f3c42d988c8cd1af24dee2e66ce832f3e257bb7766e34167499954c1604c82c0')
    shutil.copytree(test, tls / 'deps/picotest', dirs_exist_ok=True)
    # CMake's Android toolchain otherwise searches only the NDK sysroot, not
    # Cargo's vendored OpenSSL. Use the pinned picotls archive instead of Git.
    wrapper = slip / 'scripts/build_picoquic.sh'
    wrapper.write_text(wrapper.read_text().replace('CMAKE_ARGS=(', '''CMAKE_ARGS=(
  "-DOPENSSL_CRYPTO_LIBRARY=${OPENSSL_ROOT_DIR}/lib/libcrypto.a"
  "-DOPENSSL_SSL_LIBRARY=${OPENSSL_ROOT_DIR}/lib/libssl.a"
  "-DFETCHCONTENT_SOURCE_DIR_PICOTLS=${PICOTLS_SRC}"''', 1))
    shutil.copyfile(slip / 'LICENSE', notices / 'LICENSE-slipstream.txt')
    shutil.copyfile(pico / 'LICENSE', notices / 'LICENSE-picoquic.txt')
    (notices / 'LICENSE-OpenSSL.txt').write_bytes(verified(
        'https://raw.githubusercontent.com/openssl/openssl/openssl-3.6.2/LICENSE.txt',
        args.cache / 'openssl-3.6.2-LICENSE', '7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a'))
    (notices / 'ENGINE-SOURCES.txt').write_text(
        'Android Xray-core v26.12.22 (MPL 2.0): https://github.com/XTLS/Xray-core/tree/v26.12.22\n'
        f'DNSTT (CC0): {DNSTT_URL} + Ragnar Turbo client patch (scripts/dnstt_patch.py)\nSlipstream (Apache 2.0): {SLIP_URL}\n'
        f'picoquic: {PICO_URL}\npicotls: {TLS_URL}\npicotest: {TEST_URL}\n'
        'OpenSSL (Apache 2.0): https://github.com/openssl/openssl/tree/openssl-3.6.2\n'
        'Build: scripts/android_engines.py sets CMake paths for Android static OpenSSL and picotls.\n')
    for abi in args.abis:
        goarch, arch, machine, digest = TARGETS[abi]
        dest = args.out / abi
        dest.mkdir(parents=True, exist_ok=True)
        file = f'Xray-android-{"amd64" if abi == "x86_64" else abi}.zip'
        with zipfile.ZipFile(io.BytesIO(verified(XRAY_URL + file, args.cache / file, digest))) as xray:
            stage(dest / 'libxray.so', xray.read('xray'), machine)
            (notices / 'LICENSE-Xray.txt').write_bytes(xray.read('LICENSE'))
        target = arch + '-linux-android'
        cc = str(tools / (target + '26-clang'))
        ar = str(tools / 'llvm-ar')
        env = {**os.environ, 'CC': cc, 'AR': ar, 'PATH': str(tools) + os.pathsep + os.environ['PATH']}
        pico_build = work / ('picoquic-' + abi)
        cargo_var = 'CARGO_TARGET_' + target.upper().replace('-', '_')
        env.update({cargo_var + '_LINKER': cc, cargo_var + '_RUSTFLAGS': '-C link-arg=-Wl,-z,max-page-size=16384',
                    'ANDROID_NDK_HOME': str(args.ndk), 'ANDROID_ABI': abi, 'ANDROID_PLATFORM': 'android-26',
                    'PICOTLS_SRC': str(tls), 'PICOTLS_INCLUDE_DIR': str(tls / 'include'),
                    'PICOQUIC_DIR': str(pico), 'PICOQUIC_BUILD_DIR': str(pico_build),
                    'CMAKE_BUILD_PARALLEL_LEVEL': str(args.jobs), 'CARGO_TARGET_DIR': str(work / 'target')})
        subprocess.run(['cargo', 'build', '--locked', '--release', '-j', str(args.jobs), '--target', target,
                        '-p', 'slipstream-client', '--features', 'openssl-vendored,picoquic-minimal-build'],
                       env=env, cwd=slip, check=True)
        stage(dest / 'libslipstream.so', (work / 'target' / target / 'release/slipstream-client').read_bytes(), machine)
    (notices / 'LICENSE-picotls.txt').write_text((tls / 'include/picotls.h').read_text().split('*/', 1)[0] + '*/\n')
    shutil.copyfile(tls / 'deps/cifra/COPYING', notices / 'LICENSE-cifra.txt')
    shutil.copyfile(tls / 'deps/micro-ecc/LICENSE.txt', notices / 'LICENSE-micro-ecc.txt')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dnstt-only', action='store_true', help='Rebuild only the DNS engine in a staged tree')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--ndk', type=Path, default=os.environ.get('ANDROID_NDK_HOME'))
    parser.add_argument('--cache', type=Path)
    parser.add_argument('--abis', nargs='+', choices=TARGETS, default=list(TARGETS))
    parser.add_argument('--jobs', type=int, default=min(4, os.cpu_count() or 1))
    args = parser.parse_args()
    if not args.ndk:
        parser.error('Specify --ndk or ANDROID_NDK_HOME')
    args.ndk = args.ndk.resolve()
    with tempfile.TemporaryDirectory(prefix='rocket-engines-') as tmp:
        args.cache = args.cache or Path(tmp) / 'cache'
        build(args, Path(tmp))
