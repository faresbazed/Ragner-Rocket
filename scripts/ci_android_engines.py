#!/usr/bin/env python3
"""Stage the pinned Android engine binaries for the CI build check.

The Android Xray, DNSTT and Slipstream binaries are built once from the
pinned sources in scripts/android_engines.py and reused byte-for-byte across
releases. CI does not rebuild Rust/CMake engines on every push; instead it
extracts the exact pinned copies (verified by SHA-256) plus their license
notices from a published release APK and hands them to scripts/android.py,
which then compiles the Java app and the Go bridge and assembles a
debug-signed APK.

Usage: ci_android_engines.py PUBLISHED.apk OUT_DIR
"""
import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

# APK member -> SHA-256. These are the v0.4.6-0.5.2 engine binaries.
PINNED = {
    'lib/arm64-v8a/libxray.so': 'd52e809bb9371a3a98902352c46f39f8d13fd13a1610bf583633da4cc044a523',
    'lib/arm64-v8a/libdnstt.so': '4f106c2b10225074b03dceecfd4d09fe0bb30458a2db00bba8a1c5695efb013b',
    'lib/arm64-v8a/libslipstream.so': 'a0f5ac327f605ef6514848a8e3518f7f87f7e730e27f2c6d1bea91cf826a6f1e',
    'lib/x86_64/libxray.so': '34c7aec256ba06c36b93e8fe7e251acf2da7de95ffdeb7f04bb2683bad1e6a88',
    'lib/x86_64/libdnstt.so': 'dbd0b6a11d363dbab38b7f47d29d6bb5150406b8fa138582082417b7d665e2cd',
    'lib/x86_64/libslipstream.so': '76494d00b0aee2189bb3beee1b0ecc7e4906bd3cd09ae572cecf843ba230c2da',
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()

    out = args.out.resolve()
    with zipfile.ZipFile(args.apk) as apk:
        names = set(apk.namelist())
        for member, digest in PINNED.items():
            if member not in names:
                sys.exit(f'{args.apk} is missing {member}')
            data = apk.read(member)
            actual = hashlib.sha256(data).hexdigest()
            if actual != digest:
                sys.exit(f'Unexpected engine binary in {args.apk}: {member} is {actual}, expected {digest}')
            abi, filename = member.split('/')[1:3]
            target = out / abi / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(0o755)
            print('staged', target.relative_to(out), len(data), 'bytes', flush=True)
        notices = out / 'notices'
        notices.mkdir(parents=True, exist_ok=True)
        count = 0
        for member in sorted(names):
            if not member.startswith('assets/notices/') or member.endswith('/'):
                continue
            data = apk.read(member)
            (notices / Path(member).name).write_bytes(data)
            count += 1
        print('staged', count, 'notice files', flush=True)


if __name__ == '__main__':
    main()
