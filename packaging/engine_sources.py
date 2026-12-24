"""Collect pinned upstream source archives alongside the original Linux ARM64 engine."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.prepare_engine import NETFILTER, SHA256, checked, get

NAME = 'nfqws2-v1.0.7-linux-arm64-sources.zip'
CACHE = ROOT / 'work/engine-sources'
source = {
    'zapret2-1.0.7.tar.gz': 'https://codeload.github.com/bol-van/zapret2/tar.gz/038c97e5819df10f8e8c22a2f1fffe57f2f7379b',
    'luajit2-2.1-20250826.tar.gz': 'https://codeload.github.com/openresty/luajit2/tar.gz/refs/tags/v2.1-20250826',
    'zlib-1.4.tar.gz': 'https://codeload.github.com/madler/zlib/tar.gz/refs/tags/v1.4',
    'upx-4.2.4-src.tar.xz': 'https://github.com/upx/upx/releases/download/v4.2.4/upx-4.2.4-src.tar.xz',
    'musl-cross-bcd3603.tar.gz': 'https://codeload.github.com/bol-van/musl-cross/tar.gz/bcd3603b026c7c6d25b022a1c32d26be69673aa6',
    'musl-1.2.5.tar.gz': 'https://sources.buildroot.net/musl/musl-1.2.5.tar.gz'
}
expected = {
    'musl-cross-bcd3603.tar.gz': '31df6b08e478b3818650b7d3d7a2c3b94498df30464210dab4bbfd2a90ad11d5',
    'zapret2-1.0.7.tar.gz': 'f31711fa2dc94135bd295542c8024e5db8f6adf71d4c542f7289f3e04347e29d',
    'luajit2-2.1-20250826.tar.gz': '5a49743ad6ce4b7f19aac71b55a08052c1feb62750f051982082c12bf62f39c0',
    'zlib-1.4.tar.gz': '4331355048e286908260fdbeaa0b8cf75ceaf2907c75855a093a6487c7032aaa',
    'upx-4.2.4-src.tar.xz': '5ed6561607d27fb4ef346fc19f08a93696fa8fa127081e7a7114068306b8e1c4',
    'musl-1.2.5.tar.gz': 'a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4',
}
for key, (ver, digest, *_) in NETFILTER.items():
    name = f'{key}-{ver}.tar.bz2'
    expected[name] = digest
    source[name] = f'https://www.netfilter.org/pub/{key}/{name}'

NOTES = """nfqws2 1.0.7, unmodified Linux ARM64 executable from bol-van/zapret2
https://github.com/bol-van/zapret2/releases/tag/v1.0.7
https://github.com/bol-van/zapret2/actions/runs/41990284876/job/127120625405

The zapret2 archive includes the sources in nfq2/, the Makefiles, Lua
scripts, licenses and the original .github/workflows/build.yml. Follow
build-linux, matrix arch arm64, tool aarch64-unknown-linux-musl. Use
the included source tarballs in place of downloads in the Build step.
The workflow builds static LuaJIT, Netfilter libraries and zlib and
links nfqws2. To relink, replace the desired library sources and repeat
the library and final make steps with the same sysroot and compiler.
The packaging job uses UPX. Source for this tool is included as well.

The original workflow used a rolling musl-cross toolchain. This archive
includes musl 1.2.5, the ARM64 target config and patch from the historical
toolchain sources. An identical compiler build has not been verified.
The build log reports zlib 1.4. No upstream tools are run by the plugin
packager. See each source tree for copyright notices and license terms.
The linked Netfilter libraries include GPLv2 and LGPLv2.1 code.

For the separate plugin manager, Lua selector and packaging scripts see
https://github.com/v4n700/glinet-discord-voice
"""


def fetch(name):
    data = checked(name, get(source[name], 8 * 1024 * 1024), expected[name])
    if (CACHE / name).is_symlink():
        raise ValueError(name)
    (CACHE / name).write_bytes(data)


def bundle():
    if CACHE.is_symlink() or source.keys() != expected.keys():
        raise ValueError('Check engine source cache and manifest')
    files = {}
    for name in sorted(source):
        path = CACHE / name
        if not path.is_file() or path.is_symlink():
            raise ValueError('Run python packaging/engine_sources.py --fetch first')
        files[name] = checked(name, path.read_bytes(), expected[name])
    urls = ''.join(f'{name}  {source[name]}\n' for name in files)
    files['README.txt'] = (NOTES + '\nnfqws2 SHA-256 ' + SHA256['nfqws2'] + '\n\n' + urls).encode()
    files['SHA256SUMS'] = ''.join(f'{hashlib.sha256(b).hexdigest()}  {n}\n' for n, b in files.items()).encode()
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as archive:
        for name, body in files.items():
            archive.writestr(zipfile.ZipInfo('nfqws2-sources/' + name), body)
    return data.getvalue()


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--fetch', action='store_true', help='download the verified source files')
    if cli.parse_args().fetch:
        if CACHE.is_symlink():
            raise ValueError(CACHE)
        CACHE.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(fetch, source))
    print(hashlib.sha256(bundle()).hexdigest(), NAME)
