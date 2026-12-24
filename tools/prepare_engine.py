"""Verify the optional ARM64 engine locally, or fetch pinned inputs with --fetch.

No commands, executables, upstream scripts or build systems are run. License
texts are included for inspection. Preparing them does not assemble a complete
corresponding-source distribution for third-party binaries.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import io
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / 'work' / 'engine'
RAW = 'https://raw.githubusercontent.com/'
FLOW = RAW + 'Flowseal/zapret-discord-youtube/7c8937de28e0cf6534e565f2ee3820450018e7f0/'
ZAP = RAW + 'bol-van/zapret2/038c97e5819df10f8e8c22a2f1fffe57f2f7379b/'
RELEASE = 'https://github.com/bol-van/zapret2/releases/download/v1.0.7/zapret2-v1.0.7-openwrt-embedded.tar.gz'
RELEASE_SHA = 'd2799bc8dffc03a21f977d3a0e2d8a8626105db630c03d9b99d5164980d5db16'

# The only release members to read. The two Lua scripts also match Flowseal
# 2.0.0 byte-for-byte after decompression. No init or firewall scripts.
MEMBERS = {
    'binaries/linux-arm64/nfqws2': ('nfqws2', 'ca522241267acc290259bce7ef8c99a2f37c5665d63c9f37226f9d14b9805243'),
    'lua/zapret-lib.lua.gz': ('zapret-lib.lua', '6bf528fef1f0fc3c65e189216fc8a06bb873f6e25d1c29d2bfa4695a09b73440'),
    'lua/zapret-antidpi.lua.gz': ('zapret-antidpi.lua', '6d1fa9168e5de1682fef91fd174f68b58c50f6739ef00f42ca7db2b940b6246d'),
}

# From Flowseal's lua/blobs.lua, limited to Discord and its download host in
# the reviewed general*.bat profiles. No BAT, DNS or IP lists are required.
BLOBS = {
    'ACTIVE_DISCORD': ('ACTIVE_DISCORD_UDP', '2fe18b3bd20807d36704d0b072092ee49ae84edca907a4420ab9a0f0f28fddcf'),
    'quic_google': ('quic_initial_www_google_com', 'f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a'),
    'quic_google2': ('quic_initial_www_google_com_2', '0a396c1cc4114927e543a708cb674cffcf8d88147df5f4871fd7d83d4a3fc1cd'),
    'quic_google3': ('quic_initial_www_google_com_3', '790ebc8b60f2cf0c84ba6ed3c8ab2573353e4771fb44cb43185b7ef9ba372ce8'),
    'quic_rutube': ('quic_initial_rutube_ru', '74b1dfbdec125263c9407436658b0a848b8f0a934b8063d11571a6a2146a4a7b'),
    'stun': ('stun', '9cd5469309780ca56c0bd97266524a48c7ee529d02c3179cfecb20b260a59641'),
    'stun2': ('stun2', 'b7c2497496039c541f7337ac8536813f0a1cf52363ab2faa5213b7816d458813'),
    'tls_4pda': ('tls_clienthello_4pda_to', 'eefeaf09dde8d69b1f176212541f63c68b314a33a335eced99a8a29f17254da8'),
    'tls_google': ('tls_clienthello_www_google_com', '936c2bee4cfb80aa3c426b2dcbcc834b3fbcd1adb17172959dc569c73a14275c'),
    'tls_google2': ('tls_clienthello_www_google_com_2', 'b307219d4729ca5b2a7de8b905fb896356b29d86163dd6eef06a4c0ea269cf55'),
    'tls_google3': ('tls_clienthello_www_google_com_3', '05e92aa4d8648b0a9ed29cbab02cb9ac495cb84c07b321715207c13c80489cbc'),
    'tls_sferum': ('tls_clienthello_www_sferum_ru', 'e6dd8d724eecc6a7340bf64e2ebec81c60bc4e078c6f702b4b6ba9bf184180ad'),
    'tls_sochi_park': ('tls_clienthello_sochi_park', 'ad552922acfe029521da884ea29f4bb28bb6bdcee9b1a70b46adbfd266c11d4d'),
}

# License text references for the static Linux build described by
# zapret2 v1.0.7 .github/workflows/build.yml. The toolchain and zlib were
# floating in that workflow. Pins below identify notice texts, not a rebuild.
LICENSES = {
    'Flowseal': (FLOW + 'LICENSE.txt', 'fe3983a1e91206ad1a530bcfae01fad207020cb61882edd62c1e3cb5f8d5d430'),
    'zapret2': (ZAP + 'docs/LICENSE.txt', 'd089978dd77d53cb6aa5dff51cfdbff617e52dd44af1ac44a6df02c6644f17d5'),
    'LuaJIT': (RAW + 'openresty/luajit2/v2.1-20250826/COPYRIGHT', '36b00e5abea3e5f61725c6d825df14ae77af9fc9b36118d19de46d719d094f91'),
    'musl': (RAW + 'ifduyue/musl/v1.2.5/COPYRIGHT', 'f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af'),
    'zlib': (RAW + 'madler/zlib/v1.4/LICENSE', 'e32ff4e00d9d94930537635291da39e7e612703334bf6fde8c7f1686fe8a45a2'),
    'UPX': (RAW + 'upx/upx/v4.2.4/LICENSE', '905d4a66d5324e154d976bbf88829d4d9263815a2b97cc40954f06d4a23c28eb'),
    'GCC-runtime': (RAW + 'gcc-mirror/gcc/releases/gcc-14.2.0/COPYING.RUNTIME', '9d6b43ce4d8de0c878bf16b54d8e7a10d9bd42b75178153e3af6a815bdc90f74'),
    'GCC-GPL3': (RAW + 'gcc-mirror/gcc/releases/gcc-14.2.0/COPYING3', '8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903'),
}

# Only the leading copyright / permission blocks are included.
HEADERS = {
    'kavl': (ZAP + 'nfq2/kavl.h', 1163, 'd2b10ff69efad23e85a7790022e6fc2ebfba562fb08484c2da62253cfd526c1f'),
    'uthash': (ZAP + 'nfq2/uthash.h', 1144, '4ebfe1afb0c1da9a2b628f6d590b6c61a301c7fadf8ae4107e3c3f5c6c696086'),
    'IETF': (ZAP + 'nfq2/crypto/sha.h', 1788, '5d37e87af2986b16bab9d9aa43a0f8e32ab0c0620bd0686a888a3633edda694b'),
    'AES': (ZAP + 'nfq2/crypto/aes.c', 1088, 'b5aa565c7b8cbcc41b9bc6ccc042e6d6486ed862b783a233e65ff970273e7d46'),
    'GCM': (ZAP + 'nfq2/crypto/gcm.c', 1170, 'c7ae245827c79daa727a6eb4a1b46aae8fda1bb8badf3628136eecc3f46a5708'),
    'BSD-queue': (RAW + 'bminor/glibc/glibc-2.39/misc/sys/queue.h', 1635, 'ffc96beb2e5aaefbb2ebe17e7b01bf8ea95ab8274c692b32bdfb73849b1e103a'),
}

# Archive SHA-256, attribution comment and SHA-256, COPYING. Both GPLv2
# copies are identical and are installed as a single license text.
NETFILTER = {
    'libnetfilter_queue': ('1.0.5', 'f9ff3c11305d6e03d81405957bdc11aea18e0d315c3e3f48da53a24ba251b9f5',
                           'src/libnetfilter_queue.c', 'ec5932b1671adb52d5b59fd3dbbf68b544695ce8bd806a2e79caae3219ed86a9', 'GPL2'),
    'libnfnetlink': ('1.0.2', 'b064c7c3d426efb4786e60a8e6859b82ee2f2c5e49ffeea640cfe4fe33cbc376',
                     'src/libnfnetlink.c', '02655f29ce917abd28a2dd9e4922f74a2d6a83016e99aab0337576df722e7915', 'GPL2'),
    'libmnl': ('1.0.5', '274b9b919ef3152bfb3da3a13c950dd60d6e2bcd54230ffeca298d03b40d0525',
               'src/socket.c', 'd4695e55a431adeac4da681daa185d018cc3381b7e9773911ba389f6d720cd2c', 'LGPL21'),
}
SHA256 = {
    **dict(MEMBERS.values()),
    'quic-upgrade.lua': 'e91df8c8d7b8c66042c7bde083445c5806c7a8f4cdd80c462cccbec431220797',
    **{f'{key}.bin': entry[-1] for key, entry in BLOBS.items()},
    **{f'LICENSE-{key}.txt': entry[-1] for key, entry in (LICENSES | HEADERS).items()},
    **{f'LICENSE-{key}.txt': entry[3] for key, entry in NETFILTER.items()},
    'LICENSE-netfilter-GPL2.txt': '91df39d1816bfb17a4dda2d3d2c83b1f6f2d38d53e53e41e8f97ad5ac46a0cad',
    'LICENSE-netfilter-LGPL21.txt': 'dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551',
}


def checked(name, data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f'SHA-256 mismatch for {name}')
    return data


def bounded(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('oversized engine input')
    return data


def check_folder():
    if ENGINE.resolve() != ENGINE:
        raise ValueError('engine cache must not be a symlink or junction')
    if ENGINE.exists():
        for path in ENGINE.iterdir():
            if path.name not in SHA256 or path.is_symlink() or not path.is_file():
                raise ValueError(f'unexpected engine cache entry: {path.name}')


def verified_files() -> dict[str, bytes]:
    """Return only the checked bytes, without re-opening any file for packaging."""
    check_folder()
    files = {}
    for name in sorted(SHA256):
        with (ENGINE / name).open('rb') as stream:
            files[name] = checked(name, bounded(stream, 512 * 1024), SHA256[name])
    return files


class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != 'https' or url.netloc not in ('release-assets.githubusercontent.com', 'objects.githubusercontent.com'):
            raise ValueError('unexpected engine download redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get(url, limit=96 * 1024):
    with build_opener(ReleaseRedirect).open(url, timeout=40) as stream:
        return bounded(stream, limit)


def members(data, folder, wanted):
    # Never extract paths from an archive. Only read fixed, regular members
    # into memory after the full compressed archive digest has matched.
    found = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:*') as archive:
        for item in archive:
            name = item.name.removeprefix(folder + '/')
            if item.name != folder + '/' + name or name not in wanted:
                continue
            if not item.isfile() or name in found or not 0 < item.size <= 512 * 1024:
                raise ValueError(f'invalid archive member: {name}')
            with archive.extractfile(item) as stream:
                found[name] = bounded(stream, item.size)
    if set(found) != set(wanted):
        raise ValueError('missing archive members')
    return found


def download():
    data = checked('zapret2', get(RELEASE, 4328628), RELEASE_SHA)
    files = {}
    for path, body in members(data, 'zapret2-v1.0.7', MEMBERS).items():
        name, digest = MEMBERS[path]
        if path.endswith('.gz'):
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                body = bounded(stream, 128 * 1024)
        files[name] = checked(name, body, digest)

    def netfilter(key):
        version, digest, path, notice, license_id = NETFILTER[key]
        folder = f'{key}-{version}'
        url = f'https://www.netfilter.org/pub/{key}/{folder}.tar.bz2'
        src = members(checked(key, get(url, 384 * 1024), digest), folder, [path, 'COPYING'])
        header = src[path].split(b'*/', 1)[0] + b'*/\n'
        name = f'LICENSE-netfilter-{license_id}.txt'
        return {f'LICENSE-{key}.txt': checked(key, header, notice),
                name: checked(key, src['COPYING'], SHA256[name])}

    def resource(name):
        if name.endswith('.bin'):
            body = get(FLOW + 'bin/' + BLOBS[name[:-4]][0] + '.bin', 2048)
        elif name == 'quic-upgrade.lua':
            body = get(FLOW + 'lua/quic-upgrade.lua', 2048)
        else:
            key = name[8:-4]
            if key in HEADERS:
                url, length, _ = HEADERS[key]
                body = get(url)[:length]
            else:
                body = get(LICENSES[key][0])
        return name, checked(name, body, SHA256[name])

    with ThreadPoolExecutor(max_workers=4) as pool:
        for group in pool.map(netfilter, NETFILTER):
            files.update(group)
        files.update(pool.map(resource, sorted(SHA256.keys() - files.keys())))
    return files


def prepare():
    check_folder()
    files = download()
    if files.keys() != SHA256.keys():
        raise ValueError('incomplete engine download')
    ENGINE.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=ENGINE) as temp:
        for name, body in files.items():
            (Path(temp) / name).write_bytes(checked(name, body, SHA256[name]))
        for name in files:
            (Path(temp) / name).replace(ENGINE / name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true', help='download and verify the pinned inputs first')
    try:
        if parser.parse_args().fetch:
            prepare()
        verified = verified_files()
    except (OSError, ValueError, tarfile.TarError, EOFError) as error:
        parser.error(str(error))
    print(f'Verified {len(verified)} engine files, nfqws2 SHA-256 {SHA256["nfqws2"]}')
