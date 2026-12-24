"""Deterministic OpenWrt 21.02 tar-based IPK. Python 3.10+ and Go, no feeds."""
import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
NAME = 'glinet-discord-voice'
ARCH = 'aarch64_cortex-a53'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source(name):
    return (ROOT / name).read_bytes().replace(b'\r\n', b'\n')


def archive(entries, dirs=True):
    files = dict(entries)
    if dirs:
        for path in entries:
            for parent in Path(path).parents:
                files[parent.as_posix()] = (b'', 0o755)
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode='w', format=tarfile.GNU_FORMAT) as tar:
        for path in sorted(files):
            data, mode = files[path]
            entry = tarfile.TarInfo('./' + path if path != '.' else './')
            entry.mode = mode
            if path not in entries:
                entry.type = tarfile.DIRTYPE
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return gzip.compress(blob.getvalue(), compresslevel=9, mtime=0)


def build(version, directory):
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]*', version):
        raise ValueError('Use x.y.z-N')
    work = ROOT / 'work'
    work.mkdir(exist_ok=True)
    env = dict(os.environ, GOOS='linux', GOARCH='arm64', GOARM64='v8.0', CGO_ENABLED='0',
               GOTOOLCHAIN='local', GOWORK='off', GOPROXY='off', GOFLAGS='')
    binary = work / 'manager.arm64'
    subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w -buildid=',
                    '-o', str(binary), './service'], cwd=ROOT, env=env, check=True)
    go = Path(subprocess.check_output(['go','env','GOROOT'], env=env, text=True).strip())
    executable = binary.read_bytes()
    if executable[:6] != b'\x7fELF\x02\x01' or executable[18:20] != b'\xb7\x00':
        raise ValueError('Expected ELF64 AArch64')
    rpc, validator, css = (source('oui/' + f) for f in ('rpc.lua', 'validator.lua', 'view.css'))
    obj = NAME + '-' + digest(rpc+b'\0'+validator)[:16]
    view = source('oui/view.js')
    for key, value in [(b'__OBJECT__', obj.encode()),(b'__CSS__', digest(css)[:16].encode())]:
        if view.count(key) != 1:
            raise ValueError('View token missing or duplicated')
        view = view.replace(key, value)
    data = archive({
        'etc/init.d/'+NAME: (source('packaging/init.sh'),0o755),
        'usr/libexec/'+NAME+'/manager': (executable,0o755),
        'usr/share/licenses/'+NAME+'/Go-BSD-3-Clause': ((go/'LICENSE').read_bytes(),0o644),
        'usr/share/oui/menu.d/'+NAME+'.json': (source('oui/menu.json'),0o644),
        'usr/share/gl-validator.d/'+obj+'.lua': (validator,0o644),
        'usr/lib/oui-httpd/rpc/'+obj: (rpc,0o644),
        'www/views/'+NAME+'.css': (css,0o644),
        'www/views/gl-sdk4-ui-'+NAME+'.common.js.gz': (gzip.compress(view,mtime=0),0o644),
    })
    info = f"""Package: {NAME}
Version: {version}
Architecture: {ARCH}
Depends: gl-oui-rpc, ip-full, nftables-nojson, amneziawg-tools, wireguard-tools, rpcd
Section: net
Installed-Size: {len(data)}
Description: Discord Voice routing for GL.iNet Flint 2 firmware 4.11.5
 Recognize IPv4 Discord voice discovery on the main LAN and use an existing VPN.
"""
    hooks = {k: (source('packaging/'+k),0o755) for k in ('preinst','postinst','prerm','postrm')}
    control = archive({'control': (info.encode(),0o644), **hooks})
    ipk = archive({'debian-binary':(b'2.0\n',0o644),'control.tar.gz':(control,0o644),
                   'data.tar.gz':(data,0o644)}, dirs=False)
    directory.mkdir(exist_ok=True,parents=True)
    dest = directory / f'{NAME}_{version}_{ARCH}.ipk'
    dest.write_bytes(ipk)
    dest.with_suffix('.ipk.sha256').write_bytes(f'{digest(ipk)}  {dest.name}\n'.encode())
    print(dest, len(ipk), digest(ipk))
    return dest


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--version', default=(ROOT/'packaging/version').read_text().strip())
    cli.add_argument('--out', type=Path, default=ROOT/'dist')
    args = cli.parse_args()
    build(args.version, args.out)
