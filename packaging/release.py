"""Build the public release set from one verified IPK. No credentials or private keys."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile
from build import ARCH, NAME, build
import engine_sources

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'work/release'
OUT.mkdir(exist_ok=True, parents=True)
parser = argparse.ArgumentParser()
parser.add_argument('stage', choices=['prepare', 'zip'])
args = parser.parse_args()
version = (ROOT/'packaging/version').read_text().strip()
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]*', version):
    raise ValueError('Bad package version')
ipk = ROOT/'dist'/f'{NAME}_{version}_{ARCH}.ipk'
tag = 'v' + version
base = 'https://github.com/v4n700/glinet-discord-voice/releases/download/' + tag + '/'
channel = 'gl-mt6000/4.11.5/' + ARCH
source = 'https://raw.githubusercontent.com/v4n700/glinet-discord-voice/refs/heads/opkg/' + channel
digest = lambda b: hashlib.sha256(b).hexdigest()


def output(name, blob):
    if args.stage == 'prepare':
        (OUT / name).write_bytes(blob)
    elif (OUT / name).read_bytes() != blob:
        raise ValueError(f'Content changed since signing: {name}')
    payload[name] = digest(blob)


def metadata(name, obj):
    output(name, (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode())


commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
    raise ValueError('Release needs a clean source checkout')
with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
    if build(version, Path(tmp)).read_bytes() != ipk.read_bytes():
        raise ValueError('IPK is not a reproducible build of this checkout')
payload = {}
output(ipk.name, ipk.read_bytes())
output(ipk.name + '.sha256', ipk.with_suffix('.ipk.sha256').read_bytes())
if ipk.with_suffix('.ipk.sha256').read_text().split() != [payload[ipk.name], ipk.name]:
    raise ValueError('IPK checksum mismatch')
for file in ['packaging/discord-voice.pub', 'tools/install.sh', 'tools/setup.sh', 'docs/INSTALL.md']:
    output(Path(file).name, (ROOT / file).read_bytes().replace(b'\r\n', b'\n'))
with tarfile.open(ipk) as pkg:
    with tarfile.open(fileobj=pkg.extractfile('./control.tar.gz')) as control:
        info = control.extractfile('./control').read().decode()
    with tarfile.open(fileobj=pkg.extractfile('./data.tar.gz')) as data:
        manager = data.extractfile('./usr/libexec/glinet-discord-voice/manager').read()
if 'Version: ' + version + '\n' not in info:
    raise ValueError('IPK version mismatch')
header, description = info.split('Description: ', 1)
index = (header + f'Filename: {ipk.name}\nSize: {ipk.stat().st_size}\nSHA256sum: {payload[ipk.name]}\n'
         + 'Description: ' + description.rstrip() + '\n\n').encode()
output('Packages', index)
output('Packages.gz', gzip.compress(index, mtime=0))
# Keep corresponding upstream sources available next to both public downloads
# without inflating the IPK or requiring storage on the router.
sources = engine_sources.bundle()
sources_name = engine_sources.NAME
metadata('provenance.json', dict(commit=commit, tag=tag, target='GL-MT6000 4.11.5', manager_sha256=digest(manager),
                                 engine_sources={sources_name: digest(sources)}, artifacts=dict(payload)))
metadata('versions.json', dict(feed=source, versions=[dict(version=version, url=base, packages_sha256=payload['Packages'],
                                             provenance_sha256=payload['provenance.json'])]))
output('SHA256SUMS', ''.join(f'{payload[k]}  {k}\n' for k in sorted(payload)).encode())
if args.stage == 'zip':
    subprocess.run(['node', ROOT/'packaging/verify.mjs', OUT, ROOT/'packaging/discord-voice.pub'], check=True)
    path = OUT / f'glinet-discord-voice-{tag}-flint2-4.11.5.zip'
    stage = ROOT/'work/opkg'/tag/channel
    stage.mkdir(exist_ok=True, parents=True)
    signatures = [x + '.sig' for x in ('Packages', 'provenance.json', 'versions.json', 'SHA256SUMS')]
    # Never copy a working directory wholesale into the public feed.
    allowed = sorted([*payload, *signatures])
    if any(entry.name not in [*allowed, sources_name] or not entry.is_file() or entry.is_symlink() for entry in stage.iterdir()):
        raise ValueError('Unexpected files in the channel staging directory')
    with zipfile.ZipFile(path, 'w') as archive:
        for name in allowed:
            data = (OUT / name).read_bytes()
            archive.writestr(zipfile.ZipInfo('discord-voice/' + name), data)
            (stage / name).write_bytes(data)
    for directory in (OUT, ROOT/'dist', stage):
        (directory / sources_name).write_bytes(sources)
    print(sources_name, digest(sources))
    (ROOT/'dist'/path.name).write_bytes(path.read_bytes())
    print(path.name, digest(path.read_bytes()))
    print('Local feed:', stage)
    print('Manage Sources after publishing the opkg branch:', source)
else:
    print('Sign Packages, provenance.json, versions.json and SHA256SUMS with usign before packing.')
