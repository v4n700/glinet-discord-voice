"""Build the public release set from one verified IPK. No credentials or private keys."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'work/release'
OUT.mkdir(exist_ok=True, parents=True)
parser = argparse.ArgumentParser()
parser.add_argument('stage', choices=['prepare', 'zip'])
args = parser.parse_args()
ipk, = (ROOT / 'dist').glob('*.ipk')
version = re.fullmatch(r'glinet-discord-voice_([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)_aarch64_cortex-a53.ipk', ipk.name)[1]
tag = 'v' + version
base = 'https://github.com/v4n700/glinet-discord-voice/releases/download/' + tag + '/'
digest = lambda b: hashlib.sha256(b).hexdigest()


def output(name, blob):
    if args.stage == 'prepare':
        (OUT / name).write_bytes(blob)
    elif (OUT / name).read_bytes() != blob:
        raise ValueError(f'Content changed since signing: {name}')
    payload[name] = digest(blob)


def metadata(name, obj):
    output(name, (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode())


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
commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
    raise ValueError('Release needs a clean source checkout')
metadata('provenance.json', dict(commit=commit, tag=tag, target='GL-MT6000 4.11.5', manager_sha256=digest(manager),
                                 artifacts=dict(payload)))
metadata('versions.json', dict(versions=[dict(version=version, url=base, packages_sha256=payload['Packages'],
                                             provenance_sha256=payload['provenance.json'])]))
output('SHA256SUMS', ''.join(f'{payload[k]}  {k}\n' for k in sorted(payload)).encode())
if args.stage == 'zip':
    path = OUT / f'glinet-discord-voice-{tag}-flint2-4.11.5.zip'
    signatures = [x + '.sig' for x in ('Packages', 'provenance.json', 'versions.json', 'SHA256SUMS')]
    with zipfile.ZipFile(path, 'w') as archive:
        for name in sorted([*payload, *signatures]):
            archive.writestr(zipfile.ZipInfo('discord-voice/' + name), (OUT / name).read_bytes())
    print(path.name, digest(path.read_bytes()))
else:
    print('Sign Packages, provenance.json, versions.json and SHA256SUMS with usign before packing.')
