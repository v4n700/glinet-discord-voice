"""Stage two signed repository snapshots for the offline ARM64 Plug-ins test."""
import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def prepare_feed(stock, files, add, directory):
    key = (ROOT / 'packaging/discord-voice.pub').read_bytes()
    add('/discord-voice.pub', key, 0o100644)

    def snapshot(label, read):
        prefix = '/feed/' + label + '/'
        index, compressed = read('Packages'), read('Packages.gz')
        if gzip.decompress(compressed) != index or read('discord-voice.pub') != key:
            raise ValueError(f'Inconsistent index or key in {label}')
        if re.findall(rb'^Package: (.+)$', index, re.M) != [b'glinet-discord-voice']:
            raise ValueError(f'Expected a single Discord Voice package in {label}')
        version, = re.findall(rb'^Version: ([0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]*)$', index, re.M)
        name = f'glinet-discord-voice_{version.decode()}_aarch64_cortex-a53.ipk'
        if re.findall(rb'^Filename: (.+)$', index, re.M) != [name.encode()]:
            raise ValueError(f'Unexpected IPK filename in {label}')
        ipk = read(name)
        if re.findall(rb'^SHA256sum: (.+)$', index, re.M) != [hashlib.sha256(ipk).hexdigest().encode()]:
            raise ValueError(f'IPK hash mismatch in {label}')
        add(prefix + name, ipk, 0o100644)
        add(prefix + 'Packages.gz', compressed, 0o100644)
        add(prefix + 'Packages.sig', read('Packages.sig'), 0o100644)
        add('/feed/' + label + '.version', version, 0o100644)

    snapshot('next', lambda name: (directory / name).read_bytes())
    with zipfile.ZipFile(os.environ['VOICE_PREVIOUS_BUNDLE']) as previous:
        snapshot('previous', lambda name: previous.read('discord-voice/' + name))

    # Keep the firmware signature policy and keyring. No external sources in this VM.
    files['/etc/opkg.conf'] = stock.get('/etc/opkg.conf')
    for path in ['/usr/sbin/opkg-key', '/usr/bin/usign', '/bin/uclient-fetch', '/usr/bin/wget',
                 '/etc/opkg/customfeeds.conf', *[p for p in stock.files if p.startswith('/etc/opkg/keys/')]]:
        mode, body = stock.get(path)
        add(path, body, mode)
    add('/etc/opkg/distfeeds.conf', b'', 0o100644)
    add('/etc/config/glconfig', b"config general 'general'\n    list track_ip '127.0.0.1'\n", 0o100644)
    binary = ROOT / 'work/vm/feedserver'
    env = dict(os.environ, GOOS='linux', GOARCH='arm64', CGO_ENABLED='0', GOTOOLCHAIN='local',
               GOWORK='off', GOPROXY='off', GOFLAGS='')
    subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-o', str(binary), './tests/feedserver'],
                   cwd=ROOT, env=env, check=True)
    add('/feedserver', binary.read_bytes())
    add('/feed.sh', (ROOT / 'tests/feed.sh').read_bytes())
