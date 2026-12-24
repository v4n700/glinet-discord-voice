"""Fetch only pinned public lab inputs, or recheck the local cache offline."""
import argparse
import hashlib
from pathlib import Path
from urllib.request import urlopen
from firmware import WORK, SHA

FW = 'https://fw.gl-inet.com/firmware/mt6000/release/mt6000-4.11.5_release1-1229-1216-1797424394.bin'
BASE = 'https://downloads.openwrt.org/releases/21.02.7/targets/armvirt/64/'


def modules():
    for line in Path(__file__).with_name('armvirt.sha256').read_text().splitlines():
        checksum, name = line.split(' *')
        yield WORK/'vm'/Path(name).name, BASE+name, checksum


def verify(file, url, expected, offline=True):
    if not file.exists() and not offline:
        file.parent.mkdir(parents=True, exist_ok=True)
        with urlopen(url, timeout=120) as conn:
            data = conn.read()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f'Unexpected SHA-256 for {url}')
        file.write_bytes(data)
    if hashlib.sha256(file.read_bytes()).hexdigest() != expected:
        raise ValueError(f'Bad cache entry {file}')
    return file


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--ui-only', action='store_true')
    opts = parser.parse_args()
    print(verify(WORK/'mt6000.bin', FW, SHA, opts.offline))
    if not opts.ui_only:
        for module in modules():
            print(verify(*module, offline=opts.offline))
