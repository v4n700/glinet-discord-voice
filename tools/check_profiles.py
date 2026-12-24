"""Compare Flowseal's Discord IP Discovery profiles. Never run or install them."""
import argparse
import base64
import hashlib
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / 'service'
REPO = 'Flowseal/zapret-discord-youtube'
API = f'https://api.github.com/repos/{REPO}'
BINS = {
    'ACTIVE_DISCORD': 'ACTIVE_DISCORD_UDP.bin',
    'quic_google2': 'quic_initial_www_google_com_2.bin',
    'quic_google3': 'quic_initial_www_google_com_3.bin',
    'stun': 'stun.bin',
}
LUA = 'lua/blobs.lua'
BAT = re.compile(r'general(?: \(([A-Z0-9][A-Z0-9 _-]{0,62})\))?\.bat')
STEP = re.compile(r'--lua-desync=fake:blob=(\w+)(?::repeats=([1-9]|10))?', re.ASCII)
VOICE = '--name="Discord Voice"'
DISCOVERY = '--payload=discord_ip_discovery'
LIMIT = 64 * 1024


def parse(text):
    """Recognize only the upstream line-oriented grammar, never shell syntax."""
    parts = re.split(r'(?m)^[ \t]*--new(?:[ \t]+\^)?[ \t]*$', text.replace('\r\n', '\n'))
    sections = [p for p in parts[:-1] if VOICE in p]
    if len(sections) != 1 or text.count(VOICE) != 1:
        raise ValueError('missing, duplicate or incomplete Discord Voice section')
    lines = [line.strip() for line in sections[0].splitlines() if line.strip()]
    if any(not line.endswith(' ^') for line in lines):
        raise ValueError('unsupported batch syntax')
    args = [line[:-2].rstrip() for line in lines]
    if (len(args) < 5 or args[:2] != [VOICE, '--filter-udp=19294-19344,50000-50100']
            or args[2] not in ('--filter-l7=discord,stun', '--filter-l7=discord')
            or args[3] not in (DISCOVERY, DISCOVERY + ',stun')):
        raise ValueError('unsupported filters or payload')
    steps = []
    stun_only = False
    for arg in args[4:]:
        if arg == '--payload=stun' and args[3] == DISCOVERY and steps and not stun_only:
            stun_only = True
            continue
        match = STEP.fullmatch(arg)
        if not match or match[1] not in BINS:
            raise ValueError('unknown action, argument or blob')
        # A separate STUN branch is validated but never copied into Discovery.
        if not stun_only:
            steps.append((match[1], int(match[2] or 1)))
    if not steps or sum(n for _, n in steps) > 10 or args[-1] == '--payload=stun':
        raise ValueError('empty branch or more than 10 datagrams')
    return tuple(steps)


def bindings(text):
    tables = re.findall(r'(?ms)^local blobs\s*=\s*\{(.*?)^\}', text)
    if len(tables) != 1:
        raise ValueError('unexpected lua/blobs.lua table')
    names = {}
    for line in tables[0].strip().splitlines():
        match = re.fullmatch(r'(\w+)\s*=\s*"([\w.-]+\.bin)",?', line.strip(), re.ASCII)
        if not match or match[1] in names:
            raise ValueError('ambiguous lua/blobs.lua entry')
        names[match[1]] = match[2]
    return names


def limited(stream, limit=LIMIT):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('input too large')
    return data


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('unexpected HTTP redirect')


def get(url, limit=LIMIT):
    with build_opener(NoRedirect).open(url, timeout=15) as stream:
        return limited(stream, limit)


def paths(names):
    batches = sorted(n for n in names if n.startswith('general') and n.endswith('.bat') and '/' not in n)
    if not 1 <= len(batches) <= 64 or len(set(batches)) != len(batches):
        raise ValueError('unexpected number of general*.bat files')
    if any(not BAT.fullmatch(n) for n in batches) or 'general (GENERAL).bat' in batches:
        raise ValueError('unsupported or ambiguous batch filename')
    return [*batches, LUA, *('bin/' + name for name in BINS.values())]


def download(ref):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,79}', ref):
        raise ValueError('expected a tag, main or commit')
    commit = json.loads(get(f'{API}/commits?sha={ref}&per_page=1'))[0]['sha']
    if not re.fullmatch('[a-f0-9]{40}', commit):
        raise ValueError('invalid GitHub commit')
    tree = json.loads(get(f'{API}/git/trees/{commit}?recursive=1', 2 << 20))
    if tree['truncated']:
        raise ValueError('incomplete GitHub tree')
    entries = {item['path']: item for item in tree['tree']}
    selected = paths(entries)

    def fetch(path):
        entry = entries[path]
        if entry['mode'] not in ('100644', '100755') or not 0 < entry['size'] <= LIMIT:
            raise ValueError(f'not a small ordinary file: {path}')
        data = get(f'https://raw.githubusercontent.com/{REPO}/{commit}/{quote(path)}')
        if len(data) != entry['size']:
            raise ValueError(f'incomplete download: {path}')
        return data

    with ThreadPoolExecutor(max_workers=4) as pool:
        files = dict(zip(selected, pool.map(fetch, selected)))
    # Keep upstream scripts as inert data, never as executable files.
    folder = ROOT / 'work' / 'upstream' / commit
    folder.mkdir(parents=True, exist_ok=True)
    snapshot = {name: base64.b64encode(data).decode('ascii') for name, data in files.items()}
    with TemporaryDirectory(dir=folder) as temp:
        output = Path(temp) / 'snapshot.json'
        output.write_text(json.dumps(snapshot), encoding='ascii')
        output.replace(folder / 'snapshot.json')
    print(f'{REPO} {ref} -> {commit}\nSnapshot: {folder}', file=sys.stderr)
    return files


def offline(folder):
    snapshot = folder / 'snapshot.json'
    if snapshot.is_file():
        with snapshot.open('rb') as stream:
            encoded = json.loads(limited(stream, 6 << 20))
        if not isinstance(encoded, dict):
            raise ValueError('invalid snapshot')
        return {name: base64.b64decode(encoded[name], validate=True) for name in paths(encoded)}
    files = {}
    for name in paths(p.name for p in folder.iterdir()):
        file = folder / name
        if not file.resolve().is_relative_to(folder.resolve()):
            raise ValueError('file outside supplied snapshot')
        with file.open('rb') as stream:
            files[name] = limited(stream)
    return files


def compare(files, propose=False):
    def report(*args):
        print(*args, file=sys.stderr)

    if any(len(data) > LIMIT for data in files.values()):
        raise ValueError('oversized snapshot entry')
    local = json.loads((SERVICE / 'profiles.json').read_text(encoding='utf-8'))
    priority = {item['name']: i for i, item in enumerate(local)}
    names = bindings(files[LUA].decode('utf-8-sig'))
    safe = True
    for key, filename in BINS.items():
        binary = files['bin/' + filename]
        original = (SERVICE / 'blobs' / (key + '.bin')).read_bytes()
        if names.get(key) != filename or binary != original or not 0 < len(binary) <= 1250:
            safe = False
            report(f'CHANGED {key}: {names.get(key)} (expected {filename})',
                   hashlib.sha256(original).hexdigest(), '->', hashlib.sha256(binary).hexdigest())
    groups = {}
    unsupported = set()
    for filename, data in files.items():
        match = BAT.fullmatch(filename)
        if not match:
            continue
        if match[1] == 'GENERAL':
            raise ValueError('reserved name GENERAL')
        name = match[1] or 'GENERAL'
        try:
            steps = parse(data.decode('utf-8-sig'))
        except ValueError as exc:
            unsupported.add(name)
            report(f'UNSUPPORTED {name}: {exc}')
            continue
        groups.setdefault(steps, []).append(name)

    candidates = []
    for steps, aliases in groups.items():
        aliases.sort(key=lambda name: (priority.get(name, len(local)), name))
        candidates.append({'name': aliases[0], 'steps': [{'blob': key, 'repeats': n} for key, n in steps]})
        report(' = '.join(aliases), '->', ', '.join(f'{key} x{n}' for key, n in steps))
    candidates.sort(key=lambda p: (priority.get(p['name'], len(local)), p['name']))
    for item in candidates:
        if item not in local:
            report('CHANGED' if item['name'] in priority else 'NEW', item['name'])
    for item in local:
        if not any(item['name'] == p['name'] for p in candidates):
            report('REMOVED OR MERGED', item['name'])
    report(f'{len(candidates)} groups, {len(unsupported)} unsupported,',
           'all blobs match' if safe else 'blob review required')
    if propose:
        if not safe or not candidates or candidates[0]['name'] != 'GENERAL':
            raise ValueError('cannot propose profiles without matching blobs and general.bat')
        print(json.dumps(candidates, indent=2))
    return int(not safe or local != candidates or bool(unsupported - {'EXP'}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--ref', default='2.0.0', help='tag, main or commit (default: 2.0.0)')
    source.add_argument('--offline', type=Path, help='cached snapshot or upstream checkout')
    parser.add_argument('--propose', action='store_true', help='print JSON for manual review on stdout')
    args = parser.parse_args()
    try:
        return compare(offline(args.offline) if args.offline else download(args.ref), args.propose)
    except (OSError, HTTPException, ValueError, KeyError, TypeError, IndexError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    sys.exit(main())
