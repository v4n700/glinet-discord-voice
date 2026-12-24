"""Offline comparison of the Discord-related sections in Flowseal 2.0.0.

Only the exact reviewed snapshot can produce a proposed Discord catalogue.
The routing assumptions (especially ALT5 and the download host) are specific
to the reviewed release. No scripts, shell commands or network requests run.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if __package__:
    from .check_profiles import BAT, offline
else:
    from check_profiles import BAT, offline

BATCH_SET = '9fdab5712feb40f00e50e016e6b98334d4adeb6509bfcf76e548537f49655927'
STAGES = {
    'Discovery': ('Discord Voice', 'discord_ip_discovery'),
    'STUN': ('Discord Voice', 'stun'),
    'Media': ('Discord Media', 'tls_client_hello'),
    'TLS': ('Domain TLS', 'tls_client_hello'),
    'HTTP': ('Domain TLS', 'http_req'),
    'QUIC': ('Domain Quic', 'quic_initial'),
    'Download': ('Youtube', 'tls_client_hello'),
}


def sections(data):
    groups = {}
    for part in re.split(r'(?m)^[ \t]*--new[ \t]*\^[ \t]*$', data.decode('utf-8-sig')):
        name = re.search(r'--name="([^"]+)"', part)
        if name:
            lines = (s.strip().removesuffix('^').strip() for s in part[name.end():].splitlines())
            groups[name[1]] = tuple(' '.join(s.split()) for s in lines if s)
    return groups


def read_batches(files):
    digest = hashlib.sha256()
    blobs = {}
    for path, data in sorted(files.items()):
        match = BAT.fullmatch(path)
        if match:
            name = match[1] or 'GENERAL'
            blobs[name] = data.replace(b'\r\n', b'\n')
            digest.update(path.encode() + b'\0' + blobs[name] + b'\0')
    if digest.hexdigest() != BATCH_SET:
        raise ValueError('BAT files differ from Flowseal 2.0.0. Review selection and scope before comparing.')
    return {name: sections(data) for name, data in blobs.items()}


def actions(profile, section, payload):
    # ALT5 uses a combined Domain TLS rule for the special media ports
    # and list-google.txt. Count the shared pre-payload directives as well.
    active = True
    result = []
    for line in profile.get(section, profile['Domain TLS']):
        if line.startswith('--payload='):
            active = payload in line.split('=', 1)[1].split(',')
        elif active and line.startswith('--lua-desync='):
            result.append(line)
    if not result:
        raise ValueError(f'No actions for {section} / {payload}')
    return tuple(result)


def order(name):
    if name == 'GENERAL':
        return (0,)
    alt = re.fullmatch(r'ALT(\d*)', name)
    if alt:
        return (1, int(alt[1] or '1'))
    return (2, name)


def compare(profiles):
    # Labels in the same column can be compared. They are never profile IDs.
    # EXP has additional range and unknown-UDP branches, not modelled here.
    catalog = {stage: {} for stage in STAGES}
    rows = {}
    for name in sorted(profiles.keys() - {'EXP'}, key=order):
        row = []
        for stage, (section, payload) in STAGES.items():
            group = catalog[stage]
            steps = actions(profiles[name], section, payload)
            row.append(group.setdefault(steps, len(group) + 1))
        rows[name] = tuple(row)
    return rows


def candidates(rows, stage):
    """First occurrence of each action list for this stage, in catalogue order."""
    column = list(STAGES).index(stage)
    seen = set()
    for name, row in rows.items():
        if row[column] not in seen:
            seen.add(row[column])
            yield name


def manifest(profiles):
    """Project only the reviewed Discord stages. Keep EXP last and manual."""
    catalog = {}
    for name in sorted(profiles.keys() - {'EXP'}, key=order) + ['EXP']:
        plan = {}
        for stage, scope in STAGES.items():
            if stage == 'STUN':
                continue
            plan[stage] = []
            for line in actions(profiles[name], *scope):
                op = line.removeprefix('--lua-desync=')
                if name == 'ALT5' and op == 'syndata':
                    # SYN precedes SNI. IP alone is insufficient on shared CDNs.
                    continue
                if name == 'FAKE TLS AUTO ALT3':
                    op = op.replace('blob=zero4:', 'blob=zero_byte:')
                plan[stage].append(op)
            if not plan[stage] or any('syndata' in op for op in plan[stage]):
                raise ValueError(f'Unsupported actions for {name} / {stage}')
        catalog[name] = plan
    return catalog


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline', type=Path, required=True, help='snapshot folder from check_profiles.py')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--manifest', action='store_true', help='print proposed engine.json for review')
    mode.add_argument('--stage', choices=STAGES, help='show one representative per action list')
    args = parser.parse_args()
    try:
        profiles = read_batches(offline(args.offline))
        if args.manifest:
            print(json.dumps(manifest(profiles), indent=2))
            return
        rows = compare(profiles)
    except (OSError, ValueError, KeyError) as e:
        sys.exit(f'Cannot compare: {e}')
    print('Flowseal 2.0.0 | BAT sections only | no execution or network tests')
    if args.stage:
        print(f'{args.stage} only, excluding EXP. Same actions may have different prerequisites.')
        print(' -> '.join('general.bat' if n == 'GENERAL' else n for n in candidates(rows, args.stage)))
        return
    for count in (1, 2, 3):
        names = ('Discord Voice', 'Discord Media', 'Domain TLS')[:count]
        unique = {tuple(p.get(name) for name in names) for p in profiles.values()}
        print(' + '.join(names), f'-> {len(unique)} / {len(profiles)} distinct section tuples')
    print('\nAction lists only. Same number in one column = same ordered directives.')
    print('EXP excluded. ALT5 uses Domain TLS for Media and Download.')
    print('| Profile | ' + ' | '.join(STAGES) + ' |')
    print('| --- |' + ' ---: |' * len(STAGES))
    for name, row in rows.items():
        print('| ' + ('general.bat' if name == 'GENERAL' else name) + ' | ' + ' | '.join(map(str, row)) + ' |')
    print('| Distinct | ' + ' | '.join(str(len(set(col))) for col in zip(*rows.values())) + ' |')


if __name__ == '__main__':
    main()
