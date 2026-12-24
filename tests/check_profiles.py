"""Offline tests for the developer-only Flowseal comparison."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_profiles as check

FAKE = '--lua-desync=fake:blob='


def batch(*actions):
    lines = ['--name="Other"', 'ignored', '--new', check.VOICE,
             '--filter-udp=19294-19344,50000-50100', '--filter-l7=discord,stun',
             check.DISCOVERY, *actions, '--new', '--name="Discord Media"', 'ignored']
    return ' ^\r\n'.join(lines)


class CompareProfiles(unittest.TestCase):
    def setUp(self):
        self.files = {check.LUA: ('local blobs = {\n' + ''.join(
            f'  {key} = "{name}",\n' for key, name in check.BINS.items()) + '}\n').encode()}
        for key, name in check.BINS.items():
            self.files['bin/' + name] = (check.SERVICE / 'blobs' / (key + '.bin')).read_bytes()
        self.local = json.loads((check.SERVICE / 'profiles.json').read_text(encoding='utf-8'))
        for item in self.local:
            actions = [f'{FAKE}{s["blob"]}:repeats={s["repeats"]}' for s in item['steps']]
            filename = 'general.bat' if item['name'] == 'GENERAL' else f'general ({item["name"]}).bat'
            self.files[filename] = batch(*actions).encode()

    def compare(self, propose=True):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = check.compare(self.files, propose)
        return code, json.loads(stdout.getvalue()) if propose else None, stderr.getvalue()

    def test_only_discovery(self):
        alt12 = batch(FAKE + 'stun:repeats=3', FAKE + 'ACTIVE_DISCORD:repeats=3',
                      '--payload=stun', FAKE + 'ACTIVE_DISCORD:repeats=3')
        self.assertEqual(check.parse(alt12), (('stun', 3), ('ACTIVE_DISCORD', 3)))
        shared = batch(FAKE + 'quic_google3').replace(check.DISCOVERY, check.DISCOVERY + ',stun')
        self.assertEqual(check.parse(shared), (('quic_google3', 1),))

    def test_no_partial_import(self):
        valid = batch(FAKE + 'stun')
        for bad in (valid + valid, valid.replace('Discord Voice', 'Other'),
                    valid.replace('19294', '1'), valid.replace(check.DISCOVERY, '--payload=all'),
                    batch('extra', FAKE + 'stun'), batch(FAKE + 'stun:repeats=0'),
                    batch(FAKE + 'stun:repeats=10', FAKE + 'stun'),
                    batch(FAKE + '../other'), batch(FAKE + 'stun:another=1'),
                    batch(FAKE + 'stun', '--lua-desync=udplen:increment=32'),
                    batch(FAKE + 'stun', '--payload=stun', 'unknown'),
                    batch(FAKE + 'stun & echo no'), batch('--payload=stun', FAKE + 'stun')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check.parse(bad)

    def test_groups_and_changes(self):
        self.files['general (ALT11).bat'] = self.files['general.bat']
        self.files['general (EXP).bat'] = batch(FAKE + 'stun', '--out-range=a').encode()
        code, proposal, report = self.compare()
        self.assertEqual((code, proposal), (0, self.local))
        self.assertIn('GENERAL = ALT11', report)
        self.assertIn('UNSUPPORTED EXP', report)
        self.files['general (ALT15).bat'] = batch(FAKE + 'quic_google3').encode()
        self.files['general (ALT16).bat'] = batch(FAKE + 'unreviewed').encode()
        code, proposal, report = self.compare()
        self.assertEqual(code, 1)
        self.assertEqual(proposal[-1]['name'], 'ALT15')
        self.assertIn('NEW ALT15', report)
        self.assertIn('UNSUPPORTED ALT16', report)
        self.assertNotIn('unreviewed', json.dumps(proposal))

    def test_require_general(self):
        default = self.files.pop('general.bat')
        self.files['general (ALT11).bat'] = default
        with self.assertRaises(ValueError):
            self.compare()
        self.files['general (GENERAL).bat'] = default
        with self.assertRaises(ValueError):
            self.compare()

    def test_blob_changes_stop_proposal(self):
        for path in ('bin/stun.bin', check.LUA):
            before = self.files[path]
            self.files[path] = before.replace(b'stun.bin', b'other.bin') if path == check.LUA else b'changed'
            self.assertIn('CHANGED stun', self.compare(False)[2])
            with self.assertRaises(ValueError):
                self.compare()
            self.files[path] = before

    def test_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for name, data in self.files.items():
                file = folder / name
                file.parent.mkdir(exist_ok=True)
                file.write_bytes(data)
            self.assertEqual(check.offline(folder), self.files)
            (folder / 'general.bat').write_bytes(b'*' * (check.LIMIT + 1))
            with self.assertRaises(ValueError):
                check.offline(folder)

    def test_bounded_snapshot_and_pin(self):
        sha = 'a' * 40
        entries = [{'path': name, 'mode': '100644', 'size': len(data)} for name, data in self.files.items()]

        def fake_get(url, *args):
            if '/commits?' in url:
                return json.dumps([{'sha': sha}])
            self.assertIn(sha, url)
            if '/trees/' in url:
                return json.dumps({'truncated': False, 'tree': entries})
            return self.files[unquote(url.split(sha + '/')[1])]

        with tempfile.TemporaryDirectory() as temp, patch.object(check, 'ROOT', Path(temp)), \
                patch.object(check, 'get', fake_get), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(check.download('main'), self.files)
            folder = Path(temp) / 'work' / 'upstream' / sha
            self.assertEqual(check.offline(folder), self.files)
            self.assertEqual([p.name for p in folder.iterdir()], ['snapshot.json'])
            with self.assertRaises(ValueError):
                check.download('../bad')
            entries[0]['size'] = check.LIMIT + 1
            with self.assertRaises(ValueError):
                check.download('2.0.0')
        with self.assertRaises(ValueError):
            check.paths(['general (../malicious).bat'])


if __name__ == '__main__':
    unittest.main()
