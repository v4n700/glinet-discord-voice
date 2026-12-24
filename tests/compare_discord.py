"""Exercise the research comparison against a reviewed offline snapshot."""
import argparse
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import compare_discord as study
from tools.check_profiles import offline


class Comparison(unittest.TestCase):
    def setUp(self):
        self.profiles = study.read_batches(self.files)
        self.rows = study.compare(self.profiles)

    def test_manifest(self):
        path = Path(__file__).resolve().parents[1] / 'service' / 'engine.json'
        actual = json.loads(path.read_bytes())
        proposed = study.manifest(self.profiles)
        self.assertEqual(list(actual), list(proposed))
        self.assertEqual(actual, proposed)
        self.assertEqual(len(actual), 24)
        self.assertEqual(list(actual)[-1], 'EXP')
        self.assertNotIn('STUN', actual['ALT11'])

    def test_scopes(self):
        keys = ['Discord Voice', 'Discord Media', 'Domain TLS']
        for n, expected in enumerate([8, 21, 24], start=1):
            values = {tuple(p.get(k) for k in keys[:n]) for p in self.profiles.values()}
            self.assertEqual(len(values), expected)
        self.assertIn('EXP', self.profiles)
        self.assertNotIn('EXP', self.rows)
        self.assertEqual(len(self.rows), 23)
        self.assertEqual([len(set(c)) for c in zip(*self.rows.values())], [7, 7, 19, 22, 18, 13, 20])

    def test_selection_depends_on_exchange(self):
        self.assertEqual(list(study.candidates(self.rows, 'Discovery')),
                         ['GENERAL', 'ALT', 'ALT5', 'ALT12', 'ALT13', 'ALT14', 'FAKE TLS AUTO ALT4'])
        for stage in study.STAGES:
            names = list(study.candidates(self.rows, stage))
            self.assertEqual(names[0], 'GENERAL')
            self.assertEqual('ALT11' in names, stage not in ('Discovery', 'STUN'))
        self.assertNotIn('ALT6', study.candidates(self.rows, 'Media'))
        self.assertIn('ALT6', study.candidates(self.rows, 'TLS'))

    def test_combined_and_split_branches(self):
        combined = self.profiles['ALT5']
        self.assertNotIn('Discord Media', combined)
        self.assertEqual(study.actions(combined, *study.STAGES['Media']),
                         study.actions(combined, *study.STAGES['TLS']))
        self.assertNotEqual(study.actions(self.profiles['ALT12'], *study.STAGES['Discovery']),
                            study.actions(self.profiles['ALT12'], *study.STAGES['STUN']))

    def test_new_or_modified_batches_require_review(self):
        win = {k: v.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n') if k.endswith('.bat') else v
               for k, v in self.files.items()}
        self.assertEqual(study.read_batches(win), self.profiles)
        for key in ('general.bat', 'general (ALT15).bat'):
            with self.assertRaises(ValueError):
                study.read_batches({**win, key: b'unknown'})


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--offline', type=Path, required=True)
    Comparison.files = offline(cli.parse_args().offline)
    unittest.main(argv=[sys.argv[0]])
