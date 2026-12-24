"""Offline tests for the pinned engine cache. Never run downloaded programs."""
import hashlib
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import prepare_engine as engine


def archive(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as tar:
        for path, data in entries:
            item = tarfile.TarInfo(path)
            if data is None:
                item.type = tarfile.SYMTYPE
                item.linkname = '../other'
                tar.addfile(item)
            else:
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
    return buffer.getvalue()


class PrepareEngine(unittest.TestCase):
    def test_select_only_named_members(self):
        blob = archive([('release/file', b'ok'), ('../elsewhere', b'bad'), ('release/other', b'bad')])
        self.assertEqual(engine.members(blob, 'release', ['file']), {'file': b'ok'})
        for items in ([], [('file', b'ignored')], [('release/file', None)],
                      [('release/file', b'a'), ('release/file', b'b')]):
            with self.assertRaises(ValueError):
                engine.members(archive(items), 'release', ['file'])

    def test_bounds_and_redirects(self):
        with self.assertRaises(ValueError):
            engine.bounded(io.BytesIO(b'1234'), 3)
        with self.assertRaises(ValueError):
            engine.ReleaseRedirect().redirect_request(None, None, 302, '', {}, 'https://other.invalid/')

    def test_offline_integrity(self):
        expected = {'one': b'original', 'two': b'text'}
        pins = {k: hashlib.sha256(v).hexdigest() for k, v in expected.items()}
        with (tempfile.TemporaryDirectory() as temp,
              patch.object(engine, 'ENGINE', Path(temp).resolve()),
              patch.object(engine, 'SHA256', pins),
              patch.object(engine, 'get', side_effect=AssertionError('unexpected network request'))):
            folder = engine.ENGINE
            with self.assertRaises(FileNotFoundError):
                engine.verified_files()
            with patch.object(engine, 'download', return_value=expected):
                engine.prepare()
            self.assertEqual(engine.verified_files(), expected)
            # A bad download may not replace even one file in a valid cache.
            for bad in ({'one': b'original'}, dict(expected, two=b'changed')):
                with patch.object(engine, 'download', return_value=bad), self.assertRaises(ValueError):
                    engine.prepare()
                self.assertEqual(engine.verified_files(), expected)
            (folder / 'one').write_bytes(b'changed')
            with self.assertRaises(ValueError):
                engine.verified_files()
            (folder / 'one').write_bytes(expected['one'])
            (folder / 'unexpected').write_bytes(b'other')
            with self.assertRaises(ValueError):
                engine.verified_files()

    def test_pins(self):
        for name, digest in engine.SHA256.items():
            self.assertRegex(name, r'^(?:nfqws2|zapret-(?:antidpi|lib)\.lua|quic-upgrade\.lua|[A-Za-z0-9_]+\.bin|LICENSE-[\w-]+\.txt)$')
            self.assertRegex(digest, '^[0-9a-f]{64}$')
        self.assertEqual(len(engine.BLOBS), 13)
        if engine.ENGINE.exists():
            with patch.object(engine, 'get', side_effect=AssertionError('unexpected network request')):
                files = engine.verified_files()
            self.assertEqual(files['nfqws2'][:6], b'\x7fELF\x02\x01')
            self.assertEqual(int.from_bytes(files['nfqws2'][18:20], 'little'), 183)  # EM_AARCH64
            self.assertEqual(set(files), set(engine.SHA256))


if __name__ == '__main__':
    unittest.main()
