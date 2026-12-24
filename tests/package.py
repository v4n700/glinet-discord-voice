"""Check the real IPK and expose only its own UI files to the browser fixture."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
import sys

root = Path(__file__).resolve().parents[1]
version = (root/'packaging/version').read_text().strip()
ipk = root/'dist'/f'glinet-discord-voice_{version}_aarch64_cortex-a53.ipk'
assert hashlib.sha256(ipk.read_bytes()).hexdigest() == ipk.with_suffix('.ipk.sha256').read_text().split()[0]


def unpack(blob):
    with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
        items = {}
        for item in archive:
            assert item.name.startswith('./') or item.name == '.'
            assert '..' not in item.name and item.uid == item.gid == 0
            if item.isdir():
                continue
            assert item.isreg() and item.mode in (0o644, 0o755)
            assert item.name not in items
            items[item.name[2:]] = (item.mode,archive.extractfile(item).read())
        return items


outer = unpack(ipk.read_bytes())
assert outer['debian-binary'][1] == b'2.0\n' and len(outer) == 3
control = unpack(outer['control.tar.gz'][1])
assert f'Version: {version}\n'.encode() in control['control'][1]
assert set(control) == {'control','preinst','postinst','prerm','postrm'}
for name, (mode, body) in control.items():
    if name != 'control':
        assert mode == 0o755 and b'\r' not in body and body.startswith(b'#!/bin/sh\n')
        assert b'IPKG_INSTROOT' in body
data = unpack(outer['data.tar.gz'][1])
sys.path.insert(0, str(root))
from tools.prepare_engine import verified_files
engine = verified_files()
engine["select.lua"]=(root/"service/select.lua").read_bytes()
assert len(data) == 9 + len(engine)
for filename, body in engine.items():
    folder = 'usr/share/licenses/' if filename.startswith(('LICENSE-', 'NOTICE-')) else 'usr/libexec/'
    assert data[folder+'glinet-discord-voice/'+filename] == (0o755 if filename == 'nfqws2' else 0o644,body)
assert engine['nfqws2'][:6] == b'\x7fELF\x02\x01' and engine['nfqws2'][18:20] == b'\xb7\x00'
name = 'glinet-discord-voice'
assert data['usr/share/licenses/'+name+'/Flowseal-MIT'] == (0o644, (root/'service/blobs/LICENSE.md').read_bytes())
for path in ('etc/init.d/'+name,'usr/libexec/'+name+'/manager'):
    assert data[path][0] == 0o755
assert data['usr/libexec/'+name+'/manager'][1][18:20] == b'\xb7\x00'
menu = json.loads(data['usr/share/oui/menu.d/'+name+'.json'][1])
assert menu['view']==name and menu['parent']=='vpn' and menu['title']=='Discord Voice'
view = gzip.decompress(data['www/views/gl-sdk4-ui-'+name+'.common.js.gz'][1])
css = data['www/views/'+name+'.css'][1]
obj = re.search(rb"const object = '(glinet-discord-voice-[a-f0-9]{16})'",view)[1].decode()
rpc = data['usr/lib/oui-httpd/rpc/'+obj][1]
validator = data['usr/share/gl-validator.d/'+obj+'.lua'][1]
assert obj.endswith(hashlib.sha256(rpc+b'\0'+validator).hexdigest()[:16])
assert hashlib.sha256(css).hexdigest()[:16].encode() in view
assert b'__CSS__' not in view and b'__OBJECT__' not in view
profiles = ['auto'] + [p['name'] for p in json.loads((root/'service/profiles.json').read_text())]
assert json.dumps(profiles).encode() in view
assert all(f'["{name}"]=true'.encode() in rpc for name in profiles)
engine_names = ['auto'] + list(json.loads((root/'service/engine.json').read_text()))
assert json.dumps(engine_names).encode() in view
assert all(f'["{name}"]=true'.encode() in rpc for name in engine_names)
assert b'__PROFILES__' not in rpc + view and b'__ENGINE_PROFILES__' not in rpc + view
(root/'work').mkdir(exist_ok=True)
(root/'work/view.js').write_bytes(view)
(root/'work/view.css').write_bytes(css)
print('PASS IPK controls, paths, modes, arch, checksums and OUI assets')
