"""Offline ARM64 smoke test. Build a disposable RAM disk, never mount host devices."""
import os
from pathlib import Path
import re
import subprocess
import tarfile
import zipfile
from firmware import Stock, WORK
from prepare import modules, verify

ROOT = WORK.parent
VM = WORK / 'vm'
version = (ROOT/'packaging/version').read_text().strip()
upgrade_version = version.split('-')[0] + '-' + str(int(version.split('-')[1])+1)
feed = os.environ.get('VOICE_FEED')
bundle = os.environ.get('VOICE_BUNDLE')
regression = os.environ.get('VOICE_REGRESSION')
direct = os.environ.get('VOICE_DIRECT')
engine = os.environ.get('VOICE_ENGINE')
variants = [name for name, enabled in (('feed',feed), ('bundle',bundle),
                                      ('regression',regression), ('direct',direct), ('engine',engine)) if enabled]
if len(variants) > 1:
    raise ValueError('Run the feed, regression, direct, engine and ZIP checks separately')
kind = variants[0] if variants else 'run'
image = bytearray()
files = {}
stock = Stock()


def add(path, body=b'', mode=0o100755):
    if path == '/' or path in files:
        return
    parent = path.rpartition('/')[0]
    if parent:
        add(parent, mode=0o40755)
    files[path] = (mode, body)


for name in '/proc /sys /dev /tmp /run /tmp/run /tmp/lock /tmp/sysinfo /etc/rc.d /etc/init.d /etc/config /usr/lib/opkg/info /overlay /root /var/lock /var/run/ubus /var/opkg-lists /etc/backup'.split():
    add(name, mode=0o40755)
for path in stock.files:
    if re.match(r'^/(usr/)?lib/(ld-musl|lib(c\.|bpf|elf|gcc|atomic|ubox|ubus|uci|nft|mnl|json|blob|nl-|z\.|pthread|lua|ssl|crypto|cap|uclient|ustream|pcre|validate|ip4|ip6|xtables|readline|ncurses|sqlite|guci|gl[-_]|iwinfo))', path) or path.endswith('.list') and path.startswith('/usr/lib/opkg/info/') or path in (
        '/www/cgi-bin/glc','/usr/lib/oui-httpd/rpc/plugins.so',
        '/sbin/rpcd','/etc/config/rpcd','/usr/bin/sqlite3','/usr/bin/util-linux-flock','/usr/bin/update_plugins_db','/etc/config/plugins','/etc/passwd','/etc/group',
        '/bin/busybox','/bin/opkg','/bin/ubus','/sbin/ubusd','/sbin/procd','/sbin/uci','/sbin/ip','/sbin/kmodloader',
        '/usr/bin/flock','/usr/sbin/nft','/usr/libexec/ip-full','/usr/bin/lua5.1','/usr/bin/lua','/usr/lib/lua/cjson.so',
        '/usr/bin/jsonfilter','/usr/bin/jshn','/usr/share/libubox/jshn.sh','/etc/glversion','/etc/openwrt_release',
        '/lib/functions.sh','/lib/functions/service.sh','/lib/functions/procd.sh','/etc/rc.common','/usr/lib/opkg/status'):
        m, content = stock.get(path)
        add(path, content, m)
    elif path.startswith(('/usr/lib/libedit','/usr/lib/libjansson','/usr/lib/libcurl','/usr/lib/libnghttp2','/usr/lib/libssh','/usr/lib/libidn','/usr/lib/libwolf')):
        m, content = stock.get(path)
        add(path, content, m)
    elif path.startswith(('/bin/','/sbin/','/usr/bin/','/usr/sbin/')):
        if stock.inode(stock.files[path], 2)[0] in (3,10):
            m, content = stock.get(path)
            if content.endswith((b'busybox', b'kmodloader')):
                add(path, content, m)
for artifact in modules():
    ipk = verify(*artifact)
    if ipk.suffix != '.ipk':
        continue
    with tarfile.open(ipk) as pkg, tarfile.open(fileobj=pkg.extractfile('./data.tar.gz')) as data:
        for member in data:
            if member.name.endswith('.ko'):
                add('/'+member.name.removeprefix('./'), data.extractfile(member).read())
add('/etc/opkg.conf', b'dest root /\nlists_dir ext /var/opkg-lists\narch all 1\narch aarch64_cortex-a53 10\n')
add('/etc/hotplug.d',mode=0o40755)
add('/lab.cpio.marker')
base_policy = stock.get('/etc/config/route_policy')[1]
assert b"option enabled '0'" in base_policy
add('/etc/config/route_policy',base_policy.replace(b"option enabled '0'",b"option enabled '1'",1)+b"""
config rule 'voicefixture'
    option via 'wgclient1'
    option mark '0x1000'
    option enabled '1'
    option to_type 'ipset'
    option to 'dst_net10'
""")
installer=(ROOT/'tools/install.sh').read_bytes()
add('/install.sh',installer)
add('/trial.sh',installer.replace(b'remaining=600', b'remaining=15'))
add('/probe',(VM/'probe').read_bytes())
add('/rpc-test.lua',(ROOT/'tests/rpc.lua').read_bytes())
if os.environ.get('LONG_TEST'):
    add('/long-test')
add('/init', (ROOT/'tests/lab.sh').read_bytes())
if direct or regression or engine:
    add(f'/{kind}.sh',(ROOT/f'tests/{kind}.sh').read_bytes())
if engine:
    add('/engine.json',(ROOT/'service/engine.json').read_bytes(),0o100644)
    add('/engine-catalog.sh',(ROOT/'tests/engine-catalog.sh').read_bytes())
if kind == 'run':
    upgrade = WORK/'upgrade'/f'glinet-discord-voice_{upgrade_version}_aarch64_cortex-a53.ipk'
    add('/tmp/upgrade.ipk', upgrade.read_bytes())
if os.environ.get('PREVIOUS_IPK'):
    add('/tmp/previous.ipk', Path(os.environ['PREVIOUS_IPK']).read_bytes())
add('/usr/bin/wg', b'#!/bin/sh\nif [ -e /tmp/wg-mode ]; then echo wgclient1; fi\n')
add('/usr/bin/awg', b'#!/bin/sh\n[ ! -e /tmp/no-vpn ] || exit 0\nif [ ! -e /tmp/wg-mode ] || [ -e /tmp/both ]; then echo wgclient1; fi\n')
add('/usr/bin/ubus', (ROOT/'tests/lab-ubus.sh').read_bytes())
if feed:
    from feed import prepare_feed
    prepare_feed(stock, files, add, Path(feed))
else:
    package = ROOT/'dist'/f'glinet-discord-voice_{version}_aarch64_cortex-a53.ipk'
    add('/tmp/test.ipk', package.read_bytes())
if bundle:
    for path in ('/usr/bin/usign','/usr/sbin/opkg-key'):
        m,body=stock.get(path)
        add(path,body,m)
    files['/etc/opkg.conf']=stock.get('/etc/opkg.conf')
    with zipfile.ZipFile(bundle) as archive:
        for item in archive.namelist():
            if not re.fullmatch(r'discord-voice/[a-zA-Z0-9][a-zA-Z0-9_.-]*', item):
                raise ValueError(item)
            add('/tmp/' + item, archive.read(item), 0o100644)
        if archive.read('discord-voice/' + package.name) != package.read_bytes():
            raise ValueError('Different IPK in ZIP')
for index, (name, (mode, data)) in enumerate([*files.items(), ('TRAILER!!!',(0,b''))]):
    filename = name.lstrip('/').encode()+b'\0'
    fields = [index+1,mode,0,0,1,1,len(data),0,0,0,0,len(filename),0]
    image.extend(('070701'+''.join('%08x'%x for x in fields)).encode()+filename)
    image.extend(bytes(-len(image)%4))
    image.extend(data)
    image.extend(bytes(-len(image)%4))
initrd = VM / ('lab.cpio' if kind=='run' else kind+'.cpio')
initrd.write_bytes(image)
qemu = os.environ.get('QEMU', str(WORK/'qemu/qemu-system-aarch64.exe'))
command = [qemu, '-M','virt','-cpu','cortex-a53','-m','384','-nic','none','-nodefaults',
           '-display','none','-serial','stdio','-no-reboot','-kernel',str(VM/'openwrt-21.02.7-armvirt-64-Image'),
           '-initrd',str(initrd),'-append','console=ttyAMA0 rdinit=/init panic=1 quiet']
logfile = VM / (kind+'.log')
with logfile.open('wb') as log:
    subprocess.run(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,timeout=450,check=True)
out=logfile.read_text(errors='replace')
print(out[-4500:])
if 'PASS ARM64' not in out or (bundle and 'PASS signed release' not in out):
    raise SystemExit(1)
