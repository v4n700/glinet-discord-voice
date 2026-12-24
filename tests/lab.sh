#!/bin/sh
[ "$$" = 1 ] && [ -f /lab.cpio.marker ] || exit 1
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
for node in 'null 1 3' 'zero 1 5' 'random 1 8' 'urandom 1 9'; do
    set -- $node
    mknod /dev/"$1" c "$2" "$3"
done
# Only a disposable RAM disk with a custom init is supported.
echo 'GL.iNet GL-MT6000' >/tmp/sysinfo/model
echo 'ARM64 laboratory'
uname -r
cd /lib/modules/* || exit 1
for k in nfnetlink nf_defrag_ipv4 nf_defrag_ipv6 nf_conntrack nf_nat nf_reject_ipv4 nf_reject_ipv6 nf_tables nf_tables_set nft_counter nft_ct nft_hash nft_numgen veth dummy; do
    if [ -e "$k.ko" ]; then insmod "./$k.ko"; fi
done
cd /
nft --version
nft list tables
ip -V
opkg --version
lua -e 'print(_VERSION,require("cjson.safe").encode({ok=true}))'
ubusd &
sleep 1
procd -S &
rpcd -s /var/run/ubus/ubus.sock &
sleep 1
ubus list
ubus call uci get '{"config":"route_policy"}'
ip link add br-lan type veth peer name source
ip link set br-lan up
ip link set source up
ip address add 192.168.9.1/24 dev br-lan
ip neigh add 192.168.9.2 lladdr 02:00:00:00:00:02 nud permanent dev br-lan
ip neigh add 192.168.9.3 lladdr 02:00:00:00:00:03 nud permanent dev br-lan
ip link add wgclient1 type veth peer name server
ip link set wgclient1 up
ip link set server up
ip address add 10.1.1.1/24 dev wgclient1
ip rule add pref 6000 fwmark 0x1000/0xf000 lookup 1001
ip route add default dev wgclient1 table 1001
echo 1 >/proc/sys/net/ipv4/ip_forward
ip -4 rule show
ip -4 neigh show dev br-lan
ip -4 route get 203.0.113.17 from 192.168.9.2 iif br-lan mark 0x1000
update_plugins_db offline
trap 'echo "FAIL at $step"; echo o >/proc/sysrq-trigger' EXIT
set -e
step=install
name=glinet-discord-voice
status() { /probe '{"action":"get_status"}'; }
ready() {
    for i in $(seq 1 16); do
        if [ -S "/var/run/$name/panel.sock" ] && status > /tmp/status 2>/dev/null; then
            cat /tmp/status
            return 0
        fi
        sleep 1
    done
    return 1
}
absent() { ! nft list tables | grep -qw gl_discord_voice; }
await_state() {
    for attempt in $(seq 1 12); do
        status >/tmp/status
        if grep -Fq "$1" /tmp/status; then return 0; fi
        sleep 1
    done
    cat /tmp/status
    return 1
}
removed() {
    absent
    for f in /etc/"$name" /etc/init.d/"$name" /var/run/"$name" /etc/rc.d/*"$name" \
             /usr/libexec/"$name" /usr/share/licenses/"$name" /var/lock/procd_"$name".lock \
             /usr/lib/oui-httpd/rpc/"$name"-* /usr/share/gl-validator.d/"$name"-* \
             /usr/share/oui/menu.d/"$name".json /www/views/*"$name"* /usr/lib/opkg/info/"$name".* \
             /tmp/glinet-discord-voice-trial; do
        [ ! -e "$f" ] && [ ! -L "$f" ] || { echo "Residual $f"; exit 1; }
    done
    if pidof manager || pidof nfqws2; then exit 1; fi
    [ -z "$(opkg list-installed "$name")" ]
    for service in "$name" "$name-trial"; do
        registered=$(ubus -t 3 call service list "{\"name\":\"$service\"}")
        if echo "$registered" | grep -q "$service"; then echo "Residual service $service"; exit 1; fi
    done
    echo 'PASS no package files, private directories, locks or services'
}
if [ -d /tmp/discord-voice ]; then
    step=bundle
    cd /tmp/discord-voice
    for item in Packages provenance.json versions.json SHA256SUMS; do
        usign -V -m "$item" -x "$item.sig" -p discord-voice.pub
        echo "PASS signature $item"
    done
    sha256sum -c SHA256SUMS
    sh setup.sh check
    cp install.sh /tmp/installer-copy
    echo '# changed' >>install.sh
    if sh setup.sh check; then exit 1; fi
    cp /tmp/installer-copy install.sh
    key=/etc/opkg/keys/d577514fcaf7afff
    [ ! -e "$key" ]
    sh setup.sh trust-source
    sh setup.sh trust-source
    cmp "$key" discord-voice.pub
    sh setup.sh remove-trust
    sh setup.sh remove-trust
    [ ! -e "$key" ]
    echo 'PASS explicit trust and removal, idempotent and separate from install'
    sh setup.sh install
    ready
    grep -q '"state":"off"' /tmp/status
    [ ! -e "$key" ]
    cd /
    opkg remove "$name"
    removed
    echo 'PASS signed release, tamper rejection, installation and removal'
    trap - EXIT
    echo 'PASS ARM64'
    echo o >/proc/sysrq-trigger
    sleep 1
    reboot -f
fi
check_db() {
    sqlite3 /tmp/plugins.db "select name,version,status from plugins where name='glinet-discord-voice';"
}
plugin_rpc() {
    # Match the stock OUI /rpc subrequest in the isolated CGI fixture.
    printf '%s' "$1" | REQUEST_METHOD=POST REQUEST_URI=/rpc SCRIPT_NAME=/cgi-bin/glc CONTENT_TYPE=application/json CONTENT_LENGTH="${#1}" /www/cgi-bin/glc
    echo
}
if [ -f /feed.sh ]; then . /feed.sh; exit 1; fi
sha=$(sha256sum /tmp/test.ipk | awk '{print $1}')
sh /install.sh install /tmp/test.ipk "$sha"
ready
grep -q '"state":"off"' /tmp/status
grep -q '"mode":"vpn"' /tmp/status
grep -q '"profile":"auto"' /tmp/status
grep -q '"iface":"wgclient1","protocol":"awg"' /tmp/status
absent
echo 'After offline refresh'
check_db
plugin_rpc '{"object":"plugins","method":"get_list","args":{"status":1,"limit":8,"page":1,"search_condition":"glinet-discord-voice"}}' | tee /tmp/list
grep -q 'glinet-discord-voice' /tmp/list
grep -q '"uninstallable": true' /tmp/list
lua /rpc-test.lua /usr/lib/oui-httpd/rpc/glinet-discord-voice-*
if [ -f /engine.sh ]; then . /engine.sh; exit 1; fi
if [ -f /direct.sh ]; then . /direct.sh; exit 1; fi
step=apply
/probe '{"action":"apply","settings":{"profile":"auto","mode":"vpn","revision":0,"allLAN":true,"enabled":true,"autostart":true,"devices":[]}}' | tee /tmp/status
grep -q '"state":"active"' /tmp/status
/probe
step=renew
sleep 6
status | tee /tmp/status
grep -q '"discoveries":2,"marked":4,"sent":4,"answers":2,"other":0,"flows":2' /tmp/status
if [ -f /regression.sh ]; then . /regression.sh; exit 1; fi
step=dhcp
ip neigh replace 192.168.9.2 lladdr 02:00:00:00:00:04 nud permanent dev br-lan
sleep 6
status | tee /tmp/status
grep -q '"flows":1' /tmp/status
nft -n list set ip gl_discord_voice flows | grep -q '192.168.9.3'
step=upgrade
if sh /install.sh upgrade /tmp/test.ipk "$sha" >/tmp/equal 2>&1; then exit 1; fi
grep -q 'Expected an older version' /tmp/equal
echo 'PASS same-version upgrade rejected'
sh /install.sh upgrade /tmp/upgrade.ipk "$(sha256sum /tmp/upgrade.ipk | awk '{print $1}')"
ready
grep -q '"state":"active"' /tmp/status
grep -q '"revision":1' /tmp/status
grep -q '"flows":0' /tmp/status
step=protocol
/probe
touch /tmp/wg-mode
sleep 7
status | tee /tmp/status
grep -q '"iface":"wgclient1","protocol":"wg"' /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"flows":0' /tmp/status
touch /tmp/both
sleep 6
absent
status | grep -q '"reason":"multiple","iface":"","protocol":""'
rm /tmp/both /tmp/wg-mode
sleep 6
status | grep -q '"state":"active","reason":"","iface":"wgclient1","protocol":"awg"'
echo 'PASS auto AWG to WG, ambiguity withdrawal and AWG recovery'
step=loss
ip link set wgclient1 down
sleep 6
absent
status | grep -q '"state":"waiting"'
ip link set wgclient1 up
ip route replace default dev wgclient1 table 1001
sleep 6
status | grep -q '"state":"active"'
echo 'PASS VPN loss and recovery'
step=crash
if [ -f /long-test ]; then
    /probe
    sleep 6
    status | grep -q '"flows":1'
    # Check the kernel first. A cached status may predate TTL expiry by a poll.
    sleep 115
    nft -n list set ip gl_discord_voice flows >/tmp/expired
    if grep -q 'elements =' /tmp/expired; then cat /tmp/expired; exit 1; fi
    for i in $(seq 1 8); do
        status >/tmp/status
        if grep -q '"flows":0' /tmp/status; then break; fi
        sleep 1
    done
    cat /tmp/status
    grep -q '"state":"active"' /tmp/status
    grep -q '"flows":0' /tmp/status
    kill -STOP "$(pidof manager)"
    sleep 36
    if nft list set ip gl_discord_voice active | grep -q elements; then exit 1; fi
    echo 'PASS 120s flow and 35s grant expiration'
fi
kill -KILL "$(pidof manager)"
sleep 7
ready
grep -q '"state":"active"' /tmp/status
step=wrong_path
ip link add wrong type dummy
ip link set wrong up
ip route add 11.0.0.1/32 dev wrong table 1001
/probe
sleep 6
status | tee /tmp/status
grep -q '"reason":"path"' /tmp/status
grep -q '"other":2,"flows":0' /tmp/status
absent
/etc/init.d/glinet-discord-voice restart
ready
grep -q '"reason":"path"' /tmp/status
grep -q '"other":2,"flows":0' /tmp/status
absent
ip route del 11.0.0.1/32 dev wrong table 1001
/probe '{"action":"retry","revision":0}' | grep -q '"error":"invalid"'
/probe '{"action":"retry","revision":1}' | grep -q '"state":"active"'
echo 'PASS wrong path detected, withdrawn, retained across restart, explicit retry'
step=disable
/probe '{"action":"apply","settings":{"profile":"auto","mode":"vpn","revision":1,"allLAN":true,"enabled":false,"autostart":true,"devices":[]}}' | tee /tmp/status
grep -q '"state":"off"' /tmp/status
absent
/etc/init.d/glinet-discord-voice restart
ready
grep -q '"state":"off"' /tmp/status
absent
step=remove
/probe '{"action":"apply","settings":{"profile":"auto","mode":"vpn","revision":2,"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:03"]}}' | tee /tmp/status
grep -q '"count":1' /tmp/status
plugin_rpc '{"object":"plugins","method":"remove_package","args":{"name":"glinet-discord-voice","force":false}}' | tee /tmp/remove
grep -q 'Removing package glinet-discord-voice' /tmp/remove
[ "$(sqlite3 /tmp/plugins.db "select count(*) from plugins where name='glinet-discord-voice' and status in ('1','2');")" = 0 ]
removed
echo 'PASS Plug-ins uninstall'
step=rollback
sh /trial.sh trial /tmp/test.ipk "$sha"
ready
/probe '{"action":"apply","settings":{"profile":"auto","mode":"vpn","revision":0,"allLAN":true,"enabled":true,"autostart":false,"devices":[]}}' | grep -q '"state":"active"'
sleep 21
removed
[ -z "$(check_db)" ]
echo 'PASS timed trial rollback'
if [ -f /tmp/previous.ipk ]; then
    step=legacy
    sh /install.sh install /tmp/previous.ipk "$(sha256sum /tmp/previous.ipk | awk '{print $1}')"
    ready
    if grep -q '"mode"' /tmp/status; then
        /probe '{"action":"apply","settings":{"mode":"vpn","profile":"auto","revision":0,"allLAN":false,"enabled":true,"autostart":true,"devices":["02:00:00:00:00:03"]}}' | grep -q '"state":"active"'
    elif grep -q '"tunnel"' /tmp/status; then
        /probe '{"action":"apply","settings":{"revision":0,"allLAN":false,"enabled":true,"autostart":true,"devices":["02:00:00:00:00:03"],"tunnel":"awg"}}' | grep -q '"state":"active"'
    else
        /probe '{"action":"apply","settings":{"revision":0,"allLAN":false,"enabled":true,"autostart":true,"devices":["02:00:00:00:00:03"]}}' | grep -q '"state":"active"'
    fi
    cp "/etc/$name/config.json" /tmp/legacy-config
    touch /tmp/wg-mode
    sh /install.sh upgrade /tmp/test.ipk "$sha"
    ready
    cmp /tmp/legacy-config "/etc/$name/config.json"
    grep -q '"revision":1,"enabled":true,"autostart":true,"allLAN":false,"devices":\["02:00:00:00:00:03"\]' /tmp/status
    grep -q '"state":"active","reason":"","iface":"wgclient1","protocol":"wg"' /tmp/status
    grep -q '"mode":"vpn"' /tmp/status
    grep -q '"profile":"auto"' /tmp/status
    /probe '{"action":"apply","settings":{"profile":"auto","mode":"vpn","revision":1,"allLAN":false,"enabled":false,"autostart":true,"devices":["02:00:00:00:00:03"]}}' | grep -q '"state":"off"'
    grep -q '"mode":"vpn"' "/etc/$name/config.json"
    if grep -q '"tunnel"' "/etc/$name/config.json"; then exit 1; fi
    opkg remove "$name"
    removed
    echo 'PASS preserved settings and VPN default on upgrade from legacy configuration'
fi
trap - EXIT
echo 'PASS ARM64'
echo o >/proc/sysrq-trigger
sleep 1
reboot -f
