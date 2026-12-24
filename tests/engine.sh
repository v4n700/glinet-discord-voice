#!/bin/sh
# Sourced only in the disposable ARM64 lab. Both endpoints are local veth peers.
[ "$$" = 1 ] && [ -f /lab.cpio.marker ] || exit 1
step=engine_fixture
cd /lib/modules/*
for k in nfnetlink_queue nft_queue nft_chain_nat nft_nat nft_limit; do
    insmod "./$k.ko"
done
cd /
touch /tmp/no-vpn
ip link set wgclient1 down
ip link set source address 02:00:00:00:00:02
ip link add wan0 type veth peer name wanpeer
ip link set wan0 up
ip link set wanpeer up
ip address add 192.0.2.2/24 dev wan0
ip neigh add 192.0.2.1 lladdr "$(cat /sys/class/net/wanpeer/address)" nud permanent dev wan0
ip route add default via 192.0.2.1 dev wan0
ip -4 route get 203.0.113.17 from 192.168.9.2 iif br-lan
# Stop the packets on the receiving peer after AF_PACKET sees them. Force
# a port change as well as an address change for both Discovery clients.
cat >/tmp/engine.nft <<'RULES'
create table ip engine_fixture
add chain ip engine_fixture isolate { type filter hook prerouting priority -310; policy accept; }
add rule ip engine_fixture isolate iifname { "wanpeer", "source" } drop
add chain ip engine_fixture translate { type nat hook postrouting priority 100; policy accept; }
add rule ip engine_fixture translate oifname "wan0" ip saddr 192.168.9.2 udp dport 19335 snat to 192.0.2.2:42123
add rule ip engine_fixture translate oifname "wan0" ip saddr 192.168.9.3 udp dport 19335 snat to 192.0.2.2:42124
add rule ip engine_fixture translate oifname "wan0" ip saddr 192.168.9.2 snat to 192.0.2.2
RULES
nft -c -f /tmp/engine.nft
nft -f /tmp/engine.nft
nft -n list table ip engine_fixture >/tmp/before
check_auto() {
    cat /tmp/status
    lua - "$1" <<'LUA'
local status = assert(require("cjson.safe").decode(assert(io.open("/tmp/status")):read("*a")))
assert(status.state == "active" and status.config.mode == "zapret" and status.config.profile == "auto")
local c = status.counters
local want = { TLS="GENERAL", Media="GENERAL", Download="GENERAL", HTTP="GENERAL", QUIC="ALT" }
if arg[1] == "voice" then
    want.Discovery = "ALT"
    assert(c.discoveries == 3 and c.answers == 2 and c.flows == 3, "incorrect voice counts")
    assert(c.profile == "ALT" and c.confirmed == true, "unconfirmed Discovery selection")
else
    assert(c.discoveries == 0 and c.answers == 0 and c.flows == 0, "web traffic counted as voice")
end
for kind, profile in pairs(want) do
    assert(c.engine[kind] == profile, "incorrect " .. kind .. " profile")
end
for kind in pairs(c.engine) do
    assert(want[kind], "unexpected engine category " .. kind)
end
LUA
}
revision=0
for profile in GENERAL ALT11 auto; do
    step=engine_enable_$profile
    /probe '{"action":"apply","settings":{"profile":"'"$profile"'","mode":"zapret","revision":'"$revision"',"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:02"]}}' | tee /tmp/status
    grep -q '"state":"active"' /tmp/status
    grep -q '"iface":"wan0"' /tmp/status
    grep -q '"mode":"zapret"' /tmp/status
    grep -q '"profile":"'"$profile"'"' /tmp/status
    nft -n list table ip gl_discord_voice >/tmp/rules
    cat /tmp/rules
    grep -q 'queue.*bypass' /tmp/rules
    if grep -q 'mark set' /tmp/rules; then exit 1; fi
    step=engine_traffic_$profile
    /probe "engine-$profile"
    if [ "$profile" = auto ]; then
        await_state '"QUIC":"ALT"'
        check_auto web
        step=engine_auto_discovery
        # This shared probe uses new server addresses .5, .4 and .6.
        /probe auto
        await_state '"answers":2,'
        check_auto voice
        echo 'PASS independent auto profiles for Discovery, TLS, Media, Download, HTTP and QUIC'
    else
        await_state '"answers":1,'
        cat /tmp/status
        grep -q '"state":"active"' /tmp/status
        grep -q '"discoveries":1,' /tmp/status
        grep -q '"flows":1,' /tmp/status
        grep -q '"profile":"'"$profile"'","confirmed":true' /tmp/status
        echo "PASS $profile isolated voice accounting and matching Discovery reply"
    fi
    revision=$((revision+1))
done
step=engine_tls_selection
/probe engine-tls-selection
await_state '"TLS":"ALT11"'
grep -q '"Discovery":"ALT"' /tmp/status
grep -q '"QUIC":"ALT"' /tmp/status
step=engine_stop
worker=$(pidof nfqws2)
[ "$(awk '/^Uid:/ {print $2}' /proc/"$worker"/status)" = 65534 ]
kill -STOP "$worker"
await_state '"reason":"engine"'
absent
if pidof nfqws2; then exit 1; fi
await_state '"state":"active"'
[ "$(pidof nfqws2)" != "$worker" ]
echo 'PASS stopped unprivileged worker withdrawn and replaced'
step=engine_catalog
. /engine-catalog.sh
step=engine_remove
plugin_rpc '{"object":"plugins","method":"remove_package","args":{"name":"glinet-discord-voice","force":false}}' | tee /tmp/remove
grep -q 'Removing package glinet-discord-voice' /tmp/remove
removed
if pidof nfqws2; then exit 1; fi
if [ -e /proc/net/netfilter/nfnetlink_queue ]; then
    [ -z "$(cat /proc/net/netfilter/nfnetlink_queue)" ]
fi
nft -n list table ip engine_fixture >/tmp/after
cmp /tmp/before /tmp/after
/probe engine-off
echo 'PASS Plug-ins uninstall during zapret, no queue or nfqws2, independent SNAT rules unchanged'
if [ -f /tmp/previous.ipk ]; then
    step=engine_migrate_direct
    sh /install.sh install /tmp/previous.ipk "$(sha256sum /tmp/previous.ipk | awk '{print $1}')"
    ready
    /probe '{"action":"apply","settings":{"mode":"direct","profile":"ALT","revision":0,"allLAN":false,"enabled":true,"autostart":true,"devices":["02:00:00:00:00:02"]}}' | grep -q '"state":"active"'
    cp "/etc/$name/config.json" /tmp/direct-config
    sh /install.sh upgrade /tmp/test.ipk "$sha"
    ready
    cmp /tmp/direct-config "/etc/$name/config.json"
    await_state '"state":"active"'
    grep -q '"mode":"direct","profile":"ALT"' /tmp/status
    if pidof nfqws2 || nft list table ip gl_discord_voice | grep -q handshakes; then exit 1; fi
    opkg remove "$name"
    removed
    echo 'PASS upgrade retains original voice-only settings and does not start nfqws2'
fi
trap - EXIT
echo 'PASS ARM64'
echo o >/proc/sysrq-trigger
sleep 1
reboot -f
