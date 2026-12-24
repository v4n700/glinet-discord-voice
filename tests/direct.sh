#!/bin/sh
# Sourced only inside the disposable ARM64 VM. Both veth peers are local.
[ "$$" = 1 ] && [ -f /lab.cpio.marker ] || exit 1
step=direct_fixture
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
# The peers have no applications. Stop synthetic packets after the receiver
# has seen them so the VM cannot route them back to its own interfaces.
cat >/tmp/direct.nft <<'RULES'
create table ip direct_fixture
add chain ip direct_fixture isolate { type filter hook prerouting priority -310; policy accept; }
add rule ip direct_fixture isolate iifname { "wanpeer", "source" } drop
add chain ip direct_fixture translate { type nat hook postrouting priority 100; policy accept; }
add rule ip direct_fixture translate oifname "wan0" ip saddr 192.168.9.2 udp dport 19335 snat to 192.0.2.2:42123
add rule ip direct_fixture translate oifname "wan0" ip saddr 192.168.9.3 udp dport 19335 snat to 192.0.2.2:42124
RULES
nft -c -f /tmp/direct.nft
nft -f /tmp/direct.nft
nft -n list table ip direct_fixture >/tmp/before
no_queue() {
    if [ -e /proc/net/netfilter/nfnetlink_queue ]; then
        [ -z "$(cat /proc/net/netfilter/nfnetlink_queue)" ]
    fi
}
no_queue
step=direct_enable
/probe '{"action":"apply","settings":{"profile":"auto","mode":"direct","revision":0,"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:02"]}}' | tee /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"iface":"wan0","protocol":"direct"' /tmp/status
nft -n list table ip gl_discord_voice >/tmp/rules
cat /tmp/rules
grep -q 'queue.*bypass' /tmp/rules
if grep -q 'mark set' /tmp/rules; then exit 1; fi
step=direct_traffic
/probe direct
await_state '"answers":1,'
cat /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"discoveries":1,' /tmp/status
grep -q '"fakes":6,' /tmp/status
grep -q '"flows":1,' /tmp/status
grep -q '"confirmed":true' /tmp/status
grep -q '"profile":"GENERAL"' /tmp/status
echo 'PASS direct mode with GENERAL, no VPN and real SNAT'

step=direct_route_loss
ip route del default via 192.0.2.1 dev wan0
await_state '"reason":"wan"'
absent
no_queue
ip route add default via 192.0.2.1 dev wan0
await_state '"state":"active"'
grep -q '"flows":0' /tmp/status
grep -q '"fakes":0' /tmp/status
echo 'PASS WAN route loss, withdrawal and clean recovery'

step=direct_to_vpn
/probe '{"action":"apply","settings":{"profile":"auto","mode":"vpn","revision":1,"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:02"]}}' | tee /tmp/status
grep -q '"reason":"vpn"' /tmp/status
absent
no_queue
/probe plain
ip link set wgclient1 up
ip route replace default dev wgclient1 table 1001
rm /tmp/no-vpn
await_state '"state":"active"'
grep -q '"iface":"wgclient1","protocol":"awg"' /tmp/status
nft -n list table ip gl_discord_voice | grep -q 'mark set'
no_queue
echo 'PASS direct to VPN, waiting without a tunnel and automatic recovery'

step=vpn_to_direct
/probe '{"action":"apply","settings":{"profile":"auto","mode":"direct","revision":2,"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:02"]}}' | tee /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"iface":"wan0","protocol":"direct"' /tmp/status
step=direct_auto
/probe auto
await_state '"answers":2,'
cat /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"discoveries":3,' /tmp/status
grep -q '"fakes":24,' /tmp/status
grep -q '"profile":"ALT"' /tmp/status
grep -q '"confirmed":true' /tmp/status
step=direct_restart
/etc/init.d/glinet-discord-voice restart
ready
grep -q '"state":"active"' /tmp/status
grep -q '"mode":"direct"' /tmp/status
grep -q '"profile":"auto"' /tmp/status
if grep -q '"confirmed":true' /tmp/status; then exit 1; fi
/probe direct
await_state '"confirmed":true'
grep -q '"profile":"GENERAL"' /tmp/status
echo 'PASS VPN to direct, mode retained and automatic profile reset to GENERAL on restart'

step=direct_manual
/probe '{"action":"apply","settings":{"profile":"GENERAL","mode":"direct","revision":3,"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:02"]}}' | tee /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"iface":"wan0","protocol":"direct"' /tmp/status
grep -q '"flows":0,"fakes":0' /tmp/status
if grep -q '"confirmed":true' /tmp/status; then exit 1; fi
/probe fixed
await_state '"answers":1,'
grep -q '"flows":2,"fakes":12,' /tmp/status
grep -q '"confirmed":true' /tmp/status
echo 'PASS auto to fixed GENERAL drops old flows, keeps GENERAL through a missed reply'

step=direct_dhcp
/probe '{"action":"apply","settings":{"profile":"GENERAL","mode":"direct","revision":4,"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:02","02:00:00:00:00:03"]}}' | tee /tmp/status
grep -q '"count":2,' /tmp/status
grep -q '"flows":2,' /tmp/status
ip neigh replace 192.168.9.2 lladdr 02:00:00:00:00:04 nud permanent dev br-lan
await_state '"count":1,'
grep -q '"state":"active"' /tmp/status
grep -q '"flows":0,' /tmp/status
nft -n list chain ip gl_discord_voice check_mac >/tmp/bindings
grep -q '192.168.9.3 ' /tmp/bindings
if grep -q '192.168.9.2 ' /tmp/bindings; then exit 1; fi
/probe plain
ip neigh replace 192.168.9.2 lladdr 02:00:00:00:00:02 nud permanent dev br-lan
await_state '"count":2,'
grep -q '"flows":0,' /tmp/status
/probe fixed
await_state '"flows":2,'
echo 'PASS changed MAC loses its direct flows and admission while the other device stays active'

step=direct_disable
/probe '{"action":"apply","settings":{"profile":"GENERAL","mode":"direct","revision":5,"allLAN":false,"enabled":false,"autostart":false,"devices":["02:00:00:00:00:02","02:00:00:00:00:03"]}}' | tee /tmp/status
grep -q '"state":"off"' /tmp/status
grep -q '"flows":0,"fakes":0' /tmp/status
absent
no_queue
/probe plain
/probe '{"action":"apply","settings":{"profile":"GENERAL","mode":"direct","revision":6,"allLAN":false,"enabled":true,"autostart":false,"devices":["02:00:00:00:00:02"]}}' | tee /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"flows":0,"fakes":0' /tmp/status
/probe direct
echo 'PASS direct disable clears flows, queue and rules, re-enable starts fresh'

step=direct_remove
plugin_rpc '{"object":"plugins","method":"remove_package","args":{"name":"glinet-discord-voice","force":false}}' | tee /tmp/remove
grep -q 'Removing package glinet-discord-voice' /tmp/remove
removed
no_queue
nft -n list table ip direct_fixture >/tmp/after
cmp /tmp/before /tmp/after
/probe plain
echo 'PASS Plug-ins uninstall during direct mode, independent SNAT rules unchanged'
trap - EXIT
echo 'PASS ARM64'
echo o >/proc/sysrq-trigger
sleep 1
reboot -f
